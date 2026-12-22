//! One HTTPS request, over HTTP/3, from the device.
//!
//! The device sends its lookup server a single PUT now and then and needs
//! only the status of the answer. It has a QUIC stack already (browsers
//! reach it over WebTransport), so the request goes over HTTP/3 on the
//! device's own UDP socket: no TCP, no second TLS stack.
//!
//! The server presents an ordinary X.509 certificate chain. Whether it is
//! checked depends on what the device knows: see `docs/protocols/lookup.md`.
//! Either way, what the request carries is sealed and MACed with keys the
//! server never sees, so a server that is not the real one learns nothing
//! new and can change nothing.

use alloc::vec::Vec;

use embedded_quic::{Event, StreamId};
use hs_webtransport::{h3, qpack};

use crate::Conn;

/// HTTP/3's code for closing a connection that is done with (RFC 9114 §8.1).
pub(crate) const H3_NO_ERROR: u64 = 0x100;

/// A response's headers larger than this are refused. A status line and a
/// few headers fit many times over.
const MAX_RESPONSE_HEAD: usize = 4096;

/// The request, and what has come of it.
pub(crate) struct Exchange {
    /// Everything to write on the request stream: HEADERS, then DATA.
    request: Vec<u8>,
    /// How much of it has been written.
    written: usize,
    stream: Option<StreamId>,
    /// What has arrived on the request stream and not been read yet.
    response: Vec<u8>,
    /// What came of it: the status of the answer, or `None` for no answer.
    /// Taken once.
    outcome: Option<Option<u16>>,
    /// An outcome has been reached (and perhaps taken).
    finished: bool,
}

impl Exchange {
    /// A PUT of `body` to `path` on `authority` (the host and any port, as
    /// in a URL).
    pub(crate) fn put(authority: &str, path: &str, body: &[u8]) -> Self {
        let mut head = [0u8; 512];
        let head_len = qpack::encode_put(authority, path, body.len(), &mut head)
            .expect("a host and a record's path fit");
        let mut request = Vec::with_capacity(head_len + body.len() + 2 * h3::MAX_FRAME_HEADER_LEN);
        let mut frame = [0u8; h3::MAX_FRAME_HEADER_LEN];
        let n = h3::frame_header(h3::FRAME_HEADERS, head_len, &mut frame);
        request.extend_from_slice(&frame[..n]);
        request.extend_from_slice(&head[..head_len]);
        let n = h3::frame_header(h3::FRAME_DATA, body.len(), &mut frame);
        request.extend_from_slice(&frame[..n]);
        request.extend_from_slice(body);
        Self {
            request,
            written: 0,
            stream: None,
            response: Vec::new(),
            outcome: None,
            finished: false,
        }
    }

    /// What came of it, once: the status, or `None` if there was no answer.
    pub(crate) fn outcome(&mut self) -> Option<Option<u16>> {
        self.outcome.take()
    }

    /// Gives up: no answer.
    pub(crate) fn fail(&mut self) {
        self.finish(None);
    }

    fn finish(&mut self, outcome: Option<u16>) {
        if !self.finished {
            self.outcome = Some(outcome);
            self.finished = true;
        }
    }

    /// True once an outcome has been reached, taken or not.
    pub(crate) fn finished(&self) -> bool {
        self.finished
    }

    /// Lets the exchange react to what happened to its connection. The
    /// caller checks the server's certificates, if it can, before passing
    /// on [`Event::Connected`].
    #[inline(never)]
    pub(crate) fn on_event(&mut self, conn: &mut Conn, event: Event) {
        if self.finished() {
            return;
        }
        match event {
            Event::Connected => {
                // The control stream, which stays open for the life of the
                // connection, and the request.
                let (Ok(control), Ok(stream)) = (conn.open_uni(), conn.open_bidi()) else {
                    self.finish(None);
                    return;
                };
                if conn
                    .stream_write(control, &h3::CLIENT_CONTROL_STREAM, false)
                    .ok()
                    != Some(h3::CLIENT_CONTROL_STREAM.len())
                {
                    self.finish(None);
                    return;
                }
                self.stream = Some(stream);
                self.write(conn);
            }
            Event::StreamWritable(id) if Some(id) == self.stream => self.write(conn),
            Event::StreamReadable(id) if Some(id) == self.stream => self.read(conn, id),
            // The server's control and QPACK streams: nothing in them
            // matters to one request without a dynamic table.
            Event::StreamReadable(id) => {
                let mut sink = [0u8; 256];
                while matches!(conn.stream_read(id, &mut sink), Ok((n, _)) if n > 0) {}
            }
            Event::StreamReset { id, .. } | Event::StopSending { id, .. }
                if Some(id) == self.stream =>
            {
                self.finish(None);
            }
            Event::Closed(_) => self.finish(None),
            _ => {}
        }
    }

    fn write(&mut self, conn: &mut Conn) {
        let Some(stream) = self.stream else {
            return;
        };
        while self.written < self.request.len() {
            match conn.stream_write(stream, &self.request[self.written..], true) {
                Ok(0) => return,
                Ok(n) => self.written += n,
                Err(_) => {
                    self.finish(None);
                    return;
                }
            }
        }
    }

    fn read(&mut self, conn: &mut Conn, id: StreamId) {
        let mut buf = [0u8; 512];
        let mut ended = false;
        loop {
            match conn.stream_read(id, &mut buf) {
                Ok((n, fin)) => {
                    self.response.extend_from_slice(&buf[..n]);
                    ended |= fin;
                    // Only the head is wanted; the body is never read.
                    if n == 0 || fin || self.response.len() > MAX_RESPONSE_HEAD {
                        break;
                    }
                }
                Err(_) => {
                    self.finish(None);
                    return;
                }
            }
        }
        // Interim (1xx) responses come first and are skipped.
        loop {
            match h3::headers_frame(&self.response) {
                Ok(Some((section, used))) => {
                    let mut scratch = [0u8; 512];
                    match qpack::decode_status(section, &mut scratch) {
                        Ok(status) if (100..200).contains(&status) => {
                            self.response.drain(..used);
                        }
                        Ok(status) => return self.finish(Some(status)),
                        Err(_) => return self.finish(None),
                    }
                }
                Ok(None) if !ended && self.response.len() <= MAX_RESPONSE_HEAD => return,
                _ => return self.finish(None),
            }
        }
    }
}
