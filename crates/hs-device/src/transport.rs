//! One browser connection: HTTP/3 and WebTransport on the outside, the
//! authenticated session inside, and the app's requests inside that.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use embedded_quic::{Connection, Event, StreamId};
use hs_crypto::identity::Fingerprint;
use hs_provision::MAX_REQUEST_FRAME_LEN;
use hs_session::{
    CLIENT_FINISH_LEN, CLIENT_HELLO_LEN, DATAGRAM_OVERHEAD, DEVICE_REPLY_LEN, DeviceHandshake,
    Opener, RECORD_OVERHEAD, Sealer, Session, StreamKind, device_accept,
};
use hs_webtransport::h3::{self, BidiStream};
use hs_webtransport::{qpack, session as wt};

use crate::Shared;
use crate::app::{self, Reply};

/// Sized for one WebTransport session: 16 stream slots, 2 kB per stream,
/// 64 packet slots, 4 kB of datagram queue each way. About 107 kB.
///
/// The stack keeps a slot in reserve for every stream the peer is still
/// allowed to open, so the slot count has to cover the two limits below
/// plus the streams the device opens itself.
#[cfg(not(feature = "compact"))]
pub(crate) type Conn = Connection<'static, 16, 2048, 64, 4096>;
/// The same with 1 kB per stream, 32 packet slots (16 in flight) and 2 kB of
/// datagram queue, which still holds the largest datagram.
#[cfg(feature = "compact")]
pub(crate) type Conn = Connection<'static, 16, 1024, 32, 2048>;

/// HTTP/3's three (control, QPACK encoder, QPACK decoder) plus two spare.
pub(crate) const MAX_REMOTE_UNI_STREAMS: u64 = 5;
/// The CONNECT request plus four requests in flight.
pub(crate) const MAX_REMOTE_BIDI_STREAMS: u64 = 5;

/// How much of a response goes into one record. Small enough that a sealed
/// record fits the QUIC stack's stream buffer.
const RESPONSE_CHUNK: usize = if cfg!(feature = "compact") { 480 } else { 1024 };

/// Something went wrong on a stream; it is abandoned.
struct Abandon;

/// Bytes waiting to go out on a stream.
#[derive(Default)]
struct Outgoing {
    pending: Vec<u8>,
    /// Close our side once `pending` has been written.
    finish: bool,
    /// The peer has closed its side.
    peer_done: bool,
    /// Our side is closed and acknowledged.
    done: bool,
}

/// A response being sent a record at a time.
enum Source {
    Bytes {
        data: Vec<u8>,
        at: usize,
    },
    /// The start of the answer, then the device's web app.
    App {
        start: Vec<u8>,
        start_sent: bool,
        at: usize,
    },
}

impl Source {
    /// The next piece of the response, and whether it is the last.
    fn next<'a>(&'a mut self, web_app: &'static [u8]) -> (&'a [u8], bool) {
        match self {
            Source::Bytes { data, at } => {
                let end = data.len().min(*at + RESPONSE_CHUNK);
                let chunk = &data[*at..end];
                *at = end;
                (chunk, end == data.len())
            }
            Source::App {
                start,
                start_sent,
                at,
            } => {
                if !*start_sent {
                    *start_sent = true;
                    return (start, web_app.is_empty());
                }
                let end = web_app.len().min(*at + RESPONSE_CHUNK);
                let chunk = &web_app[*at..end];
                *at = end;
                (chunk, end == web_app.len())
            }
        }
    }
}

/// A stream of records: one request in, one response out.
struct Records {
    opener: Opener,
    sealer: Sealer,
    received: Vec<u8>,
    request: Vec<u8>,
    answered: bool,
    response: Option<Source>,
}

/// What a WebTransport stream is doing, in terms of the session inside.
enum Inner {
    /// Waiting for the stream's header.
    Header(Vec<u8>),
    /// Collecting the client's hello.
    Hello(Vec<u8>),
    /// The reply is sent; collecting the client's confirmation.
    Finish(Vec<u8>, Option<DeviceHandshake>),
    Records(Records),
    /// Collecting a sealed request to set the device up.
    Provision(Vec<u8>),
    /// Nothing more is expected from the client.
    Done,
}

enum Stream {
    /// Not enough bytes yet to tell what the stream is for.
    Unknown(Vec<u8>),
    /// HTTP/3 control and QPACK streams, and anything not acted on.
    Ignore,
    /// An HTTP request whose HEADERS frame is still arriving.
    Request(Vec<u8>),
    /// The CONNECT request the WebTransport session lives on. It stays
    /// open for as long as the session does.
    Session,
    /// A WebTransport stream.
    Inner(Box<(Inner, Outgoing)>),
}

/// The state of one connection above QUIC.
pub(crate) struct Wt {
    streams: BTreeMap<u64, Stream>,
    control_opened: bool,
    connect_stream: Option<u64>,
    session: Option<Session>,
    /// The user this connection has proved to be.
    pub(crate) user: Option<Fingerprint>,
    /// The browser has ended the WebTransport session. Nothing more can
    /// come of the connection, and it is holding memory another could use.
    pub(crate) over: bool,
    /// A sealed request to set the device up has arrived whole.
    pub(crate) asked: Option<Vec<u8>>,
    /// The device's name for that request, while it is to be answered.
    pub(crate) ticket: Option<u32>,
    /// The stream it came on.
    asked_on: Option<u64>,
    /// What it is sent of the machine's pictures, if it watches.
    #[cfg(feature = "pictures")]
    pub(crate) watcher: Option<crate::pictures::Watcher>,
    /// What it said last of those that came.
    #[cfg(feature = "pictures")]
    pub(crate) said: Vec<Vec<u8>>,
}

impl Wt {
    pub(crate) fn new() -> Self {
        Self {
            streams: BTreeMap::new(),
            control_opened: false,
            connect_stream: None,
            session: None,
            user: None,
            over: false,
            asked: None,
            ticket: None,
            asked_on: None,
            #[cfg(feature = "pictures")]
            watcher: None,
            #[cfg(feature = "pictures")]
            said: Vec::new(),
        }
    }

    #[inline(never)]
    pub(crate) fn on_event(&mut self, conn: &mut Conn, shared: &mut Shared, event: Event) {
        match event {
            Event::Connected => self.on_connected(conn),
            Event::StreamOpened(id) | Event::StreamReadable(id) => {
                self.on_readable(conn, shared, id);
                #[cfg(feature = "pictures")]
                if let Some(watch) = shared.watch.take() {
                    self.watcher = watch.map(crate::pictures::Watcher::new);
                }
            }
            Event::StreamWritable(id) => self.flush(conn, shared, id.0),
            Event::StreamFinished(id) => {
                if let Some(Stream::Inner(stream)) = self.streams.get_mut(&id.0) {
                    stream.1.done = true;
                    self.forget_if_over(id.0);
                }
            }
            Event::StreamReset { id, .. } | Event::StopSending { id, .. } => {
                self.over |= self.connect_stream == Some(id.0);
                self.streams.insert(id.0, Stream::Ignore);
            }
            Event::DatagramReceived => self.on_datagrams(conn),
            _ => {}
        }
    }

    fn on_connected(&mut self, conn: &mut Conn) {
        if self.control_opened {
            return;
        }
        let mut preamble = [0u8; h3::CONTROL_STREAM_PREAMBLE_LEN];
        let n = h3::control_stream_preamble(&mut preamble);
        // A fresh connection has a free stream and an empty send buffer, so
        // neither of these fails; if one did the browser would give up on
        // the connection, which is the right outcome.
        if let Ok(id) = conn.open_uni() {
            let _ = conn.stream_write(id, &preamble[..n], false);
        }
        self.control_opened = true;
    }

    fn on_readable(&mut self, conn: &mut Conn, shared: &mut Shared, id: StreamId) {
        // On the heap: a request is answered from inside this, and checking
        // a signature needs most of a small chip's stack.
        let mut chunk = alloc::vec![0u8; 2048];
        while let Ok((n, fin)) = conn.stream_read(id, &mut chunk) {
            self.on_data(conn, shared, id.0, &chunk[..n], fin);
            if fin || n == 0 {
                break;
            }
        }
    }

    fn on_data(&mut self, conn: &mut Conn, shared: &mut Shared, id: u64, data: &[u8], fin: bool) {
        let unidirectional = id & 2 != 0;
        let stream = self
            .streams
            .entry(id)
            .or_insert_with(|| Stream::Unknown(Vec::new()));
        match stream {
            Stream::Ignore => {}
            // Whatever the browser says here (a reason for closing, at
            // most), the end of this stream is the end of the session.
            Stream::Session => self.over |= fin,
            Stream::Unknown(buf) => {
                buf.extend_from_slice(data);
                let (next, skip) = if unidirectional {
                    // One-way streams from the browser are HTTP/3's own.
                    // The app does not use one-way WebTransport streams.
                    match h3::classify_uni(buf) {
                        None => return,
                        Some((_, n)) => (Stream::Ignore, n),
                    }
                } else {
                    match h3::classify_bidi(buf) {
                        None => return,
                        Some((BidiStream::Request, n)) => (Stream::Request(Vec::new()), n),
                        Some((BidiStream::WebTransport { .. }, n)) => (
                            Stream::Inner(Box::new((
                                Inner::Header(Vec::new()),
                                Outgoing::default(),
                            ))),
                            n,
                        ),
                    }
                };
                let rest = buf.split_off(skip);
                *stream = next;
                self.on_data(conn, shared, id, &rest, fin);
            }
            Stream::Request(buf) => {
                buf.extend_from_slice(data);
                let section = match h3::headers_frame(buf) {
                    Ok(Some((section, _))) => section.to_vec(),
                    Ok(None) => return,
                    Err(_) => {
                        *stream = Stream::Ignore;
                        return;
                    }
                };
                let mut scratch = [0u8; 512];
                let accepted = qpack::decode_request(&section, &mut scratch)
                    .is_ok_and(|request| request.is_webtransport_connect())
                    && self.connect_stream.is_none();
                if accepted {
                    let _ = conn.stream_write(StreamId(id), &qpack::response_ok(), false);
                    self.connect_stream = Some(id);
                    self.over |= fin;
                    self.streams.insert(id, Stream::Session);
                } else {
                    let _ = conn.stream_write(StreamId(id), &qpack::response_not_found(), true);
                    self.streams.insert(id, Stream::Ignore);
                }
            }
            Stream::Inner(stream) => {
                let (inner, out) = &mut **stream;
                out.peer_done |= fin;
                let collecting = self.asked.is_some();
                let result = Self::on_inner(
                    &mut self.session,
                    &mut self.user,
                    &mut self.asked,
                    shared,
                    inner,
                    out,
                    data,
                    fin,
                );
                if result.is_err() {
                    let _ = conn.stream_reset(StreamId(id), 0);
                    let _ = conn.stream_stop_sending(StreamId(id), 0);
                    self.streams.insert(id, Stream::Ignore);
                    return;
                }
                if !collecting && self.asked.is_some() {
                    self.asked_on = Some(id);
                }
                self.flush(conn, shared, id);
                self.forget_if_over(id);
            }
        }
    }

    /// Answers the request to set the device up, and closes its stream.
    pub(crate) fn answer(&mut self, conn: &mut Conn, shared: &Shared, frame: &[u8]) {
        self.ticket = None;
        let Some(id) = self.asked_on.take() else {
            return;
        };
        if let Some(Stream::Inner(stream)) = self.streams.get_mut(&id) {
            stream.1.pending.extend_from_slice(frame);
            stream.1.finish = true;
            self.flush(conn, shared, id);
        }
    }

    /// Refuses it: the browser sees its stream reset.
    pub(crate) fn refuse(&mut self, conn: &mut Conn) {
        self.ticket = None;
        if let Some(id) = self.asked_on.take() {
            let _ = conn.stream_reset(StreamId(id), 0);
            self.streams.insert(id, Stream::Ignore);
        }
    }

    /// Handles bytes that arrived on a WebTransport stream.
    #[allow(clippy::too_many_arguments)]
    fn on_inner(
        session: &mut Option<Session>,
        user: &mut Option<Fingerprint>,
        asked: &mut Option<Vec<u8>>,
        shared: &mut Shared,
        inner: &mut Inner,
        out: &mut Outgoing,
        data: &[u8],
        fin: bool,
    ) -> Result<(), Abandon> {
        match inner {
            Inner::Header(buf) => {
                buf.extend_from_slice(data);
                let Some((kind, used)) = StreamKind::parse(buf).map_err(|_| Abandon)? else {
                    return if fin { Err(Abandon) } else { Ok(()) };
                };
                let rest = buf.split_off(used);
                *inner = match kind {
                    StreamKind::Identity => {
                        out.pending.extend_from_slice(&shared.identity_public[..]);
                        out.finish = true;
                        Inner::Done
                    }
                    // One handshake per connection.
                    StreamKind::Handshake if session.is_none() => Inner::Hello(Vec::new()),
                    StreamKind::Handshake => return Err(Abandon),
                    StreamKind::Provision => Inner::Provision(Vec::new()),
                    StreamKind::Records(number) => {
                        // Nothing but the handshake is served to a
                        // connection that has not completed it.
                        let streams = &mut session.as_mut().ok_or(Abandon)?.streams;
                        let (sealer, opener) = streams.accept(number).map_err(|_| Abandon)?;
                        Inner::Records(Records {
                            opener,
                            sealer,
                            received: Vec::new(),
                            request: Vec::new(),
                            answered: false,
                            response: None,
                        })
                    }
                };
                Self::on_inner(session, user, asked, shared, inner, out, &rest, fin)
            }
            Inner::Hello(buf) => {
                buf.extend_from_slice(data);
                let Some((hello, rest)) = buf.split_first_chunk::<CLIENT_HELLO_LEN>() else {
                    return if fin { Err(Abandon) } else { Ok(()) };
                };
                let mut reply = [0u8; DEVICE_REPLY_LEN];
                let entropy = shared.entropy;
                let handshake = device_accept(
                    &shared.identity,
                    &shared.fingerprint,
                    |who| shared.caller(who).is_some(),
                    hello,
                    &mut |dest: &mut [u8]| entropy(dest),
                    &mut reply,
                )
                .map_err(|_| Abandon)?;
                out.pending.extend_from_slice(&reply);
                let rest = rest.to_vec();
                *inner = Inner::Finish(Vec::new(), Some(handshake));
                Self::on_inner(session, user, asked, shared, inner, out, &rest, fin)
            }
            Inner::Finish(buf, handshake) => {
                buf.extend_from_slice(data);
                let Some(finish) = buf.first_chunk::<CLIENT_FINISH_LEN>() else {
                    return if fin { Err(Abandon) } else { Ok(()) };
                };
                let handshake = handshake.take().ok_or(Abandon)?;
                let (established, who) = handshake.finish(finish).map_err(|_| Abandon)?;
                *session = Some(established);
                *user = Some(who);
                out.finish = true;
                *inner = Inner::Done;
                Ok(())
            }
            Inner::Records(records) => {
                records.received.extend_from_slice(data);
                loop {
                    let (consumed, last) = {
                        let record = records
                            .opener
                            .open_record(&mut records.received)
                            .map_err(|_| Abandon)?;
                        let Some(record) = record else { break };
                        let mut start = records.request.iter().chain(record.content).copied();
                        let limit = app::max_request_len([start.next(), start.next()]);
                        if records.answered || records.request.len() + record.content.len() > limit
                        {
                            return Err(Abandon);
                        }
                        records.request.extend_from_slice(record.content);
                        (record.consumed, record.last)
                    };
                    records.received.drain(..consumed);
                    if last {
                        // They may have been sent away since the session began.
                        if user
                            .as_ref()
                            .is_none_or(|user| shared.caller(user).is_none())
                        {
                            return Err(Abandon);
                        }
                        records.answered = true;
                        records.response =
                            Some(match app::handle(shared, user.as_ref(), &records.request) {
                                Reply::Bytes(data) => Source::Bytes { data, at: 0 },
                                Reply::App(start) => Source::App {
                                    start,
                                    start_sent: false,
                                    at: 0,
                                },
                            });
                        records.request = Vec::new();
                    }
                }
                if fin {
                    // The transport says the client is done. If the client
                    // did not say so itself, the request was cut short.
                    records.opener.end_of_stream().map_err(|_| Abandon)?;
                }
                Ok(())
            }
            Inner::Provision(buf) => {
                buf.extend_from_slice(data);
                if buf.len() > MAX_REQUEST_FRAME_LEN {
                    return Err(Abandon);
                }
                if fin {
                    *asked = Some(core::mem::take(buf));
                    *inner = Inner::Done;
                }
                Ok(())
            }
            Inner::Done => Ok(()),
        }
    }

    /// Writes as much as the stream will take, sealing more of the
    /// response as room appears.
    fn flush(&mut self, conn: &mut Conn, shared: &Shared, id: u64) {
        let Some(Stream::Inner(stream)) = self.streams.get_mut(&id) else {
            return;
        };
        let (inner, out) = &mut **stream;
        loop {
            while !out.pending.is_empty() {
                match conn.stream_write(StreamId(id), &out.pending, false) {
                    Ok(n) if n > 0 => {
                        out.pending.drain(..n);
                    }
                    _ => return,
                }
            }
            let Inner::Records(records) = inner else {
                break;
            };
            let Some(source) = &mut records.response else {
                break;
            };
            let (chunk, last) = source.next(shared.app);
            out.pending.resize(chunk.len() + RECORD_OVERHEAD, 0);
            if records
                .sealer
                .seal_record(chunk, last, &mut out.pending)
                .is_err()
            {
                out.pending.clear();
                break;
            }
            if last {
                records.response = None;
                out.finish = true;
            }
        }
        if out.finish {
            let _ = conn.stream_finish(StreamId(id));
            out.finish = false;
        }
    }

    /// Drops the record of a stream both sides have finished with.
    fn forget_if_over(&mut self, id: u64) {
        if let Some(Stream::Inner(stream)) = self.streams.get(&id)
            && stream.1.peer_done
            && stream.1.done
        {
            self.streams.remove(&id);
        }
    }

    fn on_datagrams(&mut self, conn: &mut Conn) {
        let mut buf = [0u8; 1500];
        while let Ok(n) = conn.datagram_recv(&mut buf) {
            let Some((session_id, payload)) = wt::datagram_split(&buf[..n]) else {
                continue;
            };
            let start = n - payload.len();
            if Some(session_id) != self.connect_stream {
                continue;
            }
            let Some(session) = &mut self.session else {
                continue;
            };
            let Ok(content) = session.datagrams_in.open_datagram(&mut buf[start..n]) else {
                continue;
            };
            if let [app::DATAGRAM_PING, rest @ ..] = content {
                let mut pong = Vec::with_capacity(content.len());
                pong.push(app::DATAGRAM_PONG);
                pong.extend_from_slice(rest);
                self.send_datagram(conn, &pong);
                continue;
            }
            #[cfg(feature = "pictures")]
            if let [app::DATAGRAM_SEEN, rest @ ..] = content
                && self.said.len() < 8
            {
                self.said.push(rest.to_vec());
            }
        }
    }

    /// Whether an answer to a request is on its way out, which goes before pictures.
    #[cfg(feature = "pictures")]
    pub(crate) fn is_answering(&self) -> bool {
        self.streams.values().any(|stream| match stream {
            Stream::Inner(stream) => !stream.1.pending.is_empty(),
            _ => false,
        })
    }

    /// Queues a piece of a picture, if there is one and room for it. Returns how long it is.
    #[cfg(feature = "pictures")]
    pub(crate) fn send_piece(
        &mut self,
        conn: &mut Conn,
        now: embedded_quic::Instant,
        machine: &mut dyn crate::Machine,
        watched: &crate::Watched,
    ) -> Option<usize> {
        let (session_id, watcher) = (self.connect_stream?, self.watcher.as_mut()?);
        let mut out = [0u8; wt::MAX_HEADER_LEN + crate::pictures::PIECE_ROOM];
        let mut header = [0u8; wt::MAX_HEADER_LEN];
        let h = wt::datagram_header(session_id, &mut header);
        if !conn.datagram_send_ready(h + crate::pictures::PIECE_ROOM) {
            return None;
        }
        out[..h].copy_from_slice(&header[..h]);
        let n = watcher.next(now, machine, watched, &mut out[h..])?;
        conn.datagram_send(&out[..h + n]).ok()?;
        Some(n)
    }

    /// Sends a datagram inside the session, if there is one. Datagrams are
    /// best effort: one that does not fit or cannot be queued is dropped.
    pub(crate) fn send_datagram(&mut self, conn: &mut Conn, content: &[u8]) {
        let (Some(session_id), Some(session)) = (self.connect_stream, &mut self.session) else {
            return;
        };
        let mut header = [0u8; wt::MAX_HEADER_LEN];
        let h = wt::datagram_header(session_id, &mut header);
        let mut out = alloc::vec![0u8; h + content.len() + DATAGRAM_OVERHEAD];
        out[..h].copy_from_slice(&header[..h]);
        if session
            .datagrams_out
            .seal_datagram(content, &mut out[h..])
            .is_ok()
        {
            let _ = conn.datagram_send(&out);
        }
    }
}
