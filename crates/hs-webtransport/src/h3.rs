//! HTTP/3 framing (RFC 9114): just the parts a WebTransport server touches.

use crate::{Error, varint};

/// Frame type: HEADERS.
pub const FRAME_HEADERS: u64 = 0x01;
/// Frame type: DATA.
pub const FRAME_DATA: u64 = 0x00;
const FRAME_SETTINGS: u64 = 0x04;
/// Not a real frame: the marker that opens a WebTransport bidirectional
/// stream in place of an HTTP request.
const FRAME_WEBTRANSPORT_STREAM: u64 = 0x41;

const STREAM_CONTROL: u64 = 0x00;
const STREAM_QPACK_ENCODER: u64 = 0x02;
const STREAM_QPACK_DECODER: u64 = 0x03;
const STREAM_WEBTRANSPORT: u64 = 0x54;

/// Largest request header block accepted.
const MAX_HEADERS_LEN: u64 = 4096;

/// The settings a WebTransport server announces. Several generations of the
/// WebTransport drafts are still in browsers, so each one's switch is set.
const SETTINGS: [(u64, u64); 6] = [
    (0x08, 1),        // SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 9220)
    (0x33, 1),        // SETTINGS_H3_DATAGRAM (RFC 9297)
    (0x00ff_d277, 1), // H3_DATAGRAM, draft 04 identifier
    (0x2b60_3742, 1), // ENABLE_WEBTRANSPORT, draft 02
    (0x2b60_3743, 1), // WEBTRANSPORT_MAX_SESSIONS, draft 07 early identifier
    (0xc671_706a, 1), // WEBTRANSPORT_MAX_SESSIONS, draft 07
];

/// Enough room for [`control_stream_preamble`].
pub const CONTROL_STREAM_PREAMBLE_LEN: usize = 48;

/// Writes everything the server sends on its control stream: the stream
/// type, then a SETTINGS frame enabling extended CONNECT, datagrams and
/// WebTransport. Open one unidirectional stream as soon as the connection
/// is up, send this on it, and never close it.
pub fn control_stream_preamble(out: &mut [u8; CONTROL_STREAM_PREAMBLE_LEN]) -> usize {
    let mut payload = [0u8; 40];
    let mut len = 0;
    for (id, value) in SETTINGS {
        len += varint::encode(id, &mut payload[len..]).expect("fits");
        len += varint::encode(value, &mut payload[len..]).expect("fits");
    }
    let mut n = 0;
    n += varint::encode(STREAM_CONTROL, &mut out[n..]).expect("fits");
    n += varint::encode(FRAME_SETTINGS, &mut out[n..]).expect("fits");
    n += varint::encode(len as u64, &mut out[n..]).expect("fits");
    out[n..n + len].copy_from_slice(&payload[..len]);
    n + len
}

/// Everything a client that wants nothing special sends on its control
/// stream: the stream type, then an empty SETTINGS frame (no dynamic QPACK
/// table, no extensions).
pub const CLIENT_CONTROL_STREAM: [u8; 3] = [0x00, FRAME_SETTINGS as u8, 0x00];

/// Room for any frame header.
pub const MAX_FRAME_HEADER_LEN: usize = 16;

/// Writes a frame's type and length; its payload follows.
pub fn frame_header(kind: u64, len: usize, out: &mut [u8; MAX_FRAME_HEADER_LEN]) -> usize {
    let n = varint::encode(kind, out).expect("fits");
    n + varint::encode(len as u64, &mut out[n..]).expect("fits")
}

/// What a unidirectional stream opened by the peer is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UniStream {
    /// The peer's control stream (its SETTINGS). Read and ignore.
    Control,
    /// QPACK encoder instructions. Unused without a dynamic table; ignore.
    QpackEncoder,
    /// QPACK decoder instructions. Ignore.
    QpackDecoder,
    /// Application data for the WebTransport session with this id.
    WebTransport {
        /// The session: the stream id of its CONNECT request.
        session: u64,
    },
    /// Some other stream type. HTTP/3 says to ignore what is not understood.
    Other(u64),
}

/// Identifies a peer-opened unidirectional stream from its first bytes.
///
/// Returns the kind and how many bytes of header to skip, or `None` if more
/// bytes are needed.
pub fn classify_uni(buf: &[u8]) -> Option<(UniStream, usize)> {
    let (kind, n) = varint::decode(buf)?;
    Some(match kind {
        STREAM_CONTROL => (UniStream::Control, n),
        STREAM_QPACK_ENCODER => (UniStream::QpackEncoder, n),
        STREAM_QPACK_DECODER => (UniStream::QpackDecoder, n),
        STREAM_WEBTRANSPORT => {
            let (session, m) = varint::decode(&buf[n..])?;
            (UniStream::WebTransport { session }, n + m)
        }
        other => (UniStream::Other(other), n),
    })
}

/// What a bidirectional stream opened by the peer is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BidiStream {
    /// An HTTP request: parse it with [`headers_frame`].
    Request,
    /// Application data for the WebTransport session with this id.
    WebTransport {
        /// The session: the stream id of its CONNECT request.
        session: u64,
    },
}

/// Identifies a peer-opened bidirectional stream from its first bytes.
///
/// Returns the kind and how many bytes of header to skip (none for a
/// request, whose frames start at the first byte), or `None` if more bytes
/// are needed.
pub fn classify_bidi(buf: &[u8]) -> Option<(BidiStream, usize)> {
    let (kind, n) = varint::decode(buf)?;
    if kind != FRAME_WEBTRANSPORT_STREAM {
        return Some((BidiStream::Request, 0));
    }
    let (session, m) = varint::decode(&buf[n..])?;
    Some((BidiStream::WebTransport { session }, n + m))
}

/// Finds the HEADERS frame at the start of a request stream, or of a
/// response (the same rules hold for both).
///
/// Returns the encoded field section and the total bytes consumed, or
/// `Ok(None)` if the frame has not fully arrived. Frames of unknown type
/// before it are skipped, as HTTP/3 requires.
pub fn headers_frame(buf: &[u8]) -> Result<Option<(&[u8], usize)>, Error> {
    let mut at = 0;
    loop {
        let Some((kind, n)) = varint::decode(&buf[at..]) else {
            return Ok(None);
        };
        let Some((len, m)) = varint::decode(&buf[at + n..]) else {
            return Ok(None);
        };
        if len > MAX_HEADERS_LEN {
            return Err(Error::Malformed);
        }
        let start = at + n + m;
        let end = start + len as usize;
        match kind {
            FRAME_HEADERS => {
                return Ok(buf.get(start..end).map(|section| (section, end)));
            }
            // A request must start with HEADERS; these may not precede it.
            FRAME_DATA | FRAME_SETTINGS => return Err(Error::Malformed),
            _ => {
                if buf.len() < end {
                    return Ok(None);
                }
                at = end;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_preamble_is_a_settings_frame() {
        let mut out = [0u8; CONTROL_STREAM_PREAMBLE_LEN];
        let n = control_stream_preamble(&mut out);
        assert_eq!(out[0], 0x00, "control stream type");
        assert_eq!(out[1], 0x04, "SETTINGS frame");
        assert_eq!(usize::from(out[2]), n - 3, "frame length covers the rest");
        // Walk the pairs back out.
        let mut at = 3;
        let mut seen = 0;
        while at < n {
            let (id, a) = varint::decode(&out[at..n]).unwrap();
            let (value, b) = varint::decode(&out[at + a..n]).unwrap();
            assert_eq!(SETTINGS[seen], (id, value));
            at += a + b;
            seen += 1;
        }
        assert_eq!(seen, SETTINGS.len());
    }

    #[test]
    fn classifies_unidirectional_streams() {
        assert_eq!(classify_uni(&[]), None);
        assert_eq!(classify_uni(&[0x00, 0x04]), Some((UniStream::Control, 1)));
        assert_eq!(classify_uni(&[0x02]), Some((UniStream::QpackEncoder, 1)));
        assert_eq!(classify_uni(&[0x03]), Some((UniStream::QpackDecoder, 1)));
        // 0x54 needs a two-byte varint; then the session id.
        assert_eq!(classify_uni(&[0x40, 0x54]), None);
        assert_eq!(
            classify_uni(&[0x40, 0x54, 0x08, 0xaa]),
            Some((UniStream::WebTransport { session: 8 }, 3))
        );
        assert_eq!(classify_uni(&[0x21]), Some((UniStream::Other(0x21), 1)));
    }

    #[test]
    fn classifies_bidirectional_streams() {
        assert_eq!(classify_bidi(&[]), None);
        assert_eq!(classify_bidi(&[0x01, 0x02]), Some((BidiStream::Request, 0)));
        assert_eq!(classify_bidi(&[0x40, 0x41]), None);
        assert_eq!(
            classify_bidi(&[0x40, 0x41, 0x00, b'x']),
            Some((BidiStream::WebTransport { session: 0 }, 3))
        );
    }

    #[test]
    fn finds_headers_after_unknown_frames() {
        // A reserved frame type (0x21) of length 2, then HEADERS of length 3.
        let buf = [0x21, 0x02, 0xde, 0xad, 0x01, 0x03, 1, 2, 3, 0xff];
        assert_eq!(headers_frame(&buf), Ok(Some((&[1u8, 2, 3][..], 9))));
        // Every proper prefix needs more.
        for cut in 0..9 {
            assert_eq!(headers_frame(&buf[..cut]), Ok(None), "cut {cut}");
        }
        assert_eq!(headers_frame(&[0x00, 0x01, 0x00]), Err(Error::Malformed));
        // An absurd length is refused before waiting for it.
        assert_eq!(
            headers_frame(&[0x01, 0x80, 0x01, 0x00, 0x00]),
            Err(Error::Malformed)
        );
    }
}
