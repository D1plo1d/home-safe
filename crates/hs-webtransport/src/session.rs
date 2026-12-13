//! WebTransport session framing over HTTP/3.
//!
//! A session is named by the stream id of its CONNECT request. Every stream
//! and datagram belonging to it carries that id.

use crate::varint;

/// Most bytes a stream or datagram header can take.
pub const MAX_HEADER_LEN: usize = 10;

/// Splits a received QUIC datagram into its session id and payload.
///
/// Datagrams carry the session id divided by four (RFC 9297). Returns `None`
/// if the datagram is malformed.
pub fn datagram_split(datagram: &[u8]) -> Option<(u64, &[u8])> {
    let (quarter, n) = varint::decode(datagram)?;
    Some((quarter.checked_mul(4)?, &datagram[n..]))
}

/// Writes the prefix for a datagram to `session`; the payload follows it.
pub fn datagram_header(session: u64, out: &mut [u8; MAX_HEADER_LEN]) -> usize {
    varint::encode(session / 4, out).expect("a quarter of a stream id fits")
}

/// Writes the header that opens a server-initiated bidirectional stream in
/// `session`. Send it first on a newly opened stream.
pub fn bidi_stream_header(session: u64, out: &mut [u8; MAX_HEADER_LEN]) -> usize {
    stream_header(0x41, session, out)
}

/// Writes the header that opens a server-initiated unidirectional stream in
/// `session`.
pub fn uni_stream_header(session: u64, out: &mut [u8; MAX_HEADER_LEN]) -> usize {
    stream_header(0x54, session, out)
}

fn stream_header(kind: u64, session: u64, out: &mut [u8; MAX_HEADER_LEN]) -> usize {
    let n = varint::encode(kind, out).expect("fits");
    n + varint::encode(session, &mut out[n..]).expect("a stream id fits")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h3::{BidiStream, UniStream, classify_bidi, classify_uni};

    #[test]
    fn datagram_round_trip() {
        let mut buf = [0u8; MAX_HEADER_LEN];
        for session in [0u64, 4, 8, 400, 1 << 40] {
            let n = datagram_header(session, &mut buf);
            let mut datagram = [0u8; 16];
            datagram[..n].copy_from_slice(&buf[..n]);
            datagram[n..n + 2].copy_from_slice(b"hi");
            assert_eq!(
                datagram_split(&datagram[..n + 2]),
                Some((session, &b"hi"[..]))
            );
        }
        assert_eq!(datagram_split(&[]), None);
        assert_eq!(datagram_split(&[0x40]), None);
    }

    #[test]
    fn stream_headers_are_what_the_classifier_expects() {
        let mut buf = [0u8; MAX_HEADER_LEN];
        let n = bidi_stream_header(12, &mut buf);
        assert_eq!(
            classify_bidi(&buf[..n]),
            Some((BidiStream::WebTransport { session: 12 }, n))
        );
        let n = uni_stream_header(12, &mut buf);
        assert_eq!(
            classify_uni(&buf[..n]),
            Some((UniStream::WebTransport { session: 12 }, n))
        );
    }
}
