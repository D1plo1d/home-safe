//! QPACK (RFC 9204) for one job: reading an extended CONNECT request and
//! answering it. Static table and literals only; the dynamic table is never
//! advertised, so a conforming peer never refers to it.

use crate::{Error, huffman, varint};

/// The request fields a WebTransport server looks at. Fields the peer did
/// not send are `None`; all other header fields are ignored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Request<'s> {
    /// `:method`
    pub method: Option<&'s str>,
    /// `:protocol` (extended CONNECT, RFC 9220)
    pub protocol: Option<&'s str>,
    /// `:scheme`
    pub scheme: Option<&'s str>,
    /// `:authority`
    pub authority: Option<&'s str>,
    /// `:path`
    pub path: Option<&'s str>,
    /// `origin`: the page that opened the session.
    pub origin: Option<&'s str>,
}

impl Request<'_> {
    /// True if this is a well-formed request to open a WebTransport session.
    pub fn is_webtransport_connect(&self) -> bool {
        self.method == Some("CONNECT")
            && self.protocol == Some("webtransport")
            && self.scheme == Some("https")
            && self.authority.is_some()
            && self.path.is_some()
    }
}

/// An HPACK prefixed integer (RFC 7541, section 5.1).
fn prefixed_int(buf: &[u8], prefix_bits: u32) -> Result<(u64, usize), Error> {
    let mask = 0xffu8 >> (8 - prefix_bits);
    let first = *buf.first().ok_or(Error::Malformed)? & mask;
    if first < mask {
        return Ok((u64::from(first), 1));
    }
    let mut value = u64::from(mask);
    // Header strings are short: four continuation bytes is over 250 MB.
    for (i, &byte) in buf[1..].iter().take(4).enumerate() {
        value += u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok((value, i + 2));
        }
    }
    Err(Error::Malformed)
}

/// Takes the next `n` bytes of `scratch` that `fill` writes, leaving the
/// rest for later strings.
fn carve<'s>(
    scratch: &mut &'s mut [u8],
    fill: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
) -> Result<&'s [u8], Error> {
    let buf = core::mem::take(scratch);
    let n = fill(&mut *buf)?;
    let (used, rest) = buf.split_at_mut(n);
    *scratch = rest;
    Ok(used)
}

/// A string literal whose length has `prefix_bits` bits in the first byte
/// and whose Huffman flag is the bit just above them.
fn string<'s>(
    buf: &[u8],
    prefix_bits: u32,
    scratch: &mut &'s mut [u8],
) -> Result<(&'s [u8], usize), Error> {
    let huffman_coded = *buf.first().ok_or(Error::Malformed)? & (1 << prefix_bits) != 0;
    let (len, n) = prefixed_int(buf, prefix_bits)?;
    let end = n.checked_add(len as usize).ok_or(Error::Malformed)?;
    let raw = buf.get(n..end).ok_or(Error::Malformed)?;
    let decoded = carve(scratch, |out| {
        if huffman_coded {
            huffman::decode(raw, out)
        } else {
            out.get_mut(..raw.len())
                .ok_or(Error::BufferTooSmall)?
                .copy_from_slice(raw);
            Ok(raw.len())
        }
    })?;
    Ok((decoded, end))
}

/// The entries of the QPACK static table (RFC 9204, appendix A) that a
/// request can meaningfully use. Other indices are valid but uninteresting.
fn static_entry(index: u64) -> Option<(&'static str, &'static str)> {
    Some(match index {
        0 => (":authority", ""),
        1 => (":path", "/"),
        15 => (":method", "CONNECT"),
        16 => (":method", "DELETE"),
        17 => (":method", "GET"),
        18 => (":method", "HEAD"),
        19 => (":method", "OPTIONS"),
        20 => (":method", "POST"),
        21 => (":method", "PUT"),
        22 => (":scheme", "http"),
        23 => (":scheme", "https"),
        90 => ("origin", ""),
        _ => return None,
    })
}

fn assign<'s>(request: &mut Request<'s>, name: &[u8], value: &'s [u8]) -> Result<(), Error> {
    let slot = match name {
        b":method" => &mut request.method,
        b":protocol" => &mut request.protocol,
        b":scheme" => &mut request.scheme,
        b":authority" => &mut request.authority,
        b":path" => &mut request.path,
        b"origin" => &mut request.origin,
        _ => return Ok(()),
    };
    *slot = Some(core::str::from_utf8(value).map_err(|_| Error::Malformed)?);
    Ok(())
}

/// Decodes the field section of a request's HEADERS frame.
///
/// Decoded strings are written into `scratch` and borrowed by the result;
/// 512 bytes is plenty for a browser's CONNECT request.
pub fn decode_request<'s>(section: &[u8], mut scratch: &'s mut [u8]) -> Result<Request<'s>, Error> {
    // Encoded Field Section Prefix: Required Insert Count, then Delta Base.
    let (required_insert_count, a) = prefixed_int(section, 8)?;
    let (_, b) = prefixed_int(section.get(a..).ok_or(Error::Malformed)?, 7)?;
    if required_insert_count != 0 {
        return Err(Error::Unsupported);
    }

    let mut request = Request::default();
    let mut at = a + b;
    while at < section.len() {
        let line = &section[at..];
        let first = line[0];
        if first & 0x80 != 0 {
            // Indexed field line: 1 T index(6+).
            if first & 0x40 == 0 {
                return Err(Error::Unsupported);
            }
            let (index, n) = prefixed_int(line, 6)?;
            if let Some((name, value)) = static_entry(index) {
                assign(&mut request, name.as_bytes(), value.as_bytes())?;
            }
            at += n;
        } else if first & 0x40 != 0 {
            // Literal with name reference: 0 1 N T index(4+), then the value.
            if first & 0x10 == 0 {
                return Err(Error::Unsupported);
            }
            let (index, n) = prefixed_int(line, 4)?;
            let (value, m) = string(&line[n..], 7, &mut scratch)?;
            if let Some((name, _)) = static_entry(index) {
                assign(&mut request, name.as_bytes(), value)?;
            }
            at += n + m;
        } else if first & 0x20 != 0 {
            // Literal with literal name: 0 0 1 N H length(3+), name, value.
            let (name, n) = string(line, 3, &mut scratch)?;
            let (value, m) = string(&line[n..], 7, &mut scratch)?;
            assign(&mut request, name, value)?;
            at += n + m;
        } else {
            // Post-base forms refer to the dynamic table.
            return Err(Error::Unsupported);
        }
    }
    Ok(request)
}

/// Length of [`response_ok`].
pub const RESPONSE_OK_LEN: usize = 43;

/// The complete HEADERS frame accepting a WebTransport session: status 200,
/// plus the draft marker that older Chrome versions insist on.
pub fn response_ok() -> [u8; RESPONSE_OK_LEN] {
    const NAME: &[u8; 28] = b"sec-webtransport-http3-draft";
    const VALUE: &[u8; 7] = b"draft02";
    let mut out = [0u8; RESPONSE_OK_LEN];
    out[0] = 0x01; // HEADERS
    out[1] = (RESPONSE_OK_LEN - 2) as u8;
    // Field section prefix: no dynamic table.
    out[2] = 0x00;
    out[3] = 0x00;
    out[4] = 0xc0 | 25; // static table: ":status: 200"
    // Literal field line with literal name, no Huffman: length 28 = 7 + 21.
    out[5] = 0x27;
    out[6] = (NAME.len() - 7) as u8;
    out[7..35].copy_from_slice(NAME);
    out[35] = VALUE.len() as u8;
    out[36..].copy_from_slice(VALUE);
    out
}

/// The complete HEADERS frame refusing a request: status 404.
pub fn response_not_found() -> [u8; 5] {
    // HEADERS, length 3, empty prefix, static table ":status: 404".
    [0x01, 0x03, 0x00, 0x00, 0xc0 | 27]
}

// Frame lengths above must fit a one-byte varint.
const _: () = assert!(RESPONSE_OK_LEN - 2 < 64 && varint::encoded_len(41) == 1);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h3;
    extern crate std;
    use std::vec::Vec;

    /// A CONNECT request as a browser would encode it, by hand.
    fn sample_section() -> Vec<u8> {
        let mut s: Vec<u8> = Vec::new();
        s.extend([0x00, 0x00]); // prefix
        s.push(0xc0 | 15); // :method CONNECT
        s.push(0xc0 | 23); // :scheme https
        s.extend([0x51, 0x03]); // :path, name reference 1, 3 bytes
        s.extend(b"/wt");
        s.extend([0x50, 0x80 | 12]); // :authority, name reference 0, Huffman, 12 bytes
        s.extend([
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ]);
        s.extend([0x27, 0x02]); // literal name, length 9 = 7 + 2
        s.extend(b":protocol");
        s.push(12);
        s.extend(b"webtransport");
        s.extend([0x5f, 75, 19]); // origin, name reference 90 = 15 + 75, 19 bytes
        s.extend(b"https://example.com");
        s.extend([0x5f, 80, 2]); // some other header (index 95), ignored
        s.extend(b"hi");
        s
    }

    #[test]
    fn decodes_a_connect_request() {
        let mut scratch = [0u8; 256];
        let request = decode_request(&sample_section(), &mut scratch).unwrap();
        assert_eq!(
            request,
            Request {
                method: Some("CONNECT"),
                protocol: Some("webtransport"),
                scheme: Some("https"),
                authority: Some("www.example.com"),
                path: Some("/wt"),
                origin: Some("https://example.com"),
            }
        );
        assert!(request.is_webtransport_connect());
    }

    #[test]
    fn plain_requests_are_not_webtransport() {
        let mut scratch = [0u8; 64];
        // GET / over https.
        let request =
            decode_request(&[0, 0, 0xc0 | 17, 0xc0 | 23, 0xc0 | 1], &mut scratch).unwrap();
        assert_eq!(request.method, Some("GET"));
        assert_eq!(request.path, Some("/"));
        assert!(!request.is_webtransport_connect());
    }

    #[test]
    fn dynamic_table_references_are_unsupported() {
        let mut scratch = [0u8; 64];
        for section in [
            &[0x01, 0x00, 0xc0 | 15][..],  // non-zero Required Insert Count
            &[0x00, 0x00, 0x80 | 3],       // indexed, dynamic
            &[0x00, 0x00, 0x40 | 3, 0x00], // name reference, dynamic
            &[0x00, 0x00, 0x10],           // post-base index
            &[0x00, 0x00, 0x00, 0x00],     // post-base name reference
        ] {
            assert_eq!(
                decode_request(section, &mut scratch),
                Err(Error::Unsupported)
            );
        }
    }

    #[test]
    fn truncated_or_random_input_never_panics() {
        let section = sample_section();
        let mut scratch = [0u8; 256];
        for cut in 0..section.len() {
            // Any prefix either decodes (it ended on a field boundary) or
            // is rejected; it must not panic.
            let _ = decode_request(&section[..cut], &mut scratch);
        }
        assert_eq!(decode_request(&[], &mut scratch), Err(Error::Malformed));
        let mut x = 0x2545_f491u32;
        for _ in 0..20_000 {
            let mut buf = [0u8; 48];
            for b in &mut buf {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                *b = x as u8;
            }
            buf[0] = 0;
            buf[1] &= 0x7f;
            let _ = decode_request(&buf, &mut scratch);
        }
    }

    #[test]
    fn scratch_exhaustion_is_reported() {
        let mut scratch = [0u8; 8];
        assert_eq!(
            decode_request(&sample_section(), &mut scratch),
            Err(Error::BufferTooSmall)
        );
    }

    #[test]
    fn long_prefixed_integers() {
        assert_eq!(prefixed_int(&[0x1f, 0x9a, 0x0a], 5), Ok((1337, 3))); // RFC 7541 C.1.2
        assert_eq!(prefixed_int(&[0x0a], 5), Ok((10, 1)));
        assert_eq!(prefixed_int(&[0x1f], 5), Err(Error::Malformed));
        assert_eq!(
            prefixed_int(&[0xff, 0x80, 0x80, 0x80, 0x80, 0x01], 8),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn responses_are_well_formed_frames() {
        let ok = response_ok();
        let (section, used) = h3::headers_frame(&ok).unwrap().unwrap();
        assert_eq!(used, ok.len());
        assert_eq!(&section[..3], &[0x00, 0x00, 0xd9]);
        // The literal line parses with our own decoder.
        let mut scratch = [0u8; 64];
        assert!(decode_request(section, &mut scratch).is_ok());

        let not_found = response_not_found();
        let (section, used) = h3::headers_frame(&not_found).unwrap().unwrap();
        assert_eq!((section, used), (&[0x00, 0x00, 0xdb][..], 5));
    }
}
