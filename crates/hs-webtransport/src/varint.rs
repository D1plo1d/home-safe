//! QUIC variable-length integers (RFC 9000, section 16).

/// Largest value a varint can hold.
pub const MAX: u64 = (1 << 62) - 1;

/// Decodes a varint from the start of `buf`.
///
/// Returns the value and how many bytes it used, or `None` if `buf` ends
/// before the integer does.
pub fn decode(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    let bytes = buf.get(..len)?;
    let mut value = u64::from(first & 0x3f);
    for &b in &bytes[1..] {
        value = (value << 8) | u64::from(b);
    }
    Some((value, len))
}

/// Number of bytes [`encode`] uses for `value`.
pub const fn encoded_len(value: u64) -> usize {
    if value < 1 << 6 {
        1
    } else if value < 1 << 14 {
        2
    } else if value < 1 << 30 {
        4
    } else {
        8
    }
}

/// Encodes `value` at the start of `out` in the shortest form.
///
/// Returns the number of bytes written, or `None` if `value` exceeds
/// [`MAX`] or `out` is too short.
pub fn encode(value: u64, out: &mut [u8]) -> Option<usize> {
    if value > MAX {
        return None;
    }
    let len = encoded_len(value);
    let out = out.get_mut(..len)?;
    let tag = (len.trailing_zeros() as u8) << 6;
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = (value >> (8 * (len - 1 - i))) as u8;
    }
    out[0] |= tag;
    Some(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9000, appendix A.1.
    #[test]
    fn rfc9000_examples() {
        let cases: [(&[u8], u64); 5] = [
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
                151_288_809_941_952_652,
            ),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0x7b, 0xbd], 15_293),
            (&[0x25], 37),
            (&[0x40, 0x25], 37),
        ];
        for (bytes, value) in cases {
            assert_eq!(decode(bytes), Some((value, bytes.len())));
        }
        // Encoding picks the shortest form.
        let mut buf = [0u8; 8];
        for (bytes, value) in &cases[..4] {
            let n = encode(*value, &mut buf).unwrap();
            assert_eq!(&buf[..n], *bytes);
        }
    }

    #[test]
    fn boundaries_round_trip() {
        let mut buf = [0u8; 8];
        for value in [0, 63, 64, 16_383, 16_384, (1 << 30) - 1, 1 << 30, MAX] {
            let n = encode(value, &mut buf).unwrap();
            assert_eq!(n, encoded_len(value));
            assert_eq!(decode(&buf[..n]), Some((value, n)));
        }
        assert_eq!(encode(MAX + 1, &mut buf), None);
        assert_eq!(encode(64, &mut buf[..1]), None);
    }

    #[test]
    fn truncated_input_needs_more() {
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&[0x40]), None);
        assert_eq!(decode(&[0xc2, 0x19, 0x7c]), None);
    }
}
