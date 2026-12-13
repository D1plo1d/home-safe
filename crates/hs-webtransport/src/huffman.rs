//! HPACK Huffman decoding (RFC 7541, section 5.2), used by QPACK strings.

use crate::Error;
use crate::huffman_table::CODES;

const EOS: usize = 256;
const SHORTEST: u8 = 5;
const LONGEST: u8 = 30;

/// Decodes `input` into `out`, returning the decoded length.
///
/// Bit-serial and table-scanning: slow, but tiny, and it only ever runs over
/// the few dozen bytes of one request's header strings.
pub(crate) fn decode(input: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let mut written = 0;
    let (mut code, mut len) = (0u32, 0u8);
    for &byte in input {
        for bit in (0..8).rev() {
            code = (code << 1) | u32::from((byte >> bit) & 1);
            len += 1;
            if len < SHORTEST {
                continue;
            }
            if let Some(symbol) = CODES.iter().position(|&entry| entry == (code, len)) {
                if symbol == EOS {
                    // The end-of-string symbol must never be encoded.
                    return Err(Error::Malformed);
                }
                *out.get_mut(written).ok_or(Error::BufferTooSmall)? = symbol as u8;
                written += 1;
                (code, len) = (0, 0);
            } else if len == LONGEST {
                return Err(Error::Malformed);
            }
        }
    }
    // Whatever is left must be padding: fewer than eight bits, all ones.
    if len >= 8 || code != (1u32 << len) - 1 {
        return Err(Error::Malformed);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    fn decoded<const N: usize>(hex: &str) -> ([u8; 64], usize) {
        let mut out = [0u8; 64];
        let n = decode(&unhex::<N>(hex), &mut out).unwrap();
        (out, n)
    }

    /// RFC 7541, appendix C.4 and C.6.
    #[test]
    fn rfc7541_examples() {
        let (out, n) = decoded::<12>("f1e3c2e5f23a6ba0ab90f4ff");
        assert_eq!(&out[..n], b"www.example.com");
        let (out, n) = decoded::<6>("a8eb10649cbf");
        assert_eq!(&out[..n], b"no-cache");
        let (out, n) = decoded::<8>("25a849e95ba97d7f");
        assert_eq!(&out[..n], b"custom-key");
        let (out, n) = decoded::<9>("25a849e95bb8e8b4bf");
        assert_eq!(&out[..n], b"custom-value");
        let (out, n) = decoded::<2>("6402");
        assert_eq!(&out[..n], b"302");
        let (out, n) = decoded::<5>("aec3771a4b");
        assert_eq!(&out[..n], b"private");
    }

    #[test]
    fn the_code_is_a_complete_prefix_code() {
        // Kraft equality: the code lengths exactly fill the code space.
        let total: u64 = CODES.iter().map(|&(_, len)| 1u64 << (32 - len)).sum();
        assert_eq!(total, 1 << 32);
        for &(code, len) in &CODES {
            assert!((SHORTEST..=LONGEST).contains(&len));
            assert!(u64::from(code) < 1 << len);
        }
    }

    #[test]
    fn rejects_bad_padding_and_eos() {
        let mut out = [0u8; 16];
        // 'a' is 00011 (5 bits); padding must be ones, not zeros.
        assert_eq!(decode(&[0b0001_1000], &mut out), Err(Error::Malformed));
        assert_eq!(decode(&[0b0001_1111], &mut out), Ok(1));
        // A whole byte of padding is too much.
        assert_eq!(
            decode(&[0b0001_1111, 0xff], &mut out),
            Err(Error::Malformed)
        );
        // The EOS symbol itself (thirty ones) is an error.
        assert_eq!(
            decode(&[0xff, 0xff, 0xff, 0xff], &mut out),
            Err(Error::Malformed)
        );
        assert_eq!(decode(&[], &mut out), Ok(0));
        // Output too small.
        assert_eq!(
            decode(&unhex::<6>("a8eb10649cbf"), &mut out[..3]),
            Err(Error::BufferTooSmall)
        );
    }
}
