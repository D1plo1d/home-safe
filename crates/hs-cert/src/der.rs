//! Just enough DER to write one shape of X.509 certificate.

use crate::period::{Period, Timestamp};

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OID: u8 = 0x06;
const UTF8_STRING: u8 = 0x0c;
const CONTEXT_0: u8 = 0xa0;
const CONTEXT_3: u8 = 0xa3;
const BOOLEAN: u8 = 0x01;
const OCTET_STRING: u8 = 0x04;

/// 1.2.840.10045.4.3.2, ecdsa-with-SHA256.
const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
/// 1.2.840.10045.2.1, id-ecPublicKey.
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// 1.2.840.10045.3.1.7, prime256v1.
const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// 2.5.29.15, keyUsage.
const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
/// 2.5.4.3, commonName.
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// Who the certificate says issued it. Never the same as the subject, so
/// that nothing mistakes the certificate for a self-signed one and tries to
/// check its signature.
const ISSUER: &[u8] = b"home-safe pinned by hash";
const SUBJECT: &[u8] = b"home-safe device";

/// A DER writer over a fixed buffer.
///
/// Writing more than `N` bytes panics. Everything written here has a known
/// maximum size, checked by the tests against `MAX_CERTIFICATE_LEN`.
pub(crate) struct Writer<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Writer<N> {
    pub(crate) fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub(crate) fn finish(self) -> ([u8; N], usize) {
        (self.buf, self.len)
    }

    #[inline(never)]
    fn raw(&mut self, bytes: &[u8]) {
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }

    /// Writes a value whose contents are produced by `body`.
    #[inline(always)]
    fn nested(&mut self, tag: u8, body: impl FnOnce(&mut Self)) {
        self.raw(&[tag, 0]);
        let start = self.len;
        body(self);
        self.close(start);
    }

    /// Fixes up the length of the value whose contents began at `start`.
    /// Kept out of line so there is one copy, not one per value.
    #[inline(never)]
    fn close(&mut self, start: usize) {
        let n = self.len - start;
        // The length was written as one byte. Longer forms need the
        // contents moved along.
        let extra = match n {
            0..=0x7f => 0,
            0x80..=0xff => 1,
            _ => 2,
        };
        self.buf.copy_within(start..self.len, start + extra);
        self.len += extra;
        match extra {
            0 => self.buf[start - 1] = n as u8,
            1 => self.buf[start - 1..=start].copy_from_slice(&[0x81, n as u8]),
            _ => self.buf[start - 1..start + 2].copy_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
        }
    }

    #[inline(never)]
    fn value(&mut self, tag: u8, contents: &[u8]) {
        self.nested(tag, |w| w.raw(contents));
    }

    /// A non-negative integer from big-endian bytes, in its shortest form.
    fn unsigned(&mut self, big_endian: &[u8]) {
        let zeros = big_endian.iter().take_while(|&&b| b == 0).count();
        let digits = &big_endian[zeros.min(big_endian.len().saturating_sub(1))..];
        self.nested(INTEGER, |w| {
            if digits.first().is_none_or(|&b| b & 0x80 != 0) {
                w.raw(&[0]);
            }
            w.raw(digits);
        });
    }

    fn algorithm(&mut self) {
        self.nested(SEQUENCE, |w| w.value(OID, ECDSA_WITH_SHA256));
    }

    fn name(&mut self, common_name: &[u8]) {
        self.nested(SEQUENCE, |w| {
            w.nested(SET, |w| {
                w.nested(SEQUENCE, |w| {
                    w.value(OID, COMMON_NAME);
                    w.value(UTF8_STRING, common_name);
                });
            });
        });
    }

    fn time(&mut self, unix_seconds: u64) {
        let stamp = Timestamp::new(unix_seconds);
        let (tag, text) = stamp.asn1();
        self.value(tag, text);
    }
}

/// Writes the `TBSCertificate`: the part that is signed.
pub(crate) fn to_be_signed<const N: usize>(w: &mut Writer<N>, period: Period, key: &[u8; 64]) {
    w.nested(SEQUENCE, |w| {
        // Version 3.
        w.nested(CONTEXT_0, |w| w.unsigned(&[2]));
        // Serial number: 1 followed by the period, nine bytes.
        let mut serial = [1u8; 9];
        serial[1..].copy_from_slice(&period.0.to_be_bytes());
        w.unsigned(&serial);
        w.algorithm();
        w.name(ISSUER);
        w.nested(SEQUENCE, |w| {
            w.time(period.not_before());
            w.time(period.not_after());
        });
        w.name(SUBJECT);
        w.nested(SEQUENCE, |w| {
            w.nested(SEQUENCE, |w| {
                w.value(OID, EC_PUBLIC_KEY);
                w.value(OID, PRIME256V1);
            });
            w.nested(BIT_STRING, |w| {
                // No unused bits, then the point, uncompressed.
                w.raw(&[0, 4]);
                w.raw(key);
            });
        });
        // One extension, critical: the key is for signatures only. Chrome
        // does not accept a certificate with no extensions at all.
        w.nested(CONTEXT_3, |w| {
            w.nested(SEQUENCE, |w| {
                w.nested(SEQUENCE, |w| {
                    w.value(OID, KEY_USAGE);
                    w.value(BOOLEAN, &[0xff]);
                    // A bit string of one bit, digitalSignature, with seven
                    // unused bits after it.
                    w.nested(OCTET_STRING, |w| w.value(BIT_STRING, &[7, 0x80]));
                });
            });
        });
    });
}

/// Writes the whole certificate around the part that would be signed.
pub(crate) fn certificate<const N: usize>(w: &mut Writer<N>, tbs: &[u8], r: &[u8], s: &[u8]) {
    w.nested(SEQUENCE, |w| {
        w.raw(tbs);
        w.algorithm();
        w.nested(BIT_STRING, |w| {
            w.raw(&[0]);
            w.nested(SEQUENCE, |w| {
                w.unsigned(r);
                w.unsigned(s);
            });
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn written(f: impl FnOnce(&mut Writer<700>)) -> ([u8; 700], usize) {
        let mut w = Writer::new();
        f(&mut w);
        w.finish()
    }

    #[test]
    fn integers_take_their_shortest_form() {
        let check = |input: &[u8], expected: &[u8]| {
            let (buf, n) = written(|w| w.unsigned(input));
            assert_eq!(&buf[..n], expected, "{input:x?}");
        };
        check(&[0], &[2, 1, 0]);
        check(&[0, 0, 0], &[2, 1, 0]);
        check(&[0x7f], &[2, 1, 0x7f]);
        check(&[0x80], &[2, 2, 0, 0x80]);
        check(&[0, 0, 0x01, 0x80], &[2, 2, 0x01, 0x80]);
        check(&[0, 0xff, 0x00], &[2, 3, 0, 0xff, 0x00]);
    }

    #[test]
    fn lengths_of_every_form() {
        for n in [0usize, 1, 127, 128, 255, 256, 600] {
            let body = [0xabu8; 600];
            let (buf, len) = written(|w| w.value(0x04, &body[..n]));
            let header: &[u8] = match n {
                0..=127 => &[0x04, n as u8],
                128..=255 => &[0x04, 0x81, n as u8],
                _ => &[0x04, 0x82, (n >> 8) as u8, n as u8],
            };
            assert_eq!(&buf[..header.len()], header);
            assert_eq!(len, header.len() + n);
            assert!(buf[header.len()..len].iter().all(|&b| b == 0xab));
        }
    }
}
