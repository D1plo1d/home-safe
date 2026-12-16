//! Hashing and key derivation (SHA-256, HKDF-SHA-256).

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error;

/// Length of a SHA-256 digest.
pub const HASH_LEN: usize = 32;

/// A 256-bit symmetric key that is wiped when dropped.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey([u8; 32]);

impl SymmetricKey {
    /// Wraps raw key bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Exposes the raw key bytes.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SymmetricKey(..)")
    }
}

/// SHA-256 over the concatenation of `parts`.
///
/// Callers are responsible for making the concatenation unambiguous (fixed
/// lengths or length prefixes).
pub fn sha256(parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// HMAC-SHA-256 of the concatenation of `parts`, keyed by `key`.
///
/// HKDF-Extract is HMAC with the salt as its key (RFC 5869, 2.2), which is
/// how this is computed without a second dependency.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut ex = hkdf::HkdfExtract::<Sha256>::new(Some(key));
    for part in parts {
        ex.input_ikm(part);
    }
    let (mac, _) = ex.finalize();
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&mac);
    out
}

/// An extracted HKDF-SHA-256 pseudorandom key, ready to derive subkeys.
pub struct Prk(Hkdf<Sha256>);

impl Prk {
    /// HKDF-Extract over the concatenation of `ikm` parts.
    ///
    /// `salt` should bind the derivation to its context (protocol label and
    /// transcript); `ikm` is the secret input.
    pub fn extract(salt: &[u8], ikm: &[&[u8]]) -> Self {
        let mut ex = hkdf::HkdfExtract::<Sha256>::new(Some(salt));
        for part in ikm {
            ex.input_ikm(part);
        }
        let (_, hk) = ex.finalize();
        Self(hk)
    }

    /// HKDF-Expand into `out`, domain-separated by `label`.
    pub fn expand(&self, label: &[u8], out: &mut [u8]) -> Result<(), Error> {
        self.0.expand(label, out).map_err(|_| Error::Length)
    }

    /// Derives a 256-bit subkey, domain-separated by `label`.
    pub fn key(&self, label: &[u8]) -> SymmetricKey {
        let mut k = [0u8; 32];
        // 32 bytes is always a valid HKDF-SHA-256 output length.
        self.0.expand(label, &mut k).expect("32 <= 255 * 32");
        let key = SymmetricKey(k);
        k.zeroize();
        key
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn hmac_matches_rfc_4231() {
        // RFC 4231, test case 2.
        let mac = super::hmac_sha256(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        assert_eq!(
            mac,
            [
                0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
                0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
                0x64, 0xec, 0x38, 0x43
            ]
        );
    }

    use super::*;

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    /// RFC 5869, test case 1.
    #[test]
    fn hkdf_rfc5869_case_1() {
        let ikm = [0x0bu8; 22];
        let salt: [u8; 13] = unhex("000102030405060708090a0b0c");
        let info: [u8; 10] = unhex("f0f1f2f3f4f5f6f7f8f9");
        let expected: [u8; 42] = unhex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        );
        // Split the IKM to check that multi-part extraction equals one-shot.
        let prk = Prk::extract(&salt, &[&ikm[..7], &ikm[7..]]);
        let mut okm = [0u8; 42];
        prk.expand(&info, &mut okm).unwrap();
        assert_eq!(okm, expected);
    }

    #[test]
    fn sha256_known_answer() {
        let d = sha256(&[b"a", b"bc"]);
        let expected: [u8; 32] =
            unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(d, expected);
    }

    #[test]
    fn expand_rejects_oversized_output() {
        let prk = Prk::extract(b"salt", &[b"ikm"]);
        let mut big = [0u8; 255 * 32 + 1];
        assert_eq!(prk.expand(b"x", &mut big), Err(Error::Length));
    }
}
