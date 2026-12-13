//! Authenticated encryption: ChaCha20-Poly1305 (RFC 8439) with counter nonces.
//!
//! ChaCha20 is chosen over AES-GCM because it is constant-time in portable
//! software, which is what both targets actually run: wasm32 has no AES
//! instructions and the pure-Rust path on esp32 does not use the AES
//! peripheral.

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};

use crate::Error;
use crate::kdf::SymmetricKey;

/// Length of the authentication tag appended to every ciphertext.
pub const TAG_LEN: usize = 16;

fn nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n.into()
}

/// Encrypts `buf` in place and returns the tag.
///
/// A `(key, counter)` pair must **never** be used for two different messages.
/// Protocols in this workspace guarantee that structurally: each key has a
/// single sender and a strictly increasing counter.
pub fn seal(key: &SymmetricKey, counter: u64, aad: &[u8], buf: &mut [u8]) -> [u8; TAG_LEN] {
    let cipher = ChaCha20Poly1305::new(key.expose().into());
    let tag = cipher
        .encrypt_inout_detached(&nonce(counter), aad, buf.into())
        .expect("message shorter than the ChaCha20-Poly1305 limit");
    tag.into()
}

/// Verifies `tag` and decrypts `buf` in place.
///
/// On failure `buf` is left as ciphertext and must not be interpreted.
pub fn open(
    key: &SymmetricKey,
    counter: u64,
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), Error> {
    let cipher = ChaCha20Poly1305::new(key.expose().into());
    cipher
        .decrypt_inout_detached(&nonce(counter), aad, buf.into(), &Tag::from(*tag))
        .map_err(|_| Error::Rejected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SymmetricKey {
        SymmetricKey::from_bytes([7u8; 32])
    }

    #[test]
    fn round_trip() {
        let mut buf = *b"wifi password";
        let tag = seal(&key(), 3, b"aad", &mut buf);
        assert_ne!(&buf, b"wifi password");
        open(&key(), 3, b"aad", &mut buf, &tag).unwrap();
        assert_eq!(&buf, b"wifi password");
    }

    #[test]
    fn rejects_any_mismatch() {
        let mut buf = *b"wifi password";
        let tag = seal(&key(), 3, b"aad", &mut buf);
        let ct = buf;

        let mut b = ct;
        assert_eq!(open(&key(), 4, b"aad", &mut b, &tag), Err(Error::Rejected));
        let mut b = ct;
        assert_eq!(open(&key(), 3, b"aae", &mut b, &tag), Err(Error::Rejected));
        let mut b = ct;
        b[0] ^= 1;
        assert_eq!(open(&key(), 3, b"aad", &mut b, &tag), Err(Error::Rejected));
        let mut bad_tag = tag;
        bad_tag[15] ^= 0x80;
        let mut b = ct;
        assert_eq!(
            open(&key(), 3, b"aad", &mut b, &bad_tag),
            Err(Error::Rejected)
        );
        let other = SymmetricKey::from_bytes([8u8; 32]);
        let mut b = ct;
        assert_eq!(open(&other, 3, b"aad", &mut b, &tag), Err(Error::Rejected));
    }

    #[test]
    fn deterministic_and_counter_separated() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        let ta = seal(&key(), 0, b"", &mut a);
        let tb = seal(&key(), 0, b"", &mut b);
        assert_eq!((a, ta), (b, tb));
        let mut c = [0u8; 32];
        let tc = seal(&key(), 1, b"", &mut c);
        assert_ne!(a, c);
        assert_ne!(ta, tc);
    }
}
