//! The primitives Tailscale's protocols share: BLAKE2s, HMAC-BLAKE2s key
//! derivation, ChaCha20-Poly1305 with a counter nonce, X25519, and NaCl's
//! box (X25519, HSalsa20, XSalsa20-Poly1305) for disco and DERP.

use blake2::digest::{Digest, Mac as _};
use blake2::{Blake2s256, Blake2sMac};
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Tag};
use poly1305::Poly1305;
use salsa20::XSalsa20;
use salsa20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use x25519_dalek::{PublicKey, StaticSecret};

/// A 32-byte key: public, private, chaining or symmetric.
pub type Key = [u8; 32];

/// Length of every authentication tag here.
pub const TAG: usize = 16;

/// BLAKE2s-256 of the parts, in order.
pub fn hash(parts: &[&[u8]]) -> Key {
    let mut h = Blake2s256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

/// HMAC with BLAKE2s (64-byte block), as WireGuard and Noise use it.
fn hmac(key: &[u8], parts: &[&[u8]]) -> Key {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&hash(&[key]));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = [0x36u8; 64];
    let mut outer = [0x5cu8; 64];
    for i in 0..64 {
        inner[i] ^= block[i];
        outer[i] ^= block[i];
    }
    let mut h = Blake2s256::new();
    h.update(inner);
    for part in parts {
        h.update(part);
    }
    let inner_hash: Key = h.finalize().into();
    hash(&[&outer, &inner_hash])
}

/// Noise's HKDF: `N` outputs from the chaining key and input.
pub fn kdf<const N: usize>(chaining_key: &Key, input: &[u8]) -> [Key; N] {
    let prk = hmac(chaining_key, &[input]);
    let mut out = [[0u8; 32]; N];
    for i in 0..N {
        let counter = [i as u8 + 1];
        out[i] = if i == 0 {
            hmac(&prk, &[&counter])
        } else {
            let previous = out[i - 1];
            hmac(&prk, &[&previous, &counter])
        };
    }
    out
}

/// Keyed BLAKE2s with a 16-byte output (WireGuard's MAC).
pub fn mac16(key: &Key, data: &[&[u8]]) -> [u8; 16] {
    let mut m = <Blake2sMac<blake2::digest::consts::U16>>::new_from_slice(key)
        .expect("a 32-byte key fits BLAKE2s");
    for d in data {
        m.update(d);
    }
    m.finalize().into_bytes().into()
}

/// ChaCha20-Poly1305 with Noise's nonce: four zero bytes, then the counter
/// little-endian.
fn nonce(counter: u64) -> chacha20poly1305::Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n.into()
}

/// Same, big-endian counter: Tailscale's control channel.
fn nonce_be(counter: u64) -> chacha20poly1305::Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n.into()
}

/// Encrypts `buf` in place and returns the tag.
pub fn seal(key: &Key, counter: u64, aad: &[u8], buf: &mut [u8]) -> [u8; TAG] {
    seal_with(key, nonce(counter), aad, buf)
}

/// Encrypts with a big-endian counter nonce.
pub fn seal_be(key: &Key, counter: u64, aad: &[u8], buf: &mut [u8]) -> [u8; TAG] {
    seal_with(key, nonce_be(counter), aad, buf)
}

fn seal_with(key: &Key, nonce: chacha20poly1305::Nonce, aad: &[u8], buf: &mut [u8]) -> [u8; TAG] {
    ChaCha20Poly1305::new(key.into())
        .encrypt_inout_detached(&nonce, aad, buf.into())
        .expect("buffers here are far below ChaCha20's limit")
        .into()
}

/// Checks `tag` and decrypts `buf` in place.
pub fn open(key: &Key, counter: u64, aad: &[u8], buf: &mut [u8], tag: &[u8; TAG]) -> bool {
    open_with(key, nonce(counter), aad, buf, tag)
}

/// Same, big-endian counter nonce.
pub fn open_be(key: &Key, counter: u64, aad: &[u8], buf: &mut [u8], tag: &[u8; TAG]) -> bool {
    open_with(key, nonce_be(counter), aad, buf, tag)
}

fn open_with(
    key: &Key,
    nonce: chacha20poly1305::Nonce,
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG],
) -> bool {
    ChaCha20Poly1305::new(key.into())
        .decrypt_inout_detached(&nonce, aad, buf.into(), &Tag::from(*tag))
        .is_ok()
}

/// X25519. Low-order points give an all-zero result, which the callers
/// reject through the AEAD that follows.
pub fn dh(private: &Key, public: &Key) -> Key {
    StaticSecret::from(*private)
        .diffie_hellman(&PublicKey::from(*public))
        .to_bytes()
}

/// The public key for a private key.
pub fn public(private: &Key) -> Key {
    PublicKey::from(&StaticSecret::from(*private)).to_bytes()
}

/// NaCl's `crypto_box_beforenm`: the shared key two X25519 keys agree on.
pub fn box_key(private: &Key, public: &Key) -> Key {
    let shared = dh(private, public);
    hsalsa20(&shared)
}

fn hsalsa20(key: &Key) -> Key {
    let out = salsa20::hsalsa::<salsa20::cipher::consts::U10>(key.into(), &[0u8; 16].into());
    out.into()
}

/// NaCl's secretbox: XSalsa20-Poly1305. Encrypts `buf` in place; the tag
/// goes in front of the ciphertext on the wire.
pub fn secretbox_seal(key: &Key, nonce: &[u8; 24], buf: &mut [u8]) -> [u8; TAG] {
    let mut cipher = XSalsa20::new(key.into(), nonce.into());
    let mut mac_key = [0u8; 32];
    cipher.apply_keystream(&mut mac_key);
    cipher.seek(32u64);
    cipher.apply_keystream(buf);
    poly(&mac_key, buf)
}

/// Checks and decrypts a secretbox in place.
pub fn secretbox_open(key: &Key, nonce: &[u8; 24], buf: &mut [u8], tag: &[u8; TAG]) -> bool {
    let mut cipher = XSalsa20::new(key.into(), nonce.into());
    let mut mac_key = [0u8; 32];
    cipher.apply_keystream(&mut mac_key);
    let expected = poly(&mac_key, buf);
    if !bool::from(subtle::ConstantTimeEq::ct_eq(&expected[..], &tag[..])) {
        return false;
    }
    cipher.seek(32u64);
    cipher.apply_keystream(buf);
    true
}

fn poly(key: &Key, data: &[u8]) -> [u8; TAG] {
    Poly1305::new(key.into()).compute_unpadded(data).into()
}

/// ChaCha20-Poly1305 with a given 12-byte nonce (TLS records).
pub fn seal_with_nonce(key: &Key, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> [u8; TAG] {
    seal_with(key, (*nonce).into(), aad, buf)
}

/// Opens with a given 12-byte nonce.
pub fn open_with_nonce(
    key: &Key,
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG],
) -> bool {
    open_with(key, (*nonce).into(), aad, buf, tag)
}
