//! Cryptographic building blocks shared by every Home Secure component.
//!
//! This crate is `no_std`, allocation-free and contains no `unsafe`. The same
//! code runs on the device (esp32), in the browser bootstrap (wasm32) and in
//! host-side tests, so both ends of every protocol are byte-for-byte the same
//! implementation.
//!
//! It deliberately exposes a small, opinionated surface instead of raw
//! primitives:
//!
//! * [`identity`] — long-term post-quantum identities (ML-KEM-768) and
//!   their fingerprints.
//! * [`dh`] — X25519 with mandatory contributory-behaviour checks, for the
//!   bandwidth-starved audio channel.
//! * [`kdf`] — HKDF-SHA-256 with domain-separated labels.
//! * [`aead`] — ChaCha20-Poly1305 with counter nonces, in place.
//! * [`Entropy`] — the one way randomness enters the system.
//!
//! Nothing here has been independently audited. See `docs/architecture.md`.

#![no_std]

pub mod aead;
pub mod dh;
pub mod identity;
pub mod kdf;

mod entropy;

pub use entropy::Entropy;

/// Whether two byte strings are equal, in time that depends on their
/// lengths and not their contents: for comparing MACs.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Errors returned by cryptographic operations.
///
/// Deliberately coarse: callers must not be able to distinguish *why* an
/// authenticated decryption failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Authenticated decryption failed, or a peer key was invalid.
    Rejected,
    /// A caller-supplied buffer or length was out of range.
    Length,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::Rejected => "cryptographic check failed",
            Error::Length => "length out of range",
        })
    }
}

impl core::error::Error for Error {}
