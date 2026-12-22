//! ML-DSA-44 signatures (FIPS 204) on a small chip's stack.
//!
//! Cards, releases and checkpoints are all signed with it, and every device
//! checks some of those and signs its own checkpoints. Written the usual
//! way, that takes 60 to 120 kB of stack and 25 kB of heap for each key
//! kept; a small chip has 57 kB of stack for everything. So keys stay
//! packed, and each step of the arithmetic is a function that is never
//! merged into another, with what passes between them on the heap in pieces
//! of 4 kB (`vendor/ml-dsa/src/small.rs`). That costs a few milliseconds
//! more each time. `bench/stack` checks that a device fits.
#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature, SmallSigningKey, small_verify,
};

/// Bytes in a public key.
pub const PUBLIC_LEN: usize = 1312;
/// Bytes in a signature.
pub const SIGNATURE_LEN: usize = 2420;
/// Bytes of heap that making a key or a signature takes for a moment,
/// none of it in pieces larger than 4 kB, rounded up.
pub const SIGNING_HEAP: usize = 34 * 1024;

/// A public key, which copies share.
#[derive(Clone)]
pub struct VerifyingKey(Arc<[u8; PUBLIC_LEN]>);

impl VerifyingKey {
    /// The key from its bytes. Any bytes of the right length are a key; a
    /// wrong one just verifies nothing.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: [u8; PUBLIC_LEN] = bytes.try_into().ok()?;
        Some(Self(Arc::new(bytes)))
    }

    /// The key as bytes.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_LEN] {
        &self.0
    }

    /// Whether this key made `signature` over `body`, for `context`.
    pub fn verify(&self, body: &[u8], context: &[u8], signature: &[u8]) -> bool {
        let public: &EncodedVerifyingKey<MlDsa44> =
            self.0[..].try_into().expect("a key's bytes");
        unpack(signature).is_some_and(|signature| small_verify(public, body, context, &signature))
    }
}

#[inline(never)]
fn unpack(bytes: &[u8]) -> Option<Box<Signature<MlDsa44>>> {
    let encoded: &EncodedSignature<MlDsa44> = bytes.try_into().ok()?;
    Signature::decode(encoded).map(Box::new)
}

/// A signing key ready to sign: about 12 kB on the heap. A small device
/// keeps the seed and makes one of these when it signs.
pub struct SigningKey(SmallSigningKey<MlDsa44>);

impl SigningKey {
    /// The key made from a seed, and its public half.
    #[inline(never)]
    pub fn from_seed(seed: &[u8; 32]) -> (Self, VerifyingKey) {
        let (key, public) = SmallSigningKey::from_seed(&(*seed).into());
        let public = VerifyingKey::from_bytes(&public[..]).expect("a key's bytes");
        (Self(key), public)
    }

    /// Signs `body` for `context`, which is at most 255 bytes: the
    /// deterministic variant.
    #[inline(never)]
    pub fn sign(&self, body: &[u8], context: &[u8]) -> Vec<u8> {
        let signature = self
            .0
            .sign_deterministic(body, context)
            .expect("a short context always signs");
        signature.encode()[..].to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_what_the_key_signed_and_nothing_else() {
        let signer = ml_dsa::ExpandedSigningKey::<MlDsa44>::from_seed(&[7; 32].into());
        let public = signer.verifying_key().encode();
        let signature = signer.sign_deterministic(b"body", b"context").unwrap();
        let mut signature = signature.encode()[..].to_vec();
        assert_eq!((public.len(), signature.len()), (PUBLIC_LEN, SIGNATURE_LEN));

        // The same key and signature as the library's own.
        let (ours, key) = SigningKey::from_seed(&[7; 32]);
        assert_eq!(key.as_bytes()[..], public[..]);
        assert_eq!(ours.sign(b"body", b"context"), signature);

        assert!(key.verify(b"body", b"context", &signature));
        assert!(key.clone().verify(b"body", b"context", &signature));
        assert!(!key.verify(b"another", b"context", &signature));
        assert!(!key.verify(b"body", b"another", &signature));
        assert!(!key.verify(b"body", b"context", &signature[1..]));
        assert!(VerifyingKey::from_bytes(&public[1..]).is_none());
        signature[100] ^= 1;
        assert!(!key.verify(b"body", b"context", &signature));
        let (other, _) = SigningKey::from_seed(&[8; 32]);
        assert!(!key.verify(b"body", b"context", &other.sign(b"body", b"context")));
    }
}
