//! Checking ML-DSA-44 signatures (FIPS 204) on a small chip's stack.
//!
//! Cards, releases and checkpoints are all signed with it. Checking one has
//! three steps, unpacking the key, unpacking the signature and the check
//! itself, and each needs 10 to 30 kB of stack for a moment. Left to itself
//! the compiler merges them into one function, or into whoever calls it, and
//! the device then needs all of it at once. So each is a function that is
//! never merged into another, and what passes between them is on the heap.
//! `bench/stack` checks that a device fits.
#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature};

/// Bytes in a public key.
pub const PUBLIC_LEN: usize = 1312;
/// Bytes in a signature.
pub const SIGNATURE_LEN: usize = 2420;

/// A public key, unpacked: about 25 kB on the heap, which copies share.
#[derive(Clone)]
pub struct VerifyingKey(Arc<ml_dsa::VerifyingKey<MlDsa44>>);

impl VerifyingKey {
    /// The key from its bytes. Any bytes of the right length are a key; a
    /// wrong one just verifies nothing.
    #[inline(never)]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let encoded: &EncodedVerifyingKey<MlDsa44> = bytes.try_into().ok()?;
        Some(Self(Arc::new(ml_dsa::VerifyingKey::decode(encoded))))
    }

    /// Whether this key made `signature` over `body`, for `context`.
    pub fn verify(&self, body: &[u8], context: &[u8], signature: &[u8]) -> bool {
        unpack(signature).is_some_and(|signature| check(&self.0, body, context, &signature))
    }
}

#[inline(never)]
fn unpack(bytes: &[u8]) -> Option<Box<Signature<MlDsa44>>> {
    let encoded: &EncodedSignature<MlDsa44> = bytes.try_into().ok()?;
    Signature::decode(encoded).map(Box::new)
}

#[inline(never)]
fn check(
    key: &ml_dsa::VerifyingKey<MlDsa44>,
    body: &[u8],
    context: &[u8],
    signature: &Signature<MlDsa44>,
) -> bool {
    key.verify_with_context(body, context, signature)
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

        let key = VerifyingKey::from_bytes(&public).unwrap();
        assert!(key.verify(b"body", b"context", &signature));
        assert!(key.clone().verify(b"body", b"context", &signature));
        assert!(!key.verify(b"another", b"context", &signature));
        assert!(!key.verify(b"body", b"another", &signature));
        assert!(!key.verify(b"body", b"context", &signature[1..]));
        assert!(VerifyingKey::from_bytes(&public[1..]).is_none());
        signature[100] ^= 1;
        assert!(!key.verify(b"body", b"context", &signature));
        let other = ml_dsa::ExpandedSigningKey::<MlDsa44>::from_seed(&[8; 32].into());
        let other = VerifyingKey::from_bytes(&other.verifying_key().encode()).unwrap();
        signature[100] ^= 1;
        assert!(!other.verify(b"body", b"context", &signature));
    }
}
