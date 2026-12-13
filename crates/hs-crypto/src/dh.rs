//! X25519 Diffie-Hellman (RFC 7748).
//!
//! Used on its own only where a post-quantum KEM ciphertext (1120 bytes for
//! X-Wing) cannot fit: the audio provisioning channel. There it is always
//! combined with a pre-shared secret so that the result stays confidential
//! against a quantum adversary who does not hold that secret. Everywhere else
//! use [`crate::identity`].

use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{Entropy, Error};

/// Length of an X25519 public key.
pub const PUBLIC_LEN: usize = 32;

/// An X25519 public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhPublic(pub [u8; PUBLIC_LEN]);

/// An X25519 secret key, wiped when dropped.
pub struct DhSecret(StaticSecret);

impl DhSecret {
    /// Builds a secret from 32 uniformly random bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(StaticSecret::from(bytes))
    }

    /// Generates a fresh secret.
    pub fn generate(entropy: &mut impl Entropy) -> Self {
        let bytes = Zeroizing::new(entropy.array::<32>());
        Self::from_bytes(*bytes)
    }

    /// The matching public key.
    pub fn public(&self) -> DhPublic {
        DhPublic(PublicKey::from(&self.0).to_bytes())
    }

    /// Computes the shared secret with `peer`.
    ///
    /// Fails if `peer` is a low-order point, which would force the shared
    /// secret to a value an attacker knows.
    pub fn diffie_hellman(&self, peer: &DhPublic) -> Result<Zeroizing<[u8; 32]>, Error> {
        let shared = self.0.diffie_hellman(&PublicKey::from(peer.0));
        if !shared.was_contributory() {
            return Err(Error::Rejected);
        }
        Ok(Zeroizing::new(shared.to_bytes()))
    }
}

impl core::fmt::Debug for DhSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DhSecret(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    /// RFC 7748 section 6.1.
    #[test]
    fn rfc7748_vectors() {
        let alice = DhSecret::from_bytes(unhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        let bob = DhSecret::from_bytes(unhex(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        ));
        assert_eq!(
            alice.public().0,
            unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_eq!(
            bob.public().0,
            unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );
        let k = unhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(*alice.diffie_hellman(&bob.public()).unwrap(), k);
        assert_eq!(*bob.diffie_hellman(&alice.public()).unwrap(), k);
    }

    #[test]
    fn rejects_low_order_points() {
        let sk = DhSecret::from_bytes([9u8; 32]);
        // The identity and a point of order 8.
        let zero = DhPublic([0u8; 32]);
        let order8 = DhPublic(unhex(
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        ));
        assert_eq!(sk.diffie_hellman(&zero).unwrap_err(), Error::Rejected);
        assert_eq!(sk.diffie_hellman(&order8).unwrap_err(), Error::Rejected);
    }
}
