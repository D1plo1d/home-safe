//! Long-term hybrid post-quantum identities.
//!
//! Every device and every user has one identity: an [X-Wing] key pair, which
//! combines ML-KEM-768 (FIPS 203) with X25519 so that it stays secure if
//! either one holds. Identities are KEM keys, not signature keys: a party
//! proves who it is by *decapsulating* (the KEMTLS / PQ-Noise approach), which
//! avoids multi-kilobyte post-quantum signatures on a microcontroller.
//!
//! Public keys are 1216 bytes, too large for a QR code sticker or an audio
//! burst, so they are referred to by a 32-byte [`Fingerprint`] and fetched in
//! full over the network, then checked against it.
//!
//! [X-Wing]: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/

use x_wing::kem::{Decapsulator, KeyExport, TryDecapsulate};
use x_wing::{DecapsulationKeyRejectNonContrib, EncapsulationKey};
use zeroize::Zeroizing;

use crate::kdf::{SymmetricKey, sha256};
use crate::{Entropy, Error};

/// Length of an encoded identity public key.
pub const PUBLIC_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;
/// Length of a KEM ciphertext addressed to an identity.
pub const CIPHERTEXT_LEN: usize = x_wing::CIPHERTEXT_SIZE;
/// Length of the seed an identity is generated from.
pub const SEED_LEN: usize = x_wing::DECAPSULATION_KEY_SIZE;

const FINGERPRINT_LABEL: &[u8] = b"home-safe/identity/v1";

/// SHA-256 commitment to an identity public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub [u8; 32]);

impl core::fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Fingerprint(")?;
        for b in &self.0[..6] {
            write!(f, "{b:02x}")?;
        }
        f.write_str("..)")
    }
}

/// The secret half of an identity. Wiped when dropped.
pub struct IdentitySecret(DecapsulationKeyRejectNonContrib);

impl IdentitySecret {
    /// Deterministically derives an identity from a 32-byte secret seed.
    ///
    /// The seed *is* the identity: store it, not the expanded key.
    pub fn from_seed(seed: [u8; SEED_LEN]) -> Self {
        Self(DecapsulationKeyRejectNonContrib::from(seed))
    }

    /// Generates a fresh identity.
    pub fn generate(entropy: &mut impl Entropy) -> Self {
        let seed = Zeroizing::new(entropy.array::<SEED_LEN>());
        Self::from_seed(*seed)
    }

    /// The matching public identity.
    pub fn public(&self) -> IdentityPublic {
        IdentityPublic(self.0.encapsulation_key().clone())
    }

    /// Recovers the shared key from a ciphertext addressed to this identity.
    ///
    /// ML-KEM decapsulation never fails outright: a forged ciphertext yields
    /// an unrelated key (implicit rejection), so the caller's next AEAD or
    /// key-confirmation step is what detects it. The one explicit failure is
    /// a low-order X25519 share.
    pub fn decapsulate(&self, ciphertext: &[u8; CIPHERTEXT_LEN]) -> Result<SymmetricKey, Error> {
        let ct = x_wing::Ciphertext::from(*ciphertext);
        let ss = self.0.try_decapsulate(&ct).map_err(|_| Error::Rejected)?;
        Ok(SymmetricKey::from_bytes(ss.into()))
    }
}

impl core::fmt::Debug for IdentitySecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("IdentitySecret(..)")
    }
}

/// The public half of an identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityPublic(EncapsulationKey);

impl IdentityPublic {
    /// Parses and validates an encoded public key.
    pub fn from_bytes(bytes: &[u8; PUBLIC_LEN]) -> Result<Self, Error> {
        EncapsulationKey::try_from(&bytes[..])
            .map(Self)
            .map_err(|_| Error::Rejected)
    }

    /// Parses a public key and checks it against a trusted fingerprint.
    ///
    /// This is how a full key received over an untrusted path is
    /// authenticated against the 32 bytes that came from the QR code.
    pub fn from_bytes_pinned(
        bytes: &[u8; PUBLIC_LEN],
        expected: &Fingerprint,
    ) -> Result<Self, Error> {
        use subtle::ConstantTimeEq;
        let fp = fingerprint_of(bytes);
        if fp.0.ct_eq(&expected.0).unwrap_u8() != 1 {
            return Err(Error::Rejected);
        }
        Self::from_bytes(bytes)
    }

    /// The canonical encoding: ML-KEM-768 key (1184 bytes) then X25519 key.
    pub fn to_bytes(&self) -> [u8; PUBLIC_LEN] {
        self.0.to_bytes().into()
    }

    /// The 32-byte commitment to this key.
    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint_of(&self.to_bytes())
    }

    /// Creates a shared key that only the holder of this identity can
    /// recover, plus the ciphertext to send them.
    pub fn encapsulate(&self, entropy: &mut impl Entropy) -> ([u8; CIPHERTEXT_LEN], SymmetricKey) {
        let randomness =
            Zeroizing::new(entropy.array::<{ x_wing::ENCAPSULATION_RANDOMNESS_SIZE }>());
        let (ct, ss) = self.0.encapsulate_deterministic(&(*randomness).into());
        (ct.into(), SymmetricKey::from_bytes(ss.into()))
    }
}

fn fingerprint_of(public: &[u8; PUBLIC_LEN]) -> Fingerprint {
    Fingerprint(sha256(&[FINGERPRINT_LABEL, public]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counter_entropy(start: u8) -> impl Entropy {
        let mut n = start;
        move |dest: &mut [u8]| {
            for b in dest {
                *b = n;
                n = n.wrapping_mul(31).wrapping_add(17);
            }
        }
    }

    #[test]
    fn encapsulate_round_trip() {
        let sk = IdentitySecret::from_seed([1u8; 32]);
        let pk = sk.public();
        let (ct, k_tx) = pk.encapsulate(&mut counter_entropy(5));
        let k_rx = sk.decapsulate(&ct).unwrap();
        assert_eq!(k_tx.expose(), k_rx.expose());
    }

    #[test]
    fn tampered_ciphertext_yields_unrelated_key() {
        let sk = IdentitySecret::from_seed([1u8; 32]);
        let (mut ct, k_tx) = sk.public().encapsulate(&mut counter_entropy(5));
        ct[10] ^= 1;
        let k_rx = sk.decapsulate(&ct).unwrap();
        assert_ne!(k_tx.expose(), k_rx.expose());
    }

    #[test]
    fn wrong_recipient_yields_unrelated_key() {
        let a = IdentitySecret::from_seed([1u8; 32]);
        let b = IdentitySecret::from_seed([2u8; 32]);
        let (ct, k_tx) = a.public().encapsulate(&mut counter_entropy(5));
        assert_ne!(k_tx.expose(), b.decapsulate(&ct).unwrap().expose());
    }

    #[test]
    fn seed_is_deterministic_and_encoding_round_trips() {
        let a = IdentitySecret::from_seed([3u8; 32]).public();
        let b = IdentitySecret::from_seed([3u8; 32]).public();
        assert_eq!(a, b);
        let bytes = a.to_bytes();
        assert_eq!(IdentityPublic::from_bytes(&bytes).unwrap(), a);
        assert_eq!(a.fingerprint(), b.fingerprint());
        let other = IdentitySecret::from_seed([4u8; 32]).public();
        assert_ne!(a.fingerprint(), other.fingerprint());
    }

    #[test]
    fn pinning_rejects_substituted_key() {
        let real = IdentitySecret::from_seed([3u8; 32]).public();
        let attacker = IdentitySecret::from_seed([4u8; 32]).public();
        let pinned = real.fingerprint();
        assert!(IdentityPublic::from_bytes_pinned(&real.to_bytes(), &pinned).is_ok());
        assert_eq!(
            IdentityPublic::from_bytes_pinned(&attacker.to_bytes(), &pinned).unwrap_err(),
            Error::Rejected
        );
    }

    /// First official X-Wing test vector (draft-connolly-cfrg-xwing-kem,
    /// `spec/test-vectors.json`): makes sure this wrapper is wired to the
    /// standard construction and encoding, not a variant of it.
    #[test]
    fn xwing_draft_vector_1() {
        fn unhex<const N: usize>(s: &str) -> [u8; N] {
            let mut out = [0u8; N];
            for (i, b) in out.iter_mut().enumerate() {
                *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
            }
            out
        }
        let seed: [u8; 32] =
            unhex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
        let eseed: [u8; 64] = unhex(
            "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
        );
        let ss: [u8; 32] =
            unhex("d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384");
        let sk = IdentitySecret::from_seed(seed);
        let pk = sk.public();
        assert_eq!(
            pk.to_bytes()[..16],
            unhex::<16>("e2236b35a8c24b39b10aa1323a96a919")
        );
        let mut pos = 0;
        let mut fixed = move |dest: &mut [u8]| {
            dest.copy_from_slice(&eseed[pos..pos + dest.len()]);
            pos += dest.len();
        };
        assert_eq!(
            pk.to_bytes()[PUBLIC_LEN - 16..],
            unhex::<16>("23593d4ba32d9abac8cd049040ef6534")
        );
        let (ct, k) = pk.encapsulate(&mut fixed);
        assert_eq!(ct[..16], unhex::<16>("b83aa828d4d62b9a83ceffe1d3d3bb1e"));
        assert_eq!(k.expose(), &ss);
        assert_eq!(sk.decapsulate(&ct).unwrap().expose(), &ss);
    }
}
