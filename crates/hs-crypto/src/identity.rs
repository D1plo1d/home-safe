//! Long-term post-quantum identities.
//!
//! Every device and every user has one identity: an ML-KEM-768 key pair
//! (FIPS 203). Identities are KEM keys, not signature keys: a party proves
//! who it is by *decapsulating* (the KEMTLS approach), which avoids
//! multi-kilobyte post-quantum signatures on a microcontroller.
//!
//! The identity is ML-KEM alone, not a hybrid with an elliptic curve. The
//! sessions it authenticates always run inside a transport whose own key
//! exchange is already a classical/post-quantum hybrid, and the curve
//! arithmetic was most of a hybrid handshake's cost on the device. See
//! decision 1 in `docs/architecture.md` for what that trade gives up.
//!
//! Public keys are 1184 bytes, too large for a QR code sticker or an audio
//! burst, so they are referred to by a 32-byte [`Fingerprint`] and fetched in
//! full over the network, then checked against it.

use zeroize::Zeroizing;

#[cfg(feature = "small")]
use small::{DecapsulationKey, EncapsulationKey};
#[cfg(not(feature = "small"))]
use usual::{DecapsulationKey, EncapsulationKey};

use crate::kdf::{SymmetricKey, sha256};
use crate::{Entropy, Error};

/// Length of an encoded identity public key.
pub const PUBLIC_LEN: usize = 1184;
/// Length of a KEM ciphertext addressed to an identity.
pub const CIPHERTEXT_LEN: usize = 1088;
/// Length of the seed an identity is generated from (FIPS 203 `d || z`).
pub const SEED_LEN: usize = 64;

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
pub struct IdentitySecret(DecapsulationKey);

impl IdentitySecret {
    /// Deterministically derives an identity from a 64-byte secret seed.
    ///
    /// The seed *is* the identity: store it, not the expanded key.
    pub fn from_seed(seed: [u8; SEED_LEN]) -> Self {
        let seed = Zeroizing::new(seed);
        Self(DecapsulationKey::new(&seed))
    }

    /// Generates a fresh identity.
    pub fn generate(entropy: &mut impl Entropy) -> Self {
        Self::from_seed(entropy.array())
    }

    /// The matching public identity.
    pub fn public(&self) -> IdentityPublic {
        IdentityPublic(self.0.public())
    }

    /// Recovers the shared key from a ciphertext addressed to this identity.
    ///
    /// ML-KEM decapsulation never fails: a forged or damaged ciphertext
    /// yields an unrelated key (implicit rejection), so the caller's next
    /// AEAD or key-confirmation step is what detects it.
    pub fn decapsulate(&self, ciphertext: &[u8; CIPHERTEXT_LEN]) -> SymmetricKey {
        SymmetricKey::from_bytes(self.0.recover(ciphertext))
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
        EncapsulationKey::read(bytes).map(Self)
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

    /// The canonical FIPS 203 encoding.
    pub fn to_bytes(&self) -> [u8; PUBLIC_LEN] {
        self.0.bytes()
    }

    /// The 32-byte commitment to this key.
    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint_of(&self.to_bytes())
    }

    /// Creates a shared key that only the holder of this identity can
    /// recover, plus the ciphertext to send them.
    pub fn encapsulate(&self, entropy: &mut impl Entropy) -> ([u8; CIPHERTEXT_LEN], SymmetricKey) {
        let randomness = Zeroizing::new(entropy.array::<32>());
        let (ciphertext, shared) = self.0.agree(&randomness);
        (ciphertext, SymmetricKey::from_bytes(shared))
    }
}

/// ML-KEM-768 by RustCrypto.
#[cfg(not(feature = "small"))]
mod usual {
    use super::{CIPHERTEXT_LEN, Error, PUBLIC_LEN, SEED_LEN};
    use ml_kem::kem::{Decapsulate, KeyExport};
    use ml_kem::ml_kem_768 as kem;

    pub struct DecapsulationKey(kem::DecapsulationKey);

    impl DecapsulationKey {
        pub fn new(seed: &[u8; SEED_LEN]) -> Self {
            Self(kem::DecapsulationKey::from_seed((*seed).into()))
        }

        pub fn public(&self) -> EncapsulationKey {
            EncapsulationKey(self.0.encapsulation_key().clone())
        }

        pub fn recover(&self, ciphertext: &[u8; CIPHERTEXT_LEN]) -> [u8; 32] {
            let ciphertext = kem::Ciphertext::from(*ciphertext);
            self.0.decapsulate(&ciphertext).into()
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct EncapsulationKey(kem::EncapsulationKey);

    impl EncapsulationKey {
        pub fn read(bytes: &[u8; PUBLIC_LEN]) -> Result<Self, Error> {
            let key = kem::EncapsulationKey::new(&(*bytes).into());
            key.map(Self).map_err(|_| Error::Rejected)
        }

        pub fn bytes(&self) -> [u8; PUBLIC_LEN] {
            self.0.to_bytes().into()
        }

        pub fn agree(&self, random: &[u8; 32]) -> ([u8; CIPHERTEXT_LEN], [u8; 32]) {
            let (ciphertext, shared) = self.0.encapsulate_deterministic(&(*random).into());
            (ciphertext.into(), shared.into())
        }
    }
}

/// The same with little memory.
#[cfg(feature = "small")]
mod small {
    use super::{CIPHERTEXT_LEN, Error, PUBLIC_LEN, SEED_LEN};
    use zeroize::{Zeroize, Zeroizing};

    pub struct DecapsulationKey {
        seed: Zeroizing<[u8; SEED_LEN]>,
        public: [u8; PUBLIC_LEN],
    }

    impl DecapsulationKey {
        pub fn new(seed: &[u8; SEED_LEN]) -> Self {
            let mut new = Self {
                seed: Zeroizing::new(*seed),
                public: [0; PUBLIC_LEN],
            };
            hs_kem::public(seed, &mut new.public);
            new
        }

        pub fn public(&self) -> EncapsulationKey {
            EncapsulationKey(self.public)
        }

        pub fn recover(&self, ciphertext: &[u8; CIPHERTEXT_LEN]) -> [u8; 32] {
            hs_kem::decapsulate(&self.seed, &self.public, ciphertext)
        }
    }

    impl Drop for DecapsulationKey {
        fn drop(&mut self) {
            self.seed.zeroize();
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct EncapsulationKey([u8; PUBLIC_LEN]);

    impl EncapsulationKey {
        pub fn read(bytes: &[u8; PUBLIC_LEN]) -> Result<Self, Error> {
            hs_kem::check(bytes).map_err(|_| Error::Rejected)?;
            Ok(Self(*bytes))
        }

        pub fn bytes(&self) -> [u8; PUBLIC_LEN] {
            self.0
        }

        pub fn agree(&self, random: &[u8; 32]) -> ([u8; CIPHERTEXT_LEN], [u8; 32]) {
            let mut ciphertext = [0; CIPHERTEXT_LEN];
            let shared = hs_kem::encapsulate(&self.0, random, &mut ciphertext);
            // It was looked at when it was read.
            (ciphertext, shared.unwrap_or_default())
        }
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
        let sk = IdentitySecret::from_seed([1u8; 64]);
        let pk = sk.public();
        let (ct, k_tx) = pk.encapsulate(&mut counter_entropy(5));
        let k_rx = sk.decapsulate(&ct);
        assert_eq!(k_tx.expose(), k_rx.expose());
    }

    #[test]
    fn tampered_ciphertext_yields_unrelated_key() {
        let sk = IdentitySecret::from_seed([1u8; 64]);
        let (mut ct, k_tx) = sk.public().encapsulate(&mut counter_entropy(5));
        ct[10] ^= 1;
        assert_ne!(k_tx.expose(), sk.decapsulate(&ct).expose());
    }

    #[test]
    fn wrong_recipient_yields_unrelated_key() {
        let a = IdentitySecret::from_seed([1u8; 64]);
        let b = IdentitySecret::from_seed([2u8; 64]);
        let (ct, k_tx) = a.public().encapsulate(&mut counter_entropy(5));
        assert_ne!(k_tx.expose(), b.decapsulate(&ct).expose());
    }

    #[test]
    fn seed_is_deterministic_and_encoding_round_trips() {
        let a = IdentitySecret::from_seed([3u8; 64]).public();
        let b = IdentitySecret::from_seed([3u8; 64]).public();
        assert_eq!(a, b);
        let bytes = a.to_bytes();
        assert_eq!(IdentityPublic::from_bytes(&bytes).unwrap(), a);
        assert_eq!(a.fingerprint(), b.fingerprint());
        let other = IdentitySecret::from_seed([4u8; 64]).public();
        assert_ne!(a.fingerprint(), other.fingerprint());
    }

    #[test]
    fn rejects_malformed_public_keys() {
        // Coefficients must be reduced modulo q; all-ones bytes are not.
        assert_eq!(
            IdentityPublic::from_bytes(&[0xff; PUBLIC_LEN]).unwrap_err(),
            Error::Rejected
        );
    }

    #[test]
    fn pinning_rejects_substituted_key() {
        let real = IdentitySecret::from_seed([3u8; 64]).public();
        let attacker = IdentitySecret::from_seed([4u8; 64]).public();
        let pinned = real.fingerprint();
        assert!(IdentityPublic::from_bytes_pinned(&real.to_bytes(), &pinned).is_ok());
        assert_eq!(
            IdentityPublic::from_bytes_pinned(&attacker.to_bytes(), &pinned).unwrap_err(),
            Error::Rejected
        );
    }

    /// The ML-KEM-768 example key pair from the IETF's ML-KEM certificate
    /// specification: the seed 00 01 .. 3f and the public key it expands to.
    /// Makes sure this wrapper produces standard FIPS 203 keys.
    #[test]
    fn fips203_example_key() {
        fn unhex<const N: usize>(s: &str) -> [u8; N] {
            let mut out = [0u8; N];
            for (i, b) in out.iter_mut().enumerate() {
                *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
            }
            out
        }
        let mut seed = [0u8; SEED_LEN];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = i as u8;
        }
        let pk = IdentitySecret::from_seed(seed).public().to_bytes();
        assert_eq!(pk[..16], unhex::<16>("298aa10d423c8dda069d02bc59e6cdf0"));
        assert_eq!(
            pk[PUBLIC_LEN - 16..],
            unhex::<16>("1ea893c3e2cb32da8bc342fa4dea0578")
        );
        assert_eq!(
            sha256(&[&pk]),
            unhex::<32>("0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9")
        );
    }
}
