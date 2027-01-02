//! ML-KEM key generation, encapsulation and decapsulation.

use super::*;

/// Where a generated key is kept: on the heap if there is one.
#[cfg(feature = "alloc")]
#[cfg_attr(feature = "small-kem", allow(dead_code))]
type Kept<T> = alloc::boxed::Box<T>;
#[cfg(not(feature = "alloc"))]
type Kept<T> = T;

#[cfg(feature = "alloc")]
#[cfg_attr(feature = "small-kem", allow(dead_code))]
fn keep<T>(key: T) -> Kept<T> {
    alloc::boxed::Box::new(key)
}
#[cfg(not(feature = "alloc"))]
fn keep<T>(key: T) -> Kept<T> {
    key
}

// Standalone ML-KEM, draft-ietf-tls-mlkem-11 §§4.2–4.3. Re-expand the
// decapsulation key from the per-handshake seed as in the hybrid group.
// Independent HKDF domains prevent reuse of keygen/encapsulation randomness
// between parameter sets, roles and the hybrid group. The caller must supply
// a fresh, cryptographically secure seed for each handshake.
#[cfg_attr(feature = "small-kem", allow(unused_macros))]
macro_rules! standalone_mlkem {
    ($module:ident, $kem:ident, $domain:literal, $ek_len:expr, $ct_len:expr) => {
        pub(super) mod $module {
            use super::*;
            use ml_kem::{B32, Decapsulate, Key, KeyExport, Seed, $kem};

            /// Generates the key. Its own function, and with `alloc` it
            /// leaves the key on the heap: generation takes about 30 kB of
            /// stack, and the caller's room for the key would lie under it.
            #[inline(never)]
            fn decapsulation_key(seed: &[u8; 32]) -> Kept<$kem::DecapsulationKey> {
                let prk = Zeroizing::new(hkdf_extract($domain, seed));
                let mut key_seed = Zeroizing::new([0u8; 64]);
                hkdf_expand_label(&*prk, b"mlkem keygen", &[], &mut *key_seed);
                keep($kem::DecapsulationKey::from_seed(Seed::from(*key_seed)))
            }

            /// Write our encapsulation key into `out`.
            pub(in crate::tls::kex) fn offer(seed: &[u8; 32], out: &mut [u8; $ek_len]) {
                out.copy_from_slice(&decapsulation_key(seed).encapsulation_key().to_bytes());
            }

            pub(in crate::tls::kex) fn client_agree(
                seed: &[u8; 32],
                reply: &[u8; $ct_len],
                shared: &mut SharedSecret,
            ) {
                let key = decapsulation_key(seed);
                recover(&key, reply, shared);
            }

            /// Its own function for the same reason: merged into the caller,
            /// what it needs would lie under the key generation.
            #[inline(never)]
            fn recover(
                key: &$kem::DecapsulationKey,
                reply: &[u8; $ct_len],
                shared: &mut SharedSecret,
            ) {
                let ct = $kem::Ciphertext::try_from(reply.as_slice()).unwrap();
                // FIPS 203 implicit rejection returns a replacement secret for
                // malformed same-length ciphertexts; TLS authentication fails.
                let mut k = key.decapsulate(&ct);
                shared.push(&mut k);
            }

            /// Encapsulate to the client's key, writing the ciphertext into `out`.
            pub(in crate::tls::kex) fn server_agree(
                seed: &[u8; 32],
                offer: &[u8; $ek_len],
                shared: &mut SharedSecret,
                out: &mut [u8; $ct_len],
            ) -> Result<(), TransportError> {
                let ek = Key::<$kem::EncapsulationKey>::try_from(offer.as_slice()).unwrap();
                // FIPS 203 §7.2 requires rejecting noncanonical public keys.
                let ek = $kem::EncapsulationKey::new(&ek)
                    .map_err(|_| illegal("tls: invalid ML-KEM encapsulation key"))?;
                let prk = Zeroizing::new(hkdf_extract($domain, seed));
                let mut randomness = Zeroizing::new([0u8; 32]);
                hkdf_expand_label(&*prk, b"mlkem encaps", &[], &mut *randomness);
                let (ct, mut k) = ek.encapsulate_deterministic(&B32::from(*randomness));
                shared.push(&mut k);
                out.copy_from_slice(&ct);
                Ok(())
            }
        }
    };
}

#[cfg(feature = "ml-kem-768")]
standalone_mlkem!(
    standalone768,
    ml_kem_768,
    b"mquic MLKEM768 ephemeral key v1",
    MLKEM768_EK_LEN,
    MLKEM768_CT_LEN
);
#[cfg(feature = "ml-kem-1024")]
standalone_mlkem!(
    standalone1024,
    ml_kem_1024,
    b"mquic MLKEM1024 ephemeral key v1",
    MLKEM1024_EK_LEN,
    MLKEM1024_CT_LEN
);

// X25519MLKEM768's ML-KEM part. The X25519 scalar in hybrid.rs is expanded
// from the same domain under its own label, so keep the two in sync.
#[cfg(all(feature = "x25519mlkem768", not(feature = "small-kem")))]
standalone_mlkem!(
    hybrid_x25519_kem,
    ml_kem_768,
    b"mquic X25519MLKEM768 ephemeral key v1",
    MLKEM768_EK_LEN,
    MLKEM768_CT_LEN
);

// RFC 10024 §§4.1–4.3: NIST curve hybrids encode ECDHE first, followed
// by ML-KEM, in both shares and the key-schedule input. Each group uses its
// own KEM and ECDHE derivation domains; no cross-group key reuse.
#[cfg(feature = "secp256r1mlkem768")]
standalone_mlkem!(
    hybrid_p256_kem,
    ml_kem_768,
    b"mquic SecP256r1MLKEM768 KEM v1",
    MLKEM768_EK_LEN,
    MLKEM768_CT_LEN
);
#[cfg(feature = "secp384r1mlkem1024")]
standalone_mlkem!(
    hybrid_p384_kem,
    ml_kem_1024,
    b"mquic SecP384r1MLKEM1024 KEM v1",
    MLKEM1024_EK_LEN,
    MLKEM1024_CT_LEN
);

/// The same as `hybrid_x25519_kem` above with little memory: no key is kept or expanded.
#[cfg(all(feature = "x25519mlkem768", feature = "small-kem"))]
pub(super) mod hybrid_x25519_kem {
    use super::*;

    const DOMAIN: &[u8] = b"mquic X25519MLKEM768 ephemeral key v1";

    fn key_seed(seed: &[u8; 32]) -> Zeroizing<[u8; 64]> {
        let prk = Zeroizing::new(hkdf_extract(DOMAIN, seed));
        let mut key_seed = Zeroizing::new([0u8; 64]);
        hkdf_expand_label(&*prk, b"mlkem keygen", &[], &mut *key_seed);
        key_seed
    }

    /// Write our encapsulation key into `out`.
    pub(in crate::tls::kex) fn offer(seed: &[u8; 32], out: &mut [u8; MLKEM768_EK_LEN]) {
        hs_kem::public(&key_seed(seed), out);
    }

    #[inline(never)]
    pub(in crate::tls::kex) fn client_agree(
        seed: &[u8; 32],
        reply: &[u8; MLKEM768_CT_LEN],
        shared: &mut SharedSecret,
    ) {
        let seed = key_seed(seed);
        let mut public = [0; MLKEM768_EK_LEN];
        hs_kem::public(&seed, &mut public);
        let mut k = Zeroizing::new(hs_kem::decapsulate(&seed, &public, reply));
        shared.push(&mut *k);
    }

    /// Encapsulate to the client's key, writing the ciphertext into `out`.
    pub(in crate::tls::kex) fn server_agree(
        seed: &[u8; 32],
        offer: &[u8; MLKEM768_EK_LEN],
        shared: &mut SharedSecret,
        out: &mut [u8; MLKEM768_CT_LEN],
    ) -> Result<(), TransportError> {
        let prk = Zeroizing::new(hkdf_extract(DOMAIN, seed));
        let mut randomness = Zeroizing::new([0u8; 32]);
        hkdf_expand_label(&*prk, b"mlkem encaps", &[], &mut *randomness);
        let k = hs_kem::encapsulate(offer, &randomness, out)
            .map_err(|_| illegal("tls: invalid ML-KEM encapsulation key"))?;
        shared.push(&mut *Zeroizing::new(k));
        Ok(())
    }
}
