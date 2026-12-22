//! Home Secure's addition: the same key generation, signing and checking as
//! [`crate::SigningKey`], [`crate::ExpandedSigningKey`] and
//! [`crate::VerifyingKey`], on a small stack and without a large key.
//!
//! Upstream computes in one function each, whose vectors of polynomials
//! (4 kB each for ML-DSA-44) lie on the stack together: 76 kB for a key and
//! 72 kB for a signature; and keeps the public matrix, 16 kB. Here each vector is on the heap, computed by a
//! function of its own that is never merged into its caller, and dropped as
//! soon as it is of no more use. The arithmetic is upstream's, called in
//! upstream's order; tests hold the results to upstream's byte for byte.

extern crate alloc;

use alloc::boxed::Box;

use hybrid_array::{Array, typenum::Unsigned};
use module_lattice::{ArraySize, MaybeBox, Truncate, montgomery};

use crate::{
    B32, B64, EncodedVerifyingKey, MlDsaParams, MuBuilder, Seed, Signature, VerifyingKey,
    algebra::{AlgebraExt, Elem, NttPolynomial, NttVector, Vector},
    crypto::H,
    hint::Hint,
    ntt::{Ntt, NttInverse},
    param::{SamplingSize, SpecQ},
    sampling::{expand_mask, expand_s, rej_ntt_poly, sample_in_ball},
    signing::signing_nonces,
};

type Heap<K> = Box<Vector<K>>;
type HeapNtt<K> = Box<NttVector<K>>;

/// A signing key with what signing needs of it, on the heap: about 12 kB for
/// ML-DSA-44, and 18 kB more while it signs, in pieces of 4 kB.
#[allow(missing_debug_implementations)]
pub struct SmallSigningKey<P: MlDsaParams> {
    rho: B32,
    K: B32,
    tr: B64,
    s1_hat: HeapNtt<P::L>,
    s2_hat: HeapNtt<P::K>,
    t0_hat: HeapNtt<P::K>,
}

#[inline(never)]
fn ntt<K: ArraySize>(v: &Vector<K>) -> HeapNtt<K> {
    Box::new(v.ntt())
}

#[inline(never)]
fn inverse<K: ArraySize>(v: &NttVector<K>) -> Heap<K> {
    Box::new(v.ntt_inverse())
}

#[inline(never)]
fn secret<P: MlDsaParams, K: ArraySize>(rhop: &B64, base: usize) -> Heap<K> {
    Box::new(expand_s::<K>(rhop, P::Eta::ETA, base))
}

/// One row of the public matrix, which signing makes afresh each time rather
/// than keep the whole: 16 kB for ML-DSA-44.
#[inline(never)]
fn row<L: ArraySize>(rho: &B32, r: usize) -> HeapNtt<L> {
    Box::new(NttVector::new(Array::from_fn(|s| {
        rej_ntt_poly(rho, Truncate::truncate(r), Truncate::truncate(s))
    })))
}

/// The public matrix of `rho` times `v`, a row at a time.
#[inline(never)]
fn times<K: ArraySize, L: ArraySize>(rho: &B32, v: &NttVector<L>) -> HeapNtt<K> {
    let mut product = Box::<NttVector<K>>::default();
    for (r, sum) in product.0.iter_mut().enumerate() {
        accumulate(sum, &row::<L>(rho, r), v);
    }
    product
}

#[inline(never)]
fn accumulate<L: ArraySize>(sum: &mut NttPolynomial, row: &NttVector<L>, v: &NttVector<L>) {
    *sum = montgomery::pointwise_multiply_accumulate(&row.0, &v.0);
}

#[inline(never)]
fn scaled<K: ArraySize>(c: &NttPolynomial, v: &NttVector<K>) -> HeapNtt<K> {
    Box::new(c * v)
}

#[inline(never)]
fn plus<K: ArraySize>(a: &Vector<K>, b: &Vector<K>) -> Heap<K> {
    Box::new(a + b)
}

#[inline(never)]
fn minus<K: ArraySize>(a: &Vector<K>, b: &Vector<K>) -> Heap<K> {
    Box::new(a - b)
}

#[inline(never)]
fn negated<K: ArraySize>(a: &Vector<K>) -> Heap<K> {
    Box::new(-a)
}

#[inline(never)]
fn split<K: ArraySize>(t: &Vector<K>) -> (Heap<K>, Heap<K>) {
    let (t1, t0) = t.power2round();
    (Box::new(t1), Box::new(t0))
}

#[inline(never)]
fn low_bits<P: MlDsaParams>(v: &Vector<P::K>) -> Heap<P::K> {
    Box::new(v.low_bits::<P::TwoGamma2>())
}

#[inline(never)]
fn mask<P: MlDsaParams>(rhopp: &B64, kappa: u16) -> Heap<P::L> {
    Box::new(expand_mask::<P::L, P::Gamma1>(rhopp, kappa))
}

#[inline(never)]
fn challenge<P: MlDsaParams>(mu: &B64, w: &Vector<P::K>) -> Array<u8, P::Lambda> {
    let w1_tilde = {
        let w1 = w.high_bits::<P::TwoGamma2>();
        P::encode_w1(&w1)
    };
    H::default()
        .absorb(mu)
        .absorb(&w1_tilde)
        .squeeze_new::<P::Lambda>()
}

#[inline(never)]
fn ball<P: MlDsaParams>(c_tilde: &[u8]) -> Box<NttPolynomial> {
    Box::new(sample_in_ball(c_tilde, P::TAU).ntt())
}

#[inline(never)]
fn hint<P: MlDsaParams>(z: &Vector<P::K>, r: &Vector<P::K>) -> Hint<P> {
    Hint::new(z, r)
}

#[inline(never)]
fn centred<L: ArraySize>(z: &Vector<L>) -> MaybeBox<Vector<L>> {
    MaybeBox::new(z.mod_plus_minus::<SpecQ>())
}

impl<P: MlDsaParams> SmallSigningKey<P> {
    /// The key made from `seed`, and its public half, encoded
    /// (`ML-DSA.KeyGen_internal`, FIPS 204, Algorithm 6).
    #[inline(never)]
    pub fn from_seed(seed: &Seed) -> (Self, Box<EncodedVerifyingKey<P>>) {
        let mut h = H::default()
            .absorb(seed)
            .absorb(&[P::K::U8])
            .absorb(&[P::L::U8]);
        let rho: B32 = h.squeeze_new();
        let rhop: B64 = h.squeeze_new();
        let K: B32 = h.squeeze_new();

        let s1 = secret::<P, P::L>(&rhop, 0);
        let s1_hat = ntt(&s1);
        drop(s1);
        let s2 = secret::<P, P::K>(&rhop, P::L::USIZE);
        let t = {
            let product = times(&rho, &s1_hat);
            let product = inverse(&product);
            plus(&product, &s2)
        };
        let s2_hat = ntt(&s2);
        drop(s2);
        let (t1, t0) = split(&t);
        drop(t);
        let t0_hat = ntt(&t0);
        drop(t0);
        let public = Box::new(VerifyingKey::<P>::encode_internal(&rho, &t1));
        let tr: B64 = H::default().absorb(&public).squeeze_new();
        let key = Self {
            rho,
            K,
            tr,
            s1_hat,
            s2_hat,
            t0_hat,
        };
        (key, public)
    }

    /// Signs `message` for `context`: the deterministic variant, as
    /// [`crate::ExpandedSigningKey::sign_deterministic`]. `None` if the
    /// context is longer than 255 bytes.
    #[inline(never)]
    pub fn sign_deterministic(&self, message: &[u8], context: &[u8]) -> Option<Signature<P>> {
        if context.len() > 255 {
            return None;
        }
        let mu = MuBuilder::new(&self.tr, context).message(&[message]);
        let rhopp: B64 = H::default()
            .absorb(&self.K)
            .absorb(&B32::default())
            .absorb(&mu)
            .squeeze_new();
        signing_nonces::<P>().find_map(|kappa| self.attempt(&mu, &rhopp, kappa))
    }

    /// One turn of the rejection sampling loop.
    #[inline(never)]
    fn attempt(&self, mu: &B64, rhopp: &B64, kappa: u16) -> Option<Signature<P>> {
        let y = mask::<P>(rhopp, kappa);
        let w = {
            let y_hat = ntt(&y);
            let product = times(&self.rho, &y_hat);
            drop(y_hat);
            inverse(&product)
        };
        let c_tilde = challenge::<P>(mu, &w);
        let c_hat = ball::<P>(&c_tilde);

        let z = {
            let cs1 = inverse(&scaled(&c_hat, &self.s1_hat));
            plus(&y, &cs1)
        };
        drop(y);
        let w_cs2 = {
            let cs2 = inverse(&scaled(&c_hat, &self.s2_hat));
            minus(&w, &cs2)
        };
        drop(w);
        let r0 = low_bits::<P>(&w_cs2);
        if z.infinity_norm() >= P::GAMMA1_MINUS_BETA || r0.infinity_norm() >= P::GAMMA2_MINUS_BETA {
            return None;
        }
        drop(r0);

        let ct0 = inverse(&scaled(&c_hat, &self.t0_hat));
        let w_cs2_ct0 = plus(&w_cs2, &ct0);
        drop(w_cs2);
        let h = hint::<P>(&negated(&ct0), &w_cs2_ct0);
        if ct0.infinity_norm() >= P::Gamma2::U32 || h.hamming_weight() > P::Omega::USIZE {
            return None;
        }
        Some(Signature {
            c_tilde,
            z: centred(&z),
            h,
        })
    }
}

#[inline(never)]
fn high_part<P: MlDsaParams>(public: &EncodedVerifyingKey<P>) -> HeapNtt<P::K> {
    let (_, t1) = P::split_vk(public);
    let t1 = Box::new(P::decode_t1(t1));
    let shifted = Box::new(Elem::new(1 << 13) * &*t1);
    drop(t1);
    ntt(&shifted)
}

#[inline(never)]
fn less<K: ArraySize>(a: &NttVector<K>, b: &NttVector<K>) -> HeapNtt<K> {
    Box::new(a - b)
}

#[inline(never)]
fn hinted<P: MlDsaParams>(hint: &Hint<P>, w: &Vector<P::K>) -> Heap<P::K> {
    Box::new(hint.use_hint(w))
}

#[inline(never)]
fn commitment<P: MlDsaParams>(mu: &B64, w1: &Vector<P::K>) -> Array<u8, P::Lambda> {
    let w1_tilde = P::encode_w1(w1);
    H::default()
        .absorb(mu)
        .absorb(&w1_tilde)
        .squeeze_new::<P::Lambda>()
}

/// Whether the key `public` (encoded) made `signature` over `message` for
/// `context`: what [`VerifyingKey::verify_with_context`] says, needing about
/// 16 kB of heap for a moment, in pieces of 4 kB, and no unpacked key.
#[inline(never)]
#[must_use]
pub fn small_verify<P: MlDsaParams>(
    public: &EncodedVerifyingKey<P>,
    message: &[u8],
    context: &[u8],
    signature: &Signature<P>,
) -> bool {
    if context.len() > 255 {
        return false;
    }
    let tr: B64 = H::default().absorb(public).squeeze_new();
    let mu = MuBuilder::new(&tr, context).message(&[message]);
    let (rho, _) = P::split_vk(public);

    let w = {
        let az = {
            let z_hat = ntt(&signature.z);
            times::<P::K, P::L>(rho, &z_hat)
        };
        let ct1 = {
            let t1 = high_part::<P>(public);
            scaled(&ball::<P>(&signature.c_tilde), &t1)
        };
        let difference = less(&az, &ct1);
        drop((az, ct1));
        inverse(&difference)
    };
    let w1 = hinted(&signature.h, &w);
    drop(w);
    signature.c_tilde == commitment::<P>(&mu, &w1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87};

    fn same_as_upstream<P: MlDsaParams>(seeds: u8, messages: u8) {
        for seed in 0..seeds {
            let seed = Seed::from([seed; 32]);
            let theirs = ExpandedSigningKey::<P>::from_seed(&seed);
            let (ours, public) = SmallSigningKey::<P>::from_seed(&seed);
            assert_eq!(theirs.verifying_key().encode(), *public);
            for message in 0..messages {
                let body = alloc::vec![message; usize::from(message) * 7];
                let context = &body[..body.len().min(255)];
                let expected = theirs.sign_deterministic(&body, context).unwrap();
                let signature = ours.sign_deterministic(&body, context).unwrap();
                assert_eq!(expected.encode(), signature.encode());
                assert!(
                    theirs
                        .verifying_key()
                        .verify_with_context(&body, context, &signature)
                );
                // Checking says what upstream's does: yes to that, and no
                // to anything a bit away from it.
                assert!(small_verify(&public, &body, context, &signature));
                assert!(!small_verify(&public, b"else", context, &signature));
                assert!(!small_verify(&public, &body, b"else", &signature));
                let mut other = public.clone();
                other[usize::from(message) * 30] ^= 1;
                assert!(!small_verify(&other, &body, context, &signature));
                let mut bytes = signature.encode();
                bytes[usize::from(message) * 60] ^= 1;
                if let Some(changed) = Signature::<P>::decode(&bytes) {
                    assert!(!small_verify(&public, &body, context, &changed));
                }
            }
        }
    }

    #[test]
    fn signs_as_upstream_does() {
        same_as_upstream::<MlDsa44>(12, 40);
        same_as_upstream::<MlDsa65>(3, 10);
        same_as_upstream::<MlDsa87>(3, 10);
        let (key, _) = SmallSigningKey::<MlDsa44>::from_seed(&Seed::default());
        assert!(key.sign_deterministic(b"", &[0; 256]).is_none());
    }
}
