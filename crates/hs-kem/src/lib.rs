//! ML-KEM-768 (FIPS 203) for chips with very little RAM.
//!
//! The usual way holds the public matrix, both secret vectors and the encoded keys at once: some
//! 30 kB of stack, and 8 kB for a key that is kept. Here nothing is held that can be made again:
//! each entry of the matrix is multiplied as it comes out of SHAKE, two coefficients at a time,
//! a ciphertext goes out a polynomial at a time, and the one that decapsulation makes to compare
//! is compared as it is made. What is kept of a key is its seed of 64 bytes. The price is time:
//! a decapsulation makes the secret vector anew.
//!
//! It gives the same keys, ciphertexts and shared secrets as RustCrypto's `ml-kem`, which the
//! tests compare it with, and which every chip with room for it goes on using. **It was written for
//! Home Secure and nobody else has reviewed it.** Nothing in it branches on a secret or looks
//! something up by one, and there is no division; whether a compiler keeps it so has to be looked
//! at for each chip.
#![no_std]
#![forbid(unsafe_code)]

mod poly;
mod sponge;

use poly::{K, Poly};
use sponge::{Shake128, Shake256, sha3_256, sha3_512};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

/// Length of the seed that a key is made from: FIPS 203's `d || z`.
pub const SEED_LEN: usize = 64;
/// Length of a public key.
pub const PUBLIC_LEN: usize = 384 * K + 32;
/// Length of a ciphertext.
pub const CIPHERTEXT_LEN: usize = U_LEN * K + V_LEN;
/// Length of one polynomial of a ciphertext's first part, and of the second part.
const U_LEN: usize = 320;
const V_LEN: usize = 128;

/// The public key has a number in it that is too large (FIPS 203, section 7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

/// The secret vector, ready to be multiplied.
type Secret = Zeroizing<[Poly; K]>;

/// The seeds of the matrix and of the secrets that `d` stands for.
fn seeds(d: &[u8]) -> ([u8; 32], Zeroizing<[u8; 32]>) {
    let both = Zeroizing::new(sha3_512(&[d, &[K as u8]]));
    let (mut rho, mut sigma) = ([0; 32], Zeroizing::new([0; 32]));
    rho.copy_from_slice(&both[..32]);
    sigma.copy_from_slice(&both[32..]);
    (rho, sigma)
}

/// A small polynomial: the `n`th that comes from a seed.
#[inline(never)]
fn small(seed: &[u8; 32], n: usize, out: &mut Poly) {
    let mut from = Shake256::new(&[seed, &[n as u8]]);
    out.sample_small(|two| from.read(two));
}

/// The small vector whose polynomials are the first three that come from a seed, transformed.
fn vector(seed: &[u8; 32]) -> Secret {
    let mut all = Zeroizing::new([Poly::ZERO; K]);
    for (n, one) in all.iter_mut().enumerate() {
        small(seed, n, one);
        one.transform();
    }
    all
}

/// Adds the product of an entry of the matrix with `by` to `sum`.
#[inline(never)]
fn add_entry(rho: &[u8; 32], [row, column]: [usize; 2], by: &Poly, sum: &mut Poly) {
    let mut from = Shake128::new(&[rho, &[column as u8, row as u8]]);
    sum.add_product_of_uniform(|three| from.read(three), by);
}

/// Writes the public key that a seed stands for.
#[inline(never)]
pub fn public(seed: &[u8; SEED_LEN], out: &mut [u8; PUBLIC_LEN]) {
    let (rho, sigma) = seeds(&seed[..32]);
    let secret = vector(&sigma);
    for (row, out) in out.as_chunks_mut::<384>().0.iter_mut().enumerate() {
        let (mut sum, mut error) = (Poly::ZERO, Zeroizing::new(Poly::ZERO));
        for (column, secret) in secret.iter().enumerate() {
            add_entry(&rho, [row, column], secret, &mut sum);
        }
        small(&sigma, K + row, &mut error);
        error.transform();
        sum.add(&error);
        sum.encode(out);
    }
    out[PUBLIC_LEN - 32..].copy_from_slice(&rho);
}

/// Whether a public key is well-formed.
pub fn check(public: &[u8; PUBLIC_LEN]) -> Result<(), Malformed> {
    let polys = public[..PUBLIC_LEN - 32].as_chunks::<384>().0;
    match polys.iter().all(Poly::is_reduced) {
        true => Ok(()),
        false => Err(Malformed),
    }
}

/// Encrypts a message of 32 bytes, handing out the ciphertext a polynomial at a time: where each
/// piece goes, and what it is.
#[inline(never)]
fn encrypt(
    public: &[u8; PUBLIC_LEN],
    message: &[u8; 32],
    coins: &[u8; 32],
    mut out: impl FnMut(usize, &[u8]),
) {
    let (polys, rho) = public.split_at(PUBLIC_LEN - 32);
    let rho: &[u8; 32] = rho.try_into().expect("32 bytes");
    let secret = vector(coins);
    let mut error = Zeroizing::new(Poly::ZERO);
    let mut sum = Zeroizing::new(Poly::ZERO);
    for column in 0..K {
        sum.zeroize();
        for (row, secret) in secret.iter().enumerate() {
            add_entry(rho, [row, column], secret, &mut sum);
        }
        sum.transform_back();
        small(coins, K + column, &mut error);
        sum.add(&error);
        let mut piece = [0; U_LEN];
        sum.compress_10(&mut piece);
        out(U_LEN * column, &piece);
    }
    sum.zeroize();
    for (poly, secret) in polys.as_chunks::<384>().0.iter().zip(secret.iter()) {
        sum.add_product_of_encoded(poly, secret);
    }
    sum.transform_back();
    small(coins, 2 * K, &mut error);
    sum.add(&error);
    sum.add_message(message);
    let mut piece = [0; V_LEN];
    sum.compress_4(&mut piece);
    out(U_LEN * K, &piece);
}

/// The shared secret, and what the ciphertext is made with.
fn agree(message: &[u8; 32], public_hash: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    Zeroizing::new(sha3_512(&[message, public_hash]))
}

/// Makes a shared secret that only the holder of the key can recover, out of 32 random bytes, and
/// the ciphertext that tells it to them.
pub fn encapsulate(
    public: &[u8; PUBLIC_LEN],
    random: &[u8; 32],
    ciphertext: &mut [u8; CIPHERTEXT_LEN],
) -> Result<[u8; 32], Malformed> {
    check(public)?;
    let both = agree(random, &sha3_256(&[public]));
    let (shared, coins) = both.split_at(32);
    let coins = coins.try_into().expect("32 bytes");
    encrypt(public, random, coins, |at, piece| {
        ciphertext[at..at + piece.len()].copy_from_slice(piece);
    });
    Ok(shared.try_into().expect("32 bytes"))
}

/// The message that a ciphertext has for the holder of the seed.
#[inline(never)]
fn decrypt(seed: &[u8; SEED_LEN], ciphertext: &[u8; CIPHERTEXT_LEN]) -> Zeroizing<[u8; 32]> {
    let (_, sigma) = seeds(&seed[..32]);
    let mut sum = Zeroizing::new(Poly::ZERO);
    let (mut one, mut secret) = (Poly::ZERO, Zeroizing::new(Poly::ZERO));
    let (first, second) = ciphertext.split_at(U_LEN * K);
    for (n, piece) in first.as_chunks::<U_LEN>().0.iter().enumerate() {
        one.decompress_10(piece);
        one.transform();
        small(&sigma, n, &mut secret);
        secret.transform();
        sum.add_product(&one, &secret);
    }
    sum.transform_back();
    one.decompress_4(second.try_into().expect("as long as that"));
    sum.take_from(&one);
    let mut message = Zeroizing::new([0; 32]);
    sum.message(&mut message);
    message
}

/// Recovers the shared secret of a ciphertext. `public` is the key's own public half.
///
/// This never fails: of a ciphertext that was not made for this key, or was changed, comes a secret
/// that has nothing to do with anybody's (implicit rejection).
pub fn decapsulate(
    seed: &[u8; SEED_LEN],
    public: &[u8; PUBLIC_LEN],
    ciphertext: &[u8; CIPHERTEXT_LEN],
) -> [u8; 32] {
    let message = decrypt(seed, ciphertext);
    let both = agree(&message, &sha3_256(&[public]));
    let mut shared = [0; 32];
    shared.copy_from_slice(&both[..32]);
    let mut other = Zeroizing::new([0; 32]);
    Shake256::new(&[&seed[32..], ciphertext]).read(&mut *other);
    let mut is_same = subtle::Choice::from(1);
    let coins = both[32..].try_into().expect("32 bytes");
    encrypt(public, &message, coins, |at, piece| {
        is_same &= piece.ct_eq(&ciphertext[at..at + piece.len()]);
    });
    for (shared, other) in shared.iter_mut().zip(other.iter()) {
        *shared = u8::conditional_select(other, shared, is_same);
    }
    shared
}

#[cfg(test)]
mod tests;
