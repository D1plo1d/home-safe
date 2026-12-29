//! Who may do what in a fleet, from what its admins and its people have signed
//! (`docs/protocols/access.md`).
//!
//! Three kinds of papers, each a [`Signed`] of `proto/access.proto`:
//!
//! - [`Admins`](hs_proto::access::Admins): whose word counts. Each version is signed by
//!   admins of the one before, back to the fleet's own key.
//! - [`Access`]: the people, the roles, and what devices may do. Signed by an admin.
//! - [`Pass`]: somebody lets somebody else do a part of what they may. Signed by them.
//!
//! [`People`] takes them, however they came, and keeps the newest of each. A device asks
//! it who somebody is ([`People::admits`], [`People::asker`]), and that one what they may do
//! ([`Asker::may`]). That is worked out each time, from what is so then.
//!
//! ```text
//! signature = ML-DSA-44 over body, with the context "home-safe/access/v1/" ‖ kind[1]
//! ```

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod asker;
#[cfg(feature = "sign")]
pub mod make;
mod people;
mod rules;
#[cfg(test)]
mod tests;

pub use asker::{Asker, Who};
pub use hs_proto::access::{Access, Kind, Pass, Rule, Signed, Sort};
pub use people::{Here, Known, People, Refused, SHARE, Taken, Use};
pub use rules::{Happening, READ, WRITE};

use alloc::vec::Vec;

use hs_mldsa::VerifyingKey;
#[cfg(any(test, feature = "sign"))]
use hs_proto::Message;
use sha2::{Digest, Sha256};

/// The longest a signed paper may be: about sixty people and a dozen roles, or as many
/// rules.
pub const MAX_PAPER: usize = 16 * 1024;
/// The most admins a fleet has.
pub const MAX_ADMINS: usize = 8;
/// How many passes can hang on each other: an agent's agent's.
pub const MAX_DEPTH: usize = 3;

/// A SHA-256.
pub type Hash = [u8; 32];
/// What a pass is known by.
pub type PassId = [u8; 16];

fn sha256(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

fn context(kind: Kind) -> [u8; 21] {
    let mut out = *b"home-safe/access/v1/\0";
    out[20] = kind.0 as u8;
    out
}

/// The hashes of the keys that have signed a paper, each once. `None` if one of the
/// signatures is no good, or there is none.
fn signers(signed: &Signed<'_>) -> Option<Vec<Hash>> {
    let mut out: Vec<Hash> = Vec::new();
    for one in signed.signature.iter().take(MAX_ADMINS + 1) {
        let hash = sha256(one.key);
        if out.contains(&hash) || out.len() == MAX_ADMINS {
            return None;
        }
        let key = VerifyingKey::from_bytes(one.key)?;
        if !key.verify(signed.body, &context(signed.kind), one.signature) {
            return None;
        }
        out.push(hash);
    }
    (!out.is_empty()).then_some(out)
}

/// Signs a paper with the keys made from these seeds.
#[cfg(feature = "sign")]
pub fn sign(kind: Kind, body: &[u8], seeds: &[[u8; 32]]) -> Vec<u8> {
    use hs_proto::access::Signature;

    let made: Vec<(Vec<u8>, Vec<u8>)> = seeds
        .iter()
        .map(|seed| {
            let (key, public) = hs_mldsa::SigningKey::from_seed(seed);
            (public.as_bytes().to_vec(), key.sign(body, &context(kind)))
        })
        .collect();
    let made: Vec<Signature<'_>> = made
        .iter()
        .map(|(key, signature)| Signature { key, signature })
        .collect();
    let signature = hs_proto::Repeated::Of(&made);
    let signed = Signed {
        kind,
        body,
        signature,
    };
    signed.to_bytes()
}

/// What the key made from this seed is called in papers.
#[cfg(feature = "sign")]
pub fn key_hash(seed: &[u8; 32]) -> Hash {
    sha256(hs_mldsa::SigningKey::from_seed(seed).1.as_bytes())
}
