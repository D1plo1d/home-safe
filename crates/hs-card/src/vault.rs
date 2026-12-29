//! Entries of a vault's log: what a person's browsers leave with their devices for each
//! other (`docs/protocols/vault.md`).
//!
//! A browser signs each entry with a key made from the vault's own. The log is named by
//! that key, so whoever holds one can check every entry by itself, and can neither read
//! nor make one.
//!
//! ```text
//! entry = public key[1312] ‖ signature[2420] ‖ body
//! body  = 01 ‖ writer[8] ‖ number[4] ‖ parts[1] ‖ count[1] ‖ (writer[8] ‖ number[4]) × count
//!         ‖ sealed
//! log   = SHA-256("home-safe/vault/log/v1" ‖ public key)
//! id    = SHA-256("home-safe/vault/entry/v1" ‖ log ‖ body)[..16]
//! ```
//!
//! The signature is ML-DSA-44 over the body, with the context `home-safe/vault/v1`, made
//! with the deterministic variant. Numbers are big endian.
//!
//! Each browser is a writer, and numbers its entries from 1. Those with `parts` other than
//! zero are one of so many that say together all there was, and the list is of what
//! that makes superfluous: of each writer, everything up to that number. Such parts
//! follow each other, the first right after the number that is listed for their own
//! writer.
//!
//! One whose `parts` is 255 ([`LAST`]) says that the vault has a new key, and so another log.
//! Nothing replaces it: whoever was left out has the old key still, and could otherwise
//! hide it from the others.

use alloc::vec::Vec;

#[cfg(feature = "sign")]
use hs_mldsa::SigningKey;
use hs_mldsa::VerifyingKey;
use sha2::{Digest, Sha256};

use crate::{FLEET_PUBLIC_LEN as PUBLIC_LEN, SIGNATURE_LEN};

/// The most bytes of an entry.
pub const MAX_ENTRY_LEN: usize = 8192;
/// Bytes of an entry before its body.
pub const BODY_AT: usize = PUBLIC_LEN + SIGNATURE_LEN;
/// The most writers that an entry lists.
pub const MAX_COVERS: usize = 32;
/// The `parts` of an entry that tells where the vault's log goes on.
pub const LAST: u8 = 255;
/// Bytes of a body before the list.
const FIXED: usize = 1 + 8 + 4 + 1 + 1;

const VERSION: u8 = 1;
const CONTEXT: &[u8] = b"home-safe/vault/v1";

/// What a log is known by.
pub type LogId = [u8; 32];
/// What an entry is known by in its log.
pub type EntryId = [u8; 16];
/// One of a person's browsers.
pub type Writer = [u8; 8];

/// What anybody can see of an entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    /// Who wrote it.
    pub writer: Writer,
    /// Its number among that one's.
    pub number: u32,
    /// Zero, or of how many it is one.
    pub parts: u8,
    /// What these make superfluous: of each writer, all up to this number.
    pub covers: Vec<(Writer, u32)>,
}

impl Head {
    /// Reads one, and says how many bytes it took.
    fn read(body: &[u8]) -> Option<(Self, usize)> {
        let (fixed, rest) = body.split_first_chunk::<FIXED>()?;
        let count = usize::from(fixed[14]);
        if fixed[0] != VERSION || count > MAX_COVERS {
            return None;
        }
        let (covers, _) = rest.split_at_checked(count * 12)?;
        let pair = |pair: &[u8; 12]| -> Option<(Writer, u32)> {
            let (writer, number) = pair.split_first_chunk::<8>()?;
            Some((*writer, u32::from_be_bytes(number.try_into().ok()?)))
        };
        let covers = covers.as_chunks::<12>().0.iter();
        let head = Self {
            writer: *fixed[1..].first_chunk()?,
            number: u32::from_be_bytes(*fixed[9..].first_chunk()?),
            parts: fixed[13],
            covers: covers.map(pair).collect::<Option<_>>()?,
        };
        // One that is not a part has nothing to list.
        let part = head.parts > 0 && head.parts != LAST;
        (head.number > 0 && (part || count == 0)).then_some((head, FIXED + count * 12))
    }

    fn covers(&self, writer: &Writer) -> u32 {
        let listed = self.covers.iter().find(|(listed, _)| listed == writer);
        listed.map_or(0, |(_, number)| *number)
    }

    /// Whether all the parts that this is one of are among `heads`.
    fn is_whole<'a>(&self, heads: impl Iterator<Item = &'a Head> + Clone) -> bool {
        let before = self.covers(&self.writer);
        self.parts > 0
            && self.parts != LAST
            && (1..=u32::from(self.parts)).all(|n| {
                heads.clone().any(|other| {
                    other.writer == self.writer
                        && Some(other.number) == before.checked_add(n)
                        && other.parts == self.parts
                        && other.covers == self.covers
                })
            })
    }

    /// Whether what this says is in others of `heads` too, all of which are there.
    pub fn is_covered<'a>(&self, heads: impl Iterator<Item = &'a Head> + Clone) -> bool {
        self.parts != LAST
            && heads
                .clone()
                .any(|by| by.covers(&self.writer) >= self.number && by.is_whole(heads.clone()))
    }
}

/// An entry's log, its id in it, and what can be seen of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Which log it is of.
    pub log: LogId,
    /// Which one it is.
    pub id: EntryId,
    /// What can be seen of it.
    pub head: Head,
}

impl Entry {
    /// What `bytes` are, **without checking who made them**: for what has been checked
    /// before.
    pub fn read(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_ENTRY_LEN {
            return None;
        }
        let (start, body) = bytes.split_at_checked(BODY_AT)?;
        let (head, _) = Head::read(body)?;
        let log = log_of(&start[..PUBLIC_LEN]);
        let mut hash = Sha256::new();
        hash.update(b"home-safe/vault/entry/v1");
        hash.update(log);
        hash.update(body);
        let id = *hash.finalize().first_chunk().expect("sixteen of its bytes");
        Some(Self { log, id, head })
    }

    /// What `bytes` are, if they were made with the key of the log that they are of.
    pub fn verify(bytes: &[u8]) -> Option<Self> {
        let entry = Self::read(bytes)?;
        let (start, body) = bytes.split_at(BODY_AT);
        let (public, signature) = start.split_at(PUBLIC_LEN);
        let public = VerifyingKey::from_bytes(public)?;
        public.verify(body, CONTEXT, signature).then_some(entry)
    }
}

fn log_of(public: &[u8]) -> LogId {
    let mut hash = Sha256::new();
    hash.update(b"home-safe/vault/log/v1");
    hash.update(public);
    hash.finalize().into()
}

/// What a vault's log is known by, from the seed of its key.
#[cfg(feature = "sign")]
pub fn log_from_seed(seed: &[u8; 32]) -> LogId {
    log_of(SigningKey::from_seed(seed).1.as_bytes())
}

/// Makes an entry of `body`. `None`: that is none.
#[cfg(feature = "sign")]
pub fn sign(seed: &[u8; 32], body: &[u8]) -> Option<Vec<u8>> {
    Head::read(body)?;
    let (key, public) = SigningKey::from_seed(seed);
    let entry = [&public.as_bytes()[..], &key.sign(body, CONTEXT), body].concat();
    (entry.len() <= MAX_ENTRY_LEN).then_some(entry)
}

/// What phones, and whoever has the backup code, sign about who a vault is for. Browsers
/// check that, and devices never see it.
#[cfg(feature = "sign")]
const STATEMENT_CONTEXT: &[u8] = b"home-safe/vault/members/v1";

/// The public half of the key that a phone or a backup code signs with, from its seed.
#[cfg(feature = "sign")]
pub fn member_public(seed: &[u8; 32]) -> Vec<u8> {
    SigningKey::from_seed(seed).1.as_bytes().to_vec()
}

/// Signs who let whom in, or that somebody is out and the vault has a new key.
#[cfg(feature = "sign")]
pub fn sign_statement(seed: &[u8; 32], statement: &[u8]) -> Vec<u8> {
    SigningKey::from_seed(seed)
        .0
        .sign(statement, STATEMENT_CONTEXT)
}

/// Whether that key signed this.
#[cfg(feature = "sign")]
pub fn is_statement(public: &[u8], signature: &[u8], statement: &[u8]) -> bool {
    VerifyingKey::from_bytes(public)
        .is_some_and(|k| k.verify(statement, STATEMENT_CONTEXT, signature))
}

#[cfg(all(test, feature = "sign"))]
mod tests {
    use super::*;

    fn head(writer: u8, number: u32, parts: u8, covers: &[(u8, u32)]) -> Head {
        Head {
            writer: [writer; 8],
            number,
            parts,
            covers: covers.iter().map(|(w, n)| ([*w; 8], *n)).collect(),
        }
    }

    fn body(head: &Head, sealed: &[u8]) -> Vec<u8> {
        let mut out = alloc::vec![VERSION];
        out.extend_from_slice(&head.writer);
        out.extend_from_slice(&head.number.to_be_bytes());
        out.extend_from_slice(&[head.parts, head.covers.len() as u8]);
        for (writer, number) in &head.covers {
            out.extend_from_slice(writer);
            out.extend_from_slice(&number.to_be_bytes());
        }
        out.extend_from_slice(sealed);
        out
    }

    #[test]
    fn only_the_vaults_key_makes_entries() {
        let seed = [3; 32];
        let head = head(1, 7, 1, &[(1, 6), (2, 9)]);
        let signed = sign(&seed, &body(&head, b"sealed")).unwrap();
        let entry = Entry::verify(&signed).unwrap();
        assert_eq!(entry.log, log_from_seed(&seed));
        assert_eq!(entry.head, head);
        // Changed anywhere it is nobody's, or another log's.
        for at in [0, PUBLIC_LEN, BODY_AT + 9, signed.len() - 1] {
            let mut bent = signed.clone();
            bent[at] ^= 1;
            assert_eq!(Entry::verify(&bent), None, "{at}");
        }
        // Somebody else's key makes entries of a log of their own.
        let other = sign(&[4; 32], &body(&head, b"sealed")).unwrap();
        assert_ne!(Entry::verify(&other).unwrap().log, entry.log);
    }

    #[test]
    fn a_statement_is_its_signers_and_as_it_was_signed() {
        let (public, signature) = (member_public(&[8; 32]), sign_statement(&[8; 32], b"there"));
        assert!(is_statement(&public, &signature, b"there"));
        assert!(!is_statement(&public, &signature, b"elsewhere"));
        assert!(!is_statement(
            &member_public(&[9; 32]),
            &signature,
            b"there"
        ));
        assert!(!is_statement(&[], &signature, b"there"));
    }

    #[test]
    fn nonsense_is_none() {
        let good = body(&head(1, 1, 0, &[]), b"x");
        assert!(sign(&[3; 32], &good).is_some());
        for (at, to) in [(0, 2), (12, 0), (14, 1), (14, 33)] {
            let mut bad = good.clone();
            bad[at] = to;
            assert!(sign(&[3; 32], &bad).is_none(), "{at}");
        }
        assert!(sign(&[3; 32], &body(&head(1, 1, LAST, &[]), b"x")).is_some());
        assert!(sign(&[3; 32], &body(&head(1, 1, LAST, &[(1, 1)]), b"x")).is_none());
        assert!(sign(&[3; 32], &good[..FIXED - 1]).is_none());
        let long = body(&head(1, 1, 0, &[]), &[0; MAX_ENTRY_LEN]);
        assert!(sign(&[3; 32], &long).is_none());
        assert_eq!(Entry::read(&[]), None);
    }

    #[test]
    fn nothing_is_covered_until_all_that_covers_it_is_there() {
        let old = [head(1, 1, 0, &[]), head(1, 2, 0, &[]), head(2, 1, 0, &[])];
        let late = head(2, 2, 0, &[]);
        let covers = [(1, 2), (2, 1)];
        let first = head(1, 3, 2, &covers);
        let second = head(1, 4, 2, &covers);
        let mut heads = old.to_vec();
        heads.extend([late.clone(), first.clone()]);
        let covered = |heads: &[Head]| -> Vec<bool> {
            heads.iter().map(|h| h.is_covered(heads.iter())).collect()
        };
        assert_eq!(covered(&heads), [false; 5]);
        heads.push(second.clone());
        assert_eq!(covered(&heads), [true, true, true, false, false, false]);
        // And the next one covers both parts, but not that the vault has a new key.
        heads.push(head(1, 5, LAST, &[]));
        heads.push(head(2, 3, 1, &[(1, 5), (2, 2)]));
        let all = [true, true, true, true, true, true, false, false];
        assert_eq!(covered(&heads), all);
    }
}
