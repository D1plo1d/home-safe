//! Membership cards: how a device proves to another that it belongs to the
//! same owner's fleet.
//!
//! The owner has a fleet key (ML-DSA-44, FIPS 204), made in their browser
//! and kept with their other secrets. Each device of the fleet holds the
//! fleet's public key and its own card: the owner's signature over the
//! device's identity fingerprint, its transport key, its cell and when the
//! card was issued. Two devices that meet show each other their cards; a
//! device links only with one whose card is signed by its fleet key, names
//! the identity it proved in the handshake, and has not been revoked.
//!
//! A stolen device can link with the fleet until revoked, as it could
//! before, but it cannot admit anyone else: it has no fleet key.
//!
//! Revoking is a [`Revocations`] list, also signed: a serial that only goes
//! up, a time before which every card is void (to replace them all at
//! once), and up to [`MAX_REVOKED`] identities. Devices keep the newest
//! list they have seen and pass it on.
//!
//! Which firmware releases the fleet installs is an [`UpdatePolicy`], also
//! signed: releases are signed by the project's release key, and a fleet's
//! admins choose which channels their devices take and may hold them at a
//! version.
//!
//! A cell's members are named by a [`Roster`], also signed: the cell, a
//! serial that only goes up, and up to [`MAX_MEMBERS`] identities. The
//! election and the jobs of a cell count only its roster's members, so
//! every member agrees on who they are.
//!
//! ```text
//! card        = 01 ‖ fleet[8] ‖ identity[32] ‖ transport[64] ‖ cell[2] ‖ issued[8]
//!               ‖ signature[2420]
//! revocations = 01 ‖ fleet[8] ‖ serial[8] ‖ not before[8] ‖ count[1] ‖ identity[32] × count
//!               ‖ signature[2420]
//! roster      = 01 ‖ fleet[8] ‖ cell[2] ‖ serial[8] ‖ count[1] ‖ identity[32] × count
//!               ‖ signature[2420]
//! policy      = 01 ‖ fleet[8] ‖ serial[8] ‖ channels[1] ‖ hold at[4] ‖ signature[2420]
//! fleet       = SHA-256("home-safe/fleet/v1" ‖ fleet public key)[..8]
//! ```
//!
//! Signatures are ML-DSA-44 over the bytes before them, with the context
//! string `home-safe/card/v1`, `home-safe/revocations/v1`,
//! `home-safe/roster/v1` or `home-safe/update-policy/v1`, made with the
//! deterministic variant. Times are Unix milliseconds; numbers big endian.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

use hs_crypto::identity::Fingerprint;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Bytes in a fleet's public key.
pub const FLEET_PUBLIC_LEN: usize = 1312;
/// Bytes in a signature.
pub const SIGNATURE_LEN: usize = 2420;
/// Bytes in a card's content, before its signature.
pub const CARD_BODY_LEN: usize = 1 + 8 + 32 + 64 + 2 + 8;
/// Bytes in a card.
pub const CARD_LEN: usize = CARD_BODY_LEN + SIGNATURE_LEN;
/// The most identities one list of revocations names.
pub const MAX_REVOKED: usize = 32;

const VERSION: u8 = 1;
const CARD_CONTEXT: &[u8] = b"home-safe/card/v1";
const REVOCATIONS_CONTEXT: &[u8] = b"home-safe/revocations/v1";
const ROSTER_CONTEXT: &[u8] = b"home-safe/roster/v1";
const POLICY_CONTEXT: &[u8] = b"home-safe/update-policy/v1";
/// Bytes in an update policy.
pub const POLICY_LEN: usize = 1 + 8 + 8 + 1 + 4 + SIGNATURE_LEN;
/// The most members a cell has.
pub const MAX_MEMBERS: usize = 16;

/// Decodes a key. Its own function, as the two below are: each of the three
/// steps needs 10 to 25 kB of stack for a moment, and merged into one
/// function, or into its caller, they would take it all at once.
#[inline(never)]
fn decode_key(encoded: &EncodedVerifyingKey<MlDsa44>) -> alloc::sync::Arc<VerifyingKey<MlDsa44>> {
    alloc::sync::Arc::new(VerifyingKey::<MlDsa44>::decode(encoded))
}

/// Decodes a signature (see [`decode_key`]).
#[inline(never)]
fn decode_signature(bytes: &[u8]) -> Option<alloc::boxed::Box<Signature<MlDsa44>>> {
    let encoded: &EncodedSignature<MlDsa44> = bytes.try_into().ok()?;
    Signature::<MlDsa44>::decode(encoded).map(alloc::boxed::Box::new)
}

/// Whether `key` made `signature` (see [`decode_key`]).
#[inline(never)]
fn check(
    key: &VerifyingKey<MlDsa44>,
    body: &[u8],
    context: &[u8],
    signature: &Signature<MlDsa44>,
) -> bool {
    key.verify_with_context(body, context, signature)
}

/// A fleet's name: eight bytes of the hash of its public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FleetId(pub [u8; 8]);

/// A fleet's public key, which every device of the fleet holds.
///
/// Decoded once, when made, and kept on the heap: decoded, an ML-DSA-44
/// key takes about 25 kB, too much to build on a small chip's stack each
/// time a card is checked deep inside a handshake. Copies share it.
#[derive(Clone)]
pub struct FleetPublic {
    bytes: [u8; FLEET_PUBLIC_LEN],
    key: alloc::sync::Arc<VerifyingKey<MlDsa44>>,
}

impl FleetPublic {
    /// The key from its bytes. Any bytes of the right length decode; a
    /// wrong key just verifies nothing.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            bytes: bytes.try_into().ok()?,
            key: decode_key(bytes.try_into().ok()?),
        })
    }

    /// The key as bytes.
    pub fn as_bytes(&self) -> &[u8; FLEET_PUBLIC_LEN] {
        &self.bytes
    }

    /// The fleet's name.
    pub fn id(&self) -> FleetId {
        let mut hash = Sha256::new();
        hash.update(b"home-safe/fleet/v1");
        hash.update(self.bytes);
        FleetId(hash.finalize()[..8].try_into().expect("eight bytes"))
    }

    fn verify(&self, body: &[u8], signature: &[u8], context: &[u8]) -> bool {
        decode_signature(signature)
            .is_some_and(|signature| check(&self.key, body, context, &signature))
    }
}

/// The owner's fleet key, which only their browser holds.
#[cfg(feature = "sign")]
pub struct FleetKey {
    key: ml_dsa::ExpandedSigningKey<MlDsa44>,
}

#[cfg(feature = "sign")]
impl FleetKey {
    /// The key made from 32 random bytes, which are all that need keeping.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            key: ml_dsa::ExpandedSigningKey::from_seed(&(*seed).into()),
        }
    }

    /// Its public half.
    pub fn public(&self) -> FleetPublic {
        let encoded = self.key.verifying_key().encode();
        FleetPublic::from_bytes(&encoded[..]).expect("1312 bytes")
    }

    fn sign(&self, body: &[u8], context: &[u8]) -> [u8; SIGNATURE_LEN] {
        let signature = self
            .key
            .sign_deterministic(body, context)
            .expect("a short context always signs");
        signature.encode()[..].try_into().expect("2420 bytes")
    }

    /// Signs a card.
    pub fn sign_card(&self, card: &Card) -> Vec<u8> {
        let mut out = card.body(self.public().id());
        let signature = self.sign(&out, CARD_CONTEXT);
        out.extend_from_slice(&signature);
        out
    }

    /// Signs a cell's roster.
    pub fn sign_roster(&self, roster: &Roster) -> Vec<u8> {
        let mut out = roster.body(self.public().id());
        let signature = self.sign(&out, ROSTER_CONTEXT);
        out.extend_from_slice(&signature);
        out
    }

    /// Signs an update policy.
    pub fn sign_policy(&self, policy: &UpdatePolicy) -> Vec<u8> {
        let mut out = policy.body(self.public().id());
        let signature = self.sign(&out, POLICY_CONTEXT);
        out.extend_from_slice(&signature);
        out
    }

    /// Signs a list of revocations.
    pub fn sign_revocations(&self, revocations: &Revocations) -> Vec<u8> {
        let mut out = revocations.body(self.public().id());
        let signature = self.sign(&out, REVOCATIONS_CONTEXT);
        out.extend_from_slice(&signature);
        out
    }
}

/// What a card says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    /// The device's identity fingerprint.
    pub identity: Fingerprint,
    /// The device's transport key (raw P-256, X ‖ Y), which peers pin.
    pub transport: [u8; 64],
    /// The cell the owner put it in.
    pub cell: u16,
    /// When it was issued.
    pub issued: u64,
}

impl Card {
    #[cfg_attr(not(feature = "sign"), allow(dead_code))]
    fn body(&self, fleet: FleetId) -> Vec<u8> {
        let mut out = Vec::with_capacity(CARD_LEN);
        out.push(VERSION);
        out.extend_from_slice(&fleet.0);
        out.extend_from_slice(&self.identity.0);
        out.extend_from_slice(&self.transport);
        out.extend_from_slice(&self.cell.to_be_bytes());
        out.extend_from_slice(&self.issued.to_be_bytes());
        out
    }

    /// The card in `bytes`, if the fleet's key signed it.
    pub fn verify(bytes: &[u8], fleet: &FleetPublic) -> Option<Self> {
        let (body, signature) = bytes.split_at_checked(CARD_BODY_LEN)?;
        if signature.len() != SIGNATURE_LEN || body[0] != VERSION || body[1..9] != fleet.id().0 {
            return None;
        }
        if !fleet.verify(body, signature, CARD_CONTEXT) {
            return None;
        }
        Some(Self {
            identity: Fingerprint(body[9..41].try_into().ok()?),
            transport: body[41..105].try_into().ok()?,
            cell: u16::from_be_bytes([body[105], body[106]]),
            issued: u64::from_be_bytes(body[107..115].try_into().ok()?),
        })
    }
}

/// Who is no longer of the fleet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Revocations {
    /// Goes up with each new list; the highest wins.
    pub serial: u64,
    /// Cards issued before this are void.
    pub not_before: u64,
    /// Identities whose cards are void.
    pub revoked: Vec<Fingerprint>,
}

impl Revocations {
    #[cfg_attr(not(feature = "sign"), allow(dead_code))]
    fn body(&self, fleet: FleetId) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(VERSION);
        out.extend_from_slice(&fleet.0);
        out.extend_from_slice(&self.serial.to_be_bytes());
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.push(self.revoked.len().min(MAX_REVOKED) as u8);
        for identity in self.revoked.iter().take(MAX_REVOKED) {
            out.extend_from_slice(&identity.0);
        }
        out
    }

    /// The list in `bytes`, if the fleet's key signed it.
    pub fn verify(bytes: &[u8], fleet: &FleetPublic) -> Option<Self> {
        let head = 1 + 8 + 8 + 8 + 1;
        if bytes.len() < head || bytes[0] != VERSION || bytes[1..9] != fleet.id().0 {
            return None;
        }
        let count = usize::from(bytes[head - 1]);
        if count > MAX_REVOKED || bytes.len() != head + 32 * count + SIGNATURE_LEN {
            return None;
        }
        let (body, signature) = bytes.split_at(head + 32 * count);
        if !fleet.verify(body, signature, REVOCATIONS_CONTEXT) {
            return None;
        }
        Some(Self {
            serial: u64::from_be_bytes(body[9..17].try_into().ok()?),
            not_before: u64::from_be_bytes(body[17..25].try_into().ok()?),
            revoked: body[head..]
                .as_chunks::<32>()
                .0
                .iter()
                .map(|chunk| Fingerprint(*chunk))
                .collect(),
        })
    }

    /// Whether a card still stands.
    pub fn allows(&self, card: &Card) -> bool {
        card.issued >= self.not_before && !self.revoked.contains(&card.identity)
    }
}

/// Who the members of a cell are.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Roster {
    /// The cell.
    pub cell: u16,
    /// Goes up with each new roster; the highest wins.
    pub serial: u64,
    /// The members' identities.
    pub members: Vec<Fingerprint>,
}

impl Roster {
    #[cfg_attr(not(feature = "sign"), allow(dead_code))]
    fn body(&self, fleet: FleetId) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(VERSION);
        out.extend_from_slice(&fleet.0);
        out.extend_from_slice(&self.cell.to_be_bytes());
        out.extend_from_slice(&self.serial.to_be_bytes());
        out.push(self.members.len().min(MAX_MEMBERS) as u8);
        for identity in self.members.iter().take(MAX_MEMBERS) {
            out.extend_from_slice(&identity.0);
        }
        out
    }

    /// The roster in `bytes`, if the fleet's key signed it.
    pub fn verify(bytes: &[u8], fleet: &FleetPublic) -> Option<Self> {
        let head = 1 + 8 + 2 + 8 + 1;
        if bytes.len() < head || bytes[0] != VERSION || bytes[1..9] != fleet.id().0 {
            return None;
        }
        let count = usize::from(bytes[head - 1]);
        if count > MAX_MEMBERS || bytes.len() != head + 32 * count + SIGNATURE_LEN {
            return None;
        }
        let (body, signature) = bytes.split_at(head + 32 * count);
        if !fleet.verify(body, signature, ROSTER_CONTEXT) {
            return None;
        }
        Some(Self {
            cell: u16::from_be_bytes([body[9], body[10]]),
            serial: u64::from_be_bytes(body[11..19].try_into().ok()?),
            members: body[head..]
                .as_chunks::<32>()
                .0
                .iter()
                .map(|chunk| Fingerprint(*chunk))
                .collect(),
        })
    }
}

/// Which firmware releases a fleet's devices install.
///
/// Releases come signed by the project's release key, each on a channel.
/// Without a policy a device takes stable releases and no others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpdatePolicy {
    /// Goes up with each new policy; the highest wins.
    pub serial: u64,
    /// Install stable releases.
    pub stable: bool,
    /// Install beta releases too (the newer of the two wins).
    pub beta: bool,
    /// Install nothing newer than this version; 0: no limit.
    pub hold_at: u32,
}

impl UpdatePolicy {
    /// Stable releases, nothing held: what a device does without a policy.
    pub const DEFAULT: Self = Self {
        serial: 0,
        stable: true,
        beta: false,
        hold_at: 0,
    };

    #[cfg_attr(not(feature = "sign"), allow(dead_code))]
    fn body(&self, fleet: FleetId) -> Vec<u8> {
        let mut out = Vec::with_capacity(POLICY_LEN);
        out.push(VERSION);
        out.extend_from_slice(&fleet.0);
        out.extend_from_slice(&self.serial.to_be_bytes());
        out.push(u8::from(self.stable) | u8::from(self.beta) << 1);
        out.extend_from_slice(&self.hold_at.to_be_bytes());
        out
    }

    /// The policy in `bytes`, if the fleet's key signed it.
    pub fn verify(bytes: &[u8], fleet: &FleetPublic) -> Option<Self> {
        if bytes.len() != POLICY_LEN || bytes[0] != VERSION || bytes[1..9] != fleet.id().0 {
            return None;
        }
        let (body, signature) = bytes.split_at(POLICY_LEN - SIGNATURE_LEN);
        if body[17] > 3 || !fleet.verify(body, signature, POLICY_CONTEXT) {
            return None;
        }
        Some(Self {
            serial: u64::from_be_bytes(body[9..17].try_into().ok()?),
            stable: body[17] & 1 != 0,
            beta: body[17] & 2 != 0,
            hold_at: u32::from_be_bytes(body[18..22].try_into().ok()?),
        })
    }

    /// Whether a release of `version`, on beta or not, may be installed.
    pub fn allows(&self, version: u32, beta: bool) -> bool {
        (if beta {
            self.beta
        } else {
            self.stable || self.beta
        }) && (self.hold_at == 0 || version <= self.hold_at)
    }
}

#[cfg(all(test, feature = "sign"))]
mod tests {
    use super::*;

    #[test]
    fn update_policies_verify_only_as_signed() {
        let fleet = FleetKey::from_seed(&[4; 32]);
        let policy = UpdatePolicy {
            serial: 3,
            stable: true,
            beta: true,
            hold_at: 41,
        };
        let bytes = fleet.sign_policy(&policy);
        assert_eq!(bytes.len(), POLICY_LEN);
        assert_eq!(UpdatePolicy::verify(&bytes, &fleet.public()), Some(policy));
        let other = FleetKey::from_seed(&[5; 32]).public();
        assert_eq!(UpdatePolicy::verify(&bytes, &other), None);
        let mut bent = bytes.clone();
        bent[20] ^= 1;
        assert_eq!(UpdatePolicy::verify(&bent, &fleet.public()), None);
        assert!(policy.allows(41, true) && policy.allows(40, false));
        assert!(!policy.allows(42, false));
        assert!(UpdatePolicy::DEFAULT.allows(7, false));
        assert!(!UpdatePolicy::DEFAULT.allows(7, true));
    }

    fn card() -> Card {
        Card {
            identity: Fingerprint([7; 32]),
            transport: [9; 64],
            cell: 3,
            issued: 1_765_000_000_000,
        }
    }

    #[test]
    fn a_card_the_owner_signed_verifies_and_nothing_else_does() {
        let owner = FleetKey::from_seed(&[1; 32]);
        let fleet = owner.public();
        let bytes = owner.sign_card(&card());
        assert_eq!(bytes.len(), CARD_LEN);
        assert_eq!(Card::verify(&bytes, &fleet), Some(card()));
        // Deterministic: the same card signs the same way.
        assert_eq!(owner.sign_card(&card()), bytes);

        // Any change to the card breaks it.
        for at in [0, 5, 20, 60, 106, 110, CARD_BODY_LEN + 100] {
            let mut changed = bytes.clone();
            changed[at] ^= 1;
            assert_eq!(Card::verify(&changed, &fleet), None, "byte {at}");
        }
        // Another owner's card does not verify, even naming this fleet.
        let other = FleetKey::from_seed(&[2; 32]);
        let mut forged = other.sign_card(&card());
        forged[1..9].copy_from_slice(&fleet.id().0);
        assert_eq!(Card::verify(&forged, &fleet), None);
        assert_eq!(Card::verify(&other.sign_card(&card()), &fleet), None);
        assert_eq!(Card::verify(&bytes[..CARD_LEN - 1], &fleet), None);
    }

    #[test]
    fn revocations_void_cards() {
        let owner = FleetKey::from_seed(&[1; 32]);
        let fleet = owner.public();
        let list = Revocations {
            serial: 2,
            not_before: 1_700_000_000_000,
            revoked: alloc::vec![Fingerprint([5; 32])],
        };
        let bytes = owner.sign_revocations(&list);
        let read = Revocations::verify(&bytes, &fleet).expect("verifies");
        assert_eq!(read, list);
        assert!(read.allows(&card()));
        assert!(!read.allows(&Card {
            identity: Fingerprint([5; 32]),
            ..card()
        }));
        assert!(!read.allows(&Card {
            issued: 1,
            ..card()
        }));
        let mut changed = bytes.clone();
        changed[12] ^= 1;
        assert_eq!(Revocations::verify(&changed, &fleet), None);
    }

    #[test]
    fn a_roster_names_a_cells_members() {
        let owner = FleetKey::from_seed(&[1; 32]);
        let fleet = owner.public();
        let roster = Roster {
            cell: 7,
            serial: 3,
            members: alloc::vec![Fingerprint([5; 32]), Fingerprint([6; 32])],
        };
        let bytes = owner.sign_roster(&roster);
        assert_eq!(Roster::verify(&bytes, &fleet), Some(roster));
        let mut changed = bytes.clone();
        changed[10] ^= 1;
        assert_eq!(Roster::verify(&changed, &fleet), None);
        let other = FleetKey::from_seed(&[2; 32]).public();
        assert_eq!(Roster::verify(&bytes, &other), None);
    }
}
