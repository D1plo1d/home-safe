//! Membership cards: how a device proves to another that it belongs to the
//! same owner's fleet.
//!
//! The owner has a fleet key (ML-DSA-44, FIPS 204), made in their browser
//! and kept with their other secrets. Each device of the fleet holds the
//! fleet's public key and its own card: the owner's signature over the
//! device's identity fingerprint, its transport key, the key it signs its
//! data with, its cell and when the card was issued. Two devices that meet show each other their cards; a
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
//! every member agrees on who they are. Some of them can be there only to help the
//! others, a camera that looks at a printer, say: they have no vote, so the others go on
//! whether one is there or not. Bit `i` of `helpers` stands for the member at `i`; a roster
//! without any is of version 1.
//!
//! Not the fleet's but a vault's are the entries of its log ([`vault`]), which a person's
//! browsers leave with their devices for each other.
//!
//! If too few of a cell's members are left to agree on anything, a [`CarryOn`],
//! signed too, says that one of them decides alone from then on
//! (`hs_cluster::ledger`).
//!
//! ```text
//! card        = 02 ‖ fleet[8] ‖ identity[32] ‖ transport[64] ‖ signer[32] ‖ cell[2]
//!               ‖ issued[8] ‖ signature[2420]
//! revocations = 01 ‖ fleet[8] ‖ serial[8] ‖ not before[8] ‖ count[1] ‖ identity[32] × count
//!               ‖ signature[2420]
//! roster      = 01 ‖ fleet[8] ‖ cell[2] ‖ serial[8] ‖ count[1] ‖ identity[32] × count
//!               ‖ signature[2420]
//!             = 02 ‖ the same, and helpers[2] before the signature
//! policy      = 01 ‖ fleet[8] ‖ serial[8] ‖ channels[1] ‖ hold at[4] ‖ signature[2420]
//! carry on    = 01 ‖ fleet[8] ‖ cell[2] ‖ count[4] ‖ after[32] ‖ identity[32]
//!               ‖ signature[2420]
//! fleet       = SHA-256("home-safe/fleet/v1" ‖ fleet public key)[..8]
//! ```
//!
//! Signatures are ML-DSA-44 over the bytes before them, with the context
//! string `home-safe/card/v1`, `home-safe/revocations/v1`,
//! `home-safe/roster/v1`, `home-safe/update-policy/v1` or `home-safe/carry-on/v1`,
//! made with the deterministic variant. Times are Unix milliseconds; numbers big endian.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod vault;

use alloc::vec::Vec;

use hs_crypto::identity::Fingerprint;
#[cfg(feature = "sign")]
use hs_mldsa::SigningKey;
use hs_mldsa::VerifyingKey;
use sha2::{Digest, Sha256};

/// Bytes in a fleet's public key.
pub const FLEET_PUBLIC_LEN: usize = 1312;
/// Bytes in a signature.
pub const SIGNATURE_LEN: usize = 2420;
/// Bytes in a card's content, before its signature.
pub const CARD_BODY_LEN: usize = 1 + 8 + 32 + 64 + 32 + 2 + 8;
/// Bytes in a card.
pub const CARD_LEN: usize = CARD_BODY_LEN + SIGNATURE_LEN;
/// The most identities one list of revocations names.
pub const MAX_REVOKED: usize = 32;

const VERSION: u8 = 1;
const CARD_VERSION: u8 = 2;
/// Of a roster that says who only helps.
const HELPED_VERSION: u8 = 2;
const CARD_CONTEXT: &[u8] = b"home-safe/card/v1";
const REVOCATIONS_CONTEXT: &[u8] = b"home-safe/revocations/v1";
const ROSTER_CONTEXT: &[u8] = b"home-safe/roster/v1";
const CARRY_ON_CONTEXT: &[u8] = b"home-safe/carry-on/v1";
const POLICY_CONTEXT: &[u8] = b"home-safe/update-policy/v1";
/// Bytes in an update policy.
pub const POLICY_LEN: usize = 1 + 8 + 8 + 1 + 4 + SIGNATURE_LEN;
/// The most members a cell has.
pub const MAX_MEMBERS: usize = 16;

/// A fleet's name: eight bytes of the hash of its public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FleetId(pub [u8; 8]);

/// A fleet's public key, which every device of the fleet holds.
///
/// Copies share it.
#[derive(Clone)]
pub struct FleetPublic {
    key: VerifyingKey,
}

impl FleetPublic {
    /// The key from its bytes. Any bytes of the right length decode; a
    /// wrong key just verifies nothing.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            key: VerifyingKey::from_bytes(bytes)?,
        })
    }

    /// The key as bytes.
    pub fn as_bytes(&self) -> &[u8; FLEET_PUBLIC_LEN] {
        self.key.as_bytes()
    }

    /// The fleet's name.
    pub fn id(&self) -> FleetId {
        let mut hash = Sha256::new();
        hash.update(b"home-safe/fleet/v1");
        hash.update(self.as_bytes());
        FleetId(hash.finalize()[..8].try_into().expect("eight bytes"))
    }

    fn verify(&self, body: &[u8], signature: &[u8], context: &[u8]) -> bool {
        self.key.verify(body, context, signature)
    }
}

/// The owner's fleet key, which only their browser holds.
#[cfg(feature = "sign")]
pub struct FleetKey {
    key: SigningKey,
    public: FleetPublic,
}

#[cfg(feature = "sign")]
impl FleetKey {
    /// The key made from 32 random bytes, which are all that need keeping.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (key, public) = SigningKey::from_seed(seed);
        Self {
            key,
            public: FleetPublic { key: public },
        }
    }

    /// Its public half.
    pub fn public(&self) -> FleetPublic {
        self.public.clone()
    }

    /// Signs a card.
    pub fn sign_card(&self, card: &Card) -> Vec<u8> {
        let mut out = card.body(self.public().id());
        let signature = self.key.sign(&out, CARD_CONTEXT);
        out.extend_from_slice(&signature);
        out
    }

    /// Signs a cell's roster.
    pub fn sign_roster(&self, roster: &Roster) -> Vec<u8> {
        let mut out = roster.body(self.public().id());
        let signature = self.key.sign(&out, ROSTER_CONTEXT);
        out.extend_from_slice(&signature);
        out
    }

    /// Signs that a device decides alone for its cell.
    pub fn sign_carry_on(&self, carry_on: &CarryOn) -> Vec<u8> {
        let mut out = carry_on.body(self.public().id());
        let signature = self.key.sign(&out, CARRY_ON_CONTEXT);
        out.extend_from_slice(&signature);
        out
    }

    /// Signs an update policy.
    pub fn sign_policy(&self, policy: &UpdatePolicy) -> Vec<u8> {
        let mut out = policy.body(self.public().id());
        let signature = self.key.sign(&out, POLICY_CONTEXT);
        out.extend_from_slice(&signature);
        out
    }

    /// Signs a list of revocations.
    pub fn sign_revocations(&self, revocations: &Revocations) -> Vec<u8> {
        let mut out = revocations.body(self.public().id());
        let signature = self.key.sign(&out, REVOCATIONS_CONTEXT);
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
    /// The fingerprint of the key it signs its data with
    /// (`hs_proof::checkpoint`), or zeros: it writes none.
    pub signer: [u8; 32],
    /// The cell the owner put it in.
    pub cell: u16,
    /// When it was issued.
    pub issued: u64,
}

impl Card {
    #[cfg_attr(not(feature = "sign"), allow(dead_code))]
    fn body(&self, fleet: FleetId) -> Vec<u8> {
        let mut out = Vec::with_capacity(CARD_LEN);
        out.push(CARD_VERSION);
        out.extend_from_slice(&fleet.0);
        out.extend_from_slice(&self.identity.0);
        out.extend_from_slice(&self.transport);
        out.extend_from_slice(&self.signer);
        out.extend_from_slice(&self.cell.to_be_bytes());
        out.extend_from_slice(&self.issued.to_be_bytes());
        out
    }

    /// The card in `bytes`, if the fleet's key signed it.
    pub fn verify(bytes: &[u8], fleet: &FleetPublic) -> Option<Self> {
        let (body, signature) = bytes.split_at_checked(CARD_BODY_LEN)?;
        if signature.len() != SIGNATURE_LEN || body[0] != CARD_VERSION || body[1..9] != fleet.id().0
        {
            return None;
        }
        if !fleet.verify(body, signature, CARD_CONTEXT) {
            return None;
        }
        Some(Self {
            identity: Fingerprint(body[9..41].try_into().ok()?),
            transport: body[41..105].try_into().ok()?,
            signer: body[105..137].try_into().ok()?,
            cell: u16::from_be_bytes([body[137], body[138]]),
            issued: u64::from_be_bytes(body[139..147].try_into().ok()?),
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
    /// Those of them that only help the others: they have no part in what the cell decides.
    pub helpers: Vec<Fingerprint>,
}

impl Roster {
    #[cfg_attr(not(feature = "sign"), allow(dead_code))]
    fn body(&self, fleet: FleetId) -> Vec<u8> {
        let mut out = Vec::new();
        let members = || self.members.iter().take(MAX_MEMBERS);
        let helps = members()
            .enumerate()
            .filter(|(_, m)| self.helpers.contains(m));
        let helpers = helps.fold(0u16, |all, (i, _)| all | 1 << i);
        out.push(if helpers == 0 {
            VERSION
        } else {
            HELPED_VERSION
        });
        out.extend_from_slice(&fleet.0);
        out.extend_from_slice(&self.cell.to_be_bytes());
        out.extend_from_slice(&self.serial.to_be_bytes());
        out.push(self.members.len().min(MAX_MEMBERS) as u8);
        for identity in members() {
            out.extend_from_slice(&identity.0);
        }
        if helpers != 0 {
            out.extend_from_slice(&helpers.to_be_bytes());
        }
        out
    }

    /// The roster in `bytes`, if the fleet's key signed it.
    pub fn verify(bytes: &[u8], fleet: &FleetPublic) -> Option<Self> {
        let head = 1 + 8 + 2 + 8 + 1;
        let more = match *bytes.first()? {
            VERSION => 0,
            HELPED_VERSION => 2,
            _ => return None,
        };
        if bytes.len() < head || bytes[1..9] != fleet.id().0 {
            return None;
        }
        let count = usize::from(bytes[head - 1]);
        let end = head + 32 * count;
        if count > MAX_MEMBERS || bytes.len() != end + more + SIGNATURE_LEN {
            return None;
        }
        let (body, signature) = bytes.split_at(end + more);
        if !fleet.verify(body, signature, ROSTER_CONTEXT) {
            return None;
        }
        let members = body[head..end].as_chunks::<32>().0.iter();
        let members: Vec<_> = members.map(|chunk| Fingerprint(*chunk)).collect();
        let bits = body[end..]
            .first_chunk::<2>()
            .map_or(0, |two| u16::from_be_bytes(*two));
        let helpers = members.iter().enumerate();
        let helpers = helpers.filter(|(i, _)| bits >> i & 1 == 1);
        Some(Self {
            cell: u16::from_be_bytes([body[9], body[10]]),
            serial: u64::from_be_bytes(body[11..19].try_into().ok()?),
            helpers: helpers.map(|(_, member)| *member).collect(),
            members,
        })
    }
}

/// One device decides alone for its cell from now on, without those that are gone.
/// Whoever it can reach joins it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarryOn {
    /// The cell.
    pub cell: u16,
    /// How often this has been said in the cell, this time included.
    pub count: u32,
    /// The [`name`](CarryOn::name) of the time before that the device knows of, or
    /// zeros: so it is only for the cell as the admin saw it.
    pub after: [u8; 32],
    /// The device.
    pub device: Fingerprint,
}

impl CarryOn {
    /// Bytes in a signed one.
    pub const LEN: usize = Self::BODY + SIGNATURE_LEN;
    const BODY: usize = 1 + 8 + 2 + 4 + 32 + 32;

    fn body(&self, fleet: FleetId) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.push(VERSION);
        out.extend_from_slice(&fleet.0);
        out.extend_from_slice(&self.cell.to_be_bytes());
        out.extend_from_slice(&self.count.to_be_bytes());
        out.extend_from_slice(&self.after);
        out.extend_from_slice(&self.device.0);
        out
    }

    /// What it is called: another for every one that is signed.
    pub fn name(&self, fleet: FleetId) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"home-safe/era/v1");
        hash.update(self.body(fleet));
        hash.finalize().into()
    }

    /// What `bytes` say, if the fleet's key signed them.
    pub fn verify(bytes: &[u8], fleet: &FleetPublic) -> Option<Self> {
        let (body, signature) = bytes.split_at_checked(Self::BODY)?;
        if body[0] != VERSION
            || body[1..9] != fleet.id().0
            || signature.len() != SIGNATURE_LEN
            || !fleet.verify(body, signature, CARRY_ON_CONTEXT)
        {
            return None;
        }
        Some(Self {
            cell: u16::from_be_bytes([body[9], body[10]]),
            count: u32::from_be_bytes(body[11..15].try_into().ok()?),
            after: body[15..47].try_into().ok()?,
            device: Fingerprint(body[47..].try_into().ok()?),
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
            signer: [8; 32],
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
        for at in [0, 5, 20, 60, 120, 138, 142, CARD_BODY_LEN + 100] {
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
            helpers: Vec::new(),
        };
        let bytes = owner.sign_roster(&roster);
        assert_eq!(bytes[0], 1);
        assert_eq!(Roster::verify(&bytes, &fleet), Some(roster.clone()));
        // One that only helps is told apart, and that is signed too.
        let helped = Roster {
            helpers: alloc::vec![Fingerprint([6; 32])],
            ..roster
        };
        let signed = owner.sign_roster(&helped);
        assert_eq!(Roster::verify(&signed, &fleet), Some(helped));
        let mut other = signed.clone();
        other[20 + 2 * 32 + 1] ^= 1;
        assert_eq!(Roster::verify(&other, &fleet), None);
        let mut changed = bytes.clone();
        changed[10] ^= 1;
        assert_eq!(Roster::verify(&changed, &fleet), None);
        let other = FleetKey::from_seed(&[2; 32]).public();
        assert_eq!(Roster::verify(&bytes, &other), None);
    }

    #[test]
    fn who_carries_on_is_signed_and_has_a_name_of_its_own() {
        let owner = FleetKey::from_seed(&[1; 32]);
        let fleet = owner.public();
        let carry_on = CarryOn {
            cell: 4,
            count: 2,
            after: [8; 32],
            device: Fingerprint([5; 32]),
        };
        let bytes = owner.sign_carry_on(&carry_on);
        assert_eq!(bytes.len(), CarryOn::LEN);
        assert_eq!(CarryOn::verify(&bytes, &fleet), Some(carry_on));
        for at in [0, 3, 10, 20, 60, 200] {
            let mut changed = bytes.clone();
            changed[at] ^= 1;
            assert_eq!(CarryOn::verify(&changed, &fleet), None);
        }
        let other = CarryOn {
            device: Fingerprint([6; 32]),
            ..carry_on
        };
        assert_ne!(other.name(fleet.id()), carry_on.name(fleet.id()));
    }
}
