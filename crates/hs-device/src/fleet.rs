//! The fleet this device belongs to, if its owner has made one: the
//! fleet's public key, this device's membership card, its cell's roster,
//! and the newest list of revocations seen ([`hs_card`]).

use alloc::vec::Vec;

use hs_card::{CARD_LEN, Card, FLEET_PUBLIC_LEN, FleetPublic, MAX_MEMBERS, Revocations, Roster};
use hs_cluster::Replica;
use hs_crypto::identity::Fingerprint;

const STORED_VERSION: u8 = 2;

/// Bytes the fleet takes in its stored form, at most.
pub const FLEET_BYTES: usize = 1 + FLEET_PUBLIC_LEN + CARD_LEN + ROSTER_BYTES;
/// The roster as stored: `cell[2] ‖ serial[8] ‖ count[1] ‖ member[8] ×
/// count`, the members named by the first eight bytes of their identity
/// (the device checked the owner's signature when the roster arrived; its
/// own flash is trusted).
const ROSTER_BYTES: usize = 2 + 8 + 1 + 8 * MAX_MEMBERS;

/// Who is in this device's cell.
pub(crate) struct CellRoster {
    pub(crate) serial: u64,
    /// Every member, this device included if it is one.
    pub(crate) members: Vec<Replica>,
}

/// What a device knows of its fleet.
pub(crate) struct Fleet {
    pub(crate) public: FleetPublic,
    pub(crate) card: Card,
    pub(crate) card_bytes: Vec<u8>,
    pub(crate) revocations: Revocations,
    pub(crate) revocations_bytes: Option<Vec<u8>>,
    /// The cell's members, once the owner has said who they are.
    pub(crate) roster: Option<CellRoster>,
    /// That roster as the owner signed it, to pass on. Not kept across a
    /// restart, for lack of room: the owner's browser has it too.
    pub(crate) roster_bytes: Option<Vec<u8>>,
}

impl Fleet {
    /// The fleet from its public key and this device's card, if the card
    /// is signed by that key and names this device: its identity, its
    /// transport key and the key it signs its data with.
    pub(crate) fn new(
        public: &[u8],
        card: &[u8],
        identity: &Fingerprint,
        transport: &[u8; 64],
        signer: Option<[u8; 32]>,
    ) -> Option<Self> {
        let public = FleetPublic::from_bytes(public)?;
        let verified = Card::verify(card, &public)?;
        if verified.identity != *identity || verified.transport != *transport {
            return None;
        }
        // Zeros, or a firmware that signs nothing: the device can be of the
        // fleet all the same, but nobody takes data from it.
        if signer.is_some_and(|signer| verified.signer != signer) && verified.signer != [0; 32] {
            return None;
        }
        Some(Self {
            public,
            card: verified,
            card_bytes: card.to_vec(),
            revocations: Revocations::default(),
            revocations_bytes: None,
            roster: None,
            roster_bytes: None,
        })
    }

    /// The stored form: `02 ‖ fleet public key ‖ card ‖ roster`, the
    /// roster as above, or `00 00 ‖ 0[8] ‖ 00` for none yet.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FLEET_BYTES);
        out.push(STORED_VERSION);
        out.extend_from_slice(self.public.as_bytes());
        out.extend_from_slice(&self.card_bytes);
        out.extend_from_slice(&self.card.cell.to_be_bytes());
        match &self.roster {
            None => out.extend_from_slice(&[0; 9]),
            Some(roster) => {
                out.extend_from_slice(&roster.serial.to_be_bytes());
                out.push(roster.members.len() as u8);
                for member in &roster.members {
                    out.extend_from_slice(&member.0);
                }
            }
        }
        out
    }

    /// The fleet from its stored form.
    pub(crate) fn from_bytes(
        bytes: &[u8],
        identity: &Fingerprint,
        transport: &[u8; 64],
        signer: Option<[u8; 32]>,
    ) -> Option<Self> {
        let (&version, rest) = bytes.split_first()?;
        if version != STORED_VERSION || rest.len() < FLEET_PUBLIC_LEN + CARD_LEN + 11 {
            return None;
        }
        let (public, rest) = rest.split_at(FLEET_PUBLIC_LEN);
        let (card, rest) = rest.split_at(CARD_LEN);
        let mut fleet = Self::new(public, card, identity, transport, signer)?;
        let (head, members) = rest.split_at(11);
        let serial = u64::from_be_bytes(head[2..10].try_into().ok()?);
        let count = usize::from(head[10]);
        if count > MAX_MEMBERS || members.len() != 8 * count {
            return None;
        }
        if count > 0 {
            fleet.roster = Some(CellRoster {
                serial,
                members: members
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .map(|m| Replica(*m))
                    .collect(),
            });
        }
        Some(fleet)
    }

    /// Takes a newer roster of this device's cell. Returns whether it was
    /// newer, of this cell, and signed by the fleet.
    pub(crate) fn take_roster(&mut self, bytes: &[u8]) -> bool {
        let Some(roster) = Roster::verify(bytes, &self.public) else {
            return false;
        };
        let newer = self
            .roster
            .as_ref()
            .is_none_or(|old| roster.serial > old.serial);
        if roster.cell != self.card.cell || !newer {
            return false;
        }
        self.roster = Some(CellRoster {
            serial: roster.serial,
            members: roster
                .members
                .iter()
                .map(|m| Replica(m.0[..8].try_into().expect("eight bytes")))
                .collect(),
        });
        self.roster_bytes = Some(bytes.to_vec());
        true
    }

    /// The number of the roster this device has: zero for none.
    pub(crate) fn roster_serial(&self) -> u64 {
        self.roster.as_ref().map_or(0, |roster| roster.serial)
    }

    /// Whether a device is a member of this device's cell.
    pub(crate) fn in_cell(&self, who: &Fingerprint) -> bool {
        self.roster
            .as_ref()
            .is_some_and(|roster| roster.members.iter().any(|m| m.0[..] == who.0[..8]))
    }

    /// Takes a newer list of revocations. Returns whether it was newer
    /// and signed by the fleet.
    pub(crate) fn revoke(&mut self, bytes: &[u8]) -> bool {
        match Revocations::verify(bytes, &self.public) {
            Some(list)
                if self.revocations_bytes.is_none() || list.serial > self.revocations.serial =>
            {
                self.revocations = list;
                self.revocations_bytes = Some(bytes.to_vec());
                true
            }
            _ => false,
        }
    }

    /// The card a peer showed, if it is a good card of this fleet for the
    /// identity the peer proved.
    pub(crate) fn admits(&self, card: &[u8], who: &Fingerprint) -> Option<Card> {
        let card = Card::verify(card, &self.public)?;
        (card.identity == *who && self.revocations.allows(&card)).then_some(card)
    }
}
