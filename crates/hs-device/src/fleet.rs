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
/// count`, the members named by the first eight bytes of their identity,
/// and `helpers[2]` as in the roster if there are any (the device checked the owner's signature when the roster arrived; its
/// own flash is trusted).
const ROSTER_BYTES: usize = 2 + 8 + 1 + 8 * MAX_MEMBERS + 2;

/// Who is in this device's cell.
pub(crate) struct CellRoster {
    pub(crate) serial: u64,
    /// Every member, this device included if it is one.
    pub(crate) members: Vec<Replica>,
    /// Those of them that only help the others, and decide nothing.
    pub(crate) helpers: Vec<Replica>,
}

impl CellRoster {
    /// The members that decide what the cell decides.
    pub(crate) fn deciders(&self) -> impl Iterator<Item = &Replica> {
        self.members.iter().filter(|m| !self.helpers.contains(m))
    }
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
                if !roster.helpers.is_empty() {
                    let helps = roster.members.iter().enumerate();
                    let helps = helps.filter(|(_, m)| roster.helpers.contains(m));
                    let bits = helps.fold(0u16, |all, (i, _)| all | 1 << i);
                    out.extend_from_slice(&bits.to_be_bytes());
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
        let (members, helpers) = members.split_at_checked(8 * count)?;
        let bits = match helpers {
            [] => 0,
            [high, low] => u16::from_be_bytes([*high, *low]),
            _ => return None,
        };
        if count > MAX_MEMBERS {
            return None;
        }
        if count > 0 {
            let members = members.as_chunks::<8>().0.iter();
            let members: Vec<_> = members.map(|m| Replica(*m)).collect();
            let helpers = members.iter().enumerate();
            let helpers = helpers.filter(|(i, _)| bits >> i & 1 == 1);
            fleet.roster = Some(CellRoster {
                serial,
                helpers: helpers.map(|(_, m)| *m).collect(),
                members,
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
        let short = |all: &[Fingerprint]| {
            let all = all.iter();
            all.map(|m| Replica(m.0[..8].try_into().expect("eight bytes")))
                .collect()
        };
        self.roster = Some(CellRoster {
            serial: roster.serial,
            members: short(&roster.members),
            helpers: short(&roster.helpers),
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

    /// Whether a device is one of those that decide what this device's cell decides.
    pub(crate) fn decides(&self, who: &Fingerprint) -> bool {
        self.roster
            .as_ref()
            .is_some_and(|roster| roster.deciders().any(|m| m.0[..] == who.0[..8]))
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use hs_card::FleetKey;

    #[test]
    fn who_only_helps_is_known_after_a_restart() {
        let owner = FleetKey::from_seed(&[3; 32]);
        let who = |n: u8| Fingerprint([n; 32]);
        let card = owner.sign_card(&Card {
            identity: who(1),
            transport: [9; 64],
            signer: [0; 32],
            cell: 4,
            issued: 1,
        });
        let public = owner.public();
        let mut fleet = Fleet::new(public.as_bytes(), &card, &who(1), &[9; 64], None).unwrap();
        for helpers in [vec![], vec![who(16)], vec![who(2), who(3)]] {
            let roster = owner.sign_roster(&Roster {
                cell: 4,
                serial: 1 + helpers.len() as u64,
                members: (1..=16).map(who).collect(),
                helpers: helpers.clone(),
            });
            assert!(fleet.take_roster(&roster));
            let kept = fleet.to_bytes();
            assert!(kept.len() <= FLEET_BYTES);
            let fleet = Fleet::from_bytes(&kept, &who(1), &[9; 64], None).unwrap();
            assert!(fleet.in_cell(&who(16)) && fleet.decides(&who(1)));
            for helper in &helpers {
                assert!(fleet.in_cell(helper) && !fleet.decides(helper));
            }
            let roster = fleet.roster.unwrap();
            assert_eq!(roster.deciders().count(), 16 - helpers.len());
        }
    }
}
