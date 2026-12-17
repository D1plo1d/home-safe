//! The fleet this device belongs to, if its owner has made one: the
//! fleet's public key, this device's membership card, and the newest list
//! of revocations seen ([`hs_card`]).

use alloc::vec::Vec;

use hs_card::{CARD_LEN, Card, FLEET_PUBLIC_LEN, FleetPublic, Revocations};
use hs_crypto::identity::Fingerprint;

use crate::cluster::Peer;

const STORED_VERSION: u8 = 1;

/// Bytes the fleet takes in its stored form, at most.
pub const FLEET_BYTES: usize = 1 + FLEET_PUBLIC_LEN + CARD_LEN + 1 + Peer::LEN;

/// What a device knows of its fleet.
pub(crate) struct Fleet {
    pub(crate) public: FleetPublic,
    pub(crate) card: Card,
    pub(crate) card_bytes: Vec<u8>,
    pub(crate) revocations: Revocations,
    pub(crate) revocations_bytes: Option<Vec<u8>>,
    /// A member of the fleet outside this device's cell, to join through
    /// when the device has no introduced peers to join through.
    pub(crate) contact: Option<Peer>,
    /// Goes up when the contact changes, so that membership starts again.
    pub(crate) generation: u32,
}

impl Fleet {
    /// The fleet from its public key and this device's card, if the card
    /// is signed by that key and names this device.
    pub(crate) fn new(
        public: &[u8],
        card: &[u8],
        identity: &Fingerprint,
        transport: &[u8; 64],
    ) -> Option<Self> {
        let public = FleetPublic::from_bytes(public)?;
        let verified = Card::verify(card, &public)?;
        if verified.identity != *identity || verified.transport != *transport {
            return None;
        }
        Some(Self {
            public,
            card: verified,
            card_bytes: card.to_vec(),
            revocations: Revocations::default(),
            revocations_bytes: None,
            contact: None,
            generation: 0,
        })
    }

    /// The stored form: `01 ‖ fleet public key ‖ card ‖ 00`, or
    /// `… ‖ 01 ‖ contact`.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FLEET_BYTES);
        out.push(STORED_VERSION);
        out.extend_from_slice(self.public.as_bytes());
        out.extend_from_slice(&self.card_bytes);
        match &self.contact {
            None => out.push(0),
            Some(contact) => {
                out.push(1);
                contact.write(&mut out);
            }
        }
        out
    }

    /// The fleet from its stored form.
    pub(crate) fn from_bytes(
        bytes: &[u8],
        identity: &Fingerprint,
        transport: &[u8; 64],
    ) -> Option<Self> {
        let (&version, rest) = bytes.split_first()?;
        if version != STORED_VERSION || rest.len() < FLEET_PUBLIC_LEN + CARD_LEN + 1 {
            return None;
        }
        let (public, rest) = rest.split_at(FLEET_PUBLIC_LEN);
        let (card, rest) = rest.split_at(CARD_LEN);
        let contact = match rest {
            [0] => None,
            [1, contact @ ..] => Some(Peer::read(contact.try_into().ok()?)?),
            _ => return None,
        };
        let mut fleet = Self::new(public, card, identity, transport)?;
        fleet.contact = contact;
        Some(fleet)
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
