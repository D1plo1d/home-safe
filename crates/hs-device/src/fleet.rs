//! The fleet this device belongs to, if its owner has made one: the
//! fleet's public key, this device's membership card, and the newest list
//! of revocations seen ([`hs_card`]).

use alloc::vec::Vec;

use hs_card::{CARD_LEN, Card, FLEET_PUBLIC_LEN, FleetPublic, Revocations};
use hs_crypto::identity::Fingerprint;

const STORED_VERSION: u8 = 1;

/// Bytes the fleet takes in its stored form.
pub const FLEET_BYTES: usize = 1 + FLEET_PUBLIC_LEN + CARD_LEN;

/// What a device knows of its fleet.
pub(crate) struct Fleet {
    pub(crate) public: FleetPublic,
    pub(crate) card: Card,
    pub(crate) card_bytes: Vec<u8>,
    pub(crate) revocations: Revocations,
    pub(crate) revocations_bytes: Option<Vec<u8>>,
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
        })
    }

    /// The stored form: `01 ‖ fleet public key ‖ card`.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FLEET_BYTES);
        out.push(STORED_VERSION);
        out.extend_from_slice(self.public.as_bytes());
        out.extend_from_slice(&self.card_bytes);
        out
    }

    /// The fleet from its stored form.
    pub(crate) fn from_bytes(
        bytes: &[u8],
        identity: &Fingerprint,
        transport: &[u8; 64],
    ) -> Option<Self> {
        let (&version, rest) = bytes.split_first()?;
        if version != STORED_VERSION || rest.len() != FLEET_PUBLIC_LEN + CARD_LEN {
            return None;
        }
        let (public, card) = rest.split_at(FLEET_PUBLIC_LEN);
        Self::new(public, card, identity, transport)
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
