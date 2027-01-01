//! Requests of the app, and what the device said to them.

#![allow(dead_code, unused_macros, unused_imports)]

use hs_card::FleetKey;
use hs_device::proto::app::{Address, AddressHost, Addresses, Request, Start};
pub use hs_device::proto::app::{
    Answer, AnswerResult, Audience as For, Change, Install, Item, ItemsAfter, JoinFleet, Letters,
    Lookup, Post, Read, Recovery, RequestAsk as Ask, Status, UpdatePiece, Write as Writing,
};
use hs_device::proto::{Message, Repeated};

/// A request, as it comes to the device.
pub fn ask(ask: Ask<'_>) -> Vec<u8> {
    Request { ask: Some(ask) }.to_bytes()
}

/// The answer that is no more than this.
pub fn said(status: Status) -> Vec<u8> {
    let result = None;
    Answer { status, result }.to_bytes()
}

pub fn answer(bytes: &[u8]) -> Answer<'_> {
    Answer::decode(bytes).expect("an answer")
}

pub fn status(bytes: &[u8]) -> Status {
    answer(bytes).status
}

/// What is in the answer to something that went well.
macro_rules! told {
    ($what:ident, $bytes:expr) => {
        match crate::asking::answer($bytes) {
            crate::asking::Answer {
                status: crate::asking::Status::OK,
                result: Some(crate::asking::AnswerResult::$what(what)),
            } => what,
            other => panic!("{other:?}"),
        }
    };
}
pub(crate) use told;

/// Makes a device part of a fleet. `from` is another of it: its identity[32],
/// transport key[64], IPv4 address[4] and port[2].
pub fn join(key: &FleetKey, card: &[u8], from: Option<&[u8]>) -> Vec<u8> {
    let address;
    let start = match from {
        None => None,
        Some(from) => {
            address = [Address {
                host: Some(AddressHost::Ipv4(&from[96..100])),
                port: u16::from_be_bytes([from[100], from[101]]).into(),
            }];
            Some(Start {
                identity: &from[..32],
                transport_key: &from[32..96],
                addresses: Some(Addresses {
                    address: Repeated::Of(&address),
                }),
            })
        }
    };
    let public = key.public();
    ask(Ask::JoinFleet(JoinFleet {
        fleet_key: public.as_bytes(),
        card,
        start,
    }))
}

/// Writes to a branch.
pub fn write(audience: For, branch: &[u8], changes: &[(Vec<u8>, Option<Vec<u8>>)]) -> Vec<u8> {
    let changes: Vec<_> = changes
        .iter()
        .map(|(name, value)| Change {
            name,
            value: value.as_deref(),
        })
        .collect();
    ask(Ask::Write(Writing {
        audience,
        branch,
        change: Repeated::Of(&changes),
    }))
}
