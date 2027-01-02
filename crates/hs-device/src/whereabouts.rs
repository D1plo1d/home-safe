//! Tells somebody who does not reach a device of the fleet where it is now
//! (`docs/protocols/app.md`, "Where the others are").
//!
//! Of the cell's own devices that are up, it is known. Of the others, it is looked up where
//! every device of the fleet writes it, which takes a moment: whoever asks is told to ask again.

use alloc::vec::Vec;

use hs_cluster::dht::Entry;
use hs_crypto::identity::Fingerprint;
use hs_proto::app::{AnswerResult, Peer as Told, RequestAsk, Status};

use crate::Shared;
use crate::app::{done, status};
use crate::cluster::told_by;

/// After so long it goes by what has been found, as all that are there have answered: a
/// device that has gone is waited for much longer.
const ENOUGH_MS: u64 = 2_500;
/// Nothing is looked for longer than this while somebody waits for something else.
const LASTS_MS: u64 = 15_000;
/// In the tags of these lookups, and not in those of updates.
pub(crate) const TAG: u32 = 1 << 31;

type Address = ([u8; 4], u16);

struct Sought {
    identity: [u8; 32],
    cell: u16,
    since: u64,
    begun: bool,
    /// What came of it, once it is over.
    found: Option<Option<Address>>,
}

/// One is looked for at a time: whoever asks for another meanwhile is told to ask again.
#[derive(Default)]
pub(crate) struct Whereabouts {
    sought: Option<Sought>,
    number: u32,
}

impl Whereabouts {
    fn tag(&self) -> u32 {
        TAG | self.number
    }

    /// What is to be looked up: a cell, and the tag to do it with.
    pub(crate) fn begin(&mut self) -> Option<(u16, u32)> {
        let tag = self.tag();
        let sought = self.sought.as_mut().filter(|sought| !sought.begun)?;
        sought.begun = true;
        Some((sought.cell, tag))
    }

    /// The tag of what has been looked for long enough.
    pub(crate) fn late(&self, now: u64) -> Option<u32> {
        let sought = self.sought.as_ref()?;
        (sought.found.is_none() && now >= sought.since + ENOUGH_MS).then(|| self.tag())
    }

    /// Where the devices of a cell say they are: all of them, if it is `over`.
    pub(crate) fn found(&mut self, tag: u32, entries: &[Entry], over: bool) {
        if tag != self.tag() {
            return;
        }
        let Some(sought) = self.sought.as_mut().filter(|sought| sought.found.is_none()) else {
            return;
        };
        let entry = entries.iter().find(|entry| entry.writer == sought.identity);
        let address = entry.and_then(told_by).and_then(|peer| peer.address);
        if over || address.is_some() {
            sought.found = Some(address);
        }
    }

    /// What came of looking for a device, or `None` while that is under way.
    fn ask(&mut self, now: u64, identity: [u8; 32], cell: u16) -> Option<Option<Address>> {
        if let Some(sought) = &self.sought {
            if sought.identity == identity && sought.cell == cell {
                let found = sought.found?;
                // The next one to ask wants to know where it is then.
                self.sought = None;
                return Some(found);
            }
            if sought.found.is_none() && now < sought.since + LASTS_MS {
                return None;
            }
        }
        self.number = (self.number + 1) % TAG;
        self.sought = Some(Sought {
            identity,
            cell,
            since: now,
            begun: false,
            found: None,
        });
        None
    }
}

pub(crate) fn request(shared: &mut Shared, ask: RequestAsk<'_>) -> Option<Vec<u8>> {
    let RequestAsk::Where(wanted) = ask else {
        return None;
    };
    let identity = Fingerprint(wanted.identity.try_into().ok()?);
    let cell = wanted.cell.try_into().ok()?;
    if shared.fleet.is_none() {
        return Some(status(Status::NOT_FOUND));
    }
    let mut peers = shared.state.peers.iter();
    let known = peers.find(|peer| peer.identity == identity);
    let known = known.and_then(|peer| peer.address);
    let up = shared.peers_up.contains(&identity);
    let address = match known {
        Some(address) if up => Some(address),
        _ => match shared.whereabouts.ask(shared.now_ms, identity.0, cell) {
            None => return Some(status(Status::NOT_YET)),
            // Where it was when it was last heard from is better than nothing.
            Some(found) => found.or(known),
        },
    };
    let Some((ipv4, port)) = address else {
        return Some(status(Status::NOT_FOUND));
    };
    Some(done(AnswerResult::Where(Told {
        identity: &identity.0,
        up,
        ipv4: &ipv4,
        port: port.into(),
        by_radio: shared.peers_near.contains(&identity),
    })))
}
