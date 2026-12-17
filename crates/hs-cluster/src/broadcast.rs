//! Passing a message to every device of a large cluster, each receiving it
//! about once: Plumtree (Leitão, Pereira and Rodrigues, 2007), over the
//! links [`crate::membership`] keeps.
//!
//! Each device splits its links in two. Down *eager* links it sends whole
//! messages; down *lazy* links only their ids, a few at a time. A device
//! that receives a message it already had tells the sender to make that
//! link lazy, so the eager links soon form a tree that spans the cluster
//! and carries each message once to each device. A device that hears of a
//! message by id and does not receive it within a while asks for it, which
//! makes that link eager again: the tree mends itself where a device has
//! dropped off, and the lazy links make up for anything lost meanwhile.
//!
//! A message's id is the start of its hash, so the same change arriving
//! by two routes is one message. No I/O of its own.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use sha2::{Digest, Sha256};

/// A message's id.
pub type Id = [u8; 8];

/// The id of a payload.
pub fn id_of(payload: &[u8]) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"home-safe/broadcast/v1");
    hash.update(payload);
    hash.finalize()[..8].try_into().expect("eight bytes")
}

/// Timings and limits.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// How long to gather ids before sending them down lazy links, in
    /// milliseconds.
    pub announce_every: u64,
    /// How long to wait for a message heard of by id before asking for it.
    pub wait_for: u64,
    /// How long to remember a message: to recognise it again and to send
    /// it to a device that asks.
    pub keep_for: u64,
    /// The most messages remembered.
    pub keep_at_most: usize,
}

impl Config {
    /// Half a second of gathering; asks after one second.
    pub const DEFAULT: Self = Self {
        announce_every: 500,
        wait_for: 1_000,
        keep_for: 60_000,
        keep_at_most: 256,
    };
}

/// A message between two devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// A whole message.
    Gossip {
        /// Hops it has taken.
        hops: u8,
        /// What it says.
        payload: Vec<u8>,
    },
    /// Messages the sender has, by id.
    IHave(Vec<Id>),
    /// "Send me these, and make this link eager."
    Graft(Vec<Id>),
    /// "Make this link lazy: I had that already."
    Prune,
}

struct Kept {
    payload: Vec<u8>,
    at: u64,
    hops: u8,
}

struct Missing<P> {
    /// Who has it, in the order they said so.
    from: Vec<P>,
    /// When to ask next.
    ask_at: u64,
}

/// One device's part.
pub struct Broadcast<P: Copy + Ord> {
    config: Config,
    eager: Vec<P>,
    lazy: Vec<P>,
    kept: BTreeMap<Id, Kept>,
    order: VecDeque<Id>,
    missing: BTreeMap<Id, Missing<P>>,
    announce: Vec<(P, Id)>,
    next_announce: Option<u64>,
    outbox: VecDeque<(P, Message)>,
    delivered: VecDeque<Vec<u8>>,
}

impl<P: Copy + Ord> Broadcast<P> {
    /// No links yet.
    pub fn new(config: Config) -> Self {
        Self {
            config,
            eager: Vec::new(),
            lazy: Vec::new(),
            kept: BTreeMap::new(),
            order: VecDeque::new(),
            missing: BTreeMap::new(),
            announce: Vec::new(),
            next_announce: None,
            outbox: VecDeque::new(),
            delivered: VecDeque::new(),
        }
    }

    /// A new link: eager, until it proves redundant.
    pub fn up(&mut self, peer: P) {
        if !self.eager.contains(&peer) && !self.lazy.contains(&peer) {
            self.eager.push(peer);
        }
    }

    /// A link gone.
    pub fn down(&mut self, peer: P) {
        self.eager.retain(|p| *p != peer);
        self.lazy.retain(|p| *p != peer);
        self.announce.retain(|(p, _)| *p != peer);
        for missing in self.missing.values_mut() {
            missing.from.retain(|p| *p != peer);
        }
    }

    /// The links down which whole messages go.
    pub fn eager(&self) -> &[P] {
        &self.eager
    }

    /// Sends a message of this device's own to every device. Returns its
    /// id, or `None` if it was already sent or received.
    pub fn broadcast(&mut self, now: u64, payload: Vec<u8>) -> Option<Id> {
        let id = id_of(&payload);
        if self.kept.contains_key(&id) {
            return None;
        }
        self.spread(now, id, 0, &payload, None);
        self.keep(now, id, payload, 0);
        Some(id)
    }

    /// Whether this device has had the message.
    pub fn has(&self, id: &Id) -> bool {
        self.kept.contains_key(id)
    }

    /// A message from a peer.
    pub fn receive(&mut self, now: u64, from: P, message: Message) {
        match message {
            Message::Gossip { hops, payload } => {
                let id = id_of(&payload);
                if self.kept.contains_key(&id) {
                    // A second copy: one link too many on this route.
                    if self.eager.contains(&from) {
                        self.make_lazy(from);
                        self.outbox.push_back((from, Message::Prune));
                    }
                    return;
                }
                self.missing.remove(&id);
                self.make_eager(from);
                let hops = hops.saturating_add(1);
                self.spread(now, id, hops, &payload, Some(from));
                self.delivered.push_back(payload.clone());
                self.keep(now, id, payload, hops);
            }
            Message::IHave(ids) => {
                for id in ids {
                    if self.kept.contains_key(&id) {
                        continue;
                    }
                    let wait = self.config.wait_for;
                    let missing = self.missing.entry(id).or_insert(Missing {
                        from: Vec::new(),
                        ask_at: now + wait,
                    });
                    if !missing.from.contains(&from) {
                        missing.from.push(from);
                    }
                }
            }
            Message::Graft(ids) => {
                self.make_eager(from);
                for id in ids {
                    if let Some(kept) = self.kept.get(&id) {
                        let (hops, payload) = (kept.hops, kept.payload.clone());
                        self.outbox
                            .push_back((from, Message::Gossip { hops, payload }));
                    }
                }
            }
            Message::Prune => self.make_lazy(from),
        }
    }

    /// When [`Broadcast::tick`] next has something to do.
    pub fn next_due(&self) -> Option<u64> {
        let asking = self.missing.values().map(|missing| missing.ask_at).min();
        match (asking, self.next_announce) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Announces ids down lazy links, asks for messages heard of but not
    /// received, and forgets old messages.
    pub fn tick(&mut self, now: u64) {
        if self.next_announce.is_some_and(|at| now >= at) {
            self.next_announce = None;
            let mut by_peer: BTreeMap<P, Vec<Id>> = BTreeMap::new();
            for (peer, id) in self.announce.drain(..) {
                by_peer.entry(peer).or_default().push(id);
            }
            for (peer, ids) in by_peer {
                self.outbox.push_back((peer, Message::IHave(ids)));
            }
        }
        let due: Vec<Id> = self
            .missing
            .iter()
            .filter(|(_, missing)| now >= missing.ask_at)
            .map(|(id, _)| *id)
            .collect();
        let mut grafts: BTreeMap<P, Vec<Id>> = BTreeMap::new();
        for id in due {
            let missing = self.missing.get_mut(&id).expect("due");
            if missing.from.is_empty() {
                self.missing.remove(&id);
                continue;
            }
            let from = missing.from.remove(0);
            missing.ask_at = now + self.config.wait_for;
            grafts.entry(from).or_default().push(id);
        }
        for (peer, ids) in grafts {
            self.make_eager(peer);
            self.outbox.push_back((peer, Message::Graft(ids)));
        }
        while let Some(id) = self.order.front() {
            let old = self
                .kept
                .get(id)
                .is_none_or(|kept| now > kept.at + self.config.keep_for);
            if !old && self.order.len() <= self.config.keep_at_most {
                break;
            }
            let id = self.order.pop_front().expect("front");
            self.kept.remove(&id);
        }
    }

    /// The next message to send, and to whom.
    pub fn poll(&mut self) -> Option<(P, Message)> {
        self.outbox.pop_front()
    }

    /// The next message from another device, received for the first time.
    pub fn poll_delivered(&mut self) -> Option<Vec<u8>> {
        self.delivered.pop_front()
    }

    fn spread(&mut self, now: u64, id: Id, hops: u8, payload: &[u8], from: Option<P>) {
        for &peer in &self.eager {
            if Some(peer) != from {
                self.outbox.push_back((
                    peer,
                    Message::Gossip {
                        hops,
                        payload: payload.to_vec(),
                    },
                ));
            }
        }
        for &peer in &self.lazy {
            if Some(peer) != from {
                self.announce.push((peer, id));
            }
        }
        if !self.announce.is_empty() && self.next_announce.is_none() {
            self.next_announce = Some(now + self.config.announce_every);
        }
    }

    fn keep(&mut self, now: u64, id: Id, payload: Vec<u8>, hops: u8) {
        self.kept.insert(
            id,
            Kept {
                payload,
                at: now,
                hops,
            },
        );
        self.order.push_back(id);
    }

    fn make_eager(&mut self, peer: P) {
        if let Some(at) = self.lazy.iter().position(|p| *p == peer) {
            self.lazy.swap_remove(at);
        }
        if !self.eager.contains(&peer) {
            self.eager.push(peer);
        }
    }

    fn make_lazy(&mut self, peer: P) {
        if let Some(at) = self.eager.iter().position(|p| *p == peer) {
            self.eager.swap_remove(at);
            self.lazy.push(peer);
        }
    }
}
