//! What a device keeps for others of its fleet: copies of their branches'
//! heads and shards, each checked against its writer's signed root
//! (`hs_cluster::shards`, `docs/protocols/proofs.md`), in a little memory,
//! or on an SD card if there is one (`docs/protocols/card.md`).
//!
//! This carries those messages between devices. Questions fit a packet, and
//! are asked again elsewhere if nothing comes back. A copy to keep, and an
//! answer too large for a packet, is offered, and the device it is for asks
//! for its pieces a few at a time, at its own pace, and again for what got
//! lost:
//!
//! ```text
//! 0d ‖ 00 ‖ message                        one that fits
//! 0d ‖ 01 ‖ id[4] ‖ length[4]              "I have one of this many bytes for you"
//! 0d ‖ 02 ‖ id[4] ‖ index[2]               "its piece"
//! 0d ‖ 03 ‖ id[4] ‖ index[2] ‖ bytes       the piece
//! 0d ‖ 04 ‖ id[4]                          "that is all", or "I do not want it"
//! ```
//!
//! Nothing here has any I/O: what the platform must do with the card comes
//! out as [`crate::Action`]s.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use hs_cluster::dht;
use hs_cluster::shards::{self, Message, Shards, Shelved};
use hs_crypto::identity::Fingerprint;
use hs_crypto::kdf::{Prk, SymmetricKey};
use hs_proof::checkpoint::Signer;

use crate::Action;
use crate::cluster::{MAX_MESSAGE_LEN, Peer};

/// The cluster message kind of what this carries.
pub(crate) const MESSAGE_SHARDS: u8 = 13;

const WHOLE: u8 = 0;
const OFFER: u8 = 1;
const ASK: u8 = 2;
const PIECE: u8 = 3;
const DONE: u8 = 4;

/// Bytes in a piece.
const PIECE_LEN: usize = MAX_MESSAGE_LEN - 1 - 1 - 4 - 2;
/// Pieces asked for at once, of all messages arriving: a chip's network
/// stack has room for about as many packets.
const WINDOW: usize = 4;
/// And of one message, so that a device gone quiet does not hold up others.
const WINDOW_EACH: usize = 3;
/// Messages taken in at once.
const RECEIVING_AT_MOST: usize = 4;
/// An offer is made again after this long without an answer, and a piece
/// asked for again, in milliseconds.
const AGAIN_AFTER: u64 = 1_000;
/// A message is given up on after this long without a sign of the other
/// device.
const GIVE_UP_AFTER: u64 = 12_000;
/// Messages waiting to go, past which nobody's questions are taken.
const QUEUE_AT_MOST: usize = 64;
/// Where devices found lately are, at most.
const KNOWN_AT_MOST: usize = 64;

/// How much a device keeps for others of its fleet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Room {
    /// Bytes of memory: all it keeps, or with a card what it keeps in
    /// memory as well.
    pub memory: usize,
    /// How many things, shelf or not; each takes about 300 bytes of memory
    /// wherever it is kept.
    pub copies: usize,
    /// The largest single thing it takes, in bytes. Up to twice that is in
    /// memory while such things arrive, and again while they are sent.
    pub largest: usize,
}

impl Room {
    /// Room on a computer, or a chip with external memory.
    pub const DEFAULT: Self = Self {
        memory: 256 * 1024,
        copies: 1024,
        largest: 96 * 1024,
    };
}

/// What to have carried.
pub(crate) enum Out {
    /// To a device that may have to be linked with first.
    Send(Peer, Vec<u8>),
    /// To a device linked with.
    Reply(Fingerprint, Vec<u8>),
    /// Look the devices nearest this up and hand them to
    /// [`Holding::found`].
    Find(dht::Key, u32),
}

/// A message being sent in pieces.
struct Sending {
    to: [u8; 32],
    id: u32,
    bytes: Vec<u8>,
    offer_at: u64,
    until: u64,
}

/// A message arriving in pieces.
struct Receiving {
    from: Fingerprint,
    id: u32,
    bytes: Vec<u8>,
    /// Pieces that have arrived.
    have: Vec<bool>,
    /// Pieces asked for, and when.
    asked: Vec<(u16, u64)>,
    until: u64,
}

impl Receiving {
    /// The pieces to ask for now: again, or for the first time as far as
    /// `room` goes.
    fn ask(&mut self, now: u64, room: usize) -> Vec<u16> {
        let mut out = Vec::new();
        for (index, at) in &mut self.asked {
            if now >= *at + AGAIN_AFTER {
                *at = now;
                out.push(*index);
            }
        }
        let most = (self.asked.len() + room).min(WINDOW_EACH);
        for index in 0..self.have.len() as u16 {
            if self.asked.len() >= most {
                break;
            }
            if !self.have[usize::from(index)] && !self.asked.iter().any(|(i, _)| *i == index) {
                self.asked.push((index, now));
                out.push(index);
            }
        }
        out
    }
}

/// A device's part in keeping its fleet's data.
pub(crate) struct Holding {
    root: SymmetricKey,
    room: Room,
    /// The fleet it is for, by the hash of its key, and the copies.
    held: Option<([u8; 32], Shards)>,
    next_id: u32,
    /// Messages to send, before they are bytes.
    queue: VecDeque<([u8; 32], Message)>,
    sending: Vec<Sending>,
    receiving: Vec<Receiving>,
    /// Messages all arrived, in case "that is all" got lost.
    finished: VecDeque<(Fingerprint, u32)>,
    /// Where devices found lately are.
    known: VecDeque<Peer>,
    outbox: VecDeque<Out>,
    actions: VecDeque<Action>,
}

impl Holding {
    pub(crate) fn new(root: &[u8; 32], entropy: fn(&mut [u8])) -> Self {
        let mut id = [0; 4];
        entropy(&mut id);
        Self {
            root: Prk::extract(b"home-safe/holding/v1", &[root]).key(b"root"),
            room: Room::DEFAULT,
            held: None,
            next_id: u32::from_le_bytes(id),
            queue: VecDeque::new(),
            sending: Vec::new(),
            receiving: Vec::new(),
            finished: VecDeque::new(),
            known: VecDeque::new(),
            outbox: VecDeque::new(),
            actions: VecDeque::new(),
        }
    }

    pub(crate) fn set_room(&mut self, room: Room) {
        self.room = room;
    }

    /// The seed of the key this device signs its branches with.
    fn signer(&self) -> Signer {
        let seed = Prk::extract(b"home-safe/signer/seed/v1", &[self.root.expose()]).key(b"seed");
        Signer::from_seed(seed.expose())
    }

    /// Its public half.
    pub(crate) fn signer_public(&self) -> hs_proof::checkpoint::SignerPublic {
        self.signer().public()
    }

    /// What the card is sealed with: another key for each fleet, so that a
    /// device given to somebody else cannot open what it kept before.
    pub(crate) fn card_key(&self) -> Option<SymmetricKey> {
        let (fleet, _) = self.held.as_ref()?;
        Some(Prk::extract(fleet, &[self.root.expose()]).key(b"home-safe/card/v1"))
    }

    pub(crate) fn shards(&mut self) -> Option<&mut Shards> {
        self.held.as_mut().map(|(_, shards)| shards)
    }

    pub(crate) fn poll(&mut self) -> Option<Out> {
        self.outbox.pop_front()
    }

    pub(crate) fn poll_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    /// Starts afresh when the device joins a fleet, or another one.
    pub(crate) fn tend(&mut self, me: &Fingerprint, fleet: Option<[u8; 32]>) {
        if self.held.as_ref().map(|(id, _)| *id) == fleet {
            return;
        }
        let had = self.held.take().is_some();
        self.queue.clear();
        self.sending.clear();
        self.receiving.clear();
        self.known.clear();
        self.outbox.clear();
        self.actions.clear();
        match fleet {
            None if had => self.actions.push_back(Action::CloseCard),
            None => {}
            Some(fleet) => {
                let defaults = shards::Config::DEFAULT;
                let config = shards::Config {
                    hold_at_most: self.room.memory,
                    in_memory_at_most: self.room.memory,
                    copies_at_most: self.room.copies,
                    // A question may need a dial and a handshake first, and
                    // a lookup waits ten seconds for a device just gone.
                    answer_within: 15_000,
                    // A head, its signature included, is to fit too.
                    updates_at_most: defaults
                        .updates_at_most
                        .min(self.room.largest.saturating_sub(4096)),
                    ..defaults
                };
                self.held = Some((fleet, Shards::new(me.0, config)));
                self.actions.push_back(Action::OpenCard);
            }
        }
    }

    /// There is a card, with this on it. (It may have been there before,
    /// and opened again.)
    pub(crate) fn card_opened(&mut self, now: u64, room: usize, found: Vec<Shelved>) {
        if let Some((_, shards)) = &mut self.held {
            shards.unshelve(now);
            shards.shelve(now, room, found);
        }
    }

    /// Runs timers and moves things on. `wall` is the time of day in
    /// milliseconds, or zero.
    pub(crate) fn tick(&mut self, now: u64, wall: u64) {
        self.sending.retain(|s| s.until > now);
        self.receiving.retain(|r| r.until > now);
        for at in 0..self.sending.len() {
            let sending = &mut self.sending[at];
            if now >= sending.offer_at {
                sending.offer_at = now + AGAIN_AFTER;
                let mut offer = alloc::vec![MESSAGE_SHARDS, OFFER];
                offer.extend_from_slice(&sending.id.to_be_bytes());
                offer.extend_from_slice(&(sending.bytes.len() as u32).to_be_bytes());
                let to = sending.to;
                self.send(to, offer);
            }
        }
        self.ask(now);
        if let Some((_, shards)) = &mut self.held
            && shards.next_due() <= now
        {
            shards.tick(now);
        }
        self.pump(now, wall);
    }

    /// Asks for more pieces of what is arriving.
    fn ask(&mut self, now: u64) {
        let mut asked: usize = self.receiving.iter().map(|r| r.asked.len()).sum();
        for receiving in &mut self.receiving {
            let (from, id, before) = (receiving.from, receiving.id, receiving.asked.len());
            for index in receiving.ask(now, WINDOW.saturating_sub(asked)) {
                let mut ask = alloc::vec![MESSAGE_SHARDS, ASK];
                ask.extend_from_slice(&id.to_be_bytes());
                ask.extend_from_slice(&index.to_be_bytes());
                self.outbox.push_back(Out::Reply(from, ask));
            }
            asked += receiving.asked.len() - before;
        }
    }

    fn done(&mut self, to: Fingerprint, id: u32) {
        let mut done = alloc::vec![MESSAGE_SHARDS, DONE];
        done.extend_from_slice(&id.to_be_bytes());
        self.outbox.push_back(Out::Reply(to, done));
    }

    fn send(&mut self, to: [u8; 32], message: Vec<u8>) {
        self.outbox
            .push_back(match self.known.iter().find(|p| p.identity.0 == to) {
                Some(peer) => Out::Send(peer.clone(), message),
                None => Out::Reply(Fingerprint(to), message),
            });
    }

    /// Carries what the copies have to say and to have done.
    pub(crate) fn pump(&mut self, now: u64, wall: u64) {
        if let Some((_, shards)) = &mut self.held {
            let mut to_sign = Vec::new();
            while let Some(checkpoint) = shards.poll_sign() {
                to_sign.push(checkpoint);
            }
            for mut checkpoint in to_sign {
                if wall != 0 {
                    checkpoint.time = wall;
                }
                let signed = self.signer().sign(&checkpoint);
                if let Some((_, shards)) = &mut self.held {
                    shards.signed(now, signed);
                }
            }
        }
        while let Some(out) = self.held.as_mut().and_then(|(_, shards)| shards.poll()) {
            match out {
                shards::Out::Send { to, message } => self.queue.push_back((to, message)),
                shards::Out::Find { tag, key } => self.outbox.push_back(Out::Find(key, tag)),
                shards::Out::Keep {
                    name,
                    note,
                    contents,
                } => self.actions.push_back(Action::CardKeep {
                    name,
                    note,
                    contents,
                }),
                shards::Out::Forget { name } => {
                    self.actions.push_back(Action::CardForget(name));
                }
                shards::Out::Fetch { name } => self.actions.push_back(Action::CardRead(name)),
            }
        }
        // Only so much is made into bytes at a time.
        while !self.queue.is_empty()
            && self.sending.iter().map(|s| s.bytes.len()).sum::<usize>() <= self.room.largest
        {
            let (to, message) = self.queue.pop_front().expect("not empty");
            let bytes = message.encode();
            // A copy that got lost would not be missed until somebody asks
            // for it, when its writer may be gone: those are always offered.
            let copy = matches!(
                message,
                Message::PushHead(_) | Message::PushShard { .. } | Message::PushChanges { .. }
            );
            if !copy && 2 + bytes.len() <= MAX_MESSAGE_LEN {
                let mut whole = alloc::vec![MESSAGE_SHARDS, WHOLE];
                whole.extend_from_slice(&bytes);
                self.send(to, whole);
                continue;
            }
            self.next_id = self.next_id.wrapping_add(1);
            let mut offer = alloc::vec![MESSAGE_SHARDS, OFFER];
            offer.extend_from_slice(&self.next_id.to_be_bytes());
            offer.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            self.sending.push(Sending {
                to,
                id: self.next_id,
                bytes,
                offer_at: now + AGAIN_AFTER,
                until: now + GIVE_UP_AFTER,
            });
            self.send(to, offer);
        }
    }

    /// The devices nearest a key, for the [`Out::Find`] with this tag.
    pub(crate) fn found(&mut self, now: u64, tag: u32, nodes: Vec<Peer>) {
        let ids: Vec<[u8; 32]> = nodes.iter().map(|peer| peer.identity.0).collect();
        for peer in nodes {
            self.known.retain(|p| p.identity != peer.identity);
            self.known.push_back(peer);
        }
        while self.known.len() > KNOWN_AT_MOST {
            self.known.pop_front();
        }
        if let Some((_, shards)) = &mut self.held {
            shards.found(now, tag, &ids);
        }
    }

    /// A message of kind [`MESSAGE_SHARDS`], without the kind.
    pub(crate) fn receive(&mut self, now: u64, from: Fingerprint, message: &[u8]) {
        let Some((&kind, rest)) = message.split_first() else {
            return;
        };
        if kind == WHOLE {
            self.take(now, from, rest);
            return;
        }
        let Some((id, rest)) = rest.split_first_chunk::<4>() else {
            return;
        };
        let id = u32::from_be_bytes(*id);
        match (kind, rest) {
            (OFFER, [a, b, c, d]) => {
                let len = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
                self.offered(now, from, id, len);
            }
            (ASK, [a, b]) => {
                let index = u16::from_be_bytes([*a, *b]);
                let Some(sending) = self
                    .sending
                    .iter_mut()
                    .find(|s| s.to == from.0 && s.id == id)
                else {
                    return;
                };
                sending.until = now + GIVE_UP_AFTER;
                sending.offer_at = now + GIVE_UP_AFTER;
                let start = usize::from(index) * PIECE_LEN;
                if start >= sending.bytes.len() {
                    return;
                }
                let end = sending.bytes.len().min(start + PIECE_LEN);
                let mut piece = Vec::with_capacity(MAX_MESSAGE_LEN);
                piece.extend_from_slice(&[MESSAGE_SHARDS, PIECE]);
                piece.extend_from_slice(&id.to_be_bytes());
                piece.extend_from_slice(&index.to_be_bytes());
                piece.extend_from_slice(&sending.bytes[start..end]);
                self.outbox.push_back(Out::Reply(from, piece));
            }
            (PIECE, [a, b, bytes @ ..]) => {
                let index = usize::from(u16::from_be_bytes([*a, *b]));
                let Some(at) = self
                    .receiving
                    .iter()
                    .position(|r| r.from == from && r.id == id)
                else {
                    return;
                };
                let receiving = &mut self.receiving[at];
                let start = index * PIECE_LEN;
                if index >= receiving.have.len()
                    || receiving.have[index]
                    || bytes.len() != (receiving.bytes.len() - start).min(PIECE_LEN)
                {
                    return;
                }
                receiving.bytes[start..start + bytes.len()].copy_from_slice(bytes);
                receiving.have[index] = true;
                receiving.asked.retain(|(i, _)| usize::from(*i) != index);
                receiving.until = now + GIVE_UP_AFTER;
                if receiving.have.iter().all(|have| *have) {
                    let whole = self.receiving.swap_remove(at);
                    self.finished.push_back((from, id));
                    if self.finished.len() > 4 * RECEIVING_AT_MOST {
                        self.finished.pop_front();
                    }
                    self.done(from, id);
                    self.take(now, from, &whole.bytes);
                }
                self.ask(now);
            }
            (DONE, []) => self.sending.retain(|s| !(s.to == from.0 && s.id == id)),
            _ => {}
        }
    }

    /// A device has a message for this one that does not fit a packet.
    fn offered(&mut self, now: u64, from: Fingerprint, id: u32, len: usize) {
        if len > self.room.largest || len == 0 || self.finished.contains(&(from, id)) {
            self.done(from, id);
            return;
        }
        if self.held.is_none()
            || self
                .receiving
                .iter()
                .any(|receiving| receiving.from == from && receiving.id == id)
        {
            return;
        }
        // Too busy: it will offer again.
        let arriving: usize = self.receiving.iter().map(|r| r.bytes.len()).sum();
        if self.receiving.len() >= RECEIVING_AT_MOST || arriving + len > 2 * self.room.largest {
            return;
        }
        self.receiving.push(Receiving {
            from,
            id,
            bytes: alloc::vec![0; len],
            have: alloc::vec![false; len.div_ceil(PIECE_LEN)],
            asked: Vec::new(),
            until: now + GIVE_UP_AFTER,
        });
        self.ask(now);
    }

    fn take(&mut self, now: u64, from: Fingerprint, message: &[u8]) {
        let Some(message) = Message::decode(message) else {
            return;
        };
        let asks = matches!(
            message,
            Message::GetHead { .. }
                | Message::Read { .. }
                | Message::Witness { .. }
                | Message::Fresh { .. }
        );
        if asks && self.queue.len() >= QUEUE_AT_MOST {
            return;
        }
        if let Some((_, shards)) = &mut self.held {
            shards.receive(now, from.0, message);
        }
    }

    /// When [`Holding::tick`] next has something to do, in milliseconds.
    /// `fleet` as for [`Holding::tend`].
    pub(crate) fn next_due(&self, in_fleet: bool) -> Option<u64> {
        if self.held.is_some() != in_fleet {
            return Some(0);
        }
        let sending = self.sending.iter().map(|s| s.offer_at.min(s.until));
        let receiving = self.receiving.iter().map(|r| {
            r.asked
                .iter()
                .map(|(_, at)| at + AGAIN_AFTER)
                .min()
                .unwrap_or(r.until)
                .min(r.until)
        });
        let shards = self
            .held
            .iter()
            .map(|(_, shards)| shards.next_due())
            .filter(|due| *due != u64::MAX);
        sending.chain(receiving).chain(shards).min()
    }
}
