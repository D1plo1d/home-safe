//! The data a fleet's devices keep for each other: this one's own branches
//! ([`crate::own`]), signed and handed to others, and copies of theirs,
//! each checked against its writer's signed root (`hs_cluster::shards`,
//! `docs/protocols/proofs.md`), in a little memory, or on an SD card if
//! there is one (`docs/protocols/card.md`).
//!
//! A writer's *signer record* is its membership card, which names its
//! signing key, and the key: whoever has both can check what it signed.
//!
//! This carries the messages between devices. Questions fit a packet, and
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
#[cfg(feature = "branches")]
use hs_cluster::shards::{BranchRef, Read};
use hs_crypto::identity::Fingerprint;
use hs_crypto::kdf::{Prk, SymmetricKey, sha256};
#[cfg(feature = "branches")]
use hs_proof::checkpoint::Signer;
use hs_proof::checkpoint::SignerPublic;

use crate::Action;
#[cfg(feature = "branches")]
use crate::audience::{Audience, Opened};
use crate::cluster::{MAX_MESSAGE_LEN, Peer};
use crate::fleet::Fleet;
#[cfg(feature = "branches")]
use crate::own::{NotWritten, Own, Write, read_item};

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
/// Messages offered to one device at once: it takes few in at a time, and has
/// room for few packets.
const SENDING_EACH: usize = 3;
/// Lookups under way at once: each asks several devices, and in a small
/// fleet those are the same ones.
const FINDING_AT_MOST: usize = 4;
/// A lookup is counted as over after this long whatever became of it.
const FIND_WITHIN: u64 = 15_000;
/// Messages waiting to go, past which nobody's questions are taken.
const QUEUE_AT_MOST: usize = 64;
/// Where devices found lately are, at most.
const KNOWN_AT_MOST: usize = 64;

/// Bytes a shard of this device's branches is cut to hold, about. With its
/// checkpoint a shard twice as large still fits what the smallest device
/// takes ([`Room::largest`]).
#[cfg(feature = "branches")]
const SHARD_BYTES: usize = 4096;
/// Heap to leave free while signing, for whatever else goes on.
#[cfg(feature = "branches")]
const SPARE: usize = 8 * 1024;
/// With too little memory free to sign, it is tried again after this long,
/// in milliseconds.
#[cfg(feature = "branches")]
const SIGN_AGAIN: u64 = 1_000;
/// Items of others' being read for the app, at most.
#[cfg(feature = "branches")]
const READS_AT_MOST: usize = 8;
/// What a read came to is kept this long for the app to ask again, in
/// milliseconds; then it is read anew.
#[cfg(feature = "branches")]
const READ_KEPT: u64 = 5_000;
/// A read nobody asks about any more is dropped after this long.
#[cfg(feature = "branches")]
const READ_WANTED: u64 = 60_000;

/// How much memory a device has for its fleet's data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Room {
    /// Bytes of memory: all it keeps, or with a card what it keeps in
    /// memory as well.
    pub memory: usize,
    /// How many things, shelf or not; each takes about 300 bytes of memory
    /// wherever it is kept.
    pub copies: usize,
    /// The largest single thing it takes, in bytes. As much again is in
    /// memory while such things arrive, and twice that while they are sent.
    /// At least 12 kB, or some of what others write does not fit.
    pub largest: usize,
    /// Bytes of memory for data of its own: every item there is takes about
    /// 220 bytes and its name and value.
    pub own: usize,
}

impl Room {
    /// Room on a computer, or a chip with external memory.
    pub const DEFAULT: Self = Self {
        memory: 256 * 1024,
        copies: 1024,
        largest: 96 * 1024,
        own: 256 * 1024,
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
    /// It has asked for some of it.
    answered: bool,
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

/// An item of another device's being read for the app.
#[cfg(feature = "branches")]
struct Asked {
    branch: BranchRef,
    item: hs_proof::Key,
    id: u32,
    /// What it came to, once it has.
    result: Option<Option<Read>>,
    until: u64,
}

/// What reading an item came to.
#[cfg(feature = "branches")]
pub(crate) enum Answer {
    /// Still asking others.
    NotYet,
    /// Nobody that has it answered with anything that checked out, or nobody
    /// that has the key to it is there.
    Unreachable,
    /// It is for others.
    NotForThis,
    /// This, or proof that there is none.
    Found {
        value: Option<Vec<u8>>,
        newest: bool,
        version: u64,
        time: u64,
    },
}

/// A device's part in keeping its fleet's data.
pub(crate) struct Holding {
    root: SymmetricKey,
    me: Fingerprint,
    room: Room,
    /// The fleet it is in, by the hash of its key. In none, it only writes.
    fleet: Option<[u8; 32]>,
    /// The revocations its fleet's writers were last checked against.
    revocations: (u64, u64),
    shards: Shards,
    #[cfg(feature = "branches")]
    own: Own,
    /// The fingerprint of the key it signs its branches with.
    #[cfg(feature = "branches")]
    signer: [u8; 32],
    /// Its card names that key: what it signs can be checked.
    #[cfg(feature = "branches")]
    named: bool,
    /// Says how much heap is free, if the platform knows.
    #[cfg(feature = "branches")]
    spare: Option<fn() -> usize>,
    /// Signing waits until then for memory.
    #[cfg(feature = "branches")]
    sign_at: u64,
    #[cfg(feature = "branches")]
    asked: Vec<Asked>,
    /// A read has started, whose questions are to be carried.
    #[cfg(feature = "branches")]
    stirred: bool,
    next_id: u32,
    /// Messages to send, before they are bytes.
    queue: VecDeque<([u8; 32], Message)>,
    sending: Vec<Sending>,
    receiving: Vec<Receiving>,
    /// Messages all arrived, in case "that is all" got lost.
    finished: VecDeque<(Fingerprint, u32)>,
    /// Lookups to start, and those under way: until when they count.
    to_find: VecDeque<(dht::Key, u32)>,
    finding: Vec<(u32, u64)>,
    /// Where devices found lately are.
    known: VecDeque<Peer>,
    outbox: VecDeque<Out>,
    actions: VecDeque<Action>,
}

impl Holding {
    pub(crate) fn new(root: &[u8; 32], me: Fingerprint, entropy: fn(&mut [u8])) -> Self {
        let mut id = [0; 4];
        entropy(&mut id);
        #[cfg(feature = "branches")]
        let own = {
            let mut own = Own::new(root, me, entropy);
            own.set_room(Room::DEFAULT.own);
            own
        };
        let root = Prk::extract(b"home-safe/holding/v1", &[root]).key(b"root");
        Self {
            #[cfg(feature = "branches")]
            signer: signer(&root).public().fingerprint(),
            #[cfg(feature = "branches")]
            own,
            #[cfg(feature = "branches")]
            named: false,
            #[cfg(feature = "branches")]
            spare: None,
            #[cfg(feature = "branches")]
            sign_at: 0,
            #[cfg(feature = "branches")]
            asked: Vec::new(),
            #[cfg(feature = "branches")]
            stirred: false,
            root,
            me,
            room: Room::DEFAULT,
            fleet: None,
            revocations: (0, 0),
            shards: Shards::new(me.0, config(&Room::DEFAULT)),
            next_id: u32::from_le_bytes(id),
            queue: VecDeque::new(),
            sending: Vec::new(),
            receiving: Vec::new(),
            finished: VecDeque::new(),
            to_find: VecDeque::new(),
            finding: Vec::new(),
            known: VecDeque::new(),
            outbox: VecDeque::new(),
            actions: VecDeque::new(),
        }
    }

    /// To be called before anything else.
    pub(crate) fn set_room(&mut self, room: Room) {
        self.room = room;
        self.shards = Shards::new(self.me.0, config(&room));
        #[cfg(feature = "branches")]
        self.own.set_room(room.own);
    }

    /// The fingerprint of the key this device signs its data with, for its
    /// card to name; `None`: this firmware writes none.
    pub(crate) fn signer(&self) -> Option<[u8; 32]> {
        #[cfg(feature = "branches")]
        return Some(self.signer);
        #[cfg(not(feature = "branches"))]
        None
    }

    /// What the card is sealed with: another key for each fleet, so that a
    /// device given to somebody else cannot open what it kept before.
    pub(crate) fn card_key(&self) -> Option<SymmetricKey> {
        let fleet = self.fleet.as_ref()?;
        Some(Prk::extract(fleet, &[self.root.expose()]).key(b"home-safe/card/v1"))
    }

    /// What the machine's files are sealed with. They stay when the device joins
    /// another fleet, as the rest of what the machine keeps does.
    pub(crate) fn files_key(&self) -> SymmetricKey {
        Prk::extract(b"home-safe/files/v1", &[self.root.expose()]).key(b"machine")
    }

    /// What seals the pieces of files it keeps for others (feature `files`). They are
    /// ciphertext already; this hides which they are.
    #[cfg(feature = "files")]
    pub(crate) fn depot_key(&self) -> SymmetricKey {
        Prk::extract(b"home-safe/files/v1", &[self.root.expose()]).key(b"kept")
    }

    /// Its part in the fleet's data, while it is in one.
    pub(crate) fn shards(&mut self) -> Option<&mut Shards> {
        self.fleet.is_some().then_some(&mut self.shards)
    }

    pub(crate) fn poll(&mut self) -> Option<Out> {
        self.outbox.pop_front()
    }

    pub(crate) fn poll_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    /// Starts afresh when the device joins a fleet, or another one. Data of
    /// its own stays, unless it was for another fleet.
    pub(crate) fn tend(&mut self, now: u64, fleet: Option<&Fleet>) {
        let id = fleet.map(|fleet| sha256(&[fleet.public.as_bytes()]));
        if self.fleet == id {
            let revocations = fleet.map_or((0, 0), |fleet| {
                let list = &fleet.revocations;
                (list.serial, list.not_before)
            });
            if core::mem::replace(&mut self.revocations, revocations) != revocations {
                self.shards.doubt_signers();
            }
        } else {
            let had = core::mem::replace(&mut self.fleet, id).is_some();
            self.queue.clear();
            self.sending.clear();
            self.receiving.clear();
            self.to_find.clear();
            self.finding.clear();
            self.known.clear();
            self.outbox.clear();
            self.actions.clear();
            #[allow(unused_mut)]
            let mut stays = true;
            #[cfg(feature = "branches")]
            {
                self.asked.clear();
                if let Some(id) = id {
                    stays = self.own.joined(id, &self.shards);
                }
            }
            let new = Shards::new(self.me.0, config(&self.room));
            let old = core::mem::replace(&mut self.shards, new);
            if stays {
                for (branch, version, tree) in old.into_branches() {
                    self.shards.restore(branch, version, tree);
                }
            }
            if id.is_some() {
                self.actions.push_back(Action::OpenCard);
            } else if had {
                self.actions.push_back(Action::CloseCard);
            }
        }
        #[cfg(feature = "branches")]
        {
            self.named = fleet.is_some_and(|fleet| fleet.card.signer == self.signer);
            self.own.keys.settle(fleet);
            self.own.keep_keys();
            self.own.tick(now);
            self.asked.retain(|asked| asked.until > now);
        }
        #[cfg(not(feature = "branches"))]
        let _ = now;
    }

    /// There is a card, with this on it. (It may have been there before,
    /// and opened again.)
    pub(crate) fn card_opened(&mut self, now: u64, room: usize, found: Vec<Shelved>) {
        if let Some(shards) = self.shards() {
            shards.unshelve(now);
            shards.shelve(now, room, found);
        }
    }

    /// Runs timers and moves things on. `wall` is the time of day in
    /// milliseconds, or zero.
    pub(crate) fn tick(&mut self, now: u64, wall: u64, fleet: Option<&Fleet>) {
        let gone: Vec<[u8; 32]> = self
            .sending
            .iter()
            .filter(|s| s.until <= now && !s.answered)
            .map(|s| s.to)
            .collect();
        self.sending.retain(|s| s.until > now);
        if !gone.is_empty() {
            // Nor would it answer to what else there is for it; the copies
            // go out again in time.
            self.queue.retain(|(to, _)| !gone.contains(to));
        }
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
        if let Some(shards) = self.shards()
            && shards.next_due() <= now
        {
            shards.tick(now);
        }
        self.pump(now, wall, fleet);
    }

    /// Whether a checkpoint can be signed as soon as there is memory for
    /// it: what it is of has to be in flash first.
    #[cfg(feature = "branches")]
    fn can_sign(&self) -> bool {
        self.fleet.is_some() && self.named && self.own.is_saved() && self.shards.wants_signature()
    }

    /// Signs what there is to sign: all of it at once, since the key takes
    /// longer to make than a signature.
    #[cfg(feature = "branches")]
    fn sign(&mut self, now: u64, wall: u64) {
        if !self.can_sign() || now < self.sign_at {
            return;
        }
        if let Some(spare) = self.spare
            && spare() < hs_proof::checkpoint::SIGNING_HEAP + SPARE
        {
            self.sign_at = now + SIGN_AGAIN;
            return;
        }
        let signer = signer(&self.root);
        let mut signed = Vec::new();
        while let Some(mut checkpoint) = self.shards.poll_sign() {
            checkpoint.time = wall;
            signed.push(signer.sign(&checkpoint));
        }
        drop(signer);
        for signed in signed {
            self.shards.signed(now, signed);
        }
    }

    /// This device's signer record, for whoever wants to check what it
    /// signed.
    fn record(&self, _fleet: &Fleet) -> Option<Vec<u8>> {
        #[cfg(feature = "branches")]
        if self.named {
            let mut record = _fleet.card_bytes.clone();
            record.extend_from_slice(signer(&self.root).public().as_bytes());
            return Some(record);
        }
        None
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

    /// Carries what the copies have to say and to have done. `fleet` as for
    /// [`Holding::tend`].
    #[cfg_attr(not(feature = "branches"), allow(unused_variables))]
    pub(crate) fn pump(&mut self, now: u64, wall: u64, fleet: Option<&Fleet>) {
        let Some(fleet) = fleet.filter(|_| self.fleet.is_some()) else {
            return;
        };
        #[cfg(feature = "branches")]
        {
            self.stirred = false;
            self.sign(now, wall);
            while let Some(shards::Event::Read { id, result }) = self.shards.poll_event() {
                if let Some(asked) = self.asked.iter_mut().find(|asked| asked.id == id) {
                    asked.result = Some(result);
                    asked.until = now + READ_KEPT;
                }
            }
        }
        while let Some(out) = self.shards.poll() {
            match out {
                shards::Out::Send { to, message } => self.queue.push_back((to, message)),
                shards::Out::Find { tag, key } => self.to_find.push_back((key, tag)),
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
                shards::Out::OwnSigner { to } => {
                    if let Some(record) = self.record(fleet) {
                        self.shards.give_signer(to, record);
                    }
                }
                shards::Out::CheckSigner { writer, record } => {
                    let key = check_record(fleet, &writer, &record);
                    self.shards.signer_checked(now, writer, record, key);
                }
            }
        }
        self.finding.retain(|(_, until)| *until > now);
        while self.finding.len() < FINDING_AT_MOST
            && let Some((key, tag)) = self.to_find.pop_front()
        {
            self.finding.push((tag, now + FIND_WITHIN));
            self.outbox.push_back(Out::Find(key, tag));
        }
        // Only so much is made into bytes at a time.
        while self.sending.iter().map(|s| s.bytes.len()).sum::<usize>() <= self.room.largest
            && let Some(at) = self.queue.iter().position(|(to, _)| {
                self.sending.iter().filter(|s| s.to == *to).count() < SENDING_EACH
            })
        {
            let (to, message) = self.queue.remove(at).expect("it is there");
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
                answered: false,
            });
            self.send(to, offer);
        }
    }

    /// The devices nearest a key, for the [`Out::Find`] with this tag.
    pub(crate) fn found(&mut self, now: u64, tag: u32, nodes: Vec<Peer>) {
        self.finding.retain(|(finding, _)| *finding != tag);
        let ids: Vec<[u8; 32]> = nodes.iter().map(|peer| peer.identity.0).collect();
        for peer in nodes {
            self.known.retain(|p| p.identity != peer.identity);
            self.known.push_back(peer);
        }
        while self.known.len() > KNOWN_AT_MOST {
            self.known.pop_front();
        }
        if let Some(shards) = self.shards() {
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
                // It asks again for what gets lost. If it has gone quiet,
                // its "that is all" may be what was.
                sending.offer_at = now + 3 * AGAIN_AFTER;
                sending.answered = true;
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
        if self.fleet.is_none()
            || self
                .receiving
                .iter()
                .any(|receiving| receiving.from == from && receiving.id == id)
        {
            return;
        }
        // Too busy: it will offer again.
        let arriving: usize = self.receiving.iter().map(|r| r.bytes.len()).sum();
        if self.receiving.len() >= RECEIVING_AT_MOST || arriving + len > self.room.largest {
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
                | Message::GetSigner { .. }
        );
        if asks && self.queue.len() >= QUEUE_AT_MOST {
            return;
        }
        if let Some(shards) = self.shards() {
            shards.receive(now, from.0, message);
        }
    }

    /// When [`Holding::tick`] next has something to do, in milliseconds.
    /// `fleet` as for [`Holding::tend`].
    pub(crate) fn next_due(&self, in_fleet: bool) -> Option<u64> {
        if self.fleet.is_some() != in_fleet {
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
        let finding = self.finding.iter().map(|(_, until)| *until).min();
        let finding = finding.filter(|_| !self.to_find.is_empty());
        let shards = in_fleet
            .then(|| self.shards.next_due())
            .filter(|due| *due != u64::MAX);
        #[cfg(feature = "branches")]
        let own = {
            let sign = self.can_sign().then_some(self.sign_at);
            let keys = self.own.keys.next_due(self.own.is_saved());
            [sign, self.own.next_due(), self.stirred.then_some(0), keys]
        };
        #[cfg(not(feature = "branches"))]
        let own = [None; 4];
        sending
            .chain(receiving)
            .chain(shards)
            .chain(finding)
            .chain(own.into_iter().flatten())
            .min()
    }
}

/// Data of the device's own, and reading that of others.
#[cfg(feature = "branches")]
impl Holding {
    pub(crate) fn set_spare(&mut self, spare: fn() -> usize) {
        self.spare = Some(spare);
    }

    /// Reads back what [`Holding::save`] kept in `flash`, and keeps it
    /// there from now on.
    pub(crate) fn restore(
        &mut self,
        flash: &mut impl crate::journal::Flash,
        more: impl FnMut(u8, &[u8]),
    ) {
        self.own.restore(&mut self.shards, flash, more);
    }

    /// Whether the device can keep data of its own.
    pub(crate) fn keeps_own(&self) -> bool {
        self.own.is_kept()
    }

    /// Whether the platform is to be asked to save, once.
    pub(crate) fn asks_to_save(&mut self) -> bool {
        self.own.asks_to_save()
    }

    pub(crate) fn save(
        &mut self,
        now: u64,
        flash: &mut impl crate::journal::Flash,
        more: Option<Vec<(u8, Vec<u8>)>>,
        all: impl Iterator<Item = (u8, Vec<u8>)>,
    ) -> bool {
        self.own.save(now, &self.shards, flash, more, all)
    }

    /// `fleet` as for [`Holding::tend`]: who can read this is who is in the
    /// group now, not when anybody last looked.
    pub(crate) fn write(&mut self, write: Write, fleet: Option<&Fleet>) -> Result<(), NotWritten> {
        self.own.keys.settle(fleet);
        self.own.write(&mut self.shards, write)
    }

    /// Asks the devices there are links with for keys, and gives them this
    /// one's.
    pub(crate) fn tend_keys(&mut self, now: u64, up: &[Fingerprint]) {
        self.own.keys.tick(now, up, self.own.is_saved());
        self.carry_keys();
    }

    /// A message of kind [`crate::audience::MESSAGE_KEYS`], without the kind.
    pub(crate) fn receive_keys(
        &mut self,
        from: Fingerprint,
        message: &[u8],
        fleet: Option<&Fleet>,
    ) {
        self.own.keys.settle(fleet);
        self.own.keep_keys();
        let saved = self.own.is_saved();
        self.own.keys.receive(from, message, saved);
        self.own.keep_keys();
        self.carry_keys();
    }

    fn carry_keys(&mut self) {
        while let Some((to, message)) = self.own.keys.poll() {
            self.outbox.push_back(Out::Reply(to, message));
        }
    }

    /// This device's branches: whom for, name, version and items.
    pub(crate) fn branches(&self) -> impl Iterator<Item = (Audience, &[u8], u64, usize)> {
        self.own.names().filter_map(|(id, audience, name)| {
            let (_, version, tree) = self
                .shards
                .branches()
                .find(|(branch, _, _)| *branch == id)?;
            Some((audience, name, version, tree.len()))
        })
    }

    /// The items (`name length ‖ name ‖ value`) of one of this device's
    /// branches after the one called `after` (nothing: from the first), in an
    /// order of their own.
    pub(crate) fn items(
        &self,
        audience: Audience,
        branch: &[u8],
        after: &[u8],
    ) -> Option<impl Iterator<Item = Vec<u8>>> {
        let keys = &self.own.keys;
        let id = keys.branch(audience, branch);
        let tree = self.shards.branch(&id)?;
        let after = (!after.is_empty()).then(|| keys.items(audience)(after));
        let open = keys.opener(audience, id);
        Some(
            tree.items()
                .filter(move |(key, _)| after.is_none_or(|after| **key > after))
                .filter_map(move |(key, item)| open(key, item)),
        )
    }

    /// An item of a branch of `writer`'s. One of another device's is asked
    /// for, and the answer had by asking again.
    pub(crate) fn read(
        &mut self,
        now: u64,
        wall: u64,
        writer: [u8; 32],
        (audience, branch): (Audience, &[u8]),
        name: &[u8],
    ) -> Answer {
        let own = writer == self.me.0;
        let keys = &mut self.own.keys;
        let (id, key) = if own || audience == Audience::Fleet {
            (keys.branch(audience, branch), keys.items(audience)(name))
        } else if audience == Audience::Device {
            return Answer::NotForThis;
        } else {
            match keys.theirs(now, &writer, branch, name) {
                Ok([id, key]) => (id, key),
                Err(why) => {
                    self.stirred = true;
                    return no_key(&why);
                }
            }
        };
        let branch = BranchRef { writer, branch: id };
        // Its own name is in every item, so it cannot pass for another.
        let value = |item: &[u8]| {
            read_item(item)
                .filter(|(named, _)| *named == name)
                .map(|(_, value)| value.to_vec())
        };
        if own {
            let open = self.own.keys.opener(audience, id);
            let Some((_, version, tree)) = self
                .shards
                .branches()
                .find(|(id, _, _)| **id == branch.branch)
            else {
                return Answer::Found {
                    value: None,
                    newest: true,
                    version: 0,
                    time: wall,
                };
            };
            return Answer::Found {
                value: tree
                    .get(&key)
                    .and_then(|item| open(&key, item))
                    .and_then(|item| value(&item)),
                newest: true,
                version,
                time: wall,
            };
        }
        if self.fleet.is_none() {
            return Answer::Unreachable;
        }
        let there = self
            .asked
            .iter_mut()
            .find(|asked| asked.branch == branch && asked.item == key);
        let Some(asked) = there else {
            if self.asked.len() >= READS_AT_MOST {
                // One that has been answered makes room, or none does.
                let Some(at) = self.asked.iter().position(|a| a.result.is_some()) else {
                    return Answer::NotYet;
                };
                self.asked.swap_remove(at);
            }
            let id = self.shards.read(now, branch, key);
            self.stirred = true;
            self.asked.push(Asked {
                branch,
                item: key,
                id,
                result: None,
                until: now + READ_WANTED,
            });
            return Answer::NotYet;
        };
        match &asked.result {
            None => {
                asked.until = now + READ_WANTED;
                Answer::NotYet
            }
            Some(None) => {
                if audience == Audience::Group {
                    self.own.keys.not_found(now, &writer);
                }
                Answer::Unreachable
            }
            Some(Some(read)) => {
                let found = match &read.value {
                    None => None,
                    Some(item) => {
                        let plain = match audience {
                            Audience::Group => {
                                let keys = &mut self.own.keys;
                                match keys.open_theirs(now, &writer, &id, &key, item) {
                                    Opened::Plain(plain) => value(&plain),
                                    why => {
                                        // It is not to be read anew when the
                                        // key comes.
                                        asked.until = now + READ_KEPT;
                                        self.stirred = true;
                                        return no_key(&why);
                                    }
                                }
                            }
                            _ => value(item),
                        };
                        match plain {
                            Some(value) => Some(value),
                            // Not something a device writes.
                            None => return Answer::Unreachable,
                        }
                    }
                };
                Answer::Found {
                    value: found,
                    newest: read.newest,
                    version: read.version,
                    time: read.time,
                }
            }
        }
    }
}

/// What an app is told of an item that cannot be opened.
#[cfg(feature = "branches")]
fn no_key(why: &Opened) -> Answer {
    match why {
        Opened::NotForMe => Answer::NotForThis,
        Opened::NoKey => Answer::Unreachable,
        Opened::NotYet | Opened::Plain(_) => Answer::NotYet,
    }
}

/// How this device plays its part, given its room.
fn config(room: &Room) -> shards::Config {
    let defaults = shards::Config::DEFAULT;
    // A head, its signature included, is to fit too.
    let updates = defaults
        .updates_at_most
        .min(room.largest.saturating_sub(4096));
    shards::Config {
        hold_at_most: room.memory,
        in_memory_at_most: room.memory,
        copies_at_most: room.copies,
        // A question may need a dial and a handshake first, and
        // a lookup waits ten seconds for a device just gone.
        answer_within: 15_000,
        #[cfg(feature = "branches")]
        updates_at_most: updates.min((room.own / 8).max(1024)),
        #[cfg(not(feature = "branches"))]
        updates_at_most: updates,
        #[cfg(feature = "branches")]
        shard_bytes: SHARD_BYTES,
        views_at_most: (room.memory / 4096).clamp(2, defaults.views_at_most),
        known_at_most: (room.memory / 256).clamp(32, defaults.known_at_most),
        ..defaults
    }
}

/// The key a device signs its branches with, from its root secret for this
/// purpose. Made each time it is needed: it takes about 12 kB, and 20 ms.
#[cfg(feature = "branches")]
#[inline(never)]
fn signer(root: &SymmetricKey) -> Signer {
    let seed = Prk::extract(b"home-safe/signer/seed/v1", &[root.expose()]).key(b"seed");
    Signer::from_seed(seed.expose())
}

/// The key `writer` signs with, if `record` is its good card of this fleet
/// and the key that names.
#[inline(never)]
fn check_record(fleet: &Fleet, writer: &[u8; 32], record: &[u8]) -> Option<SignerPublic> {
    let (card, key) = record.split_at_checked(hs_card::CARD_LEN)?;
    let key = SignerPublic::from_bytes(key)?;
    let card = fleet.admits(card, &Fingerprint(*writer))?;
    (card.signer == key.fingerprint()).then_some(key)
}
