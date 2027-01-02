//! Finding things in a fleet too large for every device to hold everything:
//! a distributed hash table in the manner of Kademlia (Maymounkov and
//! Mazières, 2002).
//!
//! Every device has a 32-byte id (its identity fingerprint), and every key
//! is hashed to 32 bytes; the distance between two is their exclusive or,
//! read as a number. Each device keeps a few contacts ([`Config::bucket`])
//! at each distance band, the band being the position of the highest bit
//! that differs: so it knows many devices near it and a few far away, and
//! any device can be reached by asking, at each step, the known device
//! nearest the target, about `log₂ n` steps for `n` devices, a few at a
//! time ([`Config::parallel`]).
//!
//! What is stored under a key are *entries*, one per writer: a device
//! registering itself under a key adds its own entry, and a later entry
//! from the same writer replaces its earlier one. Entries expire
//! ([`Entry::ttl`]), so a writer that wants one kept writes it again before
//! then; that also places it on devices that have since become nearest to
//! the key, and lets go of devices that left. A key is kept by the
//! [`Config::copies`] devices nearest it.
//!
//! No I/O of its own: messages come out of [`Dht::poll`], results out of
//! [`Dht::poll_event`]. Whoever carries the messages reports a device that
//! did not answer with [`Dht::failed`]. A fleet's devices hold
//! owner-signed cards, checked when they link, so a device cannot choose
//! its id or flood the table with made-up ones.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::small::Map;

use sha2::{Digest, Sha256};

use crate::membership::Node;

/// An id or a hashed key.
pub type Key = [u8; 32];

/// The key for a name.
pub fn key_of(name: &[u8]) -> Key {
    let mut hash = Sha256::new();
    hash.update(b"home-safe/dht/v1");
    hash.update(name);
    hash.finalize().into()
}

fn distance(a: &Key, b: &Key) -> Key {
    core::array::from_fn(|i| a[i] ^ b[i])
}

/// Which band a distance falls in: the position of its highest set bit,
/// or `None` for no distance at all.
fn band(a: &Key, b: &Key) -> Option<u8> {
    let d = distance(a, b);
    let first = d.iter().position(|byte| *byte != 0)?;
    Some((255 - (first * 8 + d[first].leading_zeros() as usize)) as u8)
}

/// Settings.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Contacts kept at each distance band.
    pub bucket: usize,
    /// Questions out at once in a lookup.
    pub parallel: usize,
    /// Devices nearest a key that keep it.
    pub copies: usize,
    /// How long to wait for an answer, in milliseconds.
    pub answer_within: u64,
    /// Until then a lookup's question is asked again this often, in
    /// milliseconds, as packets get lost: a device that does not answer is
    /// left out of what the lookup finds, and forgotten.
    pub again_after: u64,
    /// How often to look up a random id in each band, to keep contacts
    /// fresh, in milliseconds.
    pub refresh_every: u64,
    /// The most keys kept for others; past it, the farthest go first.
    pub keys_at_most: usize,
    /// The most entries under one key.
    pub entries_at_most: usize,
}

impl Config {
    /// Three contacts a band, three questions at once, three copies; the
    /// table refreshed hourly.
    pub const DEFAULT: Self = Self {
        bucket: 3,
        parallel: 3,
        copies: 3,
        answer_within: 2_000,
        again_after: 700,
        refresh_every: 3_600_000,
        keys_at_most: 64,
        entries_at_most: 16,
    };
}

/// One writer's entry under a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Who wrote it.
    pub writer: Key,
    /// Later replaces earlier, for one writer.
    pub stamp: u64,
    /// Seconds it lives for, from when it is stored.
    pub ttl: u32,
    /// What it says.
    pub data: Vec<u8>,
}

/// A message between two devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message<N> {
    /// "Are you there?"
    Ping {
        /// Matches the answer.
        id: u32,
    },
    /// "Yes."
    Pong {
        /// The question.
        id: u32,
    },
    /// "Which devices do you know nearest this?" With `value`, also "and
    /// what do you hold under it?"
    Find {
        /// Matches the answer.
        id: u32,
        /// What is looked for.
        target: Key,
        /// Whether entries are wanted too.
        value: bool,
    },
    /// The answer to [`Message::Find`].
    Found {
        /// The question.
        id: u32,
        /// The nearest devices the sender knows.
        nodes: Vec<N>,
        /// What it holds under the key, if asked.
        entries: Vec<Entry>,
    },
    /// "Keep this under that key."
    Store {
        /// The key.
        key: Key,
        /// The entry.
        entry: Entry,
    },
}

/// A result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event<N: Node> {
    /// A lookup for devices ended: the nearest found, nearest first.
    Nodes {
        /// Which lookup.
        lookup: u32,
        /// The devices.
        nodes: Vec<N>,
    },
    /// A lookup for a key ended: every entry found, newest of each writer.
    Entries {
        /// Which lookup.
        lookup: u32,
        /// The entries.
        entries: Vec<Entry>,
    },
    /// A device became a contact.
    Up(N),
    /// A contact was dropped.
    Down(N::Id),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Asked {
    Not,
    /// Asked first at one time and last at another.
    Waiting(u64, u64),
    Answered,
    Failed,
}

enum Purpose {
    Nodes,
    Get,
    Put(Entry),
}

struct Lookup<N> {
    id: u32,
    target: Key,
    purpose: Purpose,
    /// Candidates nearest first, with how asking each went.
    candidates: Vec<(N, Asked)>,
    entries: Vec<Entry>,
}

struct Contact<N> {
    node: N,
    seen: u64,
    /// A ping out to it, and when.
    pinged: Option<(u32, u64)>,
}

struct Held {
    entry: Entry,
    expires: u64,
}

/// One device's part of the table.
pub struct Dht<N: Node<Id = Key>> {
    me: N,
    config: Config,
    contacts: Vec<Contact<N>>,
    /// Waiting to replace a contact whose ping is out, by band.
    waiting: Vec<N>,
    lookups: Vec<Lookup<N>>,
    /// Questions out: (to, question id) → lookup id.
    questions: Map<(Key, u32), u32>,
    held: Map<Key, Vec<Held>>,
    next_id: u32,
    random: u64,
    next_refresh: u64,
    outbox: VecDeque<(N, Message<N>)>,
    events: VecDeque<Event<N>>,
}

impl<N: Node<Id = Key>> Dht<N> {
    /// An empty table. `seed` should differ between devices.
    pub fn new(me: N, config: Config, seed: u64) -> Self {
        Self {
            me,
            config,
            contacts: Vec::new(),
            waiting: Vec::new(),
            lookups: Vec::new(),
            questions: Map::new(),
            held: Map::new(),
            next_id: (seed as u32) | 1,
            random: seed | 1,
            next_refresh: 0,
            outbox: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    /// The devices this one knows.
    pub fn contacts(&self) -> impl Iterator<Item = &N> {
        self.contacts.iter().map(|contact| &contact.node)
    }

    /// How many keys it keeps for others.
    pub fn keys_held(&self) -> usize {
        self.held.len()
    }

    /// The next message to send, and to whom.
    pub fn poll(&mut self) -> Option<(N, Message<N>)> {
        self.outbox.pop_front()
    }

    /// The next result.
    pub fn poll_event(&mut self) -> Option<Event<N>> {
        self.events.pop_front()
    }

    /// Joins through a device already in the table: learns it, then looks
    /// up this device's own id, which fills the nearer bands and tells the
    /// devices nearest it that it is here.
    pub fn join(&mut self, now: u64, through: N) {
        self.seen(now, through);
        let me = self.me.id();
        self.start(now, me, Purpose::Nodes);
    }

    /// Looks up the devices nearest `target`. Returns the lookup's id;
    /// [`Event::Nodes`] gives the result.
    pub fn find(&mut self, now: u64, target: Key) -> u32 {
        self.start(now, target, Purpose::Nodes)
    }

    /// Looks up what is stored under `key`; [`Event::Entries`] gives it.
    pub fn get(&mut self, now: u64, key: Key) -> u32 {
        self.start(now, key, Purpose::Get)
    }

    /// What a lookup that is still under way has found so far: all there is, usually, if
    /// what it waits for are devices that have gone.
    pub fn so_far(&self, lookup: u32) -> &[Entry] {
        let under_way = self.lookups.iter().find(|l| l.id == lookup);
        under_way.map_or(&[], |lookup| &lookup.entries)
    }

    /// Stores an entry under `key` on the devices nearest it.
    pub fn put(&mut self, now: u64, key: Key, entry: Entry) -> u32 {
        self.start(now, key, Purpose::Put(entry))
    }

    /// Where to pass a message on so that every device receives it about
    /// once (as in Kadcast, Rohrer and Tschorsch, 2019): one contact in
    /// each band below `height`, each told to pass it on below its own
    /// band. The device that starts gives 256. Bands partition the ids, so
    /// each device is covered once; `per_band` above one sends spare
    /// copies, for devices missing from tables.
    ///
    /// Measured in `tests/dht.rs` against [`crate::broadcast`] and found
    /// wanting: it misses a device in five hundred even with everyone
    /// present, and a third of the fleet once a fifth has dropped off and
    /// tables still name them. Devices pass changes on with broadcast; this
    /// stays for comparison.
    pub fn spread(&mut self, height: u16, per_band: usize) -> Vec<(N, u16)> {
        let me = self.me.id();
        let mut by_band: Map<u8, Vec<N>> = Map::new();
        for contact in &self.contacts {
            if let Some(b) = band(&me, &contact.node.id())
                && u16::from(b) < height
            {
                by_band
                    .or_insert_with(b, Vec::new)
                    .push(contact.node.clone());
            }
        }
        let mut out = Vec::new();
        for (b, mut nodes) in by_band {
            for _ in 0..per_band.min(nodes.len()) {
                let at = (self.next() % nodes.len() as u64) as usize;
                out.push((nodes.swap_remove(at), u16::from(b)));
            }
        }
        out
    }

    /// What this device holds under `key` itself.
    pub fn held(&self, key: &Key) -> Vec<Entry> {
        self.held
            .get(key)
            .map(|held| held.iter().map(|h| h.entry.clone()).collect())
            .unwrap_or_default()
    }

    /// A message from `from`. Every device that speaks is a candidate
    /// contact.
    pub fn receive(&mut self, now: u64, from: N, message: Message<N>) {
        let from_id = from.id();
        if from_id == self.me.id() {
            return;
        }
        self.seen(now, from.clone());
        match message {
            Message::Ping { id } => self.outbox.push_back((from, Message::Pong { id })),
            Message::Pong { id } => {
                if let Some(contact) = self.contacts.iter_mut().find(|c| c.node.id() == from_id)
                    && contact.pinged.is_some_and(|(sent, _)| sent == id)
                {
                    contact.pinged = None;
                }
            }
            Message::Find { id, target, value } => {
                let nodes = self.nearest(&target, self.config.bucket, Some(&from_id));
                let entries = if value {
                    self.held(&target)
                } else {
                    Vec::new()
                };
                self.outbox
                    .push_back((from, Message::Found { id, nodes, entries }));
            }
            Message::Found { id, nodes, entries } => {
                let Some(lookup) = self.questions.remove(&(from_id, id)) else {
                    return;
                };
                // Devices named in an answer are heard of, not heard from:
                // candidates for this lookup, and contacts only once they
                // answer themselves.
                if let Some(at) = self.lookups.iter().position(|l| l.id == lookup) {
                    let me = self.me.id();
                    let l = &mut self.lookups[at];
                    if let Some(c) = l.candidates.iter_mut().find(|(n, _)| n.id() == from_id) {
                        c.1 = Asked::Answered;
                    }
                    for entry in entries {
                        merge(&mut l.entries, entry);
                    }
                    for node in nodes {
                        if node.id() != me && !l.candidates.iter().any(|(n, _)| n.id() == node.id())
                        {
                            l.candidates.push((node, Asked::Not));
                        }
                    }
                    let target = l.target;
                    l.candidates
                        .sort_unstable_by_key(|(n, _)| distance(&n.id(), &target));
                    self.advance(now, at);
                }
            }
            // Only a writer stores its own entry: no device can plant an
            // entry in another's name.
            Message::Store { key, entry } if entry.writer == from_id => {
                self.keep(now, key, entry);
            }
            Message::Store { .. } => {}
        }
    }

    /// `id` did not answer: drop it, and count any question to it as
    /// failed.
    pub fn failed(&mut self, now: u64, id: Key) {
        if let Some(at) = self.contacts.iter().position(|c| c.node.id() == id) {
            self.contacts.swap_remove(at);
            self.events.push_back(Event::Down(id));
            self.take_waiting(now, id);
        }
        let failed: Vec<(Key, u32)> = self
            .questions
            .keys()
            .filter(|(to, _)| *to == id)
            .copied()
            .collect();
        for question in failed {
            let lookup = self.questions.remove(&question).expect("listed");
            self.fail_candidate(now, lookup, id);
        }
    }

    /// When [`Dht::tick`] next has something to do.
    pub fn next_due(&self) -> u64 {
        let waits = self
            .lookups
            .iter()
            .flat_map(|l| l.candidates.iter())
            .filter_map(|(_, asked)| match asked {
                Asked::Waiting(first, last) => {
                    Some((first + self.config.answer_within).min(last + self.config.again_after))
                }
                _ => None,
            });
        let pings = self
            .contacts
            .iter()
            .filter_map(|c| c.pinged.map(|(_, at)| at + self.config.answer_within));
        let expiry = self
            .held
            .values()
            .flat_map(|held| held.iter().map(|h| h.expires));
        waits
            .chain(pings)
            .chain(expiry)
            .fold(self.next_refresh, u64::min)
    }

    /// Gives up on questions and pings unanswered, forgets expired
    /// entries, and refreshes the table now and then.
    pub fn tick(&mut self, now: u64) {
        let wait = self.config.answer_within;
        // Unanswered questions.
        let mut late = Vec::new();
        for lookup in &mut self.lookups {
            for (node, asked) in &mut lookup.candidates {
                let Asked::Waiting(first, last) = asked else {
                    continue;
                };
                if now >= *first + wait {
                    late.push(node.id());
                } else if now >= *last + self.config.again_after {
                    *last = now;
                    let id = node.id();
                    let question = self
                        .questions
                        .starting(&(id, 0))
                        .take_while(|((to, _), _)| *to == id)
                        .find(|(_, asked_for)| **asked_for == lookup.id);
                    if let Some(((_, question), _)) = question {
                        self.outbox.push_back((
                            node.clone(),
                            Message::Find {
                                id: *question,
                                target: lookup.target,
                                value: matches!(lookup.purpose, Purpose::Get),
                            },
                        ));
                    }
                }
            }
        }
        for id in late {
            self.failed(now, id);
        }
        // Unanswered pings: the contact goes, and a waiting one takes its
        // place.
        let dead: Vec<Key> = self
            .contacts
            .iter()
            .filter(|c| c.pinged.is_some_and(|(_, at)| now >= at + wait))
            .map(|c| c.node.id())
            .collect();
        for id in dead {
            self.failed(now, id);
        }
        for held in self.held.values_mut() {
            held.retain(|h| h.expires > now);
        }
        self.held.retain(|_, held| !held.is_empty());
        if now >= self.next_refresh {
            self.next_refresh = now + self.config.refresh_every;
            self.refresh(now);
        }
    }

    /// Looks up a random id in each band where this device has contacts,
    /// and its own id, which keeps the bands full and fresh.
    fn refresh(&mut self, now: u64) {
        if self.contacts.is_empty() {
            return;
        }
        let me = self.me.id();
        let mut bands: Vec<u8> = self
            .contacts
            .iter()
            .filter_map(|c| band(&me, &c.node.id()))
            .collect();
        bands.sort_unstable();
        bands.dedup();
        for b in bands {
            // A distance whose highest bit is the band's, random below it.
            let mut d: Key = core::array::from_fn(|_| self.next() as u8);
            let byte = 31 - usize::from(b / 8);
            for high in d.iter_mut().take(byte) {
                *high = 0;
            }
            let bit = 1u8 << (b % 8);
            d[byte] = (d[byte] & (bit - 1)) | bit;
            self.start(now, distance(&me, &d), Purpose::Nodes);
        }
        self.start(now, me, Purpose::Nodes);
    }

    fn start(&mut self, now: u64, target: Key, purpose: Purpose) -> u32 {
        let id = self.fresh_id();
        let me = self.me.id();
        let candidates = self
            .nearest(
                &target,
                self.config.bucket.max(self.config.copies) * 2,
                None,
            )
            .into_iter()
            .filter(|n| n.id() != me)
            .map(|n| (n, Asked::Not))
            .collect();
        let mut entries = Vec::new();
        if matches!(purpose, Purpose::Get) {
            entries = self.held(&target);
        }
        self.lookups.push(Lookup {
            id,
            target,
            purpose,
            candidates,
            entries,
        });
        let at = self.lookups.len() - 1;
        self.advance(now, at);
        id
    }

    /// Asks the next candidates, or ends the lookup when the nearest have
    /// all answered.
    fn advance(&mut self, now: u64, at: usize) {
        // A lookup ends once the nearest twice the copies have answered:
        // ending at the nearest three, it stopped short of the truly
        // nearest about one time in fifty, and far more often once devices
        // had dropped off (`tests/shards.rs`).
        let keep = 2 * self.config.copies.max(self.config.bucket);
        let parallel = self.config.parallel;
        let lookup = &mut self.lookups[at];
        // The nearest `keep` that have not failed.
        let live: Vec<usize> = lookup
            .candidates
            .iter()
            .enumerate()
            .filter(|(_, (_, asked))| *asked != Asked::Failed)
            .map(|(i, _)| i)
            .take(keep)
            .collect();
        let done = live
            .iter()
            .all(|&i| lookup.candidates[i].1 == Asked::Answered);
        if done {
            let lookup = self.lookups.swap_remove(at);
            self.finish(now, lookup);
            return;
        }
        let waiting = lookup
            .candidates
            .iter()
            .filter(|(_, asked)| matches!(asked, Asked::Waiting(..)))
            .count();
        let value = matches!(lookup.purpose, Purpose::Get);
        let mut ask = Vec::new();
        for &i in &live {
            if waiting + ask.len() >= parallel {
                break;
            }
            if lookup.candidates[i].1 == Asked::Not {
                lookup.candidates[i].1 = Asked::Waiting(now, now);
                ask.push(lookup.candidates[i].0.clone());
            }
        }
        let (target, lookup_id) = (lookup.target, lookup.id);
        for node in ask {
            let question = self.fresh_id();
            self.questions.insert((node.id(), question), lookup_id);
            self.outbox.push_back((
                node,
                Message::Find {
                    id: question,
                    target,
                    value,
                },
            ));
        }
    }

    fn fail_candidate(&mut self, now: u64, lookup: u32, id: Key) {
        if let Some(at) = self.lookups.iter().position(|l| l.id == lookup) {
            if let Some(c) = self.lookups[at]
                .candidates
                .iter_mut()
                .find(|(n, _)| n.id() == id)
            {
                c.1 = Asked::Failed;
            }
            self.advance(now, at);
        }
    }

    fn finish(&mut self, now: u64, lookup: Lookup<N>) {
        let nearest: Vec<N> = lookup
            .candidates
            .into_iter()
            .filter(|(_, asked)| *asked == Asked::Answered)
            .map(|(n, _)| n)
            .collect();
        match lookup.purpose {
            Purpose::Nodes => self.events.push_back(Event::Nodes {
                lookup: lookup.id,
                nodes: nearest,
            }),
            Purpose::Get => self.events.push_back(Event::Entries {
                lookup: lookup.id,
                entries: lookup.entries,
            }),
            Purpose::Put(entry) => {
                let me = self.me.id();
                let copies = self.config.copies;
                // This device keeps it too if it is among the nearest.
                let mine = nearest.len() < copies
                    || nearest.get(copies - 1).is_some_and(|last| {
                        distance(&me, &lookup.target) < distance(&last.id(), &lookup.target)
                    });
                if mine {
                    self.keep(now, lookup.target, entry.clone());
                }
                for node in nearest.into_iter().take(copies) {
                    self.outbox.push_back((
                        node,
                        Message::Store {
                            key: lookup.target,
                            entry: entry.clone(),
                        },
                    ));
                }
                self.events.push_back(Event::Nodes {
                    lookup: lookup.id,
                    nodes: Vec::new(),
                });
            }
        }
    }

    /// Keeps an entry for another device.
    fn keep(&mut self, now: u64, key: Key, entry: Entry) {
        let expires = now + u64::from(entry.ttl) * 1000;
        let at_most = self.config.entries_at_most;
        let held = self.held.or_insert_with(key, Vec::new);
        match held.iter_mut().find(|h| h.entry.writer == entry.writer) {
            Some(h) if h.entry.stamp > entry.stamp => {}
            Some(h) => {
                *h = Held { entry, expires };
            }
            None => {
                if held.len() >= at_most {
                    // The one expiring soonest makes room.
                    let soonest = held
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, h)| h.expires)
                        .map(|(i, _)| i)
                        .expect("full");
                    held.swap_remove(soonest);
                }
                held.push(Held { entry, expires });
            }
        }
        if self.held.len() > self.config.keys_at_most {
            let me = self.me.id();
            let farthest = *self
                .held
                .keys()
                .max_by_key(|k| distance(k, &me))
                .expect("not empty");
            self.held.remove(&farthest);
        }
    }

    /// The known devices nearest `target`, nearest first.
    fn nearest(&self, target: &Key, count: usize, except: Option<&Key>) -> Vec<N> {
        let mut all: Vec<&Contact<N>> = self
            .contacts
            .iter()
            .filter(|c| Some(&c.node.id()) != except)
            .collect();
        all.sort_unstable_by_key(|c| distance(&c.node.id(), target));
        all.into_iter()
            .take(count)
            .map(|c| c.node.clone())
            .collect()
    }

    /// A device was heard from: keep it as a contact if its band has room;
    /// if not, ping the band's longest-silent contact and keep the new one
    /// waiting in case that one is gone.
    fn seen(&mut self, now: u64, node: N) {
        let me = self.me.id();
        let id = node.id();
        let Some(b) = band(&me, &id) else { return };
        if let Some(contact) = self.contacts.iter_mut().find(|c| c.node.id() == id) {
            contact.seen = now;
            contact.node = node;
            return;
        }
        let in_band: Vec<usize> = (0..self.contacts.len())
            .filter(|&i| band(&me, &self.contacts[i].node.id()) == Some(b))
            .collect();
        if in_band.len() < self.config.bucket {
            self.contacts.push(Contact {
                node: node.clone(),
                seen: now,
                pinged: None,
            });
            self.events.push_back(Event::Up(node));
            return;
        }
        // Full: long-lived contacts are the likeliest to stay, so the
        // newcomer waits unless the longest-silent one fails to answer.
        let oldest = *in_band
            .iter()
            .min_by_key(|&&i| self.contacts[i].seen)
            .expect("full band");
        if self.contacts[oldest].pinged.is_none() && now > self.contacts[oldest].seen + 60_000 {
            let ping = self.fresh_id();
            self.contacts[oldest].pinged = Some((ping, now));
            let to = self.contacts[oldest].node.clone();
            self.outbox.push_back((to, Message::Ping { id: ping }));
            self.waiting.retain(|w| band(&me, &w.id()) != Some(b));
            self.waiting.push(node);
        }
    }

    /// A contact went: one waiting in its band takes its place.
    fn take_waiting(&mut self, now: u64, gone: Key) {
        let me = self.me.id();
        let Some(b) = band(&me, &gone) else { return };
        if let Some(at) = self
            .waiting
            .iter()
            .position(|w| band(&me, &w.id()) == Some(b))
        {
            let node = self.waiting.swap_remove(at);
            self.seen(now, node);
        }
    }

    fn fresh_id(&mut self) -> u32 {
        self.next_id = self.next_id.wrapping_add(1);
        self.next_id
    }

    fn next(&mut self) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random
    }
}

/// Adds an entry to a list, keeping the newest of each writer.
fn merge(entries: &mut Vec<Entry>, entry: Entry) {
    match entries.iter_mut().find(|e| e.writer == entry.writer) {
        Some(e) if e.stamp >= entry.stamp => {}
        Some(e) => *e = entry,
        None => entries.push(entry),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct N(Key);
    impl Node for N {
        type Id = Key;
        fn id(&self) -> Key {
            self.0
        }
    }

    #[test]
    fn a_device_cannot_store_an_entry_in_anothers_name() {
        let mut dht = Dht::new(N([0; 32]), Config::DEFAULT, 1);
        let key = key_of(b"cell/x");
        let entry = |writer| Entry {
            writer,
            stamp: 1,
            ttl: 60,
            data: b"here".to_vec(),
        };
        dht.receive(
            0,
            N([1; 32]),
            Message::Store {
                key,
                entry: entry([2; 32]),
            },
        );
        assert!(dht.held(&key).is_empty());
        dht.receive(
            0,
            N([1; 32]),
            Message::Store {
                key,
                entry: entry([1; 32]),
            },
        );
        assert_eq!(dht.held(&key), [entry([1; 32])]);
    }

    #[test]
    fn bands_are_the_highest_differing_bit() {
        let a = [0u8; 32];
        let mut b = [0u8; 32];
        assert_eq!(band(&a, &b), None);
        b[31] = 1;
        assert_eq!(band(&a, &b), Some(0));
        b[31] = 0x80;
        assert_eq!(band(&a, &b), Some(7));
        b[0] = 0x80;
        assert_eq!(band(&a, &b), Some(255));
    }
}
