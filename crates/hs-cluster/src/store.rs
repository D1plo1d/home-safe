//! A key-value store that merges without conflict.
//!
//! Every device holds a copy and writes to its own. A change is itself a
//! tiny store holding one key (a "delta"): merging it into a copy, once or
//! many times, early or late, in any order, gives the same result as any
//! other order. So changes can travel any way at all, pushed on as they
//! arrive, repeated, or lost and made up for later, with no log of who
//! wrote what and no waiting for anyone.
//!
//! When two devices change the same key without knowing of each other's
//! change, the later change wins, by a clock that never runs backwards and
//! moves forward with every change seen ([`Stamp`]). Ties go to the device
//! with the larger name. A deletion is a change like any other and is
//! remembered, so that it can win over an older write that arrives late.
//!
//! # Finding what differs
//!
//! Two copies find what they hold differently without listing it. Each key
//! falls in one of [`BUCKETS`] buckets, by a hash of the key; a bucket's
//! digest is the exclusive or of a hash of each of its entries (key, value
//! and stamp), so it changes with every change and costs nothing to keep
//! up. Sixteen buckets make a group, and the groups' digests together make
//! the copy's [`Store::root`]. Equal roots mean, but for a chance of one
//! in 2⁶⁴, equal copies; otherwise comparing sixteen group digests, then
//! sixteen bucket digests in each group that differs, narrows things down
//! to the few buckets whose entries need to be sent. The cost of finding a
//! difference grows with the difference, not with the store or the number
//! of devices that ever wrote to it.
//!
//! # Forgetting deletions
//!
//! A deletion is remembered for [`FORGET_AFTER_MILLIS`] (thirty days) and
//! then forgotten, so deleted keys do not take room for ever. A copy that
//! has been out of touch for longer than that may still hold something the
//! others deleted and have since forgotten deleting. So a copy that comes
//! back after so long ([`Store::rejoin`]) keeps only what was written while
//! it was away and takes everything else afresh from a copy that stayed in
//! touch.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::Replica;

const STORED_VERSION: u8 = 2;

/// Buckets a copy is divided into to find differences.
pub const BUCKETS: usize = 256;
/// Groups of buckets: the first level of comparison.
pub const GROUPS: usize = 16;
/// Buckets in a group.
pub const GROUP_BUCKETS: usize = BUCKETS / GROUPS;
/// How long a deletion is remembered.
pub const FORGET_AFTER_MILLIS: u64 = 30 * 24 * 3600 * 1000;

/// When a change happened, in an order all devices agree on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stamp {
    /// A clock reading: wall-clock milliseconds when the device knows the
    /// time, and never less than any reading this device has seen.
    pub time: u64,
    /// The device that made the change.
    pub replica: Replica,
}

/// One change: a key set to a value, or deleted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// The key.
    pub key: Vec<u8>,
    /// The value, or `None` for a deletion.
    pub value: Option<Vec<u8>>,
    /// When it happened.
    pub stamp: Stamp,
}

impl Change {
    /// The bucket its key falls in.
    pub fn bucket(&self) -> u8 {
        bucket_of(&self.key)
    }
}

/// The bucket a key falls in.
pub fn bucket_of(key: &[u8]) -> u8 {
    let mut hash = Sha256::new();
    hash.update(b"home-safe/store/v2/bucket");
    hash.update(key);
    hash.finalize()[0]
}

fn entry_digest(key: &[u8], value: Option<&[u8]>, stamp: &Stamp) -> u64 {
    let mut hash = Sha256::new();
    hash.update(b"home-safe/store/v2/entry");
    hash.update([key.len() as u8]);
    hash.update(key);
    hash.update(stamp.time.to_be_bytes());
    hash.update(stamp.replica.0);
    match value {
        None => hash.update([0]),
        Some(value) => {
            hash.update([1]);
            hash.update((value.len() as u16).to_be_bytes());
            hash.update(value);
        }
    }
    let out = hash.finalize();
    u64::from_be_bytes(out[..8].try_into().expect("eight bytes"))
}

struct Entry {
    value: Option<Vec<u8>>,
    stamp: Stamp,
    bucket: u8,
    digest: u64,
}

/// One device's copy of the shared data.
pub struct Store {
    replica: Replica,
    entries: BTreeMap<Vec<u8>, Entry>,
    /// On the heap: a device keeps its stores inside the state of its main
    /// task, which is static memory.
    buckets: Box<[u64; BUCKETS]>,
    /// The latest clock reading seen anywhere.
    clock: u64,
    /// When this copy last matched another (wall-clock milliseconds), or
    /// zero if it never has.
    synced: u64,
}

impl Store {
    /// An empty copy for the device named `replica`.
    pub fn new(replica: Replica) -> Self {
        Self {
            replica,
            entries: BTreeMap::new(),
            buckets: Box::new([0; BUCKETS]),
            clock: 0,
            synced: 0,
        }
    }

    /// The value of a key, if it has one.
    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.entries.get(key)?.value.as_deref()
    }

    /// The value of a key and the time of its stamp, if it has a value.
    pub fn stamped(&self, key: &[u8]) -> Option<(&[u8], u64)> {
        let entry = self.entries.get(key)?;
        Some((entry.value.as_deref()?, entry.stamp.time))
    }

    /// The latest clock reading this copy has seen.
    pub fn clock(&self) -> u64 {
        self.clock
    }

    /// The keys that have values, in order, with their values.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.entries
            .iter()
            .filter_map(|(key, entry)| Some((&key[..], entry.value.as_deref()?)))
    }

    /// Puts an entry in, keeping the digests up to date.
    fn put(&mut self, key: Vec<u8>, value: Option<Vec<u8>>, stamp: Stamp) {
        let bucket = bucket_of(&key);
        let digest = entry_digest(&key, value.as_deref(), &stamp);
        self.buckets[usize::from(bucket)] ^= digest;
        let old = self.entries.insert(
            key,
            Entry {
                value,
                stamp,
                bucket,
                digest,
            },
        );
        if let Some(old) = old {
            self.buckets[usize::from(old.bucket)] ^= old.digest;
        }
    }

    fn write(&mut self, now_millis: u64, key: &[u8], value: Option<Vec<u8>>) -> Change {
        // Later than the wall clock and later than anything seen, so that
        // a change made here after seeing another always wins over it.
        self.clock = now_millis.max(self.clock + 1);
        let stamp = Stamp {
            time: self.clock,
            replica: self.replica,
        };
        self.put(key.to_vec(), value.clone(), stamp);
        Change {
            key: key.to_vec(),
            value,
            stamp,
        }
    }

    /// Sets a key and returns the change, to pass on to other copies.
    /// `now_millis` is the device's wall clock, or zero if it does not
    /// know the time.
    pub fn set(&mut self, now_millis: u64, key: &[u8], value: &[u8]) -> Change {
        self.write(now_millis, key, Some(value.to_vec()))
    }

    /// Deletes a key and returns the change.
    pub fn delete(&mut self, now_millis: u64, key: &[u8]) -> Change {
        self.write(now_millis, key, None)
    }

    /// Takes in a change from another copy. Returns whether it was news:
    /// later than what this copy held for the key. Only news is worth
    /// passing on.
    pub fn merge(&mut self, change: Change) -> bool {
        self.clock = self.clock.max(change.stamp.time);
        let newer = self
            .entries
            .get(&change.key)
            .is_none_or(|mine| change.stamp > mine.stamp);
        if newer {
            self.put(change.key, change.value, change.stamp);
        }
        newer
    }

    /// A copy of the entries whose keys are to be in it, deletions too: what this device and
    /// another one compare that is not to see all of it.
    pub fn only(&self, keep: impl Fn(&[u8]) -> bool) -> Self {
        let mut out = Self::new(self.replica);
        for (key, entry) in self.entries.iter().filter(|(key, _)| keep(key)) {
            out.put(key.clone(), entry.value.clone(), entry.stamp);
        }
        (out.clock, out.synced) = (self.clock, self.synced);
        out
    }

    /// Forgets the entries whose keys are not to be here. Whether there were any. The others
    /// do not hear of it.
    pub fn keep_only(&mut self, keep: impl Fn(&[u8]) -> bool) -> bool {
        let all = self.entries.len();
        let buckets = &mut self.buckets;
        self.entries.retain(|key, entry| {
            let stays = keep(key);
            if !stays {
                buckets[usize::from(entry.bucket)] ^= entry.digest;
            }
            stays
        });
        self.entries.len() != all
    }

    /// The digest of the whole copy.
    pub fn root(&self) -> u64 {
        self.buckets.iter().fold(0, |root, bucket| root ^ bucket)
    }

    /// The digests of the groups of buckets.
    pub fn groups(&self) -> [u64; GROUPS] {
        core::array::from_fn(|group| self.group(group))
    }

    /// The digest of one group of buckets.
    pub fn group(&self, group: usize) -> u64 {
        self.group_buckets(group)
            .iter()
            .fold(0, |digest, bucket| digest ^ bucket)
    }

    /// The digests of the buckets in one group.
    pub fn group_buckets(&self, group: usize) -> [u64; GROUP_BUCKETS] {
        core::array::from_fn(|i| self.buckets[group * GROUP_BUCKETS + i])
    }

    /// The digest of one bucket.
    pub fn bucket(&self, bucket: u8) -> u64 {
        self.buckets[usize::from(bucket)]
    }

    /// Every entry in a bucket, deletions included, as changes.
    pub fn bucket_changes(&self, bucket: u8) -> impl Iterator<Item = Change> + '_ {
        self.entries
            .iter()
            .filter(move |(_, entry)| entry.bucket == bucket)
            .map(|(key, entry)| Change {
                key: key.clone(),
                value: entry.value.clone(),
                stamp: entry.stamp,
            })
    }

    /// Whether this copy holds exactly this change.
    pub fn holds(&self, change: &Change) -> bool {
        self.entries
            .get(&change.key)
            .is_some_and(|entry| entry.stamp == change.stamp)
    }

    /// Notes that this copy matched another's at `now_millis`.
    pub fn synced(&mut self, now_millis: u64) {
        if now_millis != 0 {
            self.synced = self.synced.max(now_millis);
        }
    }

    /// Whether this copy has been out of touch for so long that it may
    /// hold what the others deleted and forgot: it matched another copy
    /// once, but not for longer than [`FORGET_AFTER_MILLIS`].
    /// A clock that is behind, as after a power cut, says nothing.
    pub fn out_of_touch(&self, now_millis: u64) -> bool {
        now_millis != 0
            && self.synced != 0
            && now_millis.saturating_sub(self.synced) > FORGET_AFTER_MILLIS
    }

    /// Before taking in a copy that stayed in touch: forgets everything
    /// this copy held when it lost touch, keeping only what was written
    /// since. The rest comes back from the other copy, without anything
    /// the others deleted meanwhile.
    pub fn rejoin(&mut self, now_millis: u64) {
        let since = self.synced;
        let stale: Vec<Vec<u8>> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.stamp.time <= since)
            .map(|(key, _)| key.clone())
            .collect();
        for key in stale {
            if let Some(old) = self.entries.remove(&key) {
                self.buckets[usize::from(old.bucket)] ^= old.digest;
            }
        }
        self.synced = now_millis;
    }

    /// Forgets deletions older than [`FORGET_AFTER_MILLIS`], if it is safe
    /// to: the copy is in touch, or there is no one to be in touch with.
    /// Returns whether anything was forgotten.
    pub fn tidy(&mut self, now_millis: u64, alone: bool) -> bool {
        if now_millis <= FORGET_AFTER_MILLIS || (!alone && self.synced == 0) {
            return false;
        }
        if !alone && self.out_of_touch(now_millis) {
            return false;
        }
        let horizon = now_millis - FORGET_AFTER_MILLIS;
        let old: Vec<Vec<u8>> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.value.is_none() && entry.stamp.time < horizon)
            .map(|(key, _)| key.clone())
            .collect();
        for key in &old {
            if let Some(gone) = self.entries.remove(key) {
                self.buckets[usize::from(gone.bucket)] ^= gone.digest;
            }
        }
        !old.is_empty()
    }

    /// Bytes this copy takes in its stored form ([`Store::to_bytes`]):
    /// what a device limits, so that a copy fits where it is kept.
    pub fn stored_len(&self) -> usize {
        1 + 8
            + 8
            + 2
            + self
                .entries
                .iter()
                .map(|(key, entry)| {
                    crate::wire::change_len(key.len(), entry.value.as_ref().map(Vec::len))
                })
                .sum::<usize>()
    }

    /// Bytes the stored form would take with `key` set to a value of
    /// `value` bytes (or deleted, for `None`).
    pub fn stored_len_with(&self, key: &[u8], value: Option<usize>) -> usize {
        let before = self.entries.get(key).map_or(0, |entry| {
            crate::wire::change_len(key.len(), entry.value.as_ref().map(Vec::len))
        });
        self.stored_len() - before + crate::wire::change_len(key.len(), value)
    }

    /// The copy as bytes, to keep in flash:
    /// `02 ‖ clock[8] ‖ synced[8] ‖ entry count[2] ‖ changes`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.stored_len());
        out.push(STORED_VERSION);
        out.extend_from_slice(&self.clock.to_be_bytes());
        out.extend_from_slice(&self.synced.to_be_bytes());
        out.extend_from_slice(&(self.entries.len() as u16).to_be_bytes());
        for (key, entry) in &self.entries {
            let change = Change {
                key: key.clone(),
                value: entry.value.clone(),
                stamp: entry.stamp,
            };
            crate::wire::write_change(&change, &mut out);
        }
        out
    }

    /// The copy for the device named `replica` that [`Store::to_bytes`]
    /// made, or `None` if these bytes are not one.
    pub fn from_bytes(replica: Replica, bytes: &[u8]) -> Option<Self> {
        let (&version, rest) = bytes.split_first()?;
        if version != STORED_VERSION {
            return None;
        }
        let (head, rest) = rest.split_at_checked(18)?;
        let clock = u64::from_be_bytes(head[..8].try_into().ok()?);
        let synced = u64::from_be_bytes(head[8..16].try_into().ok()?);
        let count = u16::from_be_bytes([head[16], head[17]]);
        let mut store = Self::new(replica);
        store.clock = clock;
        store.synced = synced;
        let mut rest = rest;
        for _ in 0..count {
            let (change, taken) = crate::wire::read_change(rest)?;
            rest = &rest[taken..];
            if store.entries.contains_key(&change.key) {
                return None;
            }
            store.put(change.key, change.value, change.stamp);
        }
        rest.is_empty().then_some(store)
    }

    /// The buckets whose digests differ from another copy's, found the
    /// way two devices find them: groups first, then buckets.
    pub fn differing(&self, other: &Store) -> Vec<u8> {
        let mut out = Vec::new();
        if self.root() == other.root() {
            return out;
        }
        for group in 0..GROUPS {
            if self.group(group) == other.group(group) {
                continue;
            }
            let (mine, theirs) = (self.group_buckets(group), other.group_buckets(group));
            for i in 0..GROUP_BUCKETS {
                if mine[i] != theirs[i] {
                    out.push((group * GROUP_BUCKETS + i) as u8);
                }
            }
        }
        out
    }

    /// Brings this copy up to date with `other`, one way. Returns how many
    /// changes were news.
    pub fn pull_from(&mut self, other: &Store) -> usize {
        let mut news = 0;
        for bucket in self.differing(other) {
            for change in other.bucket_changes(bucket) {
                news += usize::from(self.merge(change));
            }
        }
        news
    }
}
