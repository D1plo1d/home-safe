//! A key-value store that merges without conflict.
//!
//! Every device holds a full copy and writes to its own. Two copies are
//! brought together by exchanging what each is missing ([`Store::summary`],
//! [`Store::changes_since`], [`Store::merge`]). However the exchanges are
//! ordered, repeated or interleaved with writes, all copies that have seen
//! the same writes hold the same data.
//!
//! When two devices change the same key without knowing of each other's
//! change, the later change wins, by a clock that never runs backwards and
//! moves forward with every change seen ([`Stamp`]). Ties go to the device
//! with the larger name. A deletion is a change like any other and is
//! remembered, so that it can win over an older write that arrives late.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::Replica;

const STORED_VERSION: u8 = 1;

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
    /// Which of its device's changes this is, counting from one.
    pub sequence: u64,
}

/// What a copy has seen: for each device, how many of its changes.
pub type Summary = BTreeMap<Replica, u64>;

struct Entry {
    value: Option<Vec<u8>>,
    stamp: Stamp,
    sequence: u64,
}

/// One device's copy of the shared data.
pub struct Store {
    replica: Replica,
    entries: BTreeMap<Vec<u8>, Entry>,
    seen: Summary,
    /// The latest clock reading seen anywhere.
    clock: u64,
}

impl Store {
    /// An empty copy for the device named `replica`.
    pub fn new(replica: Replica) -> Self {
        Self {
            replica,
            entries: BTreeMap::new(),
            seen: Summary::new(),
            clock: 0,
        }
    }

    /// The value of a key, if it has one.
    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.entries.get(key)?.value.as_deref()
    }

    /// The keys that have values, in order, with their values.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.entries
            .iter()
            .filter_map(|(key, entry)| Some((&key[..], entry.value.as_deref()?)))
    }

    fn write(&mut self, now_millis: u64, key: &[u8], value: Option<Vec<u8>>) {
        // Later than the wall clock and later than anything seen, so that
        // a change made here after seeing another always wins over it.
        self.clock = now_millis.max(self.clock + 1);
        let sequence = self.seen.entry(self.replica).or_insert(0);
        *sequence += 1;
        self.entries.insert(
            key.to_vec(),
            Entry {
                value,
                stamp: Stamp {
                    time: self.clock,
                    replica: self.replica,
                },
                sequence: *sequence,
            },
        );
    }

    /// Sets a key. `now_millis` is the device's wall clock, or zero if it
    /// does not know the time.
    pub fn set(&mut self, now_millis: u64, key: &[u8], value: &[u8]) {
        self.write(now_millis, key, Some(value.to_vec()));
    }

    /// Deletes a key.
    pub fn delete(&mut self, now_millis: u64, key: &[u8]) {
        self.write(now_millis, key, None);
    }

    /// What this copy has seen, to send to another copy.
    pub fn summary(&self) -> &Summary {
        &self.seen
    }

    /// The changes this copy holds that a copy with summary `theirs` has
    /// not seen.
    pub fn changes_since(&self, theirs: &Summary) -> Vec<Change> {
        self.entries
            .iter()
            .filter(|(_, entry)| {
                entry.sequence > theirs.get(&entry.stamp.replica).copied().unwrap_or(0)
            })
            .map(|(key, entry)| Change {
                key: key.clone(),
                value: entry.value.clone(),
                stamp: entry.stamp,
                sequence: entry.sequence,
            })
            .collect()
    }

    /// Takes in changes from another copy, together with that copy's
    /// summary. Applying the same changes twice, or in another order, ends
    /// in the same state.
    pub fn merge(&mut self, changes: Vec<Change>, theirs: &Summary) {
        for change in changes {
            self.clock = self.clock.max(change.stamp.time);
            let newer = self
                .entries
                .get(&change.key)
                .is_none_or(|mine| change.stamp > mine.stamp);
            if newer {
                self.entries.insert(
                    change.key,
                    Entry {
                        value: change.value,
                        stamp: change.stamp,
                        sequence: change.sequence,
                    },
                );
            }
        }
        // The other copy sent everything it holds beyond what this copy
        // had seen, so this copy has now seen all that it has.
        for (&replica, &count) in theirs {
            let mine = self.seen.entry(replica).or_insert(0);
            *mine = (*mine).max(count);
        }
    }

    /// Bytes this copy takes in its stored form ([`Store::to_bytes`]):
    /// what a device limits, so that a copy fits where it is kept.
    pub fn stored_len(&self) -> usize {
        1 + 8
            + crate::wire::summary_len(&self.seen)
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
        let now = self.stored_len();
        let before = self.entries.get(key).map_or(0, |entry| {
            crate::wire::change_len(key.len(), entry.value.as_ref().map(Vec::len))
        });
        // A first write by this device adds it to the summary.
        let new_replica = if self.seen.contains_key(&self.replica) {
            0
        } else {
            16
        };
        now - before + crate::wire::change_len(key.len(), value) + new_replica
    }

    /// The copy as bytes, to keep in flash:
    /// `01 ‖ clock[8] ‖ summary ‖ entry count[2] ‖ changes`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.stored_len());
        out.push(STORED_VERSION);
        out.extend_from_slice(&self.clock.to_be_bytes());
        crate::wire::write_summary(&self.seen, &mut out);
        out.extend_from_slice(&(self.entries.len() as u16).to_be_bytes());
        for (key, entry) in &self.entries {
            crate::wire::write_change(
                &Change {
                    key: key.clone(),
                    value: entry.value.clone(),
                    stamp: entry.stamp,
                    sequence: entry.sequence,
                },
                &mut out,
            );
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
        let (clock, rest) = rest.split_at_checked(8)?;
        let clock = u64::from_be_bytes(clock.try_into().ok()?);
        let (seen, taken) = crate::wire::read_summary(rest)?;
        let rest = &rest[taken..];
        let (count, mut rest) = rest.split_at_checked(2)?;
        let count = u16::from_be_bytes([count[0], count[1]]);
        let mut entries = BTreeMap::new();
        for _ in 0..count {
            let (change, taken) = crate::wire::read_change(rest)?;
            rest = &rest[taken..];
            entries.insert(
                change.key,
                Entry {
                    value: change.value,
                    stamp: change.stamp,
                    sequence: change.sequence,
                },
            );
        }
        rest.is_empty().then_some(Self {
            replica,
            entries,
            seen,
            clock,
        })
    }

    /// Brings this copy up to date with `other`, one way.
    pub fn pull_from(&mut self, other: &Store) {
        self.merge(other.changes_since(&self.seen), other.summary());
    }
}
