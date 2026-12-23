//! Data of the device's own: what the app, or the machine the device is,
//! writes here and any device of the fleet can read
//! (`docs/protocols/proofs.md`, "What devices write").
//!
//! It is in named branches of named items. A write changes any number of
//! items of one branch, all or none of them, and is in the device's flash
//! ([`crate::journal`]) before the branch is signed at its new version:
//! no version is ever signed for two different contents, not even across a
//! power cut. The items themselves are in memory, as the writer's part of
//! `hs_cluster::shards`.
//!
//! ```text
//! item      = name length[1] ‖ name ‖ value, for the whole fleet;
//!             sealed for anybody else (crate::audience)
//! record 02 = (00 | 01) ‖ fleet[32] ‖ floor[8]
//! record 03 = version[8] ‖ audience[1] ‖ name length[1] ‖ branch name ‖ change × n
//! change    = 00 ‖ key[32] | 01 ‖ key[32] ‖ length[2] ‖ item
//! record 04 = age[16] ‖ key number[2] ‖ revocations[8] ‖ member[8] × n
//! record 05 = sure[1] ‖ another device's key
//! record 06, 07: crate::records
//! ```
//!
//! Records 04 and 05 are the keys of [`crate::audience`]. One 04 comes before
//! anything encrypted with the key it speaks of.
//!
//! `fleet` is the one the data is for, by the hash of its key: a device
//! that joins another forgets it all. `floor` is the highest version there
//! was then, which new branches go on from: were the device to come back,
//! its old copies would otherwise pass for newer.

// The types are there whatever the firmware is built with.
#![cfg_attr(not(feature = "branches"), allow(dead_code))]

use alloc::vec::Vec;

use hs_cluster::shards::Shards;
use hs_cluster::small::Map;
use hs_crypto::identity::Fingerprint;
use hs_proof::shard::by_key;
use hs_proof::{Change, Key, Prefix, Shard};

use crate::audience::{Audience, Keep, Keys};
use crate::journal::{Error, Flash, Journal};

/// The most bytes in a branch's name.
pub const MAX_BRANCH_NAME: usize = 64;
/// The most bytes in an item's name.
pub const MAX_ITEM_NAME: usize = 64;
/// The most bytes in an item's value.
pub const MAX_ITEM_VALUE: usize = 2048;
/// The most branches of its own a device has.
pub const MAX_BRANCHES: usize = 8;
/// The most bytes one write takes in flash.
const MAX_WRITE: usize = 16 * 1024;
/// What an item takes in memory besides its name and value, about.
const ITEM_COST: usize = 220;
/// Bytes of a snapshot's records, about.
const CHUNK: usize = 2048;
/// Bytes waiting to be saved, past which nothing more is taken: the flash
/// does not work.
const UNSAVED_AT_MOST: usize = 2 * MAX_WRITE;
/// Saving is tried again after this long, in milliseconds.
const SAVE_AGAIN: u64 = 10_000;

const ABOUT: u8 = 2;
const COMMIT: u8 = 3;
const MINE: u8 = 4;
const THEIRS: u8 = 5;

/// Something to change in one branch of the device's own data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Write {
    /// Who can read it. Branches for different ones have nothing to do with
    /// each other, even if they are called the same.
    pub audience: Audience,
    /// The branch, made if it is not there: 1 to [`MAX_BRANCH_NAME`] bytes.
    pub branch: Vec<u8>,
    /// Items by name (1 to [`MAX_ITEM_NAME`] bytes): their new values, at
    /// most [`MAX_ITEM_VALUE`] bytes, or `None` to remove them.
    pub changes: Vec<(Vec<u8>, Option<Vec<u8>>)>,
}

/// Why a write was refused. Nothing of it was done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotWritten {
    /// The device has nowhere to keep data of its own, or its flash fails.
    NotKept,
    /// A name or a value is too long, or missing, or there is no room.
    TooLarge,
    /// There are [`MAX_BRANCHES`] branches already.
    TooMany,
}

/// An item as it is in a branch.
fn item(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + name.len() + value.len());
    out.push(name.len() as u8);
    out.extend_from_slice(name);
    out.extend_from_slice(value);
    out
}

/// Its name and value.
pub(crate) fn read_item(item: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&len, rest) = item.split_first()?;
    rest.split_at_checked(usize::from(len))
}

/// The device's own data, as far as it is not in its [`Shards`].
pub(crate) struct Own {
    /// Who can read what.
    pub(crate) keys: Keys,
    /// `None`: there is nowhere to keep any.
    journal: Option<Journal>,
    /// Bytes of memory for it.
    room: usize,
    /// Bytes of flash for it: less than an area of the journal, so that
    /// there is room for some writes after each snapshot.
    flash_room: usize,
    /// Whom branches are for, and what they are called.
    names: Map<[u8; 32], (Audience, Vec<u8>)>,
    fleet: Option<[u8; 32]>,
    floor: u64,
    /// Not in flash yet.
    unsaved: Vec<(u8, Vec<u8>)>,
    /// All of it is to be written anew, and nothing left of the old.
    afresh: bool,
    /// When to try to save again.
    save_at: Option<u64>,
    /// The platform is to be asked to save.
    asks: bool,
}

impl Own {
    pub(crate) fn new(root: &[u8; 32], me: Fingerprint, entropy: fn(&mut [u8])) -> Self {
        Self {
            keys: Keys::new(root, me, entropy),
            journal: None,
            room: 0,
            flash_room: 0,
            names: Map::new(),
            fleet: None,
            floor: 0,
            unsaved: Vec::new(),
            afresh: false,
            save_at: None,
            asks: false,
        }
    }

    /// Has what is new of the keys saved, before anything that comes after.
    pub(crate) fn keep_keys(&mut self) {
        for keep in self.keys.take_new() {
            if self.journal.is_some() {
                self.unsaved.push(record(keep));
                self.asks = true;
            }
        }
    }

    pub(crate) fn set_room(&mut self, room: usize) {
        self.room = room;
    }

    /// Whether there is somewhere to keep it.
    pub(crate) fn is_kept(&self) -> bool {
        self.journal.is_some() && self.room > 0
    }

    /// Whether all of it is in flash.
    pub(crate) fn is_saved(&self) -> bool {
        self.unsaved.is_empty() && !self.afresh
    }

    /// Whether the platform is to be asked to save, once.
    pub(crate) fn asks_to_save(&mut self) -> bool {
        core::mem::take(&mut self.asks)
    }

    /// When to call [`Own::tick`].
    pub(crate) fn next_due(&self) -> Option<u64> {
        self.save_at
    }

    pub(crate) fn tick(&mut self, now: u64) {
        if self.save_at.is_some_and(|at| now >= at) {
            self.save_at = None;
            self.asks = true;
        }
    }

    /// The branches there are, by name.
    pub(crate) fn names(&self) -> impl Iterator<Item = (&[u8; 32], Audience, &[u8])> {
        self.names
            .iter()
            .map(|(id, (audience, name))| (id, *audience, &name[..]))
    }

    /// Makes a write, to be saved. The caller has the platform do that.
    pub(crate) fn write(&mut self, shards: &mut Shards, write: Write) -> Result<(), NotWritten> {
        let Write {
            audience,
            branch,
            changes,
        } = write;
        let waiting: usize = self.unsaved.iter().map(|(_, body)| body.len()).sum();
        if !self.is_kept() || !self.keys.can_seal(audience) || waiting > UNSAVED_AT_MOST {
            return Err(NotWritten::NotKept);
        }
        let fits = |len: usize, most: usize| len > 0 && len <= most;
        let ok = fits(branch.len(), MAX_BRANCH_NAME)
            && changes.iter().all(|(name, value)| {
                fits(name.len(), MAX_ITEM_NAME)
                    && value.as_ref().is_none_or(|v| v.len() <= MAX_ITEM_VALUE)
            });
        if !ok {
            return Err(NotWritten::TooLarge);
        }
        let id = self.keys.branch(audience, &branch);
        let new = !self.names.contains_key(&id);
        if new && self.names.len() >= MAX_BRANCHES {
            return Err(NotWritten::TooMany);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0; 8]);
        body.extend_from_slice(&[audience as u8, branch.len() as u8]);
        body.extend_from_slice(&branch);
        // The last word on each item, in case one is there twice.
        let key_of = self.keys.items(audience);
        let mut changes = by_key(
            changes
                .into_iter()
                .map(|(name, value)| (key_of(&name), value.map(|value| item(&name, &value)))),
        );
        if audience != Audience::Fleet {
            self.keys.begin();
            self.keep_keys();
            let open = self.keys.opener(audience, id);
            let tree = shards.branch(&id);
            // Encrypted, the same would look like something new.
            changes.retain(|key, value| {
                let old = tree.and_then(|tree| tree.get(key));
                value.is_none() || old.and_then(|old| open(key, old)) != *value
            });
            for (key, value) in &mut changes {
                if let Some(plain) = value.take() {
                    *value = Some(self.keys.seal(audience, &id, key, plain));
                }
            }
        }
        for (key, value) in &changes {
            put_change(&mut body, key, value.as_deref());
        }
        if body.len() > MAX_WRITE {
            return Err(NotWritten::TooLarge);
        }

        // In memory and in flash: how many bytes of items, and how many.
        let (mut bytes, mut count) = shards.branches().fold((0, 0), |(bytes, count), (_, _, t)| {
            // 34 of the bytes an item is encoded with are its key and
            // length.
            (bytes + t.encoded_len() - 34 * t.len(), count + t.len())
        });
        let before = (bytes, count);
        for (key, value) in &changes {
            let old = shards.branch(&id).and_then(|tree| tree.get(key));
            bytes = bytes + value.as_ref().map_or(0, Vec::len) - old.map_or(0, <[u8]>::len);
            count = count + usize::from(value.is_some()) - usize::from(old.is_some());
        }
        if (bytes > before.0 || count > before.1)
            && (bytes + count * ITEM_COST > self.room || bytes + count * 36 > self.flash_room)
        {
            return Err(NotWritten::TooLarge);
        }

        if new && self.floor > 0 {
            shards.restore(id, self.floor, Shard::new());
        }
        let changes = changes.into_iter().map(|(key, value)| match value {
            Some(value) => Change::Set(key, value),
            None => Change::Remove(key),
        });
        if let Some(version) = shards.write(id, changes) {
            self.names.insert(id, (audience, branch));
            body[..8].copy_from_slice(&version.to_be_bytes());
            self.unsaved.push((COMMIT, body));
            self.asks = true;
        }
        Ok(())
    }

    /// The device is now in this fleet. `false`: it was in another, and the
    /// caller is to forget its branches.
    pub(crate) fn joined(&mut self, fleet: [u8; 32], shards: &Shards) -> bool {
        if self.fleet == Some(fleet) {
            return true;
        }
        let another = self.fleet.is_some();
        self.fleet = Some(fleet);
        if another {
            let highest = shards.branches().map(|(_, version, _)| version).max();
            self.floor = self.floor.max(highest.unwrap_or(0));
            self.names.clear();
            self.unsaved.clear();
            self.keys.forget();
            self.afresh = true;
        } else {
            self.unsaved.push((ABOUT, self.about()));
        }
        self.asks = self.journal.is_some();
        if self.journal.is_none() {
            self.unsaved.clear();
        }
        !another
    }

    fn about(&self) -> Vec<u8> {
        let mut out = alloc::vec![u8::from(self.fleet.is_some())];
        out.extend_from_slice(&self.fleet.unwrap_or_default());
        out.extend_from_slice(&self.floor.to_be_bytes());
        out
    }

    /// All of it as records.
    fn snapshot<'a>(&'a self, shards: &'a Shards) -> impl Iterator<Item = (u8, Vec<u8>)> + 'a {
        let branches = shards.branches().flat_map(|(id, version, tree)| {
            let (audience, name) = self.names.get(id).expect("every branch has one");
            let mut head = version.to_be_bytes().to_vec();
            head.extend_from_slice(&[*audience as u8, name.len() as u8]);
            head.extend_from_slice(name);
            let mut items = tree.items().peekable();
            let mut first = true;
            core::iter::from_fn(move || {
                if !core::mem::take(&mut first) && items.peek().is_none() {
                    return None;
                }
                let mut body = head.clone();
                while body.len() < CHUNK
                    && let Some((key, value)) = items.next()
                {
                    put_change(&mut body, key, Some(value));
                }
                Some((COMMIT, body))
            })
        });
        core::iter::once((ABOUT, self.about()))
            .chain(self.keys.all().map(record))
            .chain(branches)
    }

    /// Saves what is not yet, and says whether all of it now is. `more`: records of
    /// others to go with it, or `None` if theirs are to be written anew; then, and if
    /// there is no room, `all` of theirs are.
    pub(crate) fn save(
        &mut self,
        now: u64,
        shards: &Shards,
        flash: &mut impl Flash,
        more: Option<Vec<(u8, Vec<u8>)>>,
        all: impl Iterator<Item = (u8, Vec<u8>)>,
    ) -> bool {
        let Some(mut journal) = self.journal.take() else {
            return false;
        };
        let mut result = match &more {
            Some(more) if !self.afresh => self
                .unsaved
                .iter()
                .chain(more)
                .try_for_each(|(kind, body)| journal.add(flash, *kind, body)),
            _ => Err(Error::Full),
        };
        if result == Err(Error::Full) {
            result = journal.rewrite(flash, self.snapshot(shards).chain(all));
        }
        if result.is_ok() && self.afresh {
            // What was there is not to be found any more.
            journal.clean(flash);
        }
        self.journal = Some(journal);
        if result.is_ok() {
            self.unsaved.clear();
            self.afresh = false;
            self.save_at = None;
        } else {
            self.save_at = Some(now + SAVE_AGAIN);
        }
        result.is_ok()
    }

    /// Reads back what is in flash, and keeps it there from now on.
    /// Records of others go to `more`.
    pub(crate) fn restore(
        &mut self,
        shards: &mut Shards,
        flash: &mut impl Flash,
        mut more: impl FnMut(u8, &[u8]),
    ) {
        if flash.is_empty() {
            return;
        }
        struct Branch {
            version: u64,
            items: Map<Key, Vec<u8>>,
        }
        let journal = Journal::open(flash);
        let mut branches: Map<(Audience, Vec<u8>), Branch> = Map::new();
        journal.read(flash, |kind, body| match kind {
            COMMIT => {
                if let Some((version, name, changes)) = read_commit(body) {
                    let branch = branches.or_insert_with(name, || Branch {
                        version: 0,
                        items: Map::new(),
                    });
                    branch.version = version;
                    for (key, value) in changes {
                        match value {
                            Some(value) => branch.items.insert(key, value),
                            None => branch.items.remove(&key),
                        };
                    }
                }
            }
            ABOUT => {
                if let Some((&[has], rest)) = body.split_first_chunk::<1>()
                    && let Some((fleet, floor)) = rest.split_first_chunk::<32>()
                    && let Ok(floor) = floor.try_into()
                {
                    self.fleet = (has == 1).then_some(*fleet);
                    self.floor = u64::from_be_bytes(floor);
                }
            }
            MINE => self.keys.restore_mine(body),
            THEIRS => self.keys.restore_theirs(body),
            _ => more(kind, body),
        });
        for ((audience, name), branch) in branches {
            let id = self.keys.branch(audience, &name);
            if let Some(tree) = Shard::from_parts(Prefix::ALL, Vec::new(), branch.items) {
                shards.restore(id, branch.version, tree);
                self.names.insert(id, (audience, name));
            }
        }
        self.journal = Some(journal);
        self.flash_room = flash.len() as usize / 2 / 4 * 3;
    }
}

fn record(keep: Keep) -> (u8, Vec<u8>) {
    match keep {
        Keep::Mine(body) => (MINE, body),
        Keep::Theirs(body) => (THEIRS, body),
    }
}

fn put_change(out: &mut Vec<u8>, key: &Key, value: Option<&[u8]>) {
    match value {
        None => {
            out.push(0);
            out.extend_from_slice(key);
        }
        Some(item) => {
            out.push(1);
            out.extend_from_slice(key);
            out.extend_from_slice(&(item.len() as u16).to_be_bytes());
            out.extend_from_slice(item);
        }
    }
}

type Commit = (u64, (Audience, Vec<u8>), Vec<(Key, Option<Vec<u8>>)>);

fn read_commit(body: &[u8]) -> Option<Commit> {
    let (version, rest) = body.split_first_chunk::<8>()?;
    let (&audience, rest) = rest.split_first()?;
    let audience = Audience::from_byte(audience)?;
    let (name, mut rest) = read_item(rest)?;
    let mut changes = Vec::new();
    while let Some((&kind, after)) = rest.split_first() {
        let (key, after) = after.split_first_chunk::<32>()?;
        if kind == 0 {
            changes.push((*key, None));
            rest = after;
        } else {
            let (len, after) = after.split_first_chunk::<2>()?;
            let (item, after) = after.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
            changes.push((*key, Some(item.to_vec())));
            rest = after;
        }
    }
    let name = (audience, name.to_vec());
    Some((u64::from_be_bytes(*version), name, changes))
}

/// A write as a request carries it: `audience[1] ‖ name length[1] ‖ branch ‖ change × n`,
/// `change = 00 ‖ name length[1] ‖ name | 01 ‖ name length[1] ‖ name ‖
/// value length[2] ‖ value`.
pub(crate) fn read_write(bytes: &[u8]) -> Option<Write> {
    let (&audience, rest) = bytes.split_first()?;
    let audience = Audience::from_byte(audience)?;
    let (branch, mut rest) = read_item(rest)?;
    let mut changes = Vec::new();
    while let Some((&kind, after)) = rest.split_first() {
        let (name, after) = read_item(after)?;
        let (value, after) = match kind {
            0 => (None, after),
            1 => {
                let (len, after) = after.split_first_chunk::<2>()?;
                let (value, after) =
                    after.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
                (Some(value.to_vec()), after)
            }
            _ => return None,
        };
        changes.push((name.to_vec(), value));
        rest = after;
    }
    Some(Write {
        audience,
        branch: branch.to_vec(),
        changes,
    })
}
