//! Branches kept across the fleet in shards, read one item at a time from
//! anyone's copy and checked against the writer's signed root
//! (`hs_proof`; the wire formats are in `docs/protocols/proofs.md`).
//!
//! Three roles, any device playing all of them:
//!
//! - **Writers** keep their branches whole, sign a [`Checkpoint`] a few
//!   seconds after they write, and then push the branch's *head* (the
//!   checkpoint, how deep its shards are cut, and the recent updates) to
//!   the devices nearest the head's key, and each shard that changed to
//!   the devices nearest its key. A branch is cut deeper as it grows, so
//!   its shards stay near [`Config::shard_items`] items.
//! - **Holders** keep what they were pushed. Asked for an item at a newer
//!   version than they hold, they fetch the head's updates (from its
//!   holders or the writer), bring the shard's witness up to date, check it
//!   against the new root, and answer; if they cannot, they ask the writer
//!   for the shard afresh and answer with what they have.
//! - **Readers** learn a branch's head, ask two of the shard's holders for
//!   the item at that version, check the checkpoint's signature and the
//!   proof, and keep what they checked so that later proofs from the same
//!   branch are shorter.
//!
//! Finding the devices nearest a key is the DHT's job: the caller turns
//! each [`Out::Find`] into a DHT lookup and hands back what it finds with
//! [`Shards::found`]. No I/O of its own: messages come out of
//! [`Shards::poll`], results out of [`Shards::poll_event`].
//!
//! What a device has straight from a branch's writer it takes on the
//! link's word for who that is. From anyone else it takes only what the
//! writer signed, and readers only what the proof ties to that, so a holder
//! can withhold, or answer with an old version, but cannot alter.
//!
//! The key a writer signs with comes in its *signer record*: opaque here,
//! it is for the caller to check ([`Out::CheckSigner`]). Holders keep it
//! with a writer's copies, so whoever gives somebody a copy can also give
//! them the record to check it by; a message that cannot be checked yet
//! waits while its sender is asked for that.
//!
//! A holder may have a *shelf*: storage larger than its memory that
//! outlasts a restart, such as an SD card ([`Shards::shelve`]). What it
//! holds is then kept there ([`Out::Keep`]), memory has only what each copy
//! is and the ones used last, and the rest is asked for when a message
//! needs it ([`Out::Fetch`]); the message waits meanwhile. If the shelf
//! goes ([`Shards::unshelve`]), what was only there is no longer held, and
//! the fleet makes the copies good as it does for a device that left.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use hs_proof::checkpoint::{CHECKPOINT_LEN, Checkpoint, SignerPublic};
use hs_proof::shard::by_key;
use hs_proof::{Change, Key, Known, MAX_DEPTH, Prefix, Proof, Shard, Update};
use sha2::{Digest, Sha256};

use crate::dht;

/// How long a lookup's answer is reused, in milliseconds.
const NEAR_FOR: u64 = 5 * 60 * 1000;
/// The most lookups remembered.
const NEAR_AT_MOST: usize = 256;
/// The most messages that wait for something from the shelf, or for a
/// signing key.
const PARKED_AT_MOST: usize = 32;
/// The most writers whose checked keys are remembered.
const SIGNERS_AT_MOST: usize = 32;
/// Times a writer's signer record is asked for before giving up.
const ASK_SIGNER_TIMES: u8 = 4;
/// What a copy on the shelf takes there besides itself, at most.
const SHELF_OVERHEAD: usize = 1100;

fn checkpoint_root(bytes: &[u8]) -> [u8; 32] {
    Checkpoint::read(bytes).map_or([0; 32], |c| c.root)
}

/// A device's name: its identity fingerprint.
pub type Id = [u8; 32];

/// A branch: who writes it, and which of theirs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BranchRef {
    /// The writer.
    pub writer: Id,
    /// The branch, from [`hs_proof::checkpoint::branch_of`].
    pub branch: [u8; 32],
}

impl BranchRef {
    /// The DHT key its head is kept under.
    pub fn head_key(&self) -> dht::Key {
        let mut name = Vec::with_capacity(64 + 11);
        name.extend_from_slice(b"proof-head/");
        name.extend_from_slice(&self.writer);
        name.extend_from_slice(&self.branch);
        dht::key_of(&name)
    }

    /// The DHT key the shard under `prefix` is kept under.
    pub fn shard_key(&self, prefix: &Prefix) -> dht::Key {
        let mut name = Vec::with_capacity(64 + 45);
        name.extend_from_slice(b"proof-shard/");
        name.extend_from_slice(&self.writer);
        name.extend_from_slice(&self.branch);
        name.push(prefix.len() as u8);
        name.extend_from_slice(prefix.bits());
        dht::key_of(&name)
    }
}

/// Settings.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Devices nearest a key that are pushed it.
    pub copies: usize,
    /// Holders asked at once for an item.
    pub ask: usize,
    /// How long to wait for the writer, or the first holder, before also
    /// asking the next, in milliseconds.
    pub hedge_after: u64,
    /// Items a shard is cut to hold, about.
    pub shard_items: usize,
    /// Bytes of them a shard is cut to hold, about, if that is less.
    pub shard_bytes: usize,
    /// Least time between two checkpoints of a branch, in milliseconds.
    pub sign_every: u64,
    /// Bytes of recent updates a head carries.
    pub updates_at_most: usize,
    /// How long a reader trusts a head it learnt to be the newest, in
    /// milliseconds; after that it asks again.
    pub fresh_for: u64,
    /// How long to wait for answers, in milliseconds.
    pub answer_within: u64,
    /// Bytes of others' heads and shards a device keeps, without a shelf.
    pub hold_at_most: usize,
    /// How many of others' heads and shards a device keeps, shelf or not:
    /// each takes about 250 bytes of memory even when it is on the shelf.
    pub copies_at_most: usize,
    /// With a shelf, bytes of them kept in memory as well.
    pub in_memory_at_most: usize,
    /// How long a change may wait before it goes to the shelf, in
    /// milliseconds, so that a busy branch is not written there with every
    /// change. Lost to a power cut, it is caught up on.
    pub keep_after: u64,
    /// How often a holder pushes what it holds to the devices now nearest
    /// it, unless it was itself just pushed a copy, in milliseconds: so
    /// copies follow devices coming and going, even with the writer off.
    pub republish_every: u64,
    /// How many branches a reader remembers the newest head of.
    pub views_at_most: usize,
    /// And how many checked hashes of each, 32 bytes or so apiece.
    pub known_at_most: usize,
}

impl Config {
    /// Three copies, one asked and the next after a quarter of a second,
    /// shards of about 64 items, a checkpoint at most every two seconds,
    /// 16 kB of updates, heads trusted for two seconds, answers within two
    /// seconds, 256 kB held, republished hourly; with a shelf, 64 kB of it
    /// in memory and changes written after half a minute; 64 branches
    /// remembered by a reader, with 4096 hashes each.
    pub const DEFAULT: Self = Self {
        copies: 3,
        ask: 1,
        hedge_after: 250,
        shard_items: 64,
        shard_bytes: 16 * 1024,
        sign_every: 2_000,
        updates_at_most: 16 * 1024,
        fresh_for: 2_000,
        answer_within: 2_000,
        hold_at_most: 256 * 1024,
        copies_at_most: usize::MAX,
        in_memory_at_most: 64 * 1024,
        keep_after: 30_000,
        republish_every: 3_600_000,
        views_at_most: 64,
        known_at_most: 4096,
    };
}

/// A branch's head: its newest checkpoint, how deep it is cut, and the
/// updates leading up to it.
///
/// ```text
/// head = checkpoint[2541] ‖ depth[1] ‖ count[2] ‖ (version[8] ‖ length[4] ‖ update) × count
/// ```
#[derive(Clone, Debug)]
pub struct Head {
    /// The signed checkpoint.
    pub checkpoint: Vec<u8>,
    /// How many bits of a key name its shard.
    pub depth: u8,
    /// Updates by version, oldest first, the last at the checkpoint's.
    pub updates: Vec<(u64, Update)>,
}

impl Head {
    fn says(&self) -> Option<Checkpoint> {
        Checkpoint::read(&self.checkpoint)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.checkpoint);
        out.push(self.depth);
        out.extend_from_slice(&(self.updates.len() as u16).to_be_bytes());
        for (version, update) in &self.updates {
            out.extend_from_slice(&version.to_be_bytes());
            let bytes = update.encode();
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(&bytes);
        }
    }

    fn decode(bytes: &[u8]) -> Option<(Head, &[u8])> {
        let (checkpoint, rest) = bytes.split_at_checked(CHECKPOINT_LEN)?;
        Checkpoint::read(checkpoint)?;
        let (&depth, rest) = rest.split_first()?;
        let (count, mut rest) = rest.split_first_chunk::<2>()?;
        let mut updates = Vec::new();
        for _ in 0..u16::from_be_bytes(*count) {
            let (version, after) = rest.split_first_chunk::<8>()?;
            let (len, after) = after.split_first_chunk::<4>()?;
            let (update, after) = after.split_at_checked(u32::from_be_bytes(*len) as usize)?;
            updates.push((u64::from_be_bytes(*version), Update::decode(update)?));
            rest = after;
        }
        Some((
            Head {
                checkpoint: checkpoint.to_vec(),
                depth,
                updates,
            },
            rest,
        ))
    }

    /// Only the updates after `version`.
    fn since(&self, version: u64) -> Head {
        Head {
            checkpoint: self.checkpoint.clone(),
            depth: self.depth,
            updates: self
                .updates
                .iter()
                .filter(|(v, _)| *v > version)
                .cloned()
                .collect(),
        }
    }

    fn len(&self) -> usize {
        CHECKPOINT_LEN
            + 3
            + self
                .updates
                .iter()
                .map(|(_, u)| 12 + u.encoded_len())
                .sum::<usize>()
    }
}

/// What an item read came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Read {
    /// The branch.
    pub branch: BranchRef,
    /// The item's key.
    pub key: Key,
    /// Its value, checked; `None`: proved absent.
    pub value: Option<Vec<u8>>,
    /// The checkpoint it was proved against.
    pub version: u64,
    /// When the writer signed that checkpoint.
    pub time: u64,
    /// Whether that is the newest checkpoint the reader knows of; if not,
    /// show it "as of" `time`.
    pub newest: bool,
}

/// A result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A read ended; `None`: nobody holding it answered with anything that
    /// checked out.
    Read {
        /// Which read.
        id: u32,
        /// What it came to.
        result: Option<Read>,
    },
}

/// What to do.
#[derive(Clone, Debug)]
pub enum Out {
    /// Send this to that device.
    Send {
        /// To whom.
        to: Id,
        /// What.
        message: Message,
    },
    /// Look up the devices nearest this key in the DHT, and hand them to
    /// [`Shards::found`] with this tag.
    Find {
        /// Hand back with this.
        tag: u32,
        /// The key.
        key: dht::Key,
    },
    /// Put this on the shelf, in place of what is there under that name.
    /// What to do with the shelf comes in the order it has to be done.
    Keep {
        /// Its name there.
        name: Vec<u8>,
        /// To give back to [`Shards::shelve`] with the name.
        note: Vec<u8>,
        /// What to keep.
        contents: Vec<u8>,
    },
    /// Take this off the shelf.
    Forget {
        /// Its name there.
        name: Vec<u8>,
    },
    /// Hand what is on the shelf under this name to [`Shards::fetched`].
    Fetch {
        /// Its name there.
        name: Vec<u8>,
    },
    /// Somebody wants this device's own signer record: hand it to
    /// [`Shards::give_signer`].
    OwnSigner {
        /// Who.
        to: Id,
    },
    /// Check that this is the signer record of `writer`, and say so with
    /// [`Shards::signer_checked`].
    CheckSigner {
        /// Whose it should be.
        writer: Id,
        /// The record.
        record: Vec<u8>,
    },
}

/// Something on the shelf, by its name and note there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shelved {
    /// The name it was kept under.
    pub name: Vec<u8>,
    /// The note kept with it.
    pub note: Vec<u8>,
    /// Bytes of contents.
    pub len: usize,
}

/// A message between two devices.
#[derive(Clone, Debug)]
pub enum Message {
    /// "Keep this head" (from its writer).
    PushHead(Head),
    /// "Keep this shard, as of this checkpoint" (from its writer).
    PushShard {
        /// The checkpoint the shard is at.
        checkpoint: Vec<u8>,
        /// The shard.
        shard: Shard,
    },
    /// "This branch's head, with the updates after `since`?"
    GetHead {
        /// Matches the answer.
        id: u32,
        /// The branch.
        branch: BranchRef,
        /// Updates after this are wanted; `u64::MAX`: none.
        since: u64,
        /// The version the asker has; if that is still the newest, the
        /// answer says so instead of sending the head.
        have: u64,
    },
    /// The answer to [`Message::GetHead`].
    HeadIs {
        /// The question.
        id: u32,
        /// The head, if held and newer than the asker has.
        head: Option<Head>,
        /// The asker's is the newest held here.
        same: bool,
    },
    /// "This item, at this version, as far up as I don't know?"
    Read {
        /// Matches the answer.
        id: u32,
        /// The branch.
        branch: BranchRef,
        /// The item.
        key: Key,
        /// How deep the reader thinks the branch is cut.
        depth: u8,
        /// How deep the reader knows the key's path, at `version`.
        known: u8,
        /// The newest checkpoint the reader knows of.
        version: u64,
    },
    /// The answer to [`Message::Read`].
    ReadIs {
        /// The question.
        id: u32,
        /// The checkpoint, value and proof; `None`: not held here.
        item: Option<Item>,
    },
    /// "These items of a shard you hold changed" (from its writer): the
    /// shard as of `version` is the one at `base` with these changes and
    /// this witness.
    PushChanges {
        /// The branch.
        branch: BranchRef,
        /// The shard.
        prefix: Prefix,
        /// The version the holder should have.
        base: u64,
        /// The version this brings it to.
        version: u64,
        /// The root at `version`, which the result must match.
        root: [u8; 32],
        /// The shard's witness at `version`.
        witness: Vec<hs_proof::Node>,
        /// The items that changed: a value, or `None` for removed.
        changes: Vec<(Key, Option<Vec<u8>>)>,
    },
    /// "My shard is at `since`: its witness now?" (to its writer). The
    /// writer answers with [`Message::PushChanges`] if its branch is as it
    /// last signed it, or with the head's updates.
    Witness {
        /// Matches a head answer.
        id: u32,
        /// The branch.
        branch: BranchRef,
        /// The shard.
        prefix: Prefix,
        /// The version the shard is at.
        since: u64,
    },
    /// "The record that says which key this writer signs with?"
    GetSigner {
        /// The writer.
        writer: Id,
    },
    /// The answer to [`Message::GetSigner`].
    SignerIs {
        /// The writer.
        writer: Id,
        /// The record; `None`: not held here.
        record: Option<Vec<u8>>,
    },
    /// "Send me this shard afresh" (to its writer).
    Fresh {
        /// The branch.
        branch: BranchRef,
        /// The shard.
        prefix: Prefix,
    },
}

/// An item as a holder gives it.
#[derive(Clone, Debug)]
pub struct Item {
    /// The checkpoint it is proved against; `None`: the one the reader
    /// asked at.
    pub checkpoint: Option<Vec<u8>>,
    /// Its value; `None`: absent.
    pub value: Option<Vec<u8>>,
    /// The proof.
    pub proof: Proof,
}

const PUSH_HEAD: u8 = 1;
const PUSH_SHARD: u8 = 2;
const GET_HEAD: u8 = 3;
const HEAD_IS: u8 = 4;
const READ: u8 = 5;
const READ_IS: u8 = 6;
const FRESH: u8 = 7;
const PUSH_CHANGES: u8 = 8;
const WITNESS: u8 = 9;
const GET_SIGNER: u8 = 10;
const SIGNER_IS: u8 = 11;

impl Message {
    /// The message as bytes:
    ///
    /// ```text
    /// push head  = 01 ‖ head
    /// push shard = 02 ‖ checkpoint ‖ shard
    /// get head   = 03 ‖ id[4] ‖ writer[32] ‖ branch[32] ‖ since[8] ‖ have[8]
    /// head is    = 04 ‖ id[4] ‖ (00 none | 01 ‖ head | 02 yours is the newest)
    /// read       = 05 ‖ id[4] ‖ writer ‖ branch ‖ key[32] ‖ depth[1] ‖ known[1] ‖ version[8]
    /// read is    = 06 ‖ id[4] ‖ (00 | 01 ‖ checkpoint ‖ item | 02 ‖ item)
    /// item       = (00 | 01 ‖ length[2] ‖ value) ‖ proof
    /// fresh      = 07 ‖ writer ‖ branch ‖ bits[1] ‖ prefix[32]
    /// changes    = 08 ‖ writer ‖ branch ‖ bits[1] ‖ prefix[32] ‖ base[8] ‖ version[8]
    ///              ‖ root[32] ‖ node × bits ‖ count[2] ‖ change × count
    /// change     = key[32] ‖ (00 | 01 ‖ length[2] ‖ value)
    /// witness    = 09 ‖ id[4] ‖ writer ‖ branch ‖ bits[1] ‖ prefix[32] ‖ since[8]
    /// get signer = 0a ‖ writer
    /// signer is  = 0b ‖ writer ‖ record, or no more if it is not held
    /// ```
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Message::PushHead(head) => {
                out.push(PUSH_HEAD);
                head.encode(&mut out);
            }
            Message::PushShard { checkpoint, shard } => {
                out.push(PUSH_SHARD);
                out.extend_from_slice(checkpoint);
                out.extend_from_slice(&shard.encode());
            }
            Message::GetHead {
                id,
                branch,
                since,
                have,
            } => {
                out.push(GET_HEAD);
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&branch.writer);
                out.extend_from_slice(&branch.branch);
                out.extend_from_slice(&since.to_be_bytes());
                out.extend_from_slice(&have.to_be_bytes());
            }
            Message::HeadIs { id, head, same } => {
                out.push(HEAD_IS);
                out.extend_from_slice(&id.to_be_bytes());
                match (head, same) {
                    (Some(head), _) => {
                        out.push(1);
                        head.encode(&mut out);
                    }
                    (None, true) => out.push(2),
                    (None, false) => out.push(0),
                }
            }
            Message::Read {
                id,
                branch,
                key,
                depth,
                known,
                version,
            } => {
                out.push(READ);
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&branch.writer);
                out.extend_from_slice(&branch.branch);
                out.extend_from_slice(key);
                out.push(*depth);
                out.push(*known);
                out.extend_from_slice(&version.to_be_bytes());
            }
            Message::ReadIs { id, item } => {
                out.push(READ_IS);
                out.extend_from_slice(&id.to_be_bytes());
                match item {
                    None => out.push(0),
                    Some(item) => {
                        match &item.checkpoint {
                            Some(checkpoint) => {
                                out.push(1);
                                out.extend_from_slice(checkpoint);
                            }
                            None => out.push(2),
                        }
                        match &item.value {
                            None => out.push(0),
                            Some(value) => {
                                out.push(1);
                                out.extend_from_slice(&(value.len() as u16).to_be_bytes());
                                out.extend_from_slice(value);
                            }
                        }
                        out.extend_from_slice(&item.proof.encode());
                    }
                }
            }
            Message::GetSigner { writer } => {
                out.push(GET_SIGNER);
                out.extend_from_slice(writer);
            }
            Message::SignerIs { writer, record } => {
                out.push(SIGNER_IS);
                out.extend_from_slice(writer);
                out.extend_from_slice(record.as_deref().unwrap_or_default());
            }
            Message::Fresh { branch, prefix } => {
                out.push(FRESH);
                out.extend_from_slice(&branch.writer);
                out.extend_from_slice(&branch.branch);
                out.push(prefix.len() as u8);
                out.extend_from_slice(prefix.bits());
            }
            Message::Witness {
                id,
                branch,
                prefix,
                since,
            } => {
                out.push(WITNESS);
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&branch.writer);
                out.extend_from_slice(&branch.branch);
                out.push(prefix.len() as u8);
                out.extend_from_slice(prefix.bits());
                out.extend_from_slice(&since.to_be_bytes());
            }
            Message::PushChanges {
                branch,
                prefix,
                base,
                version,
                root,
                witness,
                changes,
            } => {
                out.push(PUSH_CHANGES);
                out.extend_from_slice(&branch.writer);
                out.extend_from_slice(&branch.branch);
                out.push(prefix.len() as u8);
                out.extend_from_slice(prefix.bits());
                out.extend_from_slice(&base.to_be_bytes());
                out.extend_from_slice(&version.to_be_bytes());
                out.extend_from_slice(root);
                Shard::encode_witness(witness, &mut out);
                out.extend_from_slice(&(changes.len() as u16).to_be_bytes());
                for (key, value) in changes {
                    out.extend_from_slice(key);
                    match value {
                        None => out.push(0),
                        Some(value) => {
                            out.push(1);
                            out.extend_from_slice(&(value.len() as u16).to_be_bytes());
                            out.extend_from_slice(value);
                        }
                    }
                }
            }
        }
        out
    }

    /// A message from [`Message::encode`].
    pub fn decode(bytes: &[u8]) -> Option<Message> {
        let (&kind, rest) = bytes.split_first()?;
        let branch = |rest: &[u8]| -> Option<BranchRef> {
            Some(BranchRef {
                writer: rest.get(..32)?.try_into().ok()?,
                branch: rest.get(32..64)?.try_into().ok()?,
            })
        };
        let id = |rest: &[u8]| -> Option<u32> {
            Some(u32::from_be_bytes(rest.get(..4)?.try_into().ok()?))
        };
        match kind {
            PUSH_HEAD => {
                let (head, rest) = Head::decode(rest)?;
                rest.is_empty().then_some(Message::PushHead(head))
            }
            PUSH_SHARD => {
                let (checkpoint, rest) = rest.split_at_checked(CHECKPOINT_LEN)?;
                Checkpoint::read(checkpoint)?;
                Some(Message::PushShard {
                    checkpoint: checkpoint.to_vec(),
                    shard: Shard::decode(rest)?,
                })
            }
            GET_HEAD => (rest.len() == 4 + 64 + 16).then(|| Message::GetHead {
                id: id(rest).expect("long enough"),
                branch: branch(&rest[4..]).expect("long enough"),
                since: u64::from_be_bytes(rest[68..76].try_into().expect("eight bytes")),
                have: u64::from_be_bytes(rest[76..84].try_into().expect("eight bytes")),
            }),
            HEAD_IS => {
                let id = id(rest)?;
                match rest.get(4)? {
                    0 | 2 => (rest.len() == 5).then_some(Message::HeadIs {
                        id,
                        head: None,
                        same: rest[4] == 2,
                    }),
                    1 => {
                        let (head, after) = Head::decode(&rest[5..])?;
                        after.is_empty().then_some(Message::HeadIs {
                            id,
                            head: Some(head),
                            same: false,
                        })
                    }
                    _ => None,
                }
            }
            READ => (rest.len() == 4 + 64 + 32 + 2 + 8).then(|| Message::Read {
                id: id(rest).expect("long enough"),
                branch: branch(&rest[4..]).expect("long enough"),
                key: rest[68..100].try_into().expect("32 bytes"),
                depth: rest[100],
                known: rest[101],
                version: u64::from_be_bytes(rest[102..110].try_into().expect("eight bytes")),
            }),
            READ_IS => {
                let id = id(rest)?;
                match rest.get(4)? {
                    0 => (rest.len() == 5).then_some(Message::ReadIs { id, item: None }),
                    kind @ (1 | 2) => {
                        let (checkpoint, after) = if *kind == 1 {
                            let (checkpoint, after) = rest[5..].split_at_checked(CHECKPOINT_LEN)?;
                            Checkpoint::read(checkpoint)?;
                            (Some(checkpoint.to_vec()), after)
                        } else {
                            (None, &rest[5..])
                        };
                        let (&has, after) = after.split_first()?;
                        let (value, after) = match has {
                            0 => (None, after),
                            1 => {
                                let (len, after) = after.split_first_chunk::<2>()?;
                                let (value, after) =
                                    after.split_at_checked(u16::from_be_bytes(*len) as usize)?;
                                (Some(value.to_vec()), after)
                            }
                            _ => return None,
                        };
                        Some(Message::ReadIs {
                            id,
                            item: Some(Item {
                                checkpoint,
                                value,
                                proof: Proof::decode(after)?,
                            }),
                        })
                    }
                    _ => None,
                }
            }
            GET_SIGNER => Some(Message::GetSigner {
                writer: rest.try_into().ok()?,
            }),
            SIGNER_IS => {
                let (writer, record) = rest.split_first_chunk::<32>()?;
                Some(Message::SignerIs {
                    writer: *writer,
                    record: (!record.is_empty()).then(|| record.to_vec()),
                })
            }
            FRESH => {
                if rest.len() != 64 + 1 + 32 || rest[64] as usize > MAX_DEPTH {
                    return None;
                }
                let bits: Key = rest[65..97].try_into().ok()?;
                let prefix = Prefix::of(&bits, rest[64] as usize);
                (prefix.bits() == &bits).then(|| Message::Fresh {
                    branch: branch(rest).expect("long enough"),
                    prefix,
                })
            }
            WITNESS => {
                if rest.len() != 4 + 64 + 1 + 32 + 8 || rest[68] as usize > MAX_DEPTH {
                    return None;
                }
                let bits: Key = rest[69..101].try_into().ok()?;
                let prefix = Prefix::of(&bits, rest[68] as usize);
                (prefix.bits() == &bits).then(|| Message::Witness {
                    id: id(rest).expect("long enough"),
                    branch: branch(&rest[4..]).expect("long enough"),
                    prefix,
                    since: u64::from_be_bytes(rest[101..109].try_into().expect("eight bytes")),
                })
            }
            PUSH_CHANGES => {
                let (head, rest) = rest.split_at_checked(64 + 1 + 32 + 8 + 8 + 32)?;
                if head[64] as usize > MAX_DEPTH {
                    return None;
                }
                let bits: Key = head[65..97].try_into().ok()?;
                let prefix = Prefix::of(&bits, head[64] as usize);
                if prefix.bits() != &bits {
                    return None;
                }
                let (witness, rest) = Shard::decode_witness(rest, prefix.len())?;
                let (count, mut rest) = rest.split_first_chunk::<2>()?;
                let mut changes = Vec::new();
                for _ in 0..u16::from_be_bytes(*count) {
                    let (key, after) = rest.split_first_chunk::<32>()?;
                    let (&has, after) = after.split_first()?;
                    let (value, after) = match has {
                        0 => (None, after),
                        1 => {
                            let (len, after) = after.split_first_chunk::<2>()?;
                            let (value, after) =
                                after.split_at_checked(u16::from_be_bytes(*len) as usize)?;
                            (Some(value.to_vec()), after)
                        }
                        _ => return None,
                    };
                    changes.push((*key, value));
                    rest = after;
                }
                rest.is_empty().then(|| Message::PushChanges {
                    branch: branch(head).expect("long enough"),
                    prefix,
                    base: u64::from_be_bytes(head[97..105].try_into().expect("eight bytes")),
                    version: u64::from_be_bytes(head[105..113].try_into().expect("eight bytes")),
                    root: head[113..145].try_into().expect("32 bytes"),
                    witness,
                    changes,
                })
            }
            _ => None,
        }
    }
}

/// A branch this device writes.
struct Owned {
    tree: Shard,
    version: u64,
    signed: u64,
    signed_at: u64,
    checkpoint: Option<Vec<u8>>,
    depth: u8,
    updates: VecDeque<(u64, Update)>,
    update_bytes: usize,
    /// Shards changed since they were last pushed, and which keys.
    dirty: BTreeMap<Prefix, BTreeSet<Key>>,
    /// The version each shard was last pushed at; a shard not here goes
    /// out whole.
    pushed: BTreeMap<Prefix, u64>,
    sign_due: bool,
}

impl Owned {
    /// The head as of the last checkpoint.
    fn head(&self) -> Option<Head> {
        Some(Head {
            checkpoint: self.checkpoint.clone()?,
            depth: self.depth,
            updates: self
                .updates
                .iter()
                .filter(|(version, _)| *version <= self.signed)
                .cloned()
                .collect(),
        })
    }

    /// The depth that keeps shards of `tree` near so many items and bytes.
    fn depth_for(tree: &Shard, items: usize, bytes: usize) -> u8 {
        let (count, len) = (tree.len(), tree.encoded_len());
        let mut depth = 0u8;
        while ((count >> depth) > items || (len >> depth) > bytes)
            && (count >> depth) > 1
            && (depth as usize) < MAX_DEPTH - 1
        {
            depth += 1;
        }
        depth
    }

    /// Every shard of a branch cut to `depth`, to go out whole.
    fn all_dirty(depth: u8) -> BTreeMap<Prefix, BTreeSet<Key>> {
        let mut all = alloc::vec![Prefix::ALL];
        for _ in 0..depth {
            all = all
                .into_iter()
                .flat_map(|p| [p.child(0), p.child(1)])
                .collect();
        }
        let mut dirty = BTreeMap::new();
        for prefix in all {
            dirty.insert(prefix, BTreeSet::new());
        }
        dirty
    }
}

/// A copy of something of another's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Name {
    Head(BranchRef),
    Shard(BranchRef, Prefix),
    Signer(Id),
}

const NAME_LEN: usize = 1 + 32 + 32 + 1 + 32;

impl Name {
    /// `kind[1] ‖ writer ‖ branch ‖ bits[1] ‖ prefix[32]`.
    fn encode(&self) -> Vec<u8> {
        let (kind, branch, prefix) = match self {
            Name::Head(branch) => (0, *branch, Prefix::ALL),
            Name::Shard(branch, prefix) => (1, *branch, *prefix),
            Name::Signer(writer) => (
                2,
                BranchRef {
                    writer: *writer,
                    branch: [0; 32],
                },
                Prefix::ALL,
            ),
        };
        let mut out = Vec::with_capacity(NAME_LEN);
        out.push(kind);
        out.extend_from_slice(&branch.writer);
        out.extend_from_slice(&branch.branch);
        out.push(prefix.len() as u8);
        out.extend_from_slice(prefix.bits());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Name> {
        if bytes.len() != NAME_LEN {
            return None;
        }
        let branch = BranchRef {
            writer: bytes[1..33].try_into().ok()?,
            branch: bytes[33..65].try_into().ok()?,
        };
        let bits: Key = bytes[66..].try_into().ok()?;
        match bytes[0] {
            0 => Some(Name::Head(branch)),
            1 => Some(Name::Shard(branch, Prefix::of(&bits, bytes[65] as usize))),
            2 => Some(Name::Signer(branch.writer)),
            _ => None,
        }
    }
}

/// What is always in memory of a copy.
struct Held {
    version: u64,
    /// Bytes it takes, in memory or on the shelf.
    bytes: usize,
    /// Its writer's signature over `version` is known. A shard brought up
    /// to date by its writer's changes has only the version and root until
    /// a head comes.
    signed: bool,
    pushed: u64,
    republish_at: u64,
    /// When it was last looked at, by a counter.
    used: u64,
    /// Some version of it is on the shelf.
    shelved: bool,
    /// Changed since it was last put on the shelf: when to do so again.
    keep_at: Option<u64>,
    /// Asked for from the shelf.
    loading: bool,
}

impl Held {
    fn new(version: u64, bytes: usize, pushed: u64, republish_at: u64) -> Self {
        Self {
            version,
            bytes,
            signed: true,
            pushed,
            republish_at,
            used: pushed,
            shelved: false,
            keep_at: None,
            loading: false,
        }
    }

    /// `version[8] ‖ signed[1]`.
    fn note(&self) -> Vec<u8> {
        let mut out = self.version.to_be_bytes().to_vec();
        out.push(u8::from(self.signed));
        out
    }

    fn changed(&mut self, now: u64, keep_after: u64) {
        self.keep_at.get_or_insert(now + keep_after);
    }
}

struct HeldShard {
    held: Held,
    /// `None`: only on the shelf.
    body: Option<Box<ShardBody>>,
}

struct ShardBody {
    /// The signed checkpoint at the version held, once known.
    checkpoint: Option<Vec<u8>>,
    shard: Shard,
}

impl ShardBody {
    /// `(00 | 01 ‖ checkpoint) ‖ shard`.
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + CHECKPOINT_LEN + self.shard.encoded_len());
        out.push(u8::from(self.checkpoint.is_some()));
        out.extend_from_slice(self.checkpoint.as_deref().unwrap_or_default());
        out.extend_from_slice(&self.shard.encode());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let (&signed, rest) = bytes.split_first()?;
        let (checkpoint, shard) =
            rest.split_at_checked(if signed == 1 { CHECKPOINT_LEN } else { 0 })?;
        Some(Self {
            checkpoint: (signed == 1).then(|| checkpoint.to_vec()),
            shard: Shard::decode(shard)?,
        })
    }
}

struct HeldHead {
    held: Held,
    /// `None`: only on the shelf.
    body: Option<Box<Head>>,
}

/// A writer's signer record, kept while anything of that writer's is.
struct HeldSigner {
    held: Held,
    /// `None`: only on the shelf.
    body: Option<Vec<u8>>,
}

/// A writer's signer record on its way.
struct Asking {
    /// Who was asked.
    from: Id,
    /// When to ask again.
    again_at: u64,
    /// Times left to.
    left: u8,
    /// It has come and is being checked.
    checking: bool,
}

/// A holder bringing a shard up to date before answering.
struct CatchUp {
    branch: BranchRef,
    prefix: Prefix,
    asked: u32,
    /// The head's holders, asked only if the writer is slow.
    holders: Vec<Id>,
    hedge_at: u64,
    until: u64,
    waiting: Vec<(Id, u32, Key, u8, u64)>,
}

/// What a reader knows of a branch.
struct View {
    version: u64,
    time: u64,
    root: [u8; 32],
    depth: u8,
    learnt: u64,
    known: Known,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Head,
    Shard,
}

struct Reading {
    id: u32,
    branch: BranchRef,
    key: Key,
    phase: Phase,
    /// Questions out, by question id, and whether answered.
    asked: Vec<(Id, u32, bool)>,
    /// Others found, nearest last, to ask if those asked do not answer.
    candidates: Vec<Id>,
    /// When to also ask the next, if what was asked has not answered.
    hedge_at: u64,
    until: u64,
    retried: bool,
    best: Option<Read>,
}

impl Reading {
    /// Whether this is the question `to` was asked as `question`.
    fn asks(&self, to: &Id, question: u32) -> bool {
        self.asked.iter().any(|(t, q, _)| t == to && *q == question)
    }
}

enum Finding {
    Push(Message),
    Reader(u32, Phase),
    HolderHead(u32),
}

/// One device's part in keeping branches across the fleet.
pub struct Shards {
    me: Id,
    config: Config,
    owned: BTreeMap<[u8; 32], Owned>,
    heads: BTreeMap<BranchRef, HeldHead>,
    shards: BTreeMap<(BranchRef, Prefix), HeldShard>,
    held_bytes: usize,
    /// Bytes there are on the shelf, if there is one.
    shelf: Option<usize>,
    /// Counts looks at what is held, to tell the ones used last.
    looks: u64,
    /// Messages waiting for something from the shelf, or for a signing key.
    parked: VecDeque<(Id, Message)>,
    catch_ups: Vec<CatchUp>,
    /// Keys whose records were checked.
    signers: BTreeMap<Id, SignerPublic>,
    records: BTreeMap<Id, HeldSigner>,
    asking: BTreeMap<Id, Asking>,
    checked: BTreeSet<[u8; 32]>,
    views: BTreeMap<BranchRef, View>,
    reads: Vec<Reading>,
    finding: BTreeMap<u32, (dht::Key, Finding)>,
    /// Lookups of the last few minutes: key → devices nearest, and when.
    near: BTreeMap<dht::Key, (Vec<Id>, u64)>,
    next_id: u32,
    outbox: VecDeque<Out>,
    /// Messages to itself: a reader asks its own copies as it does others'.
    looped: VecDeque<Message>,
    events: VecDeque<Event>,
    to_sign: VecDeque<Checkpoint>,
    pushed: u64,
}

impl Shards {
    /// Nothing written, held or read yet.
    pub fn new(me: Id, config: Config) -> Self {
        Self {
            me,
            config,
            owned: BTreeMap::new(),
            heads: BTreeMap::new(),
            shards: BTreeMap::new(),
            held_bytes: 0,
            shelf: None,
            looks: 0,
            parked: VecDeque::new(),
            catch_ups: Vec::new(),
            signers: BTreeMap::new(),
            records: BTreeMap::new(),
            asking: BTreeMap::new(),
            checked: BTreeSet::new(),
            views: BTreeMap::new(),
            reads: Vec::new(),
            finding: BTreeMap::new(),
            near: BTreeMap::new(),
            next_id: 1,
            outbox: VecDeque::new(),
            looped: VecDeque::new(),
            events: VecDeque::new(),
            to_sign: VecDeque::new(),
            pushed: 0,
        }
    }

    fn next(&mut self) -> u32 {
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.next_id
    }

    /// Finds the devices nearest `key`: from a lookup of the last few
    /// minutes, or the DHT.
    fn find(&mut self, now: u64, key: dht::Key, purpose: Finding) {
        let tag = self.next();
        self.finding.insert(tag, (key, purpose));
        if let Some((nodes, at)) = self.near.get(&key)
            && now < at + NEAR_FOR
        {
            let nodes = nodes.clone();
            self.take_found(now, tag, &nodes);
        } else {
            self.outbox.push_back(Out::Find { tag, key });
        }
    }

    fn send(&mut self, to: Id, message: Message) {
        if to == self.me {
            self.looped.push_back(message);
        } else {
            self.outbox.push_back(Out::Send { to, message });
        }
    }

    /// Takes the messages to itself.
    fn turn(&mut self, now: u64) {
        while let Some(message) = self.looped.pop_front() {
            self.take(now, self.me, message);
        }
    }

    /// The next thing to do.
    pub fn poll(&mut self) -> Option<Out> {
        self.outbox.pop_front()
    }

    /// The next result.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// A checkpoint to sign: sign it and hand it to [`Shards::signed`]
    /// before writing again.
    pub fn poll_sign(&mut self) -> Option<Checkpoint> {
        self.to_sign.pop_front()
    }

    /// Bytes of others' heads and shards held.
    pub fn held_bytes(&self) -> usize {
        self.held_bytes
    }

    /// How many others' shards are held.
    pub fn shards_held(&self) -> usize {
        self.shards.len()
    }

    /// Whether it holds the shard of `branch` under `prefix`, and at
    /// which version.
    pub fn holds(&self, branch: &BranchRef, prefix: &Prefix) -> Option<u64> {
        self.shards
            .get(&(*branch, *prefix))
            .map(|shard| shard.held.version)
    }

    /// Tells it a writer's signing key, already checked.
    pub fn add_signer(&mut self, writer: Id, key: SignerPublic) {
        if self.signers.len() >= SIGNERS_AT_MOST && !self.signers.contains_key(&writer) {
            // Checked again from their records when next needed.
            self.signers.clear();
        }
        self.signers.insert(writer, key);
    }

    /// Hands over this device's own signer record, for
    /// [`Out::OwnSigner`].
    pub fn give_signer(&mut self, to: Id, record: Vec<u8>) {
        let writer = self.me;
        self.send(
            to,
            Message::SignerIs {
                writer,
                record: Some(record),
            },
        );
    }

    /// What [`Out::CheckSigner`] came to: the writer's key, if the record
    /// is good.
    pub fn signer_checked(
        &mut self,
        now: u64,
        writer: Id,
        record: Vec<u8>,
        key: Option<SignerPublic>,
    ) {
        let asked = self.asking.remove(&writer);
        let Some(key) = key else {
            match asked {
                Some(asked) => self.refuse(now, &writer, &asked.from),
                // The one held is no good any more.
                None => {
                    self.let_go(&Name::Signer(writer), true);
                    self.unpark(now);
                }
            }
            self.turn(now);
            return;
        };
        self.add_signer(writer, key);
        let copies = self.copies_held() + 1;
        if !self.records.contains_key(&writer)
            && !self.too_much(copies, self.held_bytes + record.len())
        {
            let mut held = Held::new(0, record.len(), self.pushed, u64::MAX);
            if self.shelf.is_some() {
                held.changed(now, 0);
            }
            self.held_bytes += record.len();
            self.records.insert(
                writer,
                HeldSigner {
                    held,
                    body: Some(record),
                },
            );
        }
        self.unpark(now);
        self.tidy_record(&writer);
        self.turn(now);
        self.trim();
    }

    /// Forgets which writers' keys were checked, because who may write has
    /// changed: each is checked again before it next counts.
    pub fn doubt_signers(&mut self) {
        self.signers.clear();
        self.checked.clear();
        self.views.clear();
    }

    /// Gives up on what `from` sent that needs `writer`'s key.
    fn refuse(&mut self, now: u64, writer: &Id, from: &Id) {
        let parked = core::mem::take(&mut self.parked);
        self.parked = parked
            .into_iter()
            .filter(|(sender, message)| {
                sender != from || self.signer_needed(sender, message) != Some(*writer)
            })
            .collect();
        // Others may have sent some that needs it too.
        self.unpark(now);
    }

    /// Whose signing key it takes to believe `message` from `from`; `None`:
    /// nobody's.
    fn signer_needed(&self, from: &Id, message: &Message) -> Option<Id> {
        let checkpoint = match message {
            Message::PushHead(head) => &head.checkpoint,
            Message::PushShard { checkpoint, .. } => checkpoint,
            Message::HeadIs {
                id,
                head: Some(head),
                ..
            } if self.catch_ups.iter().any(|c| c.asked == *id)
                || self.reads.iter().any(|r| r.asks(from, *id)) =>
            {
                &head.checkpoint
            }
            Message::ReadIs {
                id,
                item: Some(item),
            } if self.reads.iter().any(|r| r.asks(from, *id)) => item.checkpoint.as_ref()?,
            _ => return None,
        };
        let writer = Checkpoint::read(checkpoint)?.writer;
        (writer != *from && writer != self.me).then_some(writer)
    }

    /// Asks `from` for `writer`'s signer record, unless somebody has been.
    fn ask_signer(&mut self, now: u64, writer: Id, from: Id) {
        if self.asking.contains_key(&writer) {
            return;
        }
        self.asking.insert(
            writer,
            Asking {
                from,
                again_at: now + self.ask_signer_every(),
                left: ASK_SIGNER_TIMES - 1,
                checking: false,
            },
        );
        self.send(from, Message::GetSigner { writer });
    }

    fn ask_signer_every(&self) -> u64 {
        self.config.answer_within / 2
    }

    /// Whether `writer`'s key is known; if not, sees to it that it will be,
    /// or that `from` is given up on.
    fn know_signer(&mut self, now: u64, writer: Id, from: Id) -> bool {
        if self.signers.contains_key(&writer) {
            return true;
        }
        let record = self.records.get(&writer).map(|record| record.body.clone());
        match record {
            None => self.ask_signer(now, writer, from),
            Some(None) => self.fetch(&Name::Signer(writer)),
            Some(Some(record)) => {
                let checking = self
                    .outbox
                    .iter()
                    .any(|out| matches!(out, Out::CheckSigner { writer: w, .. } if *w == writer));
                if !checking {
                    self.outbox.push_back(Out::CheckSigner { writer, record });
                }
            }
        }
        false
    }

    /// Whether anything of `writer`'s is held.
    fn holds_any(&self, writer: &Id) -> bool {
        let first = BranchRef {
            writer: *writer,
            branch: [0; 32],
        };
        let last = BranchRef {
            writer: *writer,
            branch: [0xff; 32],
        };
        self.heads.range(first..=last).next().is_some()
            || self
                .shards
                .range((first, Prefix::ALL)..)
                .next()
                .is_some_and(|((branch, _), _)| branch.writer == *writer)
    }

    /// Lets a writer's record go with the last of its copies.
    fn tidy_record(&mut self, writer: &Id) {
        if self.records.contains_key(writer) && !self.holds_any(writer) {
            self.let_go(&Name::Signer(*writer), true);
        }
    }

    /// A copy of `writer`'s is held, so its record should be too: `from`
    /// has it.
    fn want_record(&mut self, now: u64, writer: Id, from: Id) {
        if self.holds_any(&writer) && !self.records.contains_key(&writer) {
            self.ask_signer(now, writer, from);
        }
    }

    fn copies_held(&self) -> usize {
        self.heads.len() + self.shards.len() + self.records.len()
    }

    // --- Writing -------------------------------------------------------

    /// One of this device's branches, as it stands.
    pub fn branch(&self, branch: &[u8; 32]) -> Option<&Shard> {
        self.owned.get(branch).map(|owned| &owned.tree)
    }

    /// This device's branches: each one's version and what is in it.
    pub fn branches(&self) -> impl Iterator<Item = (&[u8; 32], u64, &Shard)> {
        self.owned
            .iter()
            .map(|(branch, owned)| (branch, owned.version, &owned.tree))
    }

    /// Puts back a branch of this device's as it was at `version`, before a
    /// restart. It is signed and pushed again.
    pub fn restore(&mut self, branch: [u8; 32], version: u64, tree: Shard) {
        let depth = Owned::depth_for(&tree, self.config.shard_items, self.config.shard_bytes);
        self.owned.insert(
            branch,
            Owned {
                tree,
                version,
                signed: 0,
                signed_at: 0,
                checkpoint: None,
                depth,
                updates: VecDeque::new(),
                update_bytes: 0,
                dirty: Owned::all_dirty(depth),
                pushed: BTreeMap::new(),
                sign_due: false,
            },
        );
    }

    /// Takes this device's branches out, to put into another with
    /// [`Shards::restore`].
    pub fn into_branches(self) -> impl Iterator<Item = ([u8; 32], u64, Shard)> {
        self.owned
            .into_iter()
            .map(|(branch, owned)| (branch, owned.version, owned.tree))
    }

    /// Whether there is a checkpoint to sign.
    pub fn wants_signature(&self) -> bool {
        !self.to_sign.is_empty()
    }

    /// Makes `changes` to this device's branch `branch`. Returns the
    /// version they bring it to, or `None` if they change nothing.
    ///
    /// They have to be somewhere that outlasts a restart, together with the
    /// version, before the next [`Shards::poll_sign`]: a version signed
    /// twice for different contents would have others keep the wrong one.
    pub fn write(
        &mut self,
        branch: [u8; 32],
        changes: impl IntoIterator<Item = Change>,
    ) -> Option<u64> {
        let (items, bytes) = (self.config.shard_items, self.config.shard_bytes);
        let owned = self.owned.entry(branch).or_insert_with(|| Owned {
            tree: Shard::new(),
            version: 0,
            signed: 0,
            signed_at: 0,
            checkpoint: None,
            depth: 0,
            updates: VecDeque::new(),
            update_bytes: 0,
            dirty: BTreeMap::new(),
            pushed: BTreeMap::new(),
            sign_due: false,
        });
        // What it says already is no change, and costs no signature.
        let changes = by_key(changes.into_iter().map(|change| match change {
            Change::Set(key, value) => (key, Some(value)),
            Change::Remove(key) => (key, None),
        }));
        let changes: Vec<Change> = changes
            .into_iter()
            .filter(|(key, value)| owned.tree.get(key) != value.as_deref())
            .map(|(key, value)| match value {
                Some(value) => Change::Set(key, value),
                None => Change::Remove(key),
            })
            .collect();
        if changes.is_empty() {
            return None;
        }
        let mut update = owned.tree.write(changes)?;
        owned.version += 1;
        let depth = Owned::depth_for(&owned.tree, items, bytes);
        if depth > owned.depth || depth + 1 < owned.depth {
            // Cut afresh: every shard goes out again, and old updates are
            // of no use to holders of the old cut.
            owned.depth = depth;
            owned.dirty = Owned::all_dirty(depth);
            owned.pushed.clear();
            owned.updates.clear();
            owned.update_bytes = 0;
        } else {
            for key in update.keys() {
                owned
                    .dirty
                    .entry(Prefix::of(key, owned.depth as usize))
                    .or_default()
                    .insert(*key);
            }
        }
        update.limit(owned.depth.max(1) as usize);
        owned.update_bytes += update.encoded_len() + 12;
        owned.updates.push_back((owned.version, update));
        while owned.update_bytes > self.config.updates_at_most && owned.updates.len() > 1 {
            let (_, old) = owned.updates.pop_front().expect("more than one");
            owned.update_bytes -= old.encoded_len() + 12;
        }
        Some(owned.version)
    }

    /// Hands back a checkpoint from [`Shards::poll_sign`], signed, and
    /// pushes the head and the shards that changed.
    pub fn signed(&mut self, now: u64, bytes: Vec<u8>) {
        let Some(checkpoint) = Checkpoint::read(&bytes) else {
            return;
        };
        let Some(owned) = self.owned.get_mut(&checkpoint.branch) else {
            return;
        };
        owned.sign_due = false;
        if checkpoint.version != owned.version || checkpoint.root != owned.tree.root().hash() {
            // Written to since: sign again later.
            return;
        }
        let previous = owned.signed;
        owned.signed = owned.version;
        owned.signed_at = now;
        owned.checkpoint = Some(bytes);
        let branch = BranchRef {
            writer: self.me,
            branch: checkpoint.branch,
        };
        // Made now: the branch may be written to again before the holders
        // are found. A shard whose holders have it as last pushed gets only
        // its changed items and new witness; any other goes out whole.
        let dirty = core::mem::take(&mut owned.dirty);
        let checkpoint = owned.checkpoint.clone().expect("just set");
        let root = checkpoint_root(&checkpoint);
        let mut pushes = Vec::new();
        for (prefix, keys) in dirty {
            let Some(shard) = owned.tree.cut(prefix) else {
                continue;
            };
            let message = match owned.pushed.get(&prefix) {
                Some(&base) if !keys.is_empty() => Message::PushChanges {
                    branch,
                    prefix,
                    base,
                    version: owned.version,
                    root,
                    witness: shard.witness().to_vec(),
                    changes: keys
                        .iter()
                        .map(|key| (*key, shard.get(key).map(<[u8]>::to_vec)))
                        .collect(),
                },
                _ => Message::PushShard {
                    checkpoint: checkpoint.clone(),
                    shard,
                },
            };
            owned.pushed.insert(prefix, owned.version);
            pushes.push((branch.shard_key(&prefix), message));
        }
        // Holders already have the updates up to the last checkpoint.
        let head = owned.head().expect("just signed").since(previous);
        self.find(
            now,
            branch.head_key(),
            Finding::Push(Message::PushHead(head)),
        );
        for (key, message) in pushes {
            self.find(now, key, Finding::Push(message));
        }
    }

    // --- Reading -------------------------------------------------------

    /// Reads the item at `key` of `branch`; the result comes as an
    /// [`Event::Read`] with the id returned.
    pub fn read(&mut self, now: u64, branch: BranchRef, key: Key) -> u32 {
        let id = self.next();
        let fresh = self
            .views
            .get(&branch)
            .is_some_and(|view| now < view.learnt + self.config.fresh_for);
        self.reads.push(Reading {
            id,
            branch,
            key,
            phase: Phase::Head,
            asked: Vec::new(),
            candidates: Vec::new(),
            hedge_at: now,
            until: now,
            retried: false,
            best: None,
        });
        self.ask(now, id, if fresh { Phase::Shard } else { Phase::Head });
        self.turn(now);
        id
    }

    /// Starts a phase of a read: finds whom to ask (from the lookups of
    /// the last few minutes, or the DHT), and asks.
    fn ask(&mut self, now: u64, id: u32, phase: Phase) {
        let (answer_within, hedge_after) = (self.config.answer_within, self.config.hedge_after);
        let Some(reading) = self.reads.iter_mut().find(|r| r.id == id) else {
            return;
        };
        reading.phase = phase;
        reading.asked.clear();
        reading.candidates.clear();
        // For an item, a holder may first have to catch up.
        let wait = if phase == Phase::Shard { 4 } else { 1 };
        reading.until = now + wait * answer_within;
        reading.hedge_at = now + hedge_after;
        let (branch, key) = (reading.branch, reading.key);
        let target = match phase {
            Phase::Head => {
                // The writer, if it is up, has the newest.
                self.question(id, branch.writer);
                branch.head_key()
            }
            Phase::Shard => {
                let Some(view) = self.views.get(&branch) else {
                    return;
                };
                branch.shard_key(&Prefix::of(&key, view.depth as usize))
            }
        };
        self.find(now, target, Finding::Reader(id, phase));
    }

    /// The devices nearest what a read looks for: asks the first few and
    /// keeps the rest in case they do not answer.
    fn candidates(&mut self, now: u64, id: u32, phase: Phase, nodes: &[Id]) {
        let me = self.me;
        let Some(reading) = self
            .reads
            .iter_mut()
            .find(|r| r.id == id && r.phase == phase)
        else {
            return;
        };
        let (branch, key) = (reading.branch, reading.key);
        let writer = branch.writer;
        // Nearest last, to be popped first.
        reading.candidates = nodes
            .iter()
            .rev()
            .copied()
            .filter(|n| *n != me && *n != writer)
            .collect();
        // Lookups sometimes stop short of the nearest devices: when none
        // found holds the shard, the writer, which holds everything.
        if phase == Phase::Shard {
            reading.candidates.insert(0, writer);
        }
        // Nearest of all is a copy held here.
        let here = match phase {
            Phase::Head => self.heads.contains_key(&branch),
            Phase::Shard => self.views.get(&branch).is_some_and(|view| {
                let prefix = Prefix::of(&key, view.depth as usize);
                self.shards.contains_key(&(branch, prefix))
            }),
        };
        if here {
            reading.candidates.push(me);
        }
        // For a head, the writer goes first; others only if it is slow.
        if phase == Phase::Shard || now >= reading.hedge_at {
            for _ in 0..self.config.ask {
                self.ask_next(id);
            }
        }
        self.settle(now, id);
    }

    /// Asks the next device found for a read; `false` if none are left.
    fn ask_next(&mut self, id: u32) -> bool {
        let Some(to) = self
            .reads
            .iter_mut()
            .find(|r| r.id == id)
            .and_then(|r| r.candidates.pop())
        else {
            return false;
        };
        self.question(id, to);
        true
    }

    /// Sends `to` this read's question for its phase.
    fn question(&mut self, id: u32, to: Id) {
        let question = self.next();
        let Some(reading) = self.reads.iter_mut().find(|r| r.id == id) else {
            return;
        };
        reading.asked.push((to, question, false));
        let (branch, key, phase) = (reading.branch, reading.key, reading.phase);
        let view = self.views.get(&branch);
        let message = match phase {
            Phase::Head => Message::GetHead {
                id: question,
                branch,
                since: u64::MAX,
                have: view.map_or(0, |view| view.version),
            },
            Phase::Shard => {
                let Some(view) = view else {
                    return;
                };
                Message::Read {
                    id: question,
                    branch,
                    key,
                    depth: view.depth,
                    known: view.known.depth_for(&key) as u8,
                    version: view.version,
                }
            }
        };
        self.send(to, message);
    }

    /// Hands back the devices nearest a key, nearest first, for the
    /// [`Out::Find`] with this tag.
    pub fn found(&mut self, now: u64, tag: u32, nodes: &[Id]) {
        self.take_found(now, tag, nodes);
        self.turn(now);
    }

    fn take_found(&mut self, now: u64, tag: u32, nodes: &[Id]) {
        let Some((key, purpose)) = self.finding.remove(&tag) else {
            return;
        };
        if !nodes.is_empty() {
            if self.near.len() >= NEAR_AT_MOST && !self.near.contains_key(&key) {
                self.near.clear();
            }
            self.near.insert(key, (nodes.to_vec(), now));
        }
        let copies = self.config.copies;
        let me = self.me;
        match purpose {
            Finding::Push(message) => {
                for to in nodes.iter().filter(|n| **n != me).take(copies) {
                    self.pushed += 1;
                    self.send(*to, message.clone());
                }
            }
            Finding::Reader(id, phase) => self.candidates(now, id, phase, nodes),
            Finding::HolderHead(asked) => {
                let Some(catch_up) = self.catch_ups.iter_mut().find(|c| c.asked == asked) else {
                    return;
                };
                let writer = catch_up.branch.writer;
                catch_up.holders = nodes
                    .iter()
                    .copied()
                    .filter(|n| *n != me && *n != writer)
                    .take(copies)
                    .collect();
                if now >= catch_up.hedge_at {
                    self.ask_head_holders(asked);
                }
            }
        }
    }

    /// What a checkpoint from `from` says, if that is its writer or its
    /// writer signed it.
    fn signed_by_writer(&mut self, from: &Id, bytes: &[u8]) -> Option<Checkpoint> {
        let says = Checkpoint::read(bytes)?;
        if says.writer == *from {
            return Some(says);
        }
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        if self.checked.contains(&digest) {
            return Some(says);
        }
        let key = self.signers.get(&says.writer)?;
        let checkpoint = Checkpoint::verify(bytes, key)?;
        if self.checked.len() >= 256 {
            self.checked.clear();
        }
        self.checked.insert(digest);
        Some(checkpoint)
    }

    /// Learns a newer head, if it checks out.
    fn learn_head(&mut self, now: u64, from: &Id, branch: BranchRef, head: &Head) {
        let Some(says) = self.signed_by_writer(from, &head.checkpoint) else {
            return;
        };
        if says.writer != branch.writer || says.branch != branch.branch {
            return;
        }
        let newer = self
            .views
            .get(&branch)
            .is_none_or(|view| says.version > view.version);
        if newer {
            if self.views.len() >= self.config.views_at_most
                && !self.views.contains_key(&branch)
                && let Some(oldest) = self
                    .views
                    .iter()
                    .filter(|(b, _)| !self.reads.iter().any(|r| r.branch == **b))
                    .min_by_key(|(_, view)| view.learnt)
                    .map(|(b, _)| *b)
            {
                self.views.remove(&oldest);
            }
            self.views.insert(
                branch,
                View {
                    version: says.version,
                    time: says.time,
                    root: says.root,
                    depth: head.depth,
                    learnt: now,
                    known: Known::new(says.root, self.config.known_at_most),
                },
            );
        } else if let Some(view) = self.views.get_mut(&branch)
            && says.version == view.version
        {
            view.learnt = now;
        }
    }

    /// Checks an item a holder gave, and keeps it if better than the best
    /// so far. `false` if it did not check out.
    fn take_item(&mut self, from: &Id, id: u32, item: Item) -> bool {
        let Some(reading) = self.reads.iter().find(|r| r.id == id) else {
            return false;
        };
        let (branch, key) = (reading.branch, reading.key);
        let (version, root, time) = match &item.checkpoint {
            Some(bytes) => {
                let Some(says) = self.signed_by_writer(from, bytes) else {
                    return false;
                };
                if says.writer != branch.writer || says.branch != branch.branch {
                    return false;
                }
                (says.version, says.root, says.time)
            }
            None => {
                let Some(view) = self.views.get(&branch) else {
                    return false;
                };
                (view.version, view.root, view.time)
            }
        };
        let value = item.value.as_deref();
        let ok = match self.views.get_mut(&branch) {
            Some(view) if view.version == version && view.root == root => {
                item.proof.check(&mut view.known, &key, value)
            }
            _ => item.proof.verify(&root, &key, value),
        };
        if !ok {
            return false;
        }
        let read = Read {
            branch,
            key,
            value: item.value,
            version,
            time,
            newest: true,
        };
        if let Some(reading) = self.reads.iter_mut().find(|r| r.id == id)
            && reading
                .best
                .as_ref()
                .is_none_or(|best| best.version < read.version)
        {
            reading.best = Some(read);
        }
        true
    }

    /// Moves a read on once it has what it needs, or everyone asked has
    /// answered, or time is up.
    fn settle(&mut self, now: u64, id: u32) {
        let answer_within = self.config.answer_within;
        let Some(at) = self.reads.iter().position(|r| r.id == id) else {
            return;
        };
        let reading = &self.reads[at];
        let branch = reading.branch;
        let late = now >= reading.until;
        let done = |to: &Id| reading.asked.iter().any(|(t, _, d)| t == to && *d);
        let all_in = !reading.asked.is_empty() && reading.asked.iter().all(|(_, _, d)| *d);
        match reading.phase {
            Phase::Head => {
                // The writer's answer is the newest there is; without it,
                // wait for everyone asked.
                let holders_in = reading.asked.iter().any(|(t, _, _)| *t != branch.writer)
                    && reading
                        .asked
                        .iter()
                        .all(|(t, _, d)| *d || *t == branch.writer);
                if !(done(&branch.writer) || holders_in || late) {
                    return;
                }
                let written = done(&branch.writer);
                if self.views.contains_key(&branch) {
                    self.ask(now, id, Phase::Shard);
                } else if written || late || !self.ask_next(id) {
                    // The writer has no such branch, or nobody has it.
                    self.finish(at);
                }
            }
            Phase::Shard => {
                let newest = self.views.get(&branch).map_or(0, |view| view.version);
                if reading
                    .best
                    .as_ref()
                    .is_some_and(|best| best.version >= newest)
                {
                    self.finish(at);
                    return;
                }
                if !(all_in || late) {
                    return;
                }
                let (nothing, retried) = (reading.best.is_none(), reading.retried);
                if self.ask_next(id) {
                    if let Some(reading) = self.reads.iter_mut().find(|r| r.id == id) {
                        // A holder may be catching up first.
                        reading.until = now + 4 * answer_within;
                    }
                } else if nothing && !retried {
                    // The branch may have been cut afresh, or the holders
                    // moved: ask for the head and look them up again.
                    self.reads[at].retried = true;
                    let depth = self.views.get(&branch).map_or(0, |view| view.depth);
                    let key = branch.shard_key(&Prefix::of(&self.reads[at].key, depth as usize));
                    self.near.remove(&key);
                    self.near.remove(&branch.head_key());
                    self.ask(now, id, Phase::Head);
                } else {
                    self.finish(at);
                }
            }
        }
    }

    fn finish(&mut self, at: usize) {
        let reading = self.reads.swap_remove(at);
        let mut result = reading.best;
        if let (Some(read), Some(view)) = (&mut result, self.views.get(&reading.branch)) {
            read.newest = read.version >= view.version;
        }
        self.events.push_back(Event::Read {
            id: reading.id,
            result,
        });
    }

    // --- Holding -------------------------------------------------------

    fn held(&mut self, name: &Name) -> Option<&mut Held> {
        match name {
            Name::Head(branch) => self.heads.get_mut(branch).map(|head| &mut head.held),
            Name::Shard(branch, prefix) => self
                .shards
                .get_mut(&(*branch, *prefix))
                .map(|shard| &mut shard.held),
            Name::Signer(writer) => self.records.get_mut(writer).map(|record| &mut record.held),
        }
    }

    /// Every copy held, which leaves out signer records: what, its
    /// particulars, and whether it is in memory.
    fn copies(&self) -> impl Iterator<Item = (Name, &Held, bool)> {
        let heads = self
            .heads
            .iter()
            .map(|(branch, head)| (Name::Head(*branch), &head.held, head.body.is_some()));
        let shards = self.shards.iter().map(|((branch, prefix), shard)| {
            (
                Name::Shard(*branch, *prefix),
                &shard.held,
                shard.body.is_some(),
            )
        });
        heads.chain(shards)
    }

    /// Whether `copies` of `bytes` altogether are more than may be held.
    fn too_much(&self, copies: usize, bytes: usize) -> bool {
        copies > self.config.copies_at_most
            || match self.shelf {
                None => bytes > self.config.hold_at_most,
                Some(room) => bytes + copies * SHELF_OVERHEAD > room,
            }
    }

    /// Stops holding something. `on_shelf`: and takes it off the shelf.
    /// With the last copy of a writer's goes its signer record.
    fn let_go(&mut self, name: &Name, on_shelf: bool) {
        let (held, writer) = match name {
            Name::Head(branch) => (
                self.heads.remove(branch).map(|head| head.held),
                Some(branch.writer),
            ),
            Name::Shard(branch, prefix) => (
                self.shards
                    .remove(&(*branch, *prefix))
                    .map(|shard| shard.held),
                Some(branch.writer),
            ),
            Name::Signer(writer) => (self.records.remove(writer).map(|record| record.held), None),
        };
        if let Some(held) = held {
            self.held_bytes -= held.bytes;
            if on_shelf && held.shelved {
                self.outbox.push_back(Out::Forget {
                    name: name.encode(),
                });
            }
        }
        if let Some(writer) = writer
            && self.records.contains_key(&writer)
            && !self.holds_any(&writer)
        {
            self.let_go(&Name::Signer(writer), on_shelf);
        }
    }

    fn make_room(&mut self) {
        while self.too_much(self.copies_held(), self.held_bytes) {
            let Some(oldest) = self
                .copies()
                .min_by_key(|(_, held, _)| held.pushed)
                .map(|(name, _, _)| name)
            else {
                return;
            };
            self.let_go(&oldest, true);
        }
    }

    /// Puts in place what is now held under `name`, its body already there.
    fn take_in(&mut self, now: u64, old: Option<Held>, name: &Name) {
        let (shelf, keep_after) = (self.shelf.is_some(), self.config.keep_after);
        let held = self.held(name).expect("just put there");
        let bytes = held.bytes;
        if let Some(old) = &old {
            held.shelved = old.shelved;
            held.keep_at = old.keep_at;
        }
        if shelf {
            held.changed(now, keep_after);
        }
        self.held_bytes += bytes;
        self.held_bytes -= old.map_or(0, |old| old.bytes);
        self.make_room();
    }

    // --- The shelf -----------------------------------------------------

    /// There is a shelf, with `room` bytes, and this on it from before.
    /// What is held goes there from now on.
    pub fn shelve(&mut self, now: u64, room: usize, found: Vec<Shelved>) {
        self.shelf = Some(room);
        let (every, count) = (self.config.republish_every, found.len() as u64 + 1);
        for (i, Shelved { name, note, len }) in found.into_iter().enumerate() {
            let read = Name::decode(&name).zip(
                note.split_first_chunk::<8>()
                    .map(|(version, signed)| (u64::from_be_bytes(*version), *signed == [1])),
            );
            let Some((known, (version, signed))) = read else {
                self.outbox.push_back(Out::Forget { name });
                continue;
            };
            if let Some(held) = self.held(&known) {
                // Pushed since: what is in memory goes in its place.
                held.shelved = true;
                continue;
            }
            self.pushed += 1;
            let mut held = Held::new(
                version,
                len,
                self.pushed,
                // Not all at once.
                now + every * (i as u64 + 1) / count,
            );
            held.signed = signed;
            held.shelved = true;
            self.held_bytes += len;
            match known {
                Name::Head(branch) => {
                    self.heads.insert(branch, HeldHead { held, body: None });
                }
                Name::Shard(branch, prefix) => {
                    self.shards
                        .insert((branch, prefix), HeldShard { held, body: None });
                }
                Name::Signer(writer) => {
                    self.records.insert(writer, HeldSigner { held, body: None });
                }
            }
        }
        for writer in self.records.keys().copied().collect::<Vec<_>>() {
            self.tidy_record(&writer);
        }
        for held in self
            .heads
            .values_mut()
            .map(|head| (&mut head.held, head.body.is_some()))
            .chain(
                self.shards
                    .values_mut()
                    .map(|shard| (&mut shard.held, shard.body.is_some())),
            )
            .chain(
                self.records
                    .values_mut()
                    .map(|record| (&mut record.held, record.body.is_some())),
            )
            .filter_map(|(held, in_memory)| in_memory.then_some(held))
        {
            held.keep_at = Some(now);
        }
        self.make_room();
    }

    /// The shelf turns out to have only this much room, or has more.
    pub fn shelf_room(&mut self, room: usize) {
        if self.shelf.is_some() {
            self.shelf = Some(room);
            self.make_room();
        }
    }

    /// The shelf is gone, with what is on it.
    pub fn unshelve(&mut self, now: u64) {
        self.shelf = None;
        let gone: Vec<Name> = self
            .copies()
            .filter(|(_, _, in_memory)| !in_memory)
            .map(|(name, _, _)| name)
            .chain(
                self.records
                    .iter()
                    .filter(|(_, record)| record.body.is_none())
                    .map(|(writer, _)| Name::Signer(*writer)),
            )
            .collect();
        for name in gone {
            self.let_go(&name, false);
        }
        for held in self
            .heads
            .values_mut()
            .map(|head| &mut head.held)
            .chain(self.shards.values_mut().map(|shard| &mut shard.held))
            .chain(self.records.values_mut().map(|record| &mut record.held))
        {
            held.shelved = false;
            held.keep_at = None;
            held.loading = false;
        }
        self.outbox.retain(|out| {
            !matches!(
                out,
                Out::Keep { .. } | Out::Forget { .. } | Out::Fetch { .. }
            )
        });
        self.make_room();
        self.unpark(now);
    }

    /// Whether what is held is kept on a shelf.
    pub fn has_shelf(&self) -> bool {
        self.shelf.is_some()
    }

    /// What an [`Out::Fetch`] asked for; `None`: it is not there, or not
    /// whole.
    pub fn fetched(&mut self, now: u64, name: &[u8], contents: Option<Vec<u8>>) {
        let Some(name) = Name::decode(name) else {
            return;
        };
        let Some(held) = self.held(&name) else {
            return;
        };
        held.loading = false;
        let version = held.version;
        let contents = contents.unwrap_or_default();
        let there = match &name {
            Name::Head(branch) => {
                let head = self.heads.get_mut(branch).expect("held");
                if head.body.is_none() {
                    head.body = Head::decode(&contents)
                        .map(|(head, _)| Box::new(head))
                        .filter(|head| head.says().is_some_and(|c| c.version == version));
                }
                head.body.is_some()
            }
            Name::Shard(branch, prefix) => {
                let shard = self.shards.get_mut(&(*branch, *prefix)).expect("held");
                if shard.body.is_none() {
                    shard.body = ShardBody::decode(&contents)
                        .filter(|body| body.shard.prefix() == *prefix)
                        .filter(|body| body.checkpoint.is_some() == shard.held.signed)
                        .map(Box::new);
                }
                shard.body.is_some()
            }
            Name::Signer(writer) => {
                let record = self.records.get_mut(writer).expect("held");
                if record.body.is_none() && !contents.is_empty() {
                    record.body = Some(contents);
                }
                record.body.is_some()
            }
        };
        if !there {
            self.let_go(&name, true);
        }
        self.look_at(&name);
        self.unpark(now);
        self.turn(now);
        self.republish(now);
        self.trim();
    }

    /// Messages that waited for the shelf are taken again; what one still
    /// lacks it waits for again.
    fn unpark(&mut self, now: u64) {
        for (from, message) in core::mem::take(&mut self.parked) {
            self.take(now, from, message);
        }
    }

    fn look_at(&mut self, name: &Name) {
        self.looks = self.looks.max(self.pushed) + 1;
        let look = self.looks;
        if let Some(held) = self.held(name) {
            held.used = look;
        }
    }

    /// Asks the shelf for something held, unless it has been.
    fn fetch(&mut self, name: &Name) {
        if let Some(held) = self.held(name)
            && !core::mem::replace(&mut held.loading, true)
        {
            self.outbox.push_back(Out::Fetch {
                name: name.encode(),
            });
        }
    }

    /// What taking `message` needs of what is held.
    fn needs(&self, message: &Message) -> Vec<Name> {
        let mut needs = Vec::new();
        match message {
            Message::PushHead(head) => {
                // To add to the updates held.
                if let Some(says) = head.says() {
                    let branch = BranchRef {
                        writer: says.writer,
                        branch: says.branch,
                    };
                    if self
                        .heads
                        .get(&branch)
                        .is_some_and(|h| h.held.version < says.version)
                    {
                        needs.push(Name::Head(branch));
                    }
                }
            }
            Message::PushShard { checkpoint, shard } => {
                // Only to add a signature to the version held.
                if let Some(says) = Checkpoint::read(checkpoint) {
                    let branch = BranchRef {
                        writer: says.writer,
                        branch: says.branch,
                    };
                    if self
                        .shards
                        .get(&(branch, shard.prefix()))
                        .is_some_and(|s| s.held.version == says.version && !s.held.signed)
                    {
                        needs.push(Name::Shard(branch, shard.prefix()));
                    }
                }
            }
            Message::GetHead { branch, .. } => needs.push(Name::Head(*branch)),
            Message::GetSigner { writer } => needs.push(Name::Signer(*writer)),
            Message::HeadIs { id, .. } => {
                if let Some(catch_up) = self.catch_ups.iter().find(|c| c.asked == *id) {
                    needs.push(Name::Shard(catch_up.branch, catch_up.prefix));
                }
            }
            Message::Read {
                branch,
                key,
                depth,
                version,
                ..
            } if *depth as usize <= MAX_DEPTH => {
                let prefix = Prefix::of(key, *depth as usize);
                if let Some(shard) = self.shards.get(&(*branch, prefix)) {
                    needs.push(Name::Shard(*branch, prefix));
                    if shard.held.version < *version {
                        needs.push(Name::Head(*branch));
                    }
                }
            }
            Message::PushChanges { branch, prefix, .. } => {
                needs.push(Name::Shard(*branch, *prefix));
            }
            _ => {}
        }
        needs
    }

    /// Puts something held on the shelf, as it is now.
    fn keep(&mut self, name: &Name) {
        let contents = match name {
            Name::Head(branch) => self
                .heads
                .get(branch)
                .and_then(|head| head.body.as_ref())
                .map(|head| {
                    let mut out = Vec::with_capacity(head.len());
                    head.encode(&mut out);
                    out
                }),
            Name::Shard(branch, prefix) => self
                .shards
                .get(&(*branch, *prefix))
                .and_then(|shard| shard.body.as_ref())
                .map(|body| body.encode()),
            Name::Signer(writer) => self
                .records
                .get(writer)
                .and_then(|record| record.body.clone()),
        };
        let (Some(contents), Some(held)) = (contents, self.held(name)) else {
            return;
        };
        held.shelved = true;
        held.keep_at = None;
        let note = held.note();
        self.outbox.push_back(Out::Keep {
            name: name.encode(),
            note,
            contents,
        });
    }

    /// With a shelf, lets what was used longest ago be only there, until
    /// what is in memory is within bounds.
    fn trim(&mut self) {
        if self.shelf.is_none() {
            return;
        }
        // Signer records are needed once in a while, and the keys in them
        // are remembered.
        let records: Vec<Id> = self
            .records
            .iter()
            .filter(|(_, record)| record.body.is_some())
            .map(|(writer, _)| *writer)
            .collect();
        for writer in records {
            if self.records[&writer].held.keep_at.is_some() {
                self.keep(&Name::Signer(writer));
            }
            self.records.get_mut(&writer).expect("listed").body = None;
        }
        // Being caught up for somebody: about to be needed.
        let busy: Vec<Name> = self
            .catch_ups
            .iter()
            .map(|c| Name::Shard(c.branch, c.prefix))
            .collect();
        loop {
            let (mut bytes, mut oldest) = (0, None::<(u64, Name)>);
            for (name, held, in_memory) in self.copies() {
                if in_memory {
                    bytes += held.bytes;
                    if oldest.is_none_or(|(used, _)| held.used < used) && !busy.contains(&name) {
                        oldest = Some((held.used, name));
                    }
                }
            }
            let Some((_, name)) = oldest else { return };
            if bytes <= self.config.in_memory_at_most {
                return;
            }
            if self.held(&name).is_some_and(|held| held.keep_at.is_some()) {
                self.keep(&name);
            }
            match &name {
                Name::Head(branch) => self.heads.get_mut(branch).expect("held").body = None,
                Name::Shard(branch, prefix) => {
                    self.shards.get_mut(&(*branch, *prefix)).expect("held").body = None;
                }
                Name::Signer(_) => {}
            }
        }
    }

    // --- Holding, continued --------------------------------------------

    fn hold_head(&mut self, now: u64, from: Id, head: Head) {
        let Some(says) = head.says() else {
            return;
        };
        // From anyone but the writer, only with the writer's signature.
        if self.signed_by_writer(&from, &head.checkpoint).is_none() {
            return;
        }
        let branch = BranchRef {
            writer: says.writer,
            branch: says.branch,
        };
        let every = self.config.republish_every;
        if let Some(HeldHead { held, .. }) = self.heads.get_mut(&branch)
            && held.version >= says.version
        {
            if held.version == says.version {
                // Someone else is republishing it: no need to as well.
                held.republish_at = now + every;
            }
            return;
        }
        // Pushed are the updates since the last checkpoint: added to those
        // held if they follow on, in place of them if not.
        let mut head = head;
        if let Some(old) = self.heads.get(&branch)
            && let Some(body) = &old.body
            && body.depth == head.depth
            && head
                .updates
                .first()
                .is_some_and(|(first, _)| *first == old.held.version + 1)
        {
            let mut updates = body.updates.clone();
            updates.append(&mut head.updates);
            let mut bytes: usize = updates.iter().map(|(_, u)| 12 + u.encoded_len()).sum();
            let mut drop = 0;
            while bytes > self.config.updates_at_most && drop + 1 < updates.len() {
                bytes -= 12 + updates[drop].1.encoded_len();
                drop += 1;
            }
            updates.drain(..drop);
            head.updates = updates;
        }
        let bytes = head.len();
        if self.too_much(1, bytes) {
            return;
        }
        self.pushed += 1;
        let old = self.heads.insert(
            branch,
            HeldHead {
                held: Held::new(says.version, bytes, self.pushed, now + every),
                body: Some(Box::new(head)),
            },
        );
        self.take_in(now, old.map(|old| old.held), &Name::Head(branch));
        self.want_record(now, branch.writer, from);
    }

    fn hold_shard(&mut self, now: u64, from: Id, checkpoint: Vec<u8>, shard: Shard) {
        let Some(says) = Checkpoint::read(&checkpoint) else {
            return;
        };
        if shard.root().hash() != says.root {
            return;
        }
        // From anyone but the writer, only with the writer's signature.
        if self.signed_by_writer(&from, &checkpoint).is_none() {
            return;
        }
        let branch = BranchRef {
            writer: says.writer,
            branch: says.branch,
        };
        let key = (branch, shard.prefix());
        let every = self.config.republish_every;
        let (shelf, keep_after) = (self.shelf.is_some(), self.config.keep_after);
        if let Some(HeldShard { held, body }) = self.shards.get_mut(&key)
            && held.version >= says.version
        {
            if held.version == says.version {
                if let Some(body) = body
                    && body.checkpoint.is_none()
                {
                    body.checkpoint = Some(checkpoint);
                    held.signed = true;
                    if shelf {
                        held.changed(now, keep_after);
                    }
                }
                // Someone else is republishing it: no need to as well.
                held.republish_at = now + every;
            }
            return;
        }
        let bytes = shard.encoded_len() + CHECKPOINT_LEN;
        if self.too_much(1, bytes) {
            return;
        }
        self.pushed += 1;
        let old = self.shards.insert(
            key,
            HeldShard {
                held: Held::new(says.version, bytes, self.pushed, now + every),
                body: Some(Box::new(ShardBody {
                    checkpoint: Some(checkpoint),
                    shard,
                })),
            },
        );
        self.take_in(now, old.map(|old| old.held), &Name::Shard(key.0, key.1));
        self.want_record(now, branch.writer, from);
        // Readers waiting on this shard get it now.
        if let Some(at) = self
            .catch_ups
            .iter()
            .position(|c| c.branch == branch && c.prefix == key.1)
        {
            let catch_up = self.catch_ups.swap_remove(at);
            self.answer_waiting(catch_up);
        }
    }

    /// Brings a held shard up to `head`, if its updates reach back far
    /// enough and the result matches the signed root.
    fn catch_up(&mut self, now: u64, branch: BranchRef, prefix: Prefix, head: &Head) -> bool {
        let Some(says) = head.says() else {
            return false;
        };
        let (shelf, keep_after) = (self.shelf.is_some(), self.config.keep_after);
        let Some(HeldShard {
            held,
            body: Some(body),
        }) = self.shards.get_mut(&(branch, prefix))
        else {
            return false;
        };
        if held.version == says.version {
            if body.checkpoint.is_none() && body.shard.root().hash() == says.root {
                body.checkpoint = Some(head.checkpoint.clone());
                held.signed = true;
                if shelf {
                    held.changed(now, keep_after);
                }
            }
            return held.signed;
        }
        if held.version > says.version {
            return true;
        }
        if prefix.len() != head.depth as usize {
            return false;
        }
        let first = head.updates.first().map(|(v, _)| *v);
        if first.is_none_or(|first| first > held.version + 1) {
            return false;
        }
        let mut shard = body.shard.clone();
        for (version, update) in &head.updates {
            if *version > held.version && shard.apply(update).is_err() {
                return false;
            }
        }
        if shard.root().hash() != says.root {
            return false;
        }
        body.shard = shard;
        body.checkpoint = Some(head.checkpoint.clone());
        held.version = says.version;
        held.signed = true;
        if shelf {
            held.changed(now, keep_after);
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn answer(
        &mut self,
        to: Id,
        id: u32,
        branch: BranchRef,
        prefix: Prefix,
        key: Key,
        known: u8,
        version: u64,
    ) {
        let item = self.shards.get(&(branch, prefix)).and_then(|shard| {
            let body = shard.body.as_ref()?;
            let mut proof = body.shard.prove(&key)?;
            let same = shard.held.version == version;
            if same {
                proof.trim(known as usize);
            }
            // At another version than asked, only with its signature.
            let checkpoint = if same {
                None
            } else {
                Some(body.checkpoint.clone()?)
            };
            Some(Item {
                checkpoint,
                value: body.shard.get(&key).map(<[u8]>::to_vec),
                proof,
            })
        });
        self.send(to, Message::ReadIs { id, item });
    }

    fn answer_waiting(&mut self, catch_up: CatchUp) {
        for (to, id, key, known, version) in catch_up.waiting {
            self.answer(
                to,
                id,
                catch_up.branch,
                catch_up.prefix,
                key,
                known,
                version,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_read(
        &mut self,
        now: u64,
        from: Id,
        id: u32,
        branch: BranchRef,
        key: Key,
        depth: u8,
        known: u8,
        version: u64,
    ) {
        let Some(prefix) = (depth as usize <= MAX_DEPTH).then(|| Prefix::of(&key, depth as usize))
        else {
            return;
        };
        if branch.writer == self.me {
            let item = self.owned.get(&branch.branch).and_then(|owned| {
                if owned.signed != owned.version {
                    return None;
                }
                let mut proof = owned.tree.prove(&key)?;
                let same = owned.signed == version;
                if same {
                    proof.trim(known as usize);
                }
                Some(Item {
                    checkpoint: if same { None } else { owned.checkpoint.clone() },
                    value: owned.tree.get(&key).map(<[u8]>::to_vec),
                    proof,
                })
            });
            self.send(from, Message::ReadIs { id, item });
            return;
        }
        let Some((held_version, signed)) = self
            .shards
            .get(&(branch, prefix))
            .map(|shard| (shard.held.version, shard.held.signed))
        else {
            self.send(from, Message::ReadIs { id, item: None });
            return;
        };
        if held_version == version || (held_version > version && signed) {
            self.answer(from, id, branch, prefix, key, known, version);
            return;
        }
        // Behind: catch up from a head held here, or ask for one.
        if let Some(head) = self
            .heads
            .get(&branch)
            .and_then(|h| h.body.as_deref().cloned())
            && Checkpoint::read(&head.checkpoint)
                .is_some_and(|c| c.version >= version.max(held_version))
            && self.catch_up(now, branch, prefix, &head)
        {
            self.answer(from, id, branch, prefix, key, known, version);
            return;
        }
        self.start_catch_up(
            now,
            branch,
            prefix,
            held_version,
            Some((from, id, key, known, version)),
        );
    }

    /// Asks the head's holders for a catch-up, the writer being slow.
    fn ask_head_holders(&mut self, asked: u32) {
        let Some(catch_up) = self.catch_ups.iter_mut().find(|c| c.asked == asked) else {
            return;
        };
        let holders = core::mem::take(&mut catch_up.holders);
        let branch = catch_up.branch;
        let since = self
            .shards
            .get(&(branch, catch_up.prefix))
            .map_or(0, |shard| shard.held.version);
        for to in holders {
            self.send(
                to,
                Message::GetHead {
                    id: asked,
                    branch,
                    since,
                    have: 0,
                },
            );
        }
    }

    /// Asks the writer and the head's holders for the head, to bring a
    /// held shard up to date (or learn its signature), answering `waiting`
    /// after.
    fn start_catch_up(
        &mut self,
        now: u64,
        branch: BranchRef,
        prefix: Prefix,
        since: u64,
        waiting: Option<(Id, u32, Key, u8, u64)>,
    ) {
        if let Some(catch_up) = self
            .catch_ups
            .iter_mut()
            .find(|c| c.branch == branch && c.prefix == prefix)
        {
            catch_up.waiting.extend(waiting);
            return;
        }
        let asked = self.next();
        self.catch_ups.push(CatchUp {
            branch,
            prefix,
            asked,
            holders: Vec::new(),
            hedge_at: now + self.config.hedge_after,
            // A lookup through devices gone takes a few seconds.
            until: now + 3 * self.config.answer_within,
            waiting: waiting.into_iter().collect(),
        });
        self.send(
            branch.writer,
            Message::Witness {
                id: asked,
                branch,
                prefix,
                since,
            },
        );
        self.find(now, branch.head_key(), Finding::HolderHead(asked));
    }

    // --- Messages and time ---------------------------------------------

    /// A message from `from`, whose identity the link has proved.
    pub fn receive(&mut self, now: u64, from: Id, message: Message) {
        self.take(now, from, message);
        self.turn(now);
        self.trim();
    }

    fn park(&mut self, from: Id, message: Message) {
        if self.parked.len() >= PARKED_AT_MOST {
            self.parked.pop_front();
        }
        self.parked.push_back((from, message));
    }

    fn take(&mut self, now: u64, from: Id, message: Message) {
        if self.shelf.is_some() {
            let needs = self.needs(&message);
            let mut waits = false;
            for name in &needs {
                self.look_at(name);
                let on_shelf = match name {
                    Name::Head(branch) => self.heads.get(branch).is_some_and(|h| h.body.is_none()),
                    Name::Shard(branch, prefix) => self
                        .shards
                        .get(&(*branch, *prefix))
                        .is_some_and(|s| s.body.is_none()),
                    Name::Signer(writer) => {
                        self.records.get(writer).is_some_and(|r| r.body.is_none())
                    }
                };
                if on_shelf {
                    self.fetch(name);
                    waits = true;
                }
            }
            if waits {
                self.park(from, message);
                return;
            }
        }
        if let Some(writer) = self.signer_needed(&from, &message)
            && !self.know_signer(now, writer, from)
        {
            self.park(from, message);
            return;
        }
        match message {
            Message::GetSigner { writer } if writer == self.me => {
                self.outbox.push_back(Out::OwnSigner { to: from });
            }
            Message::GetSigner { writer } => {
                let record = self.records.get(&writer).and_then(|r| r.body.clone());
                self.send(from, Message::SignerIs { writer, record });
            }
            Message::SignerIs { writer, record } => {
                let Some(asking) = self.asking.get_mut(&writer) else {
                    return;
                };
                if asking.from != from || asking.checking {
                    return;
                }
                match record {
                    Some(record) => {
                        asking.checking = true;
                        self.outbox.push_back(Out::CheckSigner { writer, record });
                    }
                    None => {
                        self.asking.remove(&writer);
                        self.refuse(now, &writer, &from);
                    }
                }
            }
            Message::PushHead(head) => self.hold_head(now, from, head),
            Message::PushShard { checkpoint, shard } => {
                self.hold_shard(now, from, checkpoint, shard)
            }
            Message::PushChanges {
                branch,
                prefix,
                base,
                version,
                root,
                witness,
                changes,
            } => {
                if from != branch.writer {
                    return;
                }
                let (shelf, keep_after) = (self.shelf.is_some(), self.config.keep_after);
                let applied = self.shards.get_mut(&(branch, prefix)).is_some_and(|shard| {
                    let HeldShard { held, body } = shard;
                    // A holder that caught up since `base` did so only from
                    // changes elsewhere, so its items are still `base`'s.
                    if held.version < base || held.version >= version {
                        return held.version >= version;
                    }
                    let Some(body) = body else {
                        return false;
                    };
                    let mut shard = body.shard.clone();
                    let changes = changes.into_iter().map(|(key, value)| match value {
                        Some(value) => Change::Set(key, value),
                        None => Change::Remove(key),
                    });
                    if shard.write(changes).is_none()
                        || !shard.set_witness(witness)
                        || shard.root().hash() != root
                    {
                        return false;
                    }
                    body.shard = shard;
                    body.checkpoint = None;
                    held.version = version;
                    held.signed = false;
                    if shelf {
                        held.changed(now, keep_after);
                    }
                    true
                });
                if applied {
                    let shard = self.shards.get_mut(&(branch, prefix)).expect("there");
                    if let Some(body) = &shard.body {
                        let bytes = body.shard.encoded_len() + CHECKPOINT_LEN;
                        self.held_bytes = self.held_bytes + bytes - shard.held.bytes;
                        shard.held.bytes = bytes;
                    }
                    self.make_room();
                    // Readers waiting on this shard get it now.
                    if let Some(at) = self
                        .catch_ups
                        .iter()
                        .position(|c| c.branch == branch && c.prefix == prefix)
                    {
                        let catch_up = self.catch_ups.swap_remove(at);
                        self.answer_waiting(catch_up);
                    }
                } else {
                    // Missed a change, or never had it: the whole shard.
                    self.send(branch.writer, Message::Fresh { branch, prefix });
                }
            }
            Message::GetHead {
                id,
                branch,
                since,
                have,
            } => {
                let head = if branch.writer == self.me {
                    self.owned.get(&branch.branch).and_then(Owned::head)
                } else {
                    self.heads
                        .get(&branch)
                        .and_then(|held| held.body.as_deref().cloned())
                };
                let (head, same) = match head {
                    Some(head)
                        if since == u64::MAX && head.says().is_some_and(|c| c.version <= have) =>
                    {
                        (None, true)
                    }
                    Some(head) => (Some(head.since(since)), false),
                    None => (None, false),
                };
                self.send(from, Message::HeadIs { id, head, same });
            }
            Message::HeadIs { id, head, same } => {
                if let Some(at) = self.catch_ups.iter().position(|c| c.asked == id) {
                    let Some(head) = head else {
                        return;
                    };
                    let (branch, prefix) = (self.catch_ups[at].branch, self.catch_ups[at].prefix);
                    if self
                        .signed_by_writer(&from, &head.checkpoint)
                        .is_none_or(|c| c.writer != branch.writer || c.branch != branch.branch)
                    {
                        return;
                    }
                    if !self.catch_up(now, branch, prefix, &head) {
                        self.send(branch.writer, Message::Fresh { branch, prefix });
                    }
                    let catch_up = self.catch_ups.swap_remove(at);
                    self.answer_waiting(catch_up);
                    return;
                }
                let Some(reading) = self.reads.iter_mut().find(|r| {
                    r.phase == Phase::Head
                        && r.asked.iter().any(|(to, q, _)| *to == from && *q == id)
                }) else {
                    return;
                };
                for asked in &mut reading.asked {
                    if asked.0 == from && asked.1 == id {
                        asked.2 = true;
                    }
                }
                let (read, branch) = (reading.id, reading.branch);
                if let Some(head) = head {
                    self.learn_head(now, &from, branch, &head);
                } else if same && let Some(view) = self.views.get_mut(&branch) {
                    view.learnt = now;
                }
                self.settle(now, read);
            }
            Message::Read {
                id,
                branch,
                key,
                depth,
                known,
                version,
            } => self.on_read(now, from, id, branch, key, depth, known, version),
            Message::ReadIs { id, item } => {
                let Some(reading) = self.reads.iter_mut().find(|r| {
                    r.phase == Phase::Shard
                        && r.asked.iter().any(|(to, q, _)| *to == from && *q == id)
                }) else {
                    return;
                };
                for asked in &mut reading.asked {
                    if asked.0 == from && asked.1 == id {
                        asked.2 = true;
                    }
                }
                let read = reading.id;
                let taken = item.is_some_and(|item| self.take_item(&from, read, item));
                if !taken && self.ask_next(read) {
                    // Not held there, or wrong: the next nearest, at once.
                    let within = self.config.answer_within;
                    if let Some(reading) = self.reads.iter_mut().find(|r| r.id == read) {
                        // A holder may be catching up first.
                        reading.until = now + 4 * within;
                    }
                }
                self.settle(now, read);
            }
            Message::Witness {
                id,
                branch,
                prefix,
                since,
            } => {
                if branch.writer != self.me {
                    return;
                }
                let Some(owned) = self.owned.get(&branch.branch) else {
                    return;
                };
                // The witness alone, if the branch is as last signed and the
                // shard's items have not changed since the holder's version.
                let quiet = owned.signed == owned.version
                    && prefix.len() == owned.depth as usize
                    && owned
                        .pushed
                        .get(&prefix)
                        .is_some_and(|&pushed| pushed <= since)
                    && since < owned.signed;
                let message = match (quiet, owned.tree.cut(prefix), &owned.checkpoint) {
                    (true, Some(shard), Some(checkpoint)) => Message::PushChanges {
                        branch,
                        prefix,
                        base: since,
                        version: owned.signed,
                        root: checkpoint_root(checkpoint),
                        witness: shard.witness().to_vec(),
                        changes: Vec::new(),
                    },
                    _ => Message::HeadIs {
                        id,
                        head: owned.head().map(|head| head.since(since)),
                        same: false,
                    },
                };
                self.send(from, message);
            }
            Message::Fresh { branch, prefix } => {
                if branch.writer != self.me {
                    return;
                }
                let Some(owned) = self.owned.get_mut(&branch.branch) else {
                    return;
                };
                if prefix.len() != owned.depth as usize {
                    return;
                }
                if owned.signed == owned.version
                    && let (Some(checkpoint), Some(shard)) =
                        (owned.checkpoint.clone(), owned.tree.cut(prefix))
                {
                    self.send(from, Message::PushShard { checkpoint, shard });
                } else {
                    // Written to since: whole, with the next checkpoint.
                    owned.pushed.remove(&prefix);
                    owned.dirty.entry(prefix).or_default();
                }
            }
        }
    }

    /// When [`Shards::tick`] next has something to do.
    pub fn next_due(&self) -> u64 {
        let reads = self.reads.iter().map(|r| r.until.min(r.hedge_at));
        let catch_ups = self.catch_ups.iter().map(|c| {
            if c.holders.is_empty() {
                c.until
            } else {
                c.until.min(c.hedge_at)
            }
        });
        let signs = self
            .owned
            .values()
            .filter(|o| o.version > o.signed && !o.sign_due)
            .map(|o| o.signed_at + self.config.sign_every);
        // What is only on the shelf is republished one after another, each
        // once the last has been fetched.
        let fetching = self.copies().any(|(_, held, _)| held.loading);
        let copies = self.copies().filter_map(|(_, held, in_memory)| {
            let republish = (in_memory || !fetching).then_some(held.republish_at);
            [republish, held.keep_at].into_iter().flatten().min()
        });
        let asking = self.asking.values().map(|a| a.again_at);
        reads
            .chain(asking)
            .chain(catch_ups)
            .chain(signs)
            .chain(copies)
            .min()
            .unwrap_or(u64::MAX)
    }

    /// Pushes what is due to the devices now nearest it.
    fn republish(&mut self, now: u64) {
        let every = self.config.republish_every;
        let retry = 3 * self.config.answer_within;
        let due: Vec<(Name, bool, bool)> = self
            .copies()
            .filter(|(_, held, _)| now >= held.republish_at)
            .map(|(name, held, in_memory)| (name, held.signed, in_memory))
            .collect();
        for (name, signed, in_memory) in due {
            if !signed && let Name::Shard(branch, prefix) = name {
                // Signed only once a head comes.
                let held = self.held(&name).expect("listed");
                held.republish_at = now + retry;
                let since = held.version;
                self.start_catch_up(now, branch, prefix, since, None);
                continue;
            }
            if !in_memory {
                if !self.copies().any(|(_, held, _)| held.loading) {
                    self.fetch(&name);
                }
                continue;
            }
            let (key, message) = match &name {
                Name::Head(branch) => {
                    let head = self.heads[branch].body.as_deref().expect("in memory");
                    (branch.head_key(), Message::PushHead(head.clone()))
                }
                Name::Shard(branch, prefix) => {
                    let shard = &self.shards[&(*branch, *prefix)];
                    let body = shard.body.as_ref().expect("in memory");
                    let message = Message::PushShard {
                        checkpoint: body.checkpoint.clone().expect("signed"),
                        shard: body.shard.clone(),
                    };
                    (branch.shard_key(prefix), message)
                }
                Name::Signer(_) => continue,
            };
            self.held(&name).expect("listed").republish_at = now + every;
            if let Name::Head(branch) | Name::Shard(branch, _) = name {
                // Whoever is pushed it will ask for the record.
                self.want_record(now, branch.writer, branch.writer);
            }
            self.find(now, key, Finding::Push(message));
        }
    }

    /// Runs timers: checkpoints due, copies to republish, answers given
    /// up on.
    pub fn tick(&mut self, now: u64) {
        let again = self.ask_signer_every();
        let due: Vec<Id> = self
            .asking
            .iter()
            .filter(|(_, asking)| now >= asking.again_at)
            .map(|(writer, _)| *writer)
            .collect();
        for writer in due {
            let asking = self.asking.get_mut(&writer).expect("listed");
            let from = asking.from;
            if asking.left == 0 {
                self.asking.remove(&writer);
                self.refuse(now, &writer, &from);
            } else {
                asking.left -= 1;
                asking.again_at = now + again;
                self.send(from, Message::GetSigner { writer });
            }
        }
        self.republish(now);
        let due: Vec<Name> = self
            .copies()
            .filter(|(_, held, in_memory)| *in_memory && held.keep_at.is_some_and(|at| now >= at))
            .map(|(name, _, _)| name)
            .collect();
        for name in due {
            self.keep(&name);
        }
        self.trim();
        let every = self.config.sign_every;
        for (branch, owned) in &mut self.owned {
            if owned.version > owned.signed && !owned.sign_due && now >= owned.signed_at + every {
                owned.sign_due = true;
                self.to_sign.push_back(Checkpoint {
                    writer: self.me,
                    branch: *branch,
                    version: owned.version,
                    time: now,
                    count: owned.tree.len() as u64,
                    root: owned.tree.root().hash(),
                });
            }
        }
        let slow: Vec<u32> = self
            .catch_ups
            .iter()
            .filter(|c| now >= c.hedge_at && !c.holders.is_empty())
            .map(|c| c.asked)
            .collect();
        for asked in slow {
            self.ask_head_holders(asked);
        }
        while let Some(at) = self.catch_ups.iter().position(|c| now >= c.until) {
            let catch_up = self.catch_ups.swap_remove(at);
            self.send(
                catch_up.branch.writer,
                Message::Fresh {
                    branch: catch_up.branch,
                    prefix: catch_up.prefix,
                },
            );
            self.answer_waiting(catch_up);
        }
        // Slow to answer: ask the next as well.
        let hedge_after = self.config.hedge_after;
        let slow: Vec<u32> = self
            .reads
            .iter()
            .filter(|r| now >= r.hedge_at)
            .map(|r| r.id)
            .collect();
        for id in slow {
            let Some(reading) = self.reads.iter_mut().find(|r| r.id == id) else {
                continue;
            };
            reading.hedge_at = now + hedge_after;
            let waiting = match reading.phase {
                Phase::Head => !reading
                    .asked
                    .iter()
                    .any(|(to, _, done)| *to == reading.branch.writer && *done),
                Phase::Shard => reading.best.is_none(),
            };
            if waiting {
                for _ in 0..self.config.ask {
                    self.ask_next(id);
                }
            }
        }
        let late: Vec<u32> = self
            .reads
            .iter()
            .filter(|r| now >= r.until)
            .map(|r| r.id)
            .collect();
        for id in late {
            self.settle(now, id);
        }
        self.turn(now);
    }
}
