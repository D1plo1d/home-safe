//! What a ledger says and what it saves, as bytes.
//!
//! ```text
//! message   = 00 ‖ era                        hello
//!           | 01 ‖ term[8] ‖ new[1]           ask
//!           | 02 ‖ term[8] ‖ state            have
//!           | 03 ‖ term[8] ‖ state            follow
//!           | 04 ‖ term[8] ‖ version ‖ change write
//!           | 05 ‖ term[8] ‖ version          saved
//!           | 06 ‖ term[8] ‖ version ‖ version counts, and what all have
//!           | 07 ‖ id[4] ‖ key ‖ was ‖ value  propose
//!           | 08 ‖ id[4] ‖ outcome[1]         answer
//!           | 09 ‖ state                      mine
//!           | 0a ‖ state                      taken
//!           | 0b ‖ term[8]                    later
//!           | 0c ‖ device[8]                  prefer
//! saved     = 00 ‖ about ‖ state              all of it
//!           | 01 ‖ about ‖ version ‖ version ‖ voters ‖ record × n
//! about     = era ‖ term[8] ‖ (00 | 01 ‖ device[8])
//! state     = version ‖ version ‖ voters ‖ record × n
//! voters    = count[1] ‖ device[8] × count   count + 80 hex: the first has two votes
//! record    = key ‖ version ‖ value
//! change    = 00 ‖ key ‖ value | 01 ‖ voters
//! era       = count[4] ‖ name[32]
//! version   = term[8] ‖ count[4]
//! was       = version, 0 for none
//! key       = length[1] ‖ bytes
//! value     = length[2] ‖ bytes, or ff ff if it was deleted
//! ```

use alloc::vec::Vec;

use super::{Change, Era, Message, Outcome, Promise, Proposal, Record, State, Version};
use crate::Replica;

const GONE: u16 = 0xffff;
/// The first voter has two votes.
const CASTING: u8 = 0x80;
const ALL: u8 = 0;
const SOME: u8 = 1;

pub(super) struct Reader<'a>(pub(super) &'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn byte(&mut self) -> Option<u8> {
        self.array::<1>().map(|[byte]| byte)
    }

    fn word(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    fn long(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }

    fn version(&mut self) -> Option<Version> {
        let (term, count) = (self.long()?, self.word()?);
        Some(Version { term, count })
    }

    fn era(&mut self) -> Option<Era> {
        let (count, name) = (self.word()?, self.array()?);
        Some(Era { count, name })
    }

    fn voters(&mut self) -> Option<(Vec<Replica>, bool)> {
        let count = self.byte()?;
        let bytes = self.take(usize::from(count & !CASTING) * 8)?;
        let voters = bytes.as_chunks().0.iter().map(|id| Replica(*id)).collect();
        Some((voters, count & CASTING != 0))
    }

    fn key(&mut self) -> Option<Vec<u8>> {
        let len = usize::from(self.byte()?);
        Some(self.take(len)?.to_vec())
    }

    /// A value, or `None` in it if it was deleted.
    fn value(&mut self) -> Option<Option<Vec<u8>>> {
        let len = self.array().map(u16::from_be_bytes)?;
        if len == GONE {
            return Some(None);
        }
        Some(Some(self.take(usize::from(len))?.to_vec()))
    }

    fn state(&mut self) -> Option<State> {
        let (version, split) = (self.version()?, self.version()?);
        let (voters, casting) = self.voters()?;
        let mut state = State {
            version,
            split,
            voters,
            casting,
            ..State::default()
        };
        self.records(&mut state)?;
        Some(state)
    }

    fn records(&mut self, state: &mut State) -> Option<()> {
        while !self.0.is_empty() {
            let key = self.key()?;
            let version = self.version()?;
            let value = self.value()?;
            state.records.insert(key, Record { value, version });
        }
        Some(())
    }
}

pub(super) fn put_version(out: &mut Vec<u8>, version: Version) {
    out.extend_from_slice(&version.term.to_be_bytes());
    out.extend_from_slice(&version.count.to_be_bytes());
}

fn put_era(out: &mut Vec<u8>, era: Era) {
    out.extend_from_slice(&era.count.to_be_bytes());
    out.extend_from_slice(&era.name);
}

fn put_voters(out: &mut Vec<u8>, voters: &[Replica], casting: bool) {
    out.push(voters.len() as u8 | if casting { CASTING } else { 0 });
    for voter in voters {
        out.extend_from_slice(&voter.0);
    }
}

fn put_key(out: &mut Vec<u8>, key: &[u8]) {
    out.push(key.len() as u8);
    out.extend_from_slice(key);
}

fn put_value(out: &mut Vec<u8>, value: Option<&[u8]>) {
    let len = value.map_or(GONE, |value| value.len() as u16);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.unwrap_or_default());
}

fn put_head(out: &mut Vec<u8>, state: &State) {
    put_version(out, state.version);
    put_version(out, state.split);
    put_voters(out, &state.voters, state.casting);
}

fn put_record(out: &mut Vec<u8>, key: &[u8], record: &Record) {
    put_key(out, key);
    put_version(out, record.version);
    put_value(out, record.value.as_deref());
}

fn put_state(out: &mut Vec<u8>, state: &State) {
    out.reserve_exact(64 + 8 * state.voters.len() + state.size());
    put_head(out, state);
    for (key, record) in state.records.iter() {
        put_record(out, key, record);
    }
}

fn put_about(out: &mut Vec<u8>, era: Era, promise: Promise) {
    put_era(out, era);
    out.extend_from_slice(&promise.term.to_be_bytes());
    match promise.to {
        None => out.push(0),
        Some(to) => {
            out.push(1);
            out.extend_from_slice(&to.0);
        }
    }
}

/// All there is to save.
pub(super) fn save_all(era: Era, promise: Promise, state: &State) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(ALL);
    put_about(&mut out, era, promise);
    put_state(&mut out, state);
    out
}

/// What there is to save if only these records have changed.
pub(super) fn save_some(era: Era, promise: Promise, state: &State, keys: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(SOME);
    put_about(&mut out, era, promise);
    put_head(&mut out, state);
    for key in keys {
        if let Some(record) = state.records.get(key) {
            put_record(&mut out, key, record);
        }
    }
    out
}

/// Takes what was saved, one after the other. `None` if it is not that.
pub(super) fn restore(bytes: &[u8], state: &mut State) -> Option<(Era, Promise)> {
    let mut reader = Reader(bytes);
    let kind = reader.byte()?;
    let era = reader.era()?;
    let term = reader.long()?;
    let to = match reader.byte()? {
        0 => None,
        _ => Some(Replica(reader.array()?)),
    };
    let new = if kind == ALL {
        reader.state()?
    } else {
        let (version, split) = (reader.version()?, reader.version()?);
        let (voters, casting) = reader.voters()?;
        let mut new = State {
            version,
            split,
            voters,
            casting,
            records: core::mem::take(&mut state.records),
        };
        reader.records(&mut new)?;
        new.tidy();
        new
    };
    *state = new;
    Some((era, Promise { term, to }))
}

/// The era in a message, if that is what it says.
pub(super) fn hello(bytes: &[u8]) -> Option<Era> {
    let mut reader = Reader(bytes);
    (reader.byte()? == 0).then(|| reader.era())?
}

/// A message that carries a state, without copying that first.
pub(super) fn with_state(kind: u8, term: Option<u64>, state: &State) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(kind);
    if let Some(term) = term {
        out.extend_from_slice(&term.to_be_bytes());
    }
    put_state(&mut out, state);
    out
}

pub(super) const HAVE: u8 = 2;
pub(super) const FOLLOW: u8 = 3;
pub(super) const MINE: u8 = 9;
pub(super) const TAKEN: u8 = 10;

impl Message {
    pub(super) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let begin = |out: &mut Vec<u8>, kind: u8, term: u64| {
            out.push(kind);
            out.extend_from_slice(&term.to_be_bytes());
        };
        match self {
            Self::Hello { era } => {
                out.push(0);
                put_era(&mut out, *era);
            }
            Self::Ask { term, new } => {
                begin(&mut out, 1, *term);
                out.push(u8::from(*new));
            }
            Self::Have { term, state } => return with_state(HAVE, Some(*term), state),
            Self::Follow { term, state } => return with_state(FOLLOW, Some(*term), state),
            Self::Write {
                term,
                version,
                change,
            } => {
                begin(&mut out, 4, *term);
                put_version(&mut out, *version);
                match change {
                    Change::Record(key, value) => {
                        out.push(0);
                        put_key(&mut out, key);
                        put_value(&mut out, value.as_deref());
                    }
                    Change::Voters(voters, casting) => {
                        out.push(1);
                        put_voters(&mut out, voters, *casting);
                    }
                }
            }
            Self::Saved { term, version } => {
                begin(&mut out, 5, *term);
                put_version(&mut out, *version);
            }
            Self::Counts { term, version, all } => {
                begin(&mut out, 6, *term);
                put_version(&mut out, *version);
                put_version(&mut out, *all);
            }
            Self::Propose { id, proposal } => {
                out.push(7);
                out.extend_from_slice(&id.to_be_bytes());
                put_key(&mut out, &proposal.key);
                put_version(&mut out, proposal.was.unwrap_or_default());
                put_value(&mut out, proposal.value.as_deref());
            }
            Self::Answer { id, outcome } => {
                out.push(8);
                out.extend_from_slice(&id.to_be_bytes());
                out.push(match outcome {
                    Outcome::Done => 0,
                    Outcome::Changed => 1,
                    Outcome::Full => 2,
                });
            }
            Self::Mine { state } => return with_state(MINE, None, state),
            Self::Taken { state } => return with_state(TAKEN, None, state),
            Self::Later { term } => begin(&mut out, 11, *term),
            Self::Prefer { who } => {
                out.push(12);
                out.extend_from_slice(&who.0);
            }
        }
        out
    }

    pub(super) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader(bytes);
        let read = &mut reader;
        let message = match read.byte()? {
            0 => Self::Hello { era: read.era()? },
            1 => Self::Ask {
                term: read.long()?,
                new: read.byte()? != 0,
            },
            HAVE => Self::Have {
                term: read.long()?,
                state: read.state()?,
            },
            FOLLOW => Self::Follow {
                term: read.long()?,
                state: read.state()?,
            },
            4 => Self::Write {
                term: read.long()?,
                version: read.version()?,
                change: match read.byte()? {
                    0 => Change::Record(read.key()?, read.value()?),
                    _ => {
                        let (voters, casting) = read.voters()?;
                        Change::Voters(voters, casting)
                    }
                },
            },
            5 => Self::Saved {
                term: read.long()?,
                version: read.version()?,
            },
            6 => Self::Counts {
                term: read.long()?,
                version: read.version()?,
                all: read.version()?,
            },
            7 => Self::Propose {
                id: read.word()?,
                proposal: Proposal {
                    key: read.key()?,
                    was: Some(read.version()?).filter(|was| *was != Version::default()),
                    value: read.value()?,
                },
            },
            8 => Self::Answer {
                id: read.word()?,
                outcome: match read.byte()? {
                    0 => Outcome::Done,
                    1 => Outcome::Changed,
                    2 => Outcome::Full,
                    _ => return None,
                },
            },
            MINE => Self::Mine {
                state: read.state()?,
            },
            TAKEN => Self::Taken {
                state: read.state()?,
            },
            11 => Self::Later { term: read.long()? },
            12 => Self::Prefer {
                who: Replica(read.array()?),
            },
            _ => return None,
        };
        reader.0.is_empty().then_some(message)
    }
}
