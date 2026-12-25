//! What a ledger says ([`LedgerMessage`]), and what it saves, as bytes:
//!
//! ```text
//! saved     = 00 ‖ about ‖ state              all of it
//!           | 01 ‖ about ‖ version ‖ version ‖ voters ‖ record × n
//! about     = era ‖ term[8] ‖ (00 | 01 ‖ device[8])
//! state     = version ‖ version ‖ voters ‖ record × n
//! voters    = count[1] ‖ device[8] × count   count + 80 hex: the first has two votes
//! record    = key ‖ version ‖ value
//! era       = count[4] ‖ name[32]
//! version   = term[8] ‖ count[4]
//! key       = length[1] ‖ bytes
//! value     = length[2] ‖ bytes, or ff ff if it was deleted
//! ```

use alloc::vec::Vec;

use hs_proto::cluster::{
    self as proto, LedgerMessage, LedgerMessageSay as Say, LedgerWriteChange,
    ProposeAnswerOutcome as Told,
};
use hs_proto::{Message as _, begin, end};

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

fn tell_version(version: Version) -> proto::Version {
    proto::Version {
        term: version.term,
        count: version.count,
    }
}

fn told_version(version: Option<proto::Version>) -> Version {
    let version = version.unwrap_or_default();
    Version {
        term: version.term,
        count: version.count,
    }
}

fn told_era(era: proto::Era<'_>) -> Option<Era> {
    Some(Era {
        count: era.count,
        name: era.name.try_into().ok()?,
    })
}

fn told_voters(voters: proto::Voters<'_>) -> Option<(Vec<Replica>, bool)> {
    let (devices, rest) = voters.devices.as_chunks::<8>();
    let devices = devices.iter().map(|id| Replica(*id)).collect();
    rest.is_empty().then_some((devices, voters.casting))
}

/// A key and what it is, unless they are longer than there can be.
fn told_record(key: &[u8], value: Option<&[u8]>) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let fits = key.len() <= usize::from(u8::MAX) && value.is_none_or(|v| v.len() < GONE.into());
    fits.then(|| (key.to_vec(), value.map(<[u8]>::to_vec)))
}

fn told_state(told: proto::State<'_>) -> Option<State> {
    let (voters, casting) = told_voters(told.voters.unwrap_or_default())?;
    let mut state = State {
        version: told_version(told.version),
        split: told_version(told.split),
        voters,
        casting,
        ..State::default()
    };
    for record in told.record.iter() {
        let (key, value) = told_record(record.key, record.value)?;
        let version = told_version(record.version);
        state.records.insert(key, Record { value, version });
    }
    Some(state)
}

/// Writes a state, one record after the other.
fn tell_state(out: &mut Vec<u8>, state: &State) {
    let devices = devices(&state.voters);
    let head = proto::State {
        version: Some(tell_version(state.version)),
        split: Some(tell_version(state.split)),
        voters: Some(proto::Voters {
            devices: &devices,
            casting: state.casting,
        }),
        ..proto::State::default()
    };
    head.encode(out);
    for (key, record) in state.records.iter() {
        let at = begin(out, RECORDS);
        let record = proto::Record {
            key,
            version: Some(tell_version(record.version)),
            value: record.value.as_deref(),
        };
        record.encode(out);
        end(out, at);
    }
}

/// `State.record`, and `TermState.state`.
const RECORDS: u32 = 4;
const STATE: u32 = 2;

fn devices(voters: &[Replica]) -> Vec<u8> {
    voters.iter().flat_map(|voter| voter.0).collect()
}

/// The era in a message, if that is what it says.
pub(super) fn hello(bytes: &[u8]) -> Option<Era> {
    match LedgerMessage::decode(bytes)?.say? {
        Say::Hello(era) => told_era(era),
        _ => None,
    }
}

/// A message that carries a state, without copying that first.
pub(super) fn with_state(field: u32, term: Option<u64>, state: &State) -> Vec<u8> {
    let mut out = Vec::new();
    out.reserve_exact(80 + 8 * state.voters.len() + state.size() + 8 * state.records.len());
    let at = begin(&mut out, field);
    match term {
        None => tell_state(&mut out, state),
        Some(term) => {
            let term = proto::TermState { term, state: None };
            term.encode(&mut out);
            let at = begin(&mut out, STATE);
            tell_state(&mut out, state);
            end(&mut out, at);
        }
    }
    end(&mut out, at);
    out
}

pub(super) const HAVE: u32 = Say::HAVE;
pub(super) const FOLLOW: u32 = Say::FOLLOW;
pub(super) const MINE: u32 = Say::MINE;
pub(super) const TAKEN: u32 = Say::TAKEN;

impl Message {
    pub(super) fn to_bytes(&self) -> Vec<u8> {
        let ids;
        let say = match self {
            Self::Hello { era } => Say::Hello(proto::Era {
                count: era.count,
                name: &era.name,
            }),
            Self::Ask { term, new } => Say::Ask(proto::LedgerAsk {
                term: *term,
                new: *new,
            }),
            Self::Have { term, state } => return with_state(HAVE, Some(*term), state),
            Self::Follow { term, state } => return with_state(FOLLOW, Some(*term), state),
            Self::Write {
                term,
                version,
                change,
            } => Say::Write(proto::LedgerWrite {
                term: *term,
                version: Some(tell_version(*version)),
                change: Some(match change {
                    Change::Record(key, value) => LedgerWriteChange::Record(proto::RecordChange {
                        key,
                        value: value.as_deref(),
                    }),
                    Change::Voters(voters, casting) => {
                        ids = devices(voters);
                        LedgerWriteChange::Voters(proto::Voters {
                            devices: &ids,
                            casting: *casting,
                        })
                    }
                }),
            }),
            Self::Saved { term, version } => Say::Saved(proto::Saved {
                term: *term,
                version: Some(tell_version(*version)),
            }),
            Self::Counts { term, version, all } => Say::Counts(proto::Counts {
                term: *term,
                version: Some(tell_version(*version)),
                all: Some(tell_version(*all)),
            }),
            Self::Propose { id, proposal } => Say::Propose(proto::Propose {
                id: *id,
                key: &proposal.key,
                was: proposal.was.map(tell_version),
                value: proposal.value.as_deref(),
            }),
            Self::Answer { id, outcome } => Say::Answer(proto::ProposeAnswer {
                id: *id,
                outcome: match outcome {
                    Outcome::Done => Told::DONE,
                    Outcome::Changed => Told::CHANGED,
                    Outcome::Full => Told::FULL,
                },
            }),
            Self::Mine { state } => return with_state(MINE, None, state),
            Self::Taken { state } => return with_state(TAKEN, None, state),
            Self::Later { term } => Say::Later(*term),
            Self::Prefer { who } => Say::Prefer(&who.0),
        };
        LedgerMessage { say: Some(say) }.to_bytes()
    }

    pub(super) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Some(match LedgerMessage::decode(bytes)?.say? {
            Say::Hello(era) => Self::Hello {
                era: told_era(era)?,
            },
            Say::Ask(ask) => Self::Ask {
                term: ask.term,
                new: ask.new,
            },
            Say::Have(have) => Self::Have {
                term: have.term,
                state: told_state(have.state?)?,
            },
            Say::Follow(follow) => Self::Follow {
                term: follow.term,
                state: told_state(follow.state?)?,
            },
            Say::Write(write) => Self::Write {
                term: write.term,
                version: told_version(write.version),
                change: match write.change? {
                    LedgerWriteChange::Record(change) => {
                        let (key, value) = told_record(change.key, change.value)?;
                        Change::Record(key, value)
                    }
                    LedgerWriteChange::Voters(voters) => {
                        let (voters, casting) = told_voters(voters)?;
                        Change::Voters(voters, casting)
                    }
                },
            },
            Say::Saved(saved) => Self::Saved {
                term: saved.term,
                version: told_version(saved.version),
            },
            Say::Counts(counts) => Self::Counts {
                term: counts.term,
                version: told_version(counts.version),
                all: told_version(counts.all),
            },
            Say::Propose(propose) => {
                let (key, value) = told_record(propose.key, propose.value)?;
                let was = propose.was.map(|was| told_version(Some(was)));
                Self::Propose {
                    id: propose.id,
                    proposal: Proposal {
                        key,
                        was: was.filter(|was| *was != Version::default()),
                        value,
                    },
                }
            }
            Say::Answer(answer) => Self::Answer {
                id: answer.id,
                outcome: match answer.outcome {
                    Told::DONE => Outcome::Done,
                    Told::CHANGED => Outcome::Changed,
                    Told::FULL => Outcome::Full,
                    _ => return None,
                },
            },
            Say::Mine(state) => Self::Mine {
                state: told_state(state)?,
            },
            Say::Taken(state) => Self::Taken {
                state: told_state(state)?,
            },
            Say::Later(term) => Self::Later { term },
            Say::Prefer(who) => Self::Prefer {
                who: Replica(who.try_into().ok()?),
            },
        })
    }
}
