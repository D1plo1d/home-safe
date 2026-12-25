//! Made from proto/camera.proto by `cargo run -p hs-proto-gen`: change that, not this.

#![allow(
    missing_docs,
    clippy::all,
    unused_imports,
    unused_variables,
    unused_mut
)]

use alloc::string::String;
use alloc::vec::Vec;

use hs_proto::{
    Number, Owned, To, put_bytes, put_fixed32, put_fixed64, put_i32, put_length, put_message,
    put_u64, some_bytes, some_u64, unsigned,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Refusal(pub u32);

impl Refusal {
    pub const UNKNOWN: Self = Self(0);
    /// Only the device's owner may.
    pub const NOT_THE_OWNER: Self = Self(1);
    /// There is no such recording any more.
    pub const NOT_THERE: Self = Self(2);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Eye(pub u32);

impl Eye {
    /// No camera is connected.
    pub const NONE: Self = Self(0);
    /// It is being started.
    pub const BEGINS: Self = Self(1);
    pub const WORKS: Self = Self(2);
    /// It is of no use: State.trouble.
    pub const FAILS: Self = Self(3);
    pub const OFF: Self = Self(4);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Card(pub u32);

impl Card {
    /// There is none, or none that can be used.
    pub const NO_CARD: Self = Self(0);
    pub const GOOD: Self = Self(1);
    /// It has failed, or was taken out. The device has to be started again.
    pub const LOST: Self = Self(2);
}

/// What `Request::ask` is one of.
#[derive(Clone, Debug, PartialEq)]
pub enum RequestAsk {
    /// How everything stands: Answer.state.
    State,
    /// The owner only, as is forgetting: Answer.state.
    Set(Settings),
    /// Some of a recording: Answer.piece.
    Read(Read),
    /// Recordings to delete: Answer.state.
    Forget(Films),
    /// All of them: Answer.state.
    ForgetAll,
}

impl RequestAsk {
    pub const STATE: u32 = 1;
    pub const SET: u32 = 2;
    pub const READ: u32 = 3;
    pub const FORGET: u32 = 4;
    pub const FORGET_ALL: u32 = 5;
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Request {
    /// `None`: nothing, or something that is not known.
    pub ask: Option<RequestAsk>,
}

impl Request {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 5;
}

impl Owned for Request {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            10 => {
                self.ask = Some(RequestAsk::State);
                return None;
            }
            18 => {
                if !matches!(self.ask, Some(RequestAsk::Set(_))) {
                    self.ask = Some(RequestAsk::Set(Default::default()));
                }
                let Some(RequestAsk::Set(v)) = &mut self.ask else {
                    return None;
                };
                To::Message(v)
            }
            26 => {
                if !matches!(self.ask, Some(RequestAsk::Read(_))) {
                    self.ask = Some(RequestAsk::Read(Default::default()));
                }
                let Some(RequestAsk::Read(v)) = &mut self.ask else {
                    return None;
                };
                To::Message(v)
            }
            34 => {
                if !matches!(self.ask, Some(RequestAsk::Forget(_))) {
                    self.ask = Some(RequestAsk::Forget(Default::default()));
                }
                let Some(RequestAsk::Forget(v)) = &mut self.ask else {
                    return None;
                };
                To::Message(v)
            }
            42 => {
                self.ask = Some(RequestAsk::ForgetAll);
                return None;
            }
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        match &self.ask {
            None => {}
            Some(RequestAsk::State) => put_length(out, 1, 0),
            Some(RequestAsk::Set(v)) => {
                put_message(out, 2, v);
            }
            Some(RequestAsk::Read(v)) => {
                put_message(out, 3, v);
            }
            Some(RequestAsk::Forget(v)) => {
                put_message(out, 4, v);
            }
            Some(RequestAsk::ForgetAll) => put_length(out, 5, 0),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Settings {
    /// The camera sees nothing: it is not read at all.
    pub off: bool,
    /// It is only to be watched live. Nothing is recorded.
    pub live_only: bool,
    /// After how many days recordings are deleted. 0: when there is no more room for others.
    pub days: u32,
}

impl Settings {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 3;
}

impl Owned for Settings {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            8 => To::Bool(&mut self.off),
            16 => To::Bool(&mut self.live_only),
            24 => To::U32(&mut self.days),
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.off));
        some_u64(out, 2, u64::from(self.live_only));
        some_u64(out, 3, u64::from(self.days));
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Films {
    pub number: Vec<u32>,
}

impl Films {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 1;
}

impl Owned for Films {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            8 | 10 => To::U32s(&mut self.number),
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        u32::put_all(out, 1, &self.number);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Read {
    pub film: u32,
    /// Where in the film's file to begin.
    pub at: u32,
    /// Or from the last picture that needs no other and that was taken by then, counted in
    /// milliseconds from when the film begins.
    pub ms: Option<u32>,
}

impl Read {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 3;
}

impl Owned for Read {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            8 => To::U32(&mut self.film),
            16 => To::U32(&mut self.at),
            24 => To::U32(self.ms.get_or_insert_with(Default::default)),
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.film));
        some_u64(out, 2, u64::from(self.at));
        if let Some(v) = &self.ms {
            put_u64(out, 3, u64::from(*v));
        }
    }
}

/// What `Answer::answer` is one of.
#[derive(Clone, Debug, PartialEq)]
pub enum AnswerAnswer {
    State(State),
    Piece(Piece),
    /// Why not.
    Refused(Refusal),
}

impl AnswerAnswer {
    pub const STATE: u32 = 1;
    pub const PIECE: u32 = 2;
    pub const REFUSED: u32 = 3;
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Answer {
    /// `None`: nothing, or something that is not known.
    pub answer: Option<AnswerAnswer>,
}

impl Answer {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 3;
}

impl Owned for Answer {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            10 => {
                if !matches!(self.answer, Some(AnswerAnswer::State(_))) {
                    self.answer = Some(AnswerAnswer::State(Default::default()));
                }
                let Some(AnswerAnswer::State(v)) = &mut self.answer else {
                    return None;
                };
                To::Message(v)
            }
            18 => {
                if !matches!(self.answer, Some(AnswerAnswer::Piece(_))) {
                    self.answer = Some(AnswerAnswer::Piece(Default::default()));
                }
                let Some(AnswerAnswer::Piece(v)) = &mut self.answer else {
                    return None;
                };
                To::Message(v)
            }
            24 => {
                if !matches!(self.answer, Some(AnswerAnswer::Refused(_))) {
                    self.answer = Some(AnswerAnswer::Refused(Default::default()));
                }
                let Some(AnswerAnswer::Refused(v)) = &mut self.answer else {
                    return None;
                };
                To::U32(&mut v.0)
            }
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        match &self.answer {
            None => {}
            Some(AnswerAnswer::State(v)) => {
                put_message(out, 1, v);
            }
            Some(AnswerAnswer::Piece(v)) => {
                put_message(out, 2, v);
            }
            Some(AnswerAnswer::Refused(v)) => {
                put_u64(out, 3, u64::from(v.0));
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    pub eye: Eye,
    /// Why the camera is of no use.
    pub trouble: String,
    pub width: u32,
    pub height: u32,
    pub a_second: u32,
    /// Whether it makes H.264, or else JPEGs.
    pub film: bool,
    pub settings: Option<Settings>,
    pub card: Card,
    /// The recordings, the oldest first.
    pub films: Vec<Film>,
    /// The time of day here, in milliseconds since 1970. 0: not known.
    pub now: u64,
    /// Who asks is the owner.
    pub owner: bool,
    /// The film that is being recorded now, or 0.
    pub recording: u32,
}

impl State {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 12;
}

impl Owned for State {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            8 => To::U32(&mut self.eye.0),
            18 => To::Text(&mut self.trouble),
            24 => To::U32(&mut self.width),
            32 => To::U32(&mut self.height),
            40 => To::U32(&mut self.a_second),
            48 => To::Bool(&mut self.film),
            58 => To::Message(self.settings.get_or_insert_with(Default::default)),
            64 => To::U32(&mut self.card.0),
            74 => {
                self.films.push(Default::default());
                To::Message(self.films.last_mut()?)
            }
            80 => To::U64(&mut self.now),
            88 => To::Bool(&mut self.owner),
            96 => To::U32(&mut self.recording),
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.eye.0));
        some_bytes(out, 2, self.trouble.as_bytes());
        some_u64(out, 3, u64::from(self.width));
        some_u64(out, 4, u64::from(self.height));
        some_u64(out, 5, u64::from(self.a_second));
        some_u64(out, 6, u64::from(self.film));
        if let Some(v) = &self.settings {
            put_message(out, 7, v);
        }
        some_u64(out, 8, u64::from(self.card.0));
        for v in &self.films {
            put_message(out, 9, v);
        }
        some_u64(out, 10, self.now);
        some_u64(out, 11, u64::from(self.owner));
        some_u64(out, 12, u64::from(self.recording));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Film {
    pub number: u32,
    /// When it began, in milliseconds since 1970. 0: the device did not know then.
    pub began: u64,
    /// How long it is, in milliseconds.
    pub lasts: u32,
    pub bytes: u32,
}

impl Film {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 4;
}

impl Owned for Film {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            8 => To::U32(&mut self.number),
            16 => To::U64(&mut self.began),
            24 => To::U32(&mut self.lasts),
            32 => To::U32(&mut self.bytes),
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.number));
        some_u64(out, 2, self.began);
        some_u64(out, 3, u64::from(self.lasts));
        some_u64(out, 4, u64::from(self.bytes));
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Piece {
    /// Where in the film's file this begins.
    pub at: u32,
    /// As it is in the file: `docs/protocols/pictures.md`, "Recordings". It ends anywhere.
    pub bytes: Vec<u8>,
    /// There is no more of it, or not yet if it is being recorded.
    pub over: bool,
}

impl Piece {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 3;
}

impl Owned for Piece {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            8 => To::U32(&mut self.at),
            18 => To::Bytes(&mut self.bytes),
            24 => To::Bool(&mut self.over),
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.at));
        some_bytes(out, 2, &self.bytes);
        some_u64(out, 3, u64::from(self.over));
    }
}

/// What the camera keeps across a restart.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Kept {
    pub settings: Option<Settings>,
    pub films: Vec<Film>,
    /// How many bytes of recordings there turned out to be room for on the card, in millions.
    /// 0: it has not been full yet.
    pub room: u32,
}

impl Kept {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 3;
}

impl Owned for Kept {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            10 => To::Message(self.settings.get_or_insert_with(Default::default)),
            18 => {
                self.films.push(Default::default());
                To::Message(self.films.last_mut()?)
            }
            24 => To::U32(&mut self.room),
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        if let Some(v) = &self.settings {
            put_message(out, 1, v);
        }
        for v in &self.films {
            put_message(out, 2, v);
        }
        some_u64(out, 3, u64::from(self.room));
    }
}
