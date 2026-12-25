//! Single pictures from a camera to another device of its group (`docs/protocols/look.md`):
//! a printer asks for one as each layer begins, say.
//!
//! [`Looker`] is the half of who wants them, and [`Shower`] the camera's. Neither sends
//! anything itself: what they say goes from machine to machine (`hs_device::Machine::say`),
//! which encrypts it and can lose it. Times are in milliseconds since any moment that stays
//! the same, of the device's own.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use hs_film::{Frame, Kind, Reel};
use hs_proto::Message;

#[rustfmt::skip]
pub mod messages;

use messages as m;
pub use messages::{Eye, Stands};

/// Another device, as `hs_device::Member`.
pub type Member = [u8; 8];

/// Bytes of a picture in one message.
const PIECE: usize = 1024;
/// The largest picture there is.
const LARGEST: usize = 2 << 20;
/// How often a device that wants pictures says so.
const STAY_EVERY: u64 = 3_000;
/// Who has not said so for this long is gone, whichever of the two it is.
const GONE: u64 = 10_000;
/// How long to wait for a picture's next piece before asking again.
const AGAIN: u64 = 150;
/// How long a picture may take in all.
const PATIENCE: u64 = 6_000;
/// How many devices a camera has pictures for.
const LOOKERS: usize = 8;

fn said(what: m::SaidWhat) -> Vec<u8> {
    let mut out = Vec::new();
    m::Said { what: Some(what) }.encode(&mut out);
    out
}

/// A picture that has come.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Picture {
    /// Never one that needs another.
    pub kind: Kind,
    /// See [`Frame::bytes`].
    pub bytes: Vec<u8>,
}

/// One that is on its way.
struct Coming {
    number: u32,
    asked: u64,
    heard: u64,
    kind: Kind,
    bytes: Vec<u8>,
    /// Which pieces are here.
    here: Vec<bool>,
    left: usize,
}

/// Looks through the camera of another device.
#[derive(Default)]
pub struct Looker {
    awake: bool,
    stayed: Option<u64>,
    stands: Option<(Stands, u64)>,
    number: u32,
    coming: Option<Coming>,
    /// It has to be said again, or for the first time, what is wanted.
    asks: bool,
    enough: Option<u32>,
    come: Option<Picture>,
}

impl Looker {
    /// `random`: any number, another one after each start, so that the camera does not take
    /// what is asked for one that was before.
    pub fn new(random: u32) -> Self {
        Self {
            number: random,
            ..Self::default()
        }
    }

    /// Whether pictures are wanted at any moment now.
    pub fn stay_awake(&mut self, awake: bool) {
        if awake && !self.awake {
            self.stayed = None;
        }
        self.awake = awake;
    }

    /// How the camera stands, if it is there.
    pub fn stands(&self, now: u64) -> Option<Stands> {
        let (stands, at) = self.stands?;
        (now.saturating_sub(at) < GONE).then_some(stands)
    }

    /// Wants a picture that is taken from now on, and no longer the one before.
    pub fn look(&mut self, now: u64) {
        self.number = self.number.wrapping_add(1).max(1);
        self.come = None;
        self.asks = true;
        self.coming = Some(Coming {
            number: self.number,
            asked: now,
            heard: now,
            kind: Kind::Jpeg,
            bytes: Vec::new(),
            here: Vec::new(),
            left: 0,
        });
    }

    /// Whether one is on its way.
    pub fn is_looking(&self) -> bool {
        self.coming.is_some()
    }

    /// No longer wants one.
    pub fn enough(&mut self) {
        self.come = None;
        if let Some(coming) = self.coming.take() {
            self.enough = Some(coming.number);
        }
    }

    /// The picture that was wanted, once it is all here.
    pub fn take(&mut self) -> Option<Picture> {
        self.come.take()
    }

    /// Something the camera said.
    pub fn hear(&mut self, now: u64, message: &[u8]) {
        match m::Said::decode(message).and_then(|said| said.what) {
            Some(m::SaidWhat::Stands(stands)) => self.stands = Some((stands, now)),
            Some(m::SaidWhat::Piece(piece)) => self.piece(now, &piece),
            _ => {}
        }
    }

    fn piece(&mut self, now: u64, piece: &m::Piece) {
        let Some(coming) = self.coming.as_mut().filter(|c| c.number == piece.number) else {
            return;
        };
        let (len, index) = (piece.length as usize, piece.index as usize);
        let kind = u8::try_from(piece.kind).ok().and_then(Kind::from_byte);
        let Some(kind) = kind.filter(|kind| kind.is_whole()) else {
            return;
        };
        if len == 0 || len > LARGEST {
            return;
        }
        if coming.here.is_empty() {
            coming.kind = kind;
            coming.bytes = alloc::vec![0; len];
            coming.left = len.div_ceil(PIECE);
            coming.here = alloc::vec![false; coming.left];
        }
        let same = coming.bytes.len() == len && coming.kind == kind;
        let Some(here) = coming.here.get_mut(index).filter(|here| same && !**here) else {
            return;
        };
        let at = index * PIECE;
        let Some(place) = coming.bytes.get_mut(at..len.min(at + PIECE)) else {
            return;
        };
        if place.len() != piece.bytes.len() {
            return;
        }
        place.copy_from_slice(&piece.bytes);
        *here = true;
        coming.left -= 1;
        coming.heard = now;
        if coming.left == 0
            && let Some(coming) = self.coming.take()
        {
            self.enough = Some(coming.number);
            self.come = Some(Picture {
                kind: coming.kind,
                bytes: coming.bytes,
            });
        }
    }

    /// The next thing to say to the camera, if any. To be asked often.
    pub fn say(&mut self, now: u64) -> Option<Vec<u8>> {
        if let Some(number) = self.enough.take() {
            return Some(said(m::SaidWhat::Enough(m::Look { number })));
        }
        if let Some(coming) = &mut self.coming {
            if now.saturating_sub(coming.asked) > PATIENCE {
                self.enough();
                return self.say(now);
            }
            if core::mem::take(&mut self.asks) || now.saturating_sub(coming.heard) > AGAIN {
                coming.heard = now;
                let number = coming.number;
                if coming.here.is_empty() {
                    return Some(said(m::SaidWhat::Look(m::Look { number })));
                }
                let mut missing = m::Missing {
                    number,
                    ..Default::default()
                };
                // As many as go into a message with room to spare. The rest is asked for
                // when these have come.
                for (i, _) in coming.here.iter().enumerate().filter(|(_, here)| !**here) {
                    let i = i as u32;
                    match (missing.from.last(), missing.count.last_mut()) {
                        (Some(from), Some(count)) if from + *count == i => *count += 1,
                        _ if missing.from.len() == 100 => break,
                        _ => {
                            missing.from.push(i);
                            missing.count.push(1);
                        }
                    }
                }
                return Some(said(m::SaidWhat::Missing(missing)));
            }
        }
        let due = |at: u64| now.saturating_sub(at) >= STAY_EVERY;
        if self.stayed.is_none_or(due) {
            self.stayed = Some(now);
            let awake = self.awake;
            return Some(said(m::SaidWhat::Stay(m::Stay { awake })));
        }
        None
    }
}

/// Somebody who looks.
struct One {
    who: Member,
    heard: u64,
    awake: bool,
    /// Is to be told how the camera stands.
    asks: bool,
    /// The number of the picture that they want, and of the newest there was when they
    /// said so, once that has been looked up.
    wants: Option<(u32, Option<u32>)>,
    /// What they get, and the pieces of it that are to be sent.
    gets: Option<(u32, Frame)>,
    pieces: Vec<(u32, u32)>,
}

/// Shows others single pictures of the camera on this device.
#[derive(Default)]
pub struct Shower {
    all: Vec<One>,
    /// Whose turn it is.
    turn: usize,
}

impl Shower {
    /// Something that another device said. After that, [`Shower::tend`] at once: it may
    /// want a picture of this moment.
    pub fn hear(&mut self, now: u64, from: Member, message: &[u8]) {
        let Some(what) = m::Said::decode(message).and_then(|said| said.what) else {
            return;
        };
        self.all.retain(|one| now.saturating_sub(one.heard) < GONE);
        let at = self.all.iter().position(|one| one.who == from);
        let at = match at {
            Some(at) => at,
            None if self.all.len() == LOOKERS => return,
            None => {
                self.all.push(One {
                    who: from,
                    heard: now,
                    awake: false,
                    asks: true,
                    wants: None,
                    gets: None,
                    pieces: Vec::new(),
                });
                self.all.len() - 1
            }
        };
        let one = &mut self.all[at];
        one.heard = now;
        match what {
            m::SaidWhat::Stay(stay) => (one.awake, one.asks) = (stay.awake, true),
            m::SaidWhat::Look(look) => match &one.gets {
                // It has heard nothing of it yet.
                Some((number, frame)) if *number == look.number => {
                    if one.pieces.is_empty() {
                        one.pieces.push((0, pieces(frame)));
                    }
                }
                _ if one.wants.is_some_and(|(number, _)| number == look.number) => {}
                _ => {
                    (one.gets, one.pieces) = (None, Vec::new());
                    one.wants = Some((look.number, None));
                }
            },
            m::SaidWhat::Missing(missing) => {
                let gets = one.gets.as_ref();
                // It asks again for what is still on its way too: not twice.
                if gets.is_some_and(|(number, _)| *number == missing.number)
                    && one.pieces.is_empty()
                {
                    let ranges = missing.from.iter().zip(&missing.count);
                    let ranges = ranges.map(|(from, count)| (*from, from.saturating_add(*count)));
                    one.pieces = ranges.take(100).collect();
                    // Taken from the end.
                    one.pieces.reverse();
                }
            }
            m::SaidWhat::Enough(look) => {
                if one.wants.is_some_and(|(number, _)| number == look.number) {
                    one.wants = None;
                }
                if one.gets.as_ref().is_some_and(|(n, _)| *n == look.number) {
                    (one.gets, one.pieces) = (None, Vec::new());
                }
            }
            _ => {}
        }
    }

    /// Whether somebody wants pictures at any moment now, so that the camera should be on.
    pub fn is_needed(&self, now: u64) -> bool {
        let mut there = self.all.iter();
        there.any(|one| now.saturating_sub(one.heard) < GONE && (one.awake || one.wants.is_some()))
    }

    /// Whether somebody waits for a picture.
    pub fn is_wanted(&self) -> bool {
        self.all.iter().any(|one| one.wants.is_some())
    }

    /// Takes the pictures that are wanted. `made`: what the camera has made lately.
    pub fn tend(&mut self, made: &mut Reel) {
        for one in &mut self.all {
            let Some((number, newest)) = &mut one.wants else {
                continue;
            };
            let number = *number;
            let newest = *newest.get_or_insert_with(|| made.newest().map_or(0, |f| f.number));
            if let Some(frame) = made.whole_after(newest) {
                one.pieces = alloc::vec![(0, pieces(frame))];
                one.gets = Some((number, frame.clone()));
                one.wants = None;
            } else {
                made.want_key();
            }
        }
    }

    /// The next thing to say to another device, if any. To be asked often. `stands`: how
    /// the camera stands.
    pub fn say(&mut self, now: u64, stands: Stands) -> Option<(Member, Vec<u8>)> {
        self.all.retain(|one| now.saturating_sub(one.heard) < GONE);
        for _ in 0..self.all.len() {
            self.turn = (self.turn + 1) % self.all.len();
            let one = &mut self.all[self.turn];
            if core::mem::take(&mut one.asks) {
                return Some((one.who, said(m::SaidWhat::Stands(stands))));
            }
            let Some((number, frame)) = &one.gets else {
                continue;
            };
            while let Some((from, to)) = one.pieces.pop() {
                if from >= to.min(pieces(frame)) {
                    continue;
                }
                one.pieces.push((from + 1, to));
                let piece = m::Piece {
                    number: *number,
                    kind: frame.kind as u32,
                    length: frame.bytes.len() as u32,
                    index: from,
                    bytes: piece(&frame.bytes, from),
                };
                return Some((one.who, said(m::SaidWhat::Piece(piece))));
            }
        }
        None
    }
}

fn pieces(frame: &Frame) -> u32 {
    frame.bytes.len().div_ceil(PIECE) as u32
}

fn piece(bytes: &Arc<Vec<u8>>, index: u32) -> Vec<u8> {
    let at = index as usize * PIECE;
    bytes[at..bytes.len().min(at + PIECE)].to_vec()
}
