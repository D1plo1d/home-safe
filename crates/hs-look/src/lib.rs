//! Single pictures from a camera to another device of its group (`docs/protocols/look.md`):
//! a printer asks for one as each layer begins, say. Or a machine has the camera look for
//! something itself ([`Looker::seek`]), and gets only where that is.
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
use hs_see::{For, Found, Grey, Place, Seek, Seeker, Sought};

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
/// How many pictures it remembers, for as many of them. Each takes one or two million bytes.
const REMEMBERED: usize = 2;
/// How many things a device can be at work on, for those who may watch one of them.
const THINGS: usize = 8;

fn said(what: m::SaidWhat) -> Vec<u8> {
    let mut out = Vec::new();
    m::Said { what: Some(what) }.encode(&mut out);
    out
}

/// In hundredths, as numbers go over the air.
fn hundredths(value: f32) -> i32 {
    // What is too large ends at the largest there is.
    (value * 100.0) as i32
}

fn dots(value: i32) -> f32 {
    value as f32 / 100.0
}

fn asked(number: u32, seek: &Seek) -> m::Seek {
    let wide = |value: f32| hundredths(value).max(0) as u32;
    m::Seek {
        number,
        what: Some(match seek.what {
            For::Round(dots) => m::SeekWhat::Round(wide(dots)),
            For::Thing(dots) => m::SeekWhat::Thing(wide(dots)),
            For::Nothing => m::SeekWhat::Remember,
        }),
        near: seek.near.map(|place| m::Place {
            x: hundredths(place.at[0]),
            y: hundredths(place.at[1]),
            reach: wide(place.reach),
        }),
    }
}

fn wanted(from: &m::Seek) -> Option<Seek> {
    let what = match from.what.as_ref()? {
        m::SeekWhat::Round(wide) => For::Round(*wide as f32 / 100.0),
        m::SeekWhat::Thing(large) => For::Thing(*large as f32 / 100.0),
        m::SeekWhat::Remember => For::Nothing,
    };
    let near = from.near.as_ref().map(|place| Place {
        at: [dots(place.x), dots(place.y)],
        reach: place.reach as f32 / 100.0,
    });
    Some(Seek { what, near })
}

fn came(number: u32, sought: &Sought) -> m::Found {
    let empty = m::Found {
        number,
        ..Default::default()
    };
    match sought {
        Sought::There(found) => m::Found {
            outcome: m::Outcome::THERE,
            x: hundredths(found.at[0]),
            y: hundredths(found.at[1]),
            across: hundredths(found.size[0]).max(0) as u32,
            down: hundredths(found.size[1]).max(0) as u32,
            turn: hundredths(found.turn),
            sure: (found.sure * 100.0) as u32,
            ..empty
        },
        Sought::Remembered => m::Found {
            outcome: m::Outcome::THERE,
            ..empty
        },
        Sought::Forgotten => m::Found {
            outcome: m::Outcome::FORGOTTEN,
            ..empty
        },
        Sought::Cannot => m::Found {
            outcome: m::Outcome::CANNOT,
            ..empty
        },
        Sought::NotThere | Sought::Late => empty,
    }
}

/// What a camera said came of it.
fn heard(what: For, found: &m::Found) -> Sought {
    match found.outcome {
        m::Outcome::THERE if what == For::Nothing => Sought::Remembered,
        m::Outcome::THERE => Sought::There(Found {
            at: [dots(found.x), dots(found.y)],
            size: [found.across, found.down].map(|v| v as f32 / 100.0),
            turn: dots(found.turn),
            sure: (found.sure as f32 / 100.0).min(1.0),
        }),
        m::Outcome::FORGOTTEN => Sought::Forgotten,
        m::Outcome::CANNOT => Sought::Cannot,
        _ => Sought::NotThere,
    }
}

/// Something that a camera is looking for.
struct Seeking {
    number: u32,
    seek: Seek,
    asked: u64,
    /// When it was last told, and how long until it is told again: longer every time, as a camera
    /// that is busy would have nothing but the same question in front of it.
    told: Option<u64>,
    again: u64,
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
    things: Vec<Vec<u8>>,
    stayed: Option<u64>,
    stands: Option<(Stands, u64)>,
    number: u32,
    coming: Option<Coming>,
    /// It has to be said again, or for the first time, what is wanted.
    asks: bool,
    enough: Option<u32>,
    come: Option<Picture>,
    seeking: Option<Seeking>,
    sought: Option<(Sought, [u16; 2])>,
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

    /// What this device is at work on now, as passes call it, eight at most: whoever may watch
    /// one of these may see the camera while it is.
    pub fn works_on(&mut self, things: Vec<Vec<u8>>) {
        if self.things != things {
            self.things = things;
            self.stayed = None;
        }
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

    /// Has the camera look for something, in a picture that it takes from now on, and no longer
    /// for what it was looking for.
    pub fn seek(&mut self, now: u64, seek: Seek) {
        self.number = self.number.wrapping_add(1).max(1);
        self.sought = None;
        self.seeking = Some(Seeking {
            number: self.number,
            seek,
            asked: now,
            told: None,
            again: AGAIN,
        });
    }

    /// Whether it is looking for something.
    pub fn is_seeking(&self) -> bool {
        self.seeking.is_some()
    }

    /// What came of it, once that is known, and how large the picture was, in dots.
    pub fn sought(&mut self) -> Option<(Sought, [u16; 2])> {
        self.sought.take()
    }

    /// Something the camera said.
    pub fn hear(&mut self, now: u64, message: &[u8]) {
        match m::Said::decode(message).and_then(|said| said.what) {
            Some(m::SaidWhat::Stands(stands)) => self.stands = Some((stands, now)),
            Some(m::SaidWhat::Piece(piece)) => self.piece(now, &piece),
            Some(m::SaidWhat::Found(found)) => {
                let this = |seeking: &mut Seeking| seeking.number == found.number;
                if let Some(seeking) = self.seeking.take_if(this) {
                    let size = [found.width, found.height];
                    let size = size.map(|dots| u16::try_from(dots).unwrap_or(0));
                    self.sought = Some((heard(seeking.seek.what, &found), size));
                }
            }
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
        if let Some(seeking) = &mut self.seeking {
            if now.saturating_sub(seeking.asked) > PATIENCE {
                self.seeking = None;
                self.sought = Some((Sought::Late, [0; 2]));
            } else if seeking
                .told
                .is_none_or(|at| now.saturating_sub(at) > seeking.again)
            {
                if seeking.told.replace(now).is_some() {
                    seeking.again = (2 * seeking.again).min(1_200);
                }
                let ask = asked(seeking.number, &seeking.seek);
                return Some(said(m::SaidWhat::Seek(ask)));
            }
        }
        let due = |at: u64| now.saturating_sub(at) >= STAY_EVERY;
        if self.stayed.is_none_or(due) {
            self.stayed = Some(now);
            let stay = m::Stay {
                awake: self.awake,
                thing: self
                    .things
                    .iter()
                    .map(|name| m::Thing { name: name.clone() })
                    .collect(),
            };
            return Some(said(m::SaidWhat::Stay(stay)));
        }
        None
    }
}

/// Somebody who looks.
struct One {
    who: Member,
    heard: u64,
    awake: bool,
    /// What they are at work on.
    things: Vec<Vec<u8>>,
    /// Is to be told how the camera stands.
    asks: bool,
    /// The number of the picture that they want, and of the newest there was when they
    /// said so, once that has been looked up.
    wants: Option<(u32, Option<u32>)>,
    /// What they get, and the pieces of it that are to be sent.
    gets: Option<(u32, Frame)>,
    pieces: Vec<(u32, u32)>,
    /// What the camera is to look for, for them.
    seeks: Option<(u32, Seek)>,
    /// What came of it last, and whether they are to be told.
    sought: Option<(u32, Sought, [u32; 2], bool)>,
    seeker: Seeker,
    /// Whether it remembers a picture.
    remembers: bool,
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
                    things: Vec::new(),
                    asks: true,
                    wants: None,
                    gets: None,
                    pieces: Vec::new(),
                    seeks: None,
                    sought: None,
                    seeker: Seeker::default(),
                    remembers: false,
                });
                self.all.len() - 1
            }
        };
        let one = &mut self.all[at];
        one.heard = now;
        match what {
            m::SaidWhat::Stay(stay) => {
                (one.awake, one.asks) = (stay.awake, true);
                let things = stay.thing.into_iter().take(THINGS);
                one.things = things.map(|thing| thing.name).collect();
            }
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
            m::SaidWhat::Seek(from) => match (&mut one.sought, wanted(&from)) {
                // It has not heard what came of it.
                (Some((number, .., tells)), _) if *number == from.number => *tells = true,
                (_, Some(seek)) if one.seeks.is_none_or(|(n, _)| n != from.number) => {
                    one.seeks = Some((from.number, seek));
                }
                _ => {}
            },
            _ => {}
        }
    }

    /// Whether the camera is to look for something, in a picture that it takes from now on:
    /// for whom, and a number, another one each time.
    pub fn seeks(&self) -> Option<(Member, u32)> {
        let mut all = self.all.iter();
        all.find_map(|one| one.seeks.map(|(number, _)| (one.who, number)))
    }

    /// Looks for what [`Self::seeks`] was about, in such a picture. Without one, the camera cannot.
    pub fn look(&mut self, which: (Member, u32), picture: Option<Grey>) {
        let kept = self.all.iter().filter(|one| one.remembers).count();
        let mut all = self.all.iter_mut();
        let Some(one) = all.find(|one| one.who == which.0) else {
            return;
        };
        let Some((number, seek)) = one.seeks.take_if(|(number, _)| *number == which.1) else {
            return;
        };
        let size = picture.as_ref().map_or([0; 2], |picture| {
            [picture.width(), picture.height()].map(|dots| dots as u32)
        });
        let full = seek.what == For::Nothing && !one.remembers && kept >= REMEMBERED;
        let sought = match picture {
            Some(picture) if !full => one.seeker.look(&seek, picture),
            _ => Sought::Cannot,
        };
        one.remembers |= sought == Sought::Remembered;
        one.sought = Some((number, sought, size, true));
    }

    /// Whether somebody wants pictures at any moment now, so that the camera should be on.
    pub fn is_needed(&self, now: u64) -> bool {
        let mut there = self.all.iter();
        there.any(|one| {
            now.saturating_sub(one.heard) < GONE
                && (one.awake || one.wants.is_some() || one.seeks.is_some())
        })
    }

    /// Whether one of those who look is at work on this now ([`Looker::works_on`]).
    pub fn is_at(&self, now: u64, thing: &[u8]) -> bool {
        self.all.iter().any(|one| {
            now.saturating_sub(one.heard) < GONE
                && !thing.is_empty()
                && one.things.iter().any(|it| it == thing)
        })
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
            if let Some((number, sought, size, tells @ true)) = &mut one.sought {
                *tells = false;
                let [width, height] = *size;
                let found = m::Found {
                    width,
                    height,
                    ..came(*number, sought)
                };
                return Some((one.who, said(m::SaidWhat::Found(found))));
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
