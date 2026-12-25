//! What a camera makes: kept for a moment, to be watched live, and as recordings.
//!
//! A film is a row of [`Frame`]s. A JPEG is whole in itself. Of H.264 only some frames are
//! (key frames); each of the others says what changed since the one before it, which is why
//! it takes so much less, and why it is worth nothing without that one. [`Reel`] looks
//! after what follows from this: what is in it can always be shown, from a key frame on and
//! without a gap, and whoever falls too far behind goes on at a later key frame.
//!
//! [`Governor`] says how many bytes a camera may make so that they get through, and
//! [`record`] is how films are kept in files (`docs/protocols/pictures.md`).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;

pub mod h264;
pub mod record;

/// What a frame needs in order to be shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Kind {
    /// A JPEG: nothing.
    Jpeg = 0,
    /// H.264, with all that a decoder needs to begin here: nothing.
    Key = 1,
    /// H.264 that says what changed: the frame before it, and what that one needs.
    Follows = 2,
}

impl Kind {
    /// As it is written in files and packets.
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Jpeg),
            1 => Some(Self::Key),
            2 => Some(Self::Follows),
            _ => None,
        }
    }

    /// Whether it can be shown without any other.
    pub const fn is_whole(self) -> bool {
        !matches!(self, Self::Follows)
    }
}

/// One picture of a film.
#[derive(Debug, Clone)]
pub struct Frame {
    /// One more than that of the frame before it.
    pub number: u32,
    /// What it needs.
    pub kind: Kind,
    /// When it was taken, in milliseconds since any moment that stays the same.
    pub ms: u64,
    /// The JPEG; or one picture's H.264, with a start code before each of its parts
    /// (Annex B), and the parameter sets before a key frame.
    pub bytes: Arc<Vec<u8>>,
}

/// The last moments of a film, for those who watch it.
#[derive(Debug)]
pub struct Reel {
    frames: VecDeque<Frame>,
    /// Bytes in `frames`, and how many there may be.
    held: usize,
    room: usize,
    last: u32,
    /// Something is missing before the next frame: none is taken but a whole one.
    broken: bool,
    /// Somebody would be better off with a key frame.
    wanted: bool,
}

/// How many frames somebody may be behind before they go on at a key frame. Half a second,
/// at thirty a second.
pub const FAR_BEHIND: u32 = 15;

impl Reel {
    /// With room for so many bytes. A key frame and all that follows it should fit.
    pub const fn new(room: usize) -> Self {
        Self {
            frames: VecDeque::new(),
            held: 0,
            room,
            last: 0,
            broken: true,
            wanted: false,
        }
    }

    /// Puts a frame in. It is dropped if it needs one that is not here, and `None` returned.
    pub fn push(&mut self, kind: Kind, ms: u64, bytes: Vec<u8>) -> Option<Frame> {
        if kind.is_whole() {
            self.broken = false;
            self.wanted = false;
        } else if self.broken {
            self.wanted = true;
            return None;
        }
        self.last = self.last.wrapping_add(1).max(1);
        let frame = Frame {
            number: self.last,
            kind,
            ms,
            bytes: Arc::new(bytes),
        };
        self.held += frame.bytes.len();
        self.frames.push_back(frame.clone());
        // JPEGs that have a later one are of no use.
        while self.frames.len() > 1 && (self.held > self.room || kind == Kind::Jpeg) {
            let Some(old) = self.frames.pop_front() else {
                break;
            };
            self.held -= old.bytes.len();
        }
        Some(frame)
    }

    /// A frame got lost on its way from the camera, or is damaged.
    pub fn lost(&mut self) {
        self.broken = true;
        self.wanted = true;
    }

    /// Forgets all of it: the camera is gone, or makes something else from now on.
    pub fn clear(&mut self) {
        self.frames.clear();
        self.held = 0;
        self.broken = true;
        self.wanted = false;
    }

    /// The newest frame.
    pub fn newest(&self) -> Option<&Frame> {
        self.frames.back()
    }

    /// Asks for a key frame, for somebody who wants one picture that needs no other.
    pub const fn want_key(&mut self) {
        self.wanted = true;
    }

    /// The first picture after this one that needs no other.
    pub fn whole_after(&self, number: u32) -> Option<&Frame> {
        let mut whole = self.frames.iter().filter(|frame| frame.kind.is_whole());
        whole.find(|frame| frame.number > number)
    }

    /// Whether the camera should make a key frame as soon as it can. Says so once.
    pub fn wants_key(&mut self) -> bool {
        core::mem::take(&mut self.wanted)
    }

    /// The frame that comes after this one, for whoever wants all of them and is not in a
    /// hurry: to record them. If it is gone already, the next that needs none.
    pub fn follow(&mut self, last: Option<u32>) -> Option<Frame> {
        let (last, first) = (last.unwrap_or(0), self.frames.front()?.number);
        if last >= self.last {
            return None;
        }
        let next = (last + 1).checked_sub(first);
        if last > 0
            && let Some(at) = next
        {
            return self.frames.get(at as usize).cloned();
        }
        let whole = self.whole_after(last).cloned();
        self.wanted |= whole.is_none();
        whole
    }

    /// The frame to show somebody who was shown the one with this number last, or none yet.
    pub fn after(&mut self, last: Option<u32>) -> Option<Frame> {
        let whole = |frames: &VecDeque<Frame>| {
            let mut from_the_end = frames.iter().rev();
            from_the_end.find(|frame| frame.kind.is_whole()).cloned()
        };
        let Some(last) = last else {
            let key = whole(&self.frames)?;
            // What came since has to be shown quickly. Too much of it, and a new one is better.
            if self.last - key.number > FAR_BEHIND {
                self.wanted = true;
            }
            return Some(key);
        };
        if last >= self.last {
            return None;
        }
        let behind = self.last - last;
        let first = self.frames.front()?.number;
        let next = (last + 1)
            .checked_sub(first)
            .and_then(|at| self.frames.get(at as usize));
        match next {
            Some(next) if behind <= FAR_BEHIND => Some(next.clone()),
            // Behind, or what comes next is gone.
            next => {
                let later = whole(&self.frames).filter(|key| key.number > last);
                self.wanted |= later.is_none();
                later.or_else(|| next.cloned())
            }
        }
    }
}

/// How many bytes a second a camera is to make, so that they get to who watches.
#[derive(Debug, Clone)]
pub struct Governor {
    least: u32,
    most: u32,
    now: u32,
    turned: Option<u64>,
}

impl Governor {
    /// Between so many bytes a second and so many. It begins with the most.
    pub const fn new(least: u32, most: u32) -> Self {
        Self {
            least,
            most,
            now: most,
            turned: None,
        }
    }

    /// How many bytes a second it is now.
    pub const fn rate(&self) -> u32 {
        self.now
    }

    /// `gets`: the bytes a second that get through to the one who gets the most, or 0 if
    /// nobody watches or it is not known. `may`: what pictures may take besides.
    /// Returns the rate when the camera should be told of another.
    pub fn turn(&mut self, ms: u64, gets: u32, may: u32) -> Option<u32> {
        if self.turned.is_some_and(|at| ms.saturating_sub(at) < 1000) {
            return None;
        }
        self.turned = Some(ms);
        // Some is left for what has to be sent again, and for a picture larger than most.
        let fits = |bytes: u32| bytes / 10 * 7;
        let mut target = self.most.min(fits(may));
        if gets > 0 {
            target = target.min(fits(gets));
        }
        let target = target.max(self.least);
        let to = if target < self.now {
            target
        } else {
            // Slowly up, as it is not known what there is room for until it is tried.
            target.min(self.now + self.now / 8 + 1)
        };
        // Cameras begin anew when told, so not for a little.
        if to.abs_diff(self.now) < self.now / 10 && to != self.most {
            return None;
        }
        (core::mem::replace(&mut self.now, to) != to).then_some(to)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn kinds(kinds: &str) -> Reel {
        let mut reel = Reel::new(10_000);
        for (i, kind) in kinds.chars().enumerate() {
            let kind = match kind {
                'j' => Kind::Jpeg,
                'K' => Kind::Key,
                '-' => Kind::Follows,
                _ => {
                    reel.lost();
                    continue;
                }
            };
            reel.push(kind, i as u64, vec![i as u8; 100]);
        }
        reel
    }

    /// The numbers and kinds somebody is shown who asks until there is no more.
    fn shown(reel: &mut Reel, mut last: Option<u32>) -> Vec<(u32, Kind)> {
        let mut all = Vec::new();
        while let Some(frame) = reel.after(last) {
            last = Some(frame.number);
            all.push((frame.number, frame.kind));
        }
        all
    }

    #[test]
    fn every_frame_comes_after_the_one_it_needs() {
        let mut reel = kinds("--K--K---");
        // The first two needed one that never was.
        assert_eq!(
            shown(&mut reel, None),
            [
                (4, Kind::Key),
                (5, Kind::Follows),
                (6, Kind::Follows),
                (7, Kind::Follows)
            ]
        );
        assert_eq!(shown(&mut reel, Some(2)).first(), Some(&(3, Kind::Follows)));
        assert_eq!(shown(&mut reel, Some(7)), []);
        assert!(!reel.wants_key());
        assert_eq!(reel.whole_after(1).map(|f| f.number), Some(4));
        assert!(reel.whole_after(4).is_none());
        reel.want_key();
        assert!(reel.wants_key());
    }

    #[test]
    fn a_frame_that_got_lost_takes_those_with_it_that_need_it() {
        let mut reel = kinds("K-x--");
        assert_eq!(shown(&mut reel, None), [(1, Kind::Key), (2, Kind::Follows)]);
        assert!(reel.wants_key());
        assert!(!reel.wants_key(), "it says so once");
        assert!(reel.push(Kind::Key, 9, vec![1]).is_some());
        assert_eq!(shown(&mut reel, Some(2)), [(3, Kind::Key)]);
    }

    #[test]
    fn who_is_far_behind_goes_on_at_a_key_frame() {
        let mut long = alloc::string::String::from("K");
        long.extend(core::iter::repeat_n('-', 40));
        let mut reel = kinds(&long);
        // There is none yet, so what is here is shown, and one asked for.
        assert_eq!(reel.after(Some(3)).map(|f| f.number), Some(4));
        assert!(reel.wants_key());
        reel.push(Kind::Key, 50, vec![0; 100]);
        assert_eq!(reel.after(Some(3)).map(|f| f.number), Some(42));
        // Somebody who is close misses nothing.
        assert_eq!(reel.after(Some(39)).map(|f| f.number), Some(40));
    }

    #[test]
    fn who_records_gets_every_frame_there_is() {
        let mut reel = kinds("K----K----");
        let numbers = |reel: &mut Reel, mut last| {
            let mut all = Vec::new();
            while let Some(frame) = reel.follow(last) {
                last = Some(frame.number);
                all.push(frame.number);
            }
            all
        };
        assert_eq!(numbers(&mut reel, None), (1..=10).collect::<Vec<_>>());
        assert_eq!(numbers(&mut reel, Some(8)), [9, 10]);
        // What comes next is gone: on at a key frame.
        reel.room = 700;
        reel.push(Kind::Follows, 9, vec![0; 100]);
        assert_eq!(numbers(&mut reel, Some(2)), (6..=11).collect::<Vec<_>>());
        reel.room = 300;
        reel.push(Kind::Follows, 9, vec![0; 100]);
        assert_eq!(numbers(&mut reel, Some(2)), []);
        assert!(reel.wants_key());
        reel.push(Kind::Key, 10, vec![0; 100]);
        assert_eq!(numbers(&mut reel, Some(2)), [13]);
    }

    #[test]
    fn it_never_holds_more_than_its_room() {
        let mut reel = Reel::new(1000);
        reel.push(Kind::Key, 0, vec![0; 400]);
        for i in 1..50 {
            reel.push(Kind::Follows, i, vec![0; 100]);
            assert!(reel.held <= 1000);
        }
        // The key frame is gone, so nobody can begin, and those who were watching go on.
        assert!(reel.after(None).is_none());
        assert_eq!(reel.after(Some(45)).map(|f| f.number), Some(46));
        assert!(reel.after(Some(2)).is_none() && reel.wants_key());
        // One that is larger than all of it is kept all the same.
        reel.push(Kind::Key, 60, vec![0; 5000]);
        assert_eq!(reel.after(None).map(|f| f.bytes.len()), Some(5000));
    }

    #[test]
    fn of_jpegs_only_the_newest_counts() {
        let mut reel = kinds("jjj");
        assert_eq!(shown(&mut reel, None), [(3, Kind::Jpeg)]);
        assert_eq!(shown(&mut reel, Some(1)), [(3, Kind::Jpeg)]);
        assert_eq!(reel.frames.len(), 1);
        // A camera that was turned over to H.264.
        reel.clear();
        reel.push(Kind::Key, 9, vec![1]);
        assert_eq!(shown(&mut reel, Some(3)), [(4, Kind::Key)]);
    }

    #[test]
    fn it_makes_no_more_than_gets_through() {
        let mut governor = Governor::new(50_000, 1_000_000);
        assert_eq!(governor.turn(0, 0, u32::MAX), None);
        // Down at once.
        assert_eq!(governor.turn(1000, 300_000, u32::MAX), Some(210_000));
        assert_eq!(
            governor.turn(1500, 10_000, u32::MAX),
            None,
            "not all the time"
        );
        assert_eq!(
            governor.turn(2000, 310_000, u32::MAX),
            None,
            "nor for little"
        );
        // Up step by step.
        let mut steps = 0;
        for second in 3..40 {
            if let Some(rate) = governor.turn(second * 1000, 5_000_000, u32::MAX) {
                assert!(rate <= 1_000_000);
                steps += 1;
            }
        }
        assert!(steps > 10 && governor.rate() == 1_000_000, "{steps}");
        assert_eq!(governor.turn(50_000, 0, 0), Some(50_000));
    }
}
