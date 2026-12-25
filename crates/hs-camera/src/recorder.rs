//! Films on the card, one after another, the oldest deleted for the newest.
//!
//! A film is a file (`docs/protocols/pictures.md`, "Recordings") of up to some hundred
//! megabytes, and the next begins at the key frame that it has no more room for. Each is
//! called by the second it began in, so the card says by itself when it was. What has been
//! written is saved every other second: when the power goes, that much is lost.
//!
//! Where in a file a moment is nobody has written down. It is near where it would be if every
//! second had as many bytes, and from there on the next key frame is found by its looks.

use alloc::boxed::Box;
use alloc::vec::Vec;

use hs_device::{FileProblem, Files};
use hs_film::record::{HEAD, MAGIC, head};
use hs_film::{Frame, Kind, Reel};

use crate::messages as m;

/// How long a file is made: a hundredth of the room there is, within these.
const SHORTEST: u32 = 16 << 20;
const LONGEST: u32 = 256 << 20;
/// The most files. A card has room for 512 (`hs_shelf::files`).
const MOST: usize = 480;
/// Smaller numbers are not times: films from before the device knew the date.
const TIMES: u32 = 1_000_000_000;
/// Bytes written at a time. The card takes some milliseconds for it.
const PIECE: usize = 16 * 1024;
/// Pieces written at a time.
const AT_ONCE: usize = 4;
/// How often what is written is made to last, in milliseconds.
const SAVE_EVERY: u64 = 2_000;
/// How often the place of a key frame is noted, in milliseconds.
const NOTE_EVERY: u32 = 4_000;
/// Of a camera that makes JPEGs a card cannot take all: one in so many milliseconds.
const JPEG_EVERY: u64 = 200;
/// A film ends where nothing came for so long, or the clock went back.
const GAP: u64 = 5_000;
/// How much is searched for a key frame: some seconds of film.
const SEARCHED: usize = 4 << 20;
/// How often what is known of the films is kept. Flash wears, and what is not kept can be
/// seen from the films themselves.
const KEEP_EVERY: u64 = 6 * 3_600_000;
const DAY: u64 = 86_400_000;

/// A film on the card.
#[derive(Debug)]
struct Film {
    number: u32,
    /// In milliseconds since 1970, or 0.
    began: u64,
    /// In milliseconds.
    lasts: u32,
    bytes: u32,
    /// Where some of its key frames are: their times and places, in order.
    notes: Vec<(u32, u32)>,
}

/// The one that is being written.
#[derive(Debug)]
struct Now {
    /// How long its file is.
    len: u32,
    /// When its first frame was taken.
    since: u64,
    /// The parameter sets it began with: with others it is another film.
    sets: Vec<u8>,
    saved: u64,
    /// What is still to be written of a frame.
    rest: Option<(Vec<u8>, Frame, usize)>,
    /// Bytes since the last key frame.
    group: u32,
}

/// Where to begin reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum From {
    /// At this byte.
    At(u32),
    /// At the last picture that needs no other and was taken by then, in milliseconds since
    /// the film began.
    Ms(u32),
}

/// See the module.
#[derive(Default)]
pub struct Recorder {
    files: Option<Box<dyn Files>>,
    lost: bool,
    /// The oldest first.
    films: Vec<Film>,
    now: Option<Now>,
    /// The last frame that was written, and when it was taken.
    last: Option<u32>,
    last_ms: u64,
    /// What the eye's clock says less than the time of day.
    ahead: Option<u64>,
    /// How many bytes there is room for, if that has turned out.
    room: Option<u64>,
    /// How many days to keep films, or 0.
    days: u32,
    tidied: u64,
    changes: u32,
    /// The changes that were kept, when that was, and whether some cannot wait.
    kept: (u32, u64),
    urgent: bool,
}

impl Recorder {
    /// Without a card.
    pub fn new() -> Self {
        Self::default()
    }

    /// The card, or that there is none.
    pub(crate) fn files(&mut self, files: Option<Box<dyn Files>>) {
        let Some(mut files) = files else { return };
        for (id, _) in files.cut() {
            files.rescue(id);
        }
        self.films = files.list().into_iter().map(film).collect();
        self.films.sort_by_key(|film| film.number);
        self.files = Some(files);
    }

    /// What was kept of the films, which the card does not say.
    pub(crate) fn restore(&mut self, kept: Vec<m::Film>, room: u32) {
        self.room = (room > 0).then(|| u64::from(room) * 1_000_000);
        for film in &mut self.films {
            if let Some(kept) = kept.iter().find(|kept| kept.number == film.number) {
                film.began = kept.began;
                if kept.lasts > 0 && kept.bytes == film.bytes {
                    film.lasts = kept.lasts;
                }
            }
        }
    }

    /// Looks how long one of the films is that nothing says it of: those from the last hours
    /// before the device stopped, and those that were there when it was new.
    fn measure(&mut self) {
        let recording = self.recording();
        let mut films = self.films.iter();
        if let Some(index) = films.position(|f| f.lasts == 0 && f.number != recording) {
            self.end_of(index);
            self.changes += 1;
        }
    }

    /// Finds out how long a film is by looking at its end.
    fn end_of(&mut self, index: usize) {
        let bytes = self.films[index].bytes;
        // Whatever comes of it, once.
        self.films[index].lasts = 1;
        // The last key frame begins somewhere in the last few seconds.
        let mut back = 512 * 1024;
        loop {
            let from = bytes.saturating_sub(back).max(MAGIC.len() as u32);
            if let Some((ms, at)) = self.whole_from(index, from) {
                let end = self.walk(index, at, u32::MAX).2;
                self.films[index].lasts = end.max(ms).max(1);
                return;
            }
            if from == MAGIC.len() as u32 || back as usize >= SEARCHED {
                return;
            }
            back *= 4;
        }
    }

    pub(crate) fn can(&self) -> bool {
        self.card() == m::Card::GOOD
    }

    pub(crate) fn card(&self) -> m::Card {
        match &self.files {
            None => m::Card::NO_CARD,
            Some(files) if self.lost || files.is_lost() => m::Card::LOST,
            Some(_) => m::Card::GOOD,
        }
    }

    pub(crate) const fn changes(&self) -> u32 {
        self.changes
    }

    /// Whether there is something new to keep. Says so once.
    pub(crate) fn should_keep(&mut self, now: u64) -> bool {
        let (changes, at) = self.kept;
        let should = self.urgent || changes != self.changes && now >= at + KEEP_EVERY;
        if should {
            self.kept = (self.changes, now);
            self.urgent = false;
        }
        should
    }

    pub(crate) fn room(&self) -> u32 {
        (self.room.unwrap_or(0) / 1_000_000) as u32
    }

    pub(crate) const fn keep_for(&mut self, days: u32) {
        self.days = days;
    }

    /// The time of day, or 0.
    pub(crate) fn time(&self, now: u64) -> u64 {
        self.ahead.map_or(0, |ahead| now + ahead)
    }

    /// The time of day is known now, or known better.
    pub(crate) fn clock(&mut self, now: u64, unix_ms: u64) {
        let ahead = unix_ms.saturating_sub(now);
        let moved = self.ahead.map_or(u64::MAX, |was| was.abs_diff(ahead));
        // The network's time goes about by some milliseconds.
        if moved < 2_000 {
            return;
        }
        self.ahead = Some(ahead);
        if let (Some(now), Some(film)) = (&self.now, self.films.last_mut()) {
            film.began = now.since + ahead;
            self.changes += 1;
            self.urgent = true;
        }
        // It is to be called by its time from here on.
        self.end();
    }

    pub(crate) fn films(&self) -> Vec<m::Film> {
        self.films
            .iter()
            .map(|film| m::Film {
                number: film.number,
                began: film.began,
                lasts: film.lasts,
                bytes: film.bytes,
            })
            .collect()
    }

    /// The film that is being recorded, or 0.
    pub(crate) fn recording(&self) -> u32 {
        let last = self.films.last().filter(|_| self.now.is_some());
        last.map_or(0, |film| film.number)
    }

    fn index(&self, number: u32) -> Option<usize> {
        self.films.iter().position(|film| film.number == number)
    }

    pub(crate) fn forget(&mut self, number: u32) {
        if let Some(index) = self.index(number) {
            if index + 1 == self.films.len() {
                self.now = None;
            }
            self.films.remove(index);
            self.changes += 1;
            if let Some(files) = &mut self.files {
                self.lost |= files.remove(number).is_err();
            }
        }
    }

    pub(crate) fn forget_all(&mut self) {
        while let Some(film) = self.films.last() {
            self.forget(film.number);
        }
    }

    // ---- Writing ----

    /// Records what is in the reel, as far as it is not yet. `now`: on the eye's clock.
    pub(crate) fn tend(&mut self, now: u64, reel: &mut Reel) {
        self.tidy(now);
        self.measure();
        for _ in 0..AT_ONCE {
            if self.now.as_ref().is_some_and(|now| now.rest.is_some()) {
                self.write_on();
                continue;
            }
            let Some(frame) = reel.follow(self.last) else {
                break;
            };
            let gap = frame.ms.abs_diff(self.last_ms);
            let skipped = self.last.is_some_and(|last| frame.number != last + 1);
            self.last = Some(frame.number);
            if frame.kind == Kind::Jpeg && gap < JPEG_EVERY {
                continue;
            }
            self.last_ms = frame.ms;
            if skipped && frame.kind == Kind::Follows || gap > GAP {
                self.end();
            }
            if !self.take(frame) {
                // Nobody can begin here.
                reel.want_key();
            }
        }
        if let (Some(this), Some(files)) = (&mut self.now, &mut self.files)
            && now.saturating_sub(this.saved) >= SAVE_EVERY
        {
            this.saved = now;
            let number = self.films.last().map_or(0, |film| film.number);
            self.lost |= files.save(number).is_err();
        }
    }

    /// Ends the film that is being recorded.
    pub(crate) fn end(&mut self) {
        while self.now.as_ref().is_some_and(|now| now.rest.is_some()) {
            self.write_on();
        }
        if self.now.take().is_none() {
            return;
        }
        let Some((film, files)) = self.films.last_mut().zip(self.files.as_mut()) else {
            return;
        };
        self.lost |= files.finish(film.number).is_err();
        // Filled up a little.
        let mut there = files.list().into_iter();
        if let Some((_, len)) = there.find(|(number, _)| *number == film.number) {
            film.bytes = len;
        }
        self.changes += 1;
    }

    /// Begins to write a frame, in a new film if need be. `false` if it is of no use.
    fn take(&mut self, frame: Frame) -> bool {
        let needs = (HEAD + frame.bytes.len()) as u32;
        let is_whole = frame.kind.is_whole();
        if let (Some(now), Some(film)) = (&self.now, self.films.last()) {
            let left = now.len - film.bytes;
            // As much as this one and those that need it will take, more or less.
            let group = needs.max(now.group + now.group / 2);
            let other = is_whole && now.sets != sets(&frame);
            if needs > left || is_whole && group > left || other {
                self.end();
            }
        }
        if self.now.is_none() && !(is_whole && self.begin(&frame)) {
            return is_whole;
        }
        let (Some(now), Some(film)) = (&mut self.now, self.films.last_mut()) else {
            return true;
        };
        let ms = frame.ms.saturating_sub(now.since) as u32;
        now.group = if is_whole { 0 } else { now.group } + needs;
        if is_whole
            && film
                .notes
                .last()
                .is_none_or(|(at, _)| ms - at >= NOTE_EVERY)
        {
            film.notes.push((ms, film.bytes));
        }
        film.lasts = ms;
        let head = head(frame.kind, frame.bytes.len(), ms).to_vec();
        now.rest = Some((head, frame, 0));
        self.write_on();
        true
    }

    /// Writes some of what is still to be written of a frame.
    fn write_on(&mut self) {
        let (Some(now), Some(film), Some(files)) =
            (&mut self.now, self.films.last_mut(), &mut self.files)
        else {
            return;
        };
        let Some((head, frame, done)) = &mut now.rest else {
            return;
        };
        let mut put = |bytes: &[u8]| {
            let is_done = files.write(film.number, film.bytes, bytes);
            film.bytes += bytes.len() as u32;
            is_done
        };
        let mut is_done = Ok(true);
        if !head.is_empty() {
            is_done = put(&core::mem::take(head));
        }
        if is_done == Ok(true) {
            let to = (*done + PIECE).min(frame.bytes.len());
            is_done = put(&frame.bytes[*done..to]);
            *done = to;
        }
        if *done == frame.bytes.len() {
            now.rest = None;
        }
        if is_done != Ok(true) {
            self.failed(is_done.err());
        }
    }

    /// The film that was being written is gone.
    fn failed(&mut self, problem: Option<FileProblem>) {
        let there: u64 = self.films.iter().map(|film| u64::from(film.bytes)).sum();
        self.now = None;
        self.films.pop();
        self.changes += 1;
        match problem {
            // So much there is room for, and something is left for whatever else is there.
            Some(FileProblem::Full) => {
                self.room = Some(there - there / 32);
                self.urgent = true;
            }
            _ => self.lost = true,
        }
    }

    /// How long the next file is to be, once there is room for it. `None` if there is not.
    fn make_room(&mut self) -> Option<u32> {
        let len = self
            .room
            .map_or(LONGEST, |room| u32::try_from(room / 100).unwrap_or(LONGEST));
        let len = len.clamp(SHORTEST, LONGEST);
        loop {
            let there: u64 = self.films.iter().map(|film| u64::from(film.bytes)).sum();
            let fits = self
                .room
                .is_none_or(|room| there + u64::from(len) <= room.max(u64::from(len)));
            if fits && self.films.len() < MOST {
                return Some(len);
            }
            let oldest = self.films.first()?.number;
            self.forget(oldest);
            if self.lost {
                return None;
            }
        }
    }

    /// Begins a film with this frame.
    fn begin(&mut self, frame: &Frame) -> bool {
        let Some(len) = self.make_room() else {
            return false;
        };
        let began = self.ahead.map_or(0, |ahead| frame.ms + ahead);
        let last = self.films.last().map_or(0, |film| film.number);
        let undated = self.films.iter().filter(|film| film.number < TIMES);
        let next = undated.map(|film| film.number + 1).max().unwrap_or(1);
        let number = match u32::try_from(began / 1000) {
            Ok(second) if second > TIMES => second.max(last + 1),
            _ => next,
        };
        let files = self.files.as_mut().expect("it is there: `can`");
        let made = files
            .create(number, len)
            .and_then(|made| Ok(made && files.write(number, 0, &MAGIC)?));
        self.changes += 1;
        let film = Film {
            began,
            ..film((number, MAGIC.len() as u32))
        };
        // Those without a date come first in the list after a restart, but until then the one
        // being recorded is the last.
        self.films.push(film);
        self.now = Some(Now {
            len,
            since: frame.ms,
            sets: sets(frame),
            saved: frame.ms,
            rest: None,
            group: 0,
        });
        if made != Ok(true) {
            self.failed(made.err());
        }
        made == Ok(true)
    }

    /// Deletes what is older than the owner wants.
    fn tidy(&mut self, now: u64) {
        if self.days == 0 || self.ahead.is_none() || now < self.tidied {
            return;
        }
        self.tidied = now + 60_000;
        let since = self.time(now).saturating_sub(u64::from(self.days) * DAY);
        let old = |film: &&Film| film.began > 0 && film.began + u64::from(film.lasts) < since;
        let old: Vec<u32> = self
            .films
            .iter()
            .filter(old)
            .map(|film| film.number)
            .collect();
        old.into_iter().for_each(|number| self.forget(number));
    }

    // ---- Reading ----

    /// Up to so many bytes of a film: where they begin, what they are, and whether they are
    /// the last there are.
    pub(crate) fn read(
        &mut self,
        number: u32,
        from: From,
        most: usize,
    ) -> Option<(u32, Vec<u8>, bool)> {
        let index = self.index(number)?;
        if self.films[index].lasts == 0 && self.recording() != number {
            self.end_of(index);
        }
        let at = match from {
            From::At(at) => at,
            From::Ms(ms) => self.find(index, ms)?,
        };
        let mut bytes = alloc::vec![0; most];
        let count = self.look(index, at, &mut bytes);
        bytes.truncate(count);
        let over = at + count as u32 >= self.films[index].bytes || count == 0;
        Some((at, bytes, over))
    }

    fn look(&mut self, index: usize, at: u32, out: &mut [u8]) -> usize {
        let film = &self.films[index];
        let files = self.files.as_mut().expect("there are films");
        let most = out.len().min(film.bytes.saturating_sub(at) as usize);
        let read = files.peek(film.number, at, &mut out[..most]);
        self.lost |= read.is_err();
        read.unwrap_or(0)
    }

    /// The frame at a place, if there is one: what it is, how long, and when.
    fn head_at(&mut self, index: usize, at: u32) -> Option<(Kind, u32, u32)> {
        let mut head = [0; HEAD];
        if self.look(index, at, &mut head) < HEAD {
            return None;
        }
        parse(&head).filter(|(_, len, _)| at + HEAD as u32 + len <= self.films[index].bytes)
    }

    /// Goes from frame to frame until one was taken after `ms`. The time and place of the
    /// last that needs none, and when the last of all was.
    fn walk(&mut self, index: usize, mut at: u32, ms: u32) -> (u32, u32, u32) {
        let (mut whole, mut last) = ((0, at), 0);
        while let Some((kind, len, taken)) = self.head_at(index, at) {
            if taken > ms {
                break;
            }
            last = taken;
            if kind.is_whole() {
                whole = (taken, at);
            }
            at += HEAD as u32 + len;
        }
        (whole.0, whole.1, last)
    }

    /// The first picture from a place on that needs no other: when it was taken, and where it
    /// is. It is told by its looks, and by there being a frame behind it.
    fn whole_from(&mut self, index: usize, from: u32) -> Option<(u32, u32)> {
        const STEP: usize = 32 * 1024;
        const LOOKS: usize = HEAD + 4;
        let mut buffer = alloc::vec![0; STEP + LOOKS];
        for step in 0..SEARCHED / STEP {
            let at = from + (step * STEP) as u32;
            let count = self.look(index, at, &mut buffer);
            for (i, bytes) in buffer[..count].windows(LOOKS).enumerate().take(STEP) {
                let begins = match bytes[0] {
                    0 => bytes[HEAD..HEAD + 2] == [0xff, 0xd8],
                    1 => bytes[HEAD..HEAD + 3] == [0, 0, 1] || bytes[HEAD..] == [0, 0, 0, 1],
                    _ => false,
                };
                if !begins {
                    continue;
                }
                let place = at + i as u32;
                if let Some(ms) = self.is_frame(index, place) {
                    return Some((ms, place));
                }
            }
            if count < buffer.len() {
                break;
            }
        }
        None
    }

    /// When the frame at a place was taken, if there is one: then there are more behind it, or
    /// the film ends there.
    fn is_frame(&mut self, index: usize, mut place: u32) -> Option<u32> {
        let mut times = None;
        for seen in 0..4 {
            let mut head = [0; HEAD];
            let there = self.look(index, place, &mut head);
            let Some((_, len, ms)) = parse(&head) else {
                // Of one that was cut short its last frame may be, but not the only one.
                let is_cut = place > self.films[index].bytes && seen < 2;
                let is_end = !is_cut && head[..there].iter().all(|byte| *byte == 0);
                return times.filter(|_| is_end).map(|(first, _)| first);
            };
            let (first, before) = times.unwrap_or((ms, ms));
            if ms.wrapping_sub(before) > GAP as u32 {
                return None;
            }
            times = Some((first, ms));
            place = place.saturating_add(HEAD as u32 + len);
        }
        times.map(|(first, _)| first)
    }

    /// Where the last picture is that needs no other and was taken by then.
    fn find(&mut self, index: usize, ms: u32) -> Option<u32> {
        let film = &self.films[index];
        let mut low = (0, MAGIC.len() as u32);
        let mut high = (film.lasts.max(1), film.bytes);
        let after = film.notes.partition_point(|(at, _)| *at <= ms);
        if let Some(note) = after.checked_sub(1).and_then(|at| film.notes.get(at)) {
            low = *note;
        }
        if let Some(note) = film.notes.get(after) {
            high = *note;
        }
        for _ in 0..8 {
            if ms.saturating_sub(low.0) < NOTE_EVERY || high.0 <= low.0 {
                break;
            }
            // Two seconds before where it should be.
            let part = u64::from(ms.min(high.0) - low.0).saturating_sub(2_000);
            let guess = u64::from(high.1 - low.1) * part / u64::from(high.0 - low.0);
            let guess = low.1 + (guess as u32).max(1);
            let Some(found) = self
                .whole_from(index, guess)
                .filter(|found| found.1 < high.1)
            else {
                break;
            };
            if found.0 <= ms {
                low = found;
            } else {
                high = found;
            }
            let notes = &mut self.films[index].notes;
            if let Err(place) = notes.binary_search(&found) {
                notes.insert(place, found);
            }
        }
        Some(self.walk(index, low.1, ms).1)
    }
}

fn film((number, bytes): (u32, u32)) -> Film {
    Film {
        number,
        began: match number {
            TIMES.. => u64::from(number) * 1000,
            _ => 0,
        },
        lasts: 0,
        bytes,
        notes: Vec::new(),
    }
}

fn parse(head: &[u8; HEAD]) -> Option<(Kind, u32, u32)> {
    let number =
        |at: usize| u32::from_be_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
    let len = number(1);
    let most = hs_device::MAX_PICTURE as u32;
    let kind = Kind::from_byte(head[0])?;
    (len > 0 && len <= most).then_some((kind, len, number(5)))
}

/// The first parts of a key frame, which say how large its pictures are and how to read them.
fn sets(frame: &Frame) -> Vec<u8> {
    if frame.kind != Kind::Key {
        return Vec::new();
    }
    let sets = hs_film::h264::parts(&frame.bytes).take_while(|part| part[0] & 0x1f != 5);
    sets.filter(|part| matches!(part[0] & 0x1f, 7 | 8))
        .flatten()
        .copied()
        .collect()
}
