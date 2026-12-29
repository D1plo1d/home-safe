//! What a camera of Home Secure's own does (`docs/camera.md`): it shows its film live, and
//! records it to a card, where the oldest makes way for the newest. Other devices of its group
//! can have single pictures of it (`docs/protocols/look.md`), as a printer does for its time
//! lapses, or have it look for something.
//!
//! [`Camera`] is the [`Machine`] of such a device. What sees is an [`Eye`]'s, which the
//! firmware brings: a webcam on USB, a sensor and the chip's own encoder, or in the
//! simulator nothing at all.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use hs_device::{Asker, Files, Machine, Member, Permission, Setup, Watched, app};
use hs_film::{Frame, Kind, Reel};
use hs_proto::Message;
use hs_see::Grey;

#[rustfmt::skip]
pub mod messages;
mod recorder;

use messages as m;
pub use recorder::Recorder;

/// The web app that goes with it: `web/camera-app`.
pub static APP: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app.html"));

/// The first byte of an answer, as every device of Home Secure begins it.
const STATUS_OK: u8 = 0;
const STATUS_BAD: u8 = 1;
/// How much of a recording one answer has at most.
const PIECE: usize = 64 * 1024;
/// Permission for what it has recorded, apart from what it sees now.
const RECORDINGS: &str = "camera.recordings";

/// How an eye stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stands {
    /// There is none.
    None,
    /// It is being started.
    Begins,
    /// It sees.
    Works(Sees),
    /// It is of no use. The reason in words, for the owner.
    Fails(String),
}

/// What an eye makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sees {
    /// Dots across.
    pub width: u16,
    /// Dots down.
    pub height: u16,
    /// Pictures a second.
    pub a_second: u8,
    /// Whether it makes H.264, or else JPEGs.
    pub is_film: bool,
}

/// What makes the pictures.
pub trait Eye {
    /// The time on the clock that its pictures have theirs from, in milliseconds.
    fn now(&self) -> u64;

    /// How it stands.
    fn stands(&self) -> Stands;

    /// What it has made lately. It makes more as long as this is asked for, and may rest
    /// when it was not for some seconds.
    fn with_reel(&mut self, look: &mut dyn FnMut(&mut Reel));

    /// Told often: how many bytes a second get through to those who watch, 0 if nobody
    /// does, and whether it is being recorded. An eye that can make more or less makes no
    /// more than gets through; while it is recorded, no less than what the recording is
    /// good for.
    fn turn(&mut self, _gets: u32, _records: bool) {}

    /// Told often: whether the owner lets it see. Nothing here asks for its pictures while
    /// they do not. An eye that shows them to somebody else as well, over a cable, has to
    /// stop that too, and may only begin once it was told that it may.
    fn allow(&mut self, _sees: bool) {}

    /// Told often: whether single pictures are wanted that can be looked at here, without a
    /// decoder for H.264. An eye that can make JPEGs instead makes those meanwhile.
    fn stills(&mut self, _wanted: bool) {}

    /// How bright each dot of a picture is that was taken after `since` (as [`Self::now`]), for
    /// an eye that has its pictures before they are encoded. It may be asked for it many times
    /// before there is one.
    fn grey(&mut self, _since: u64) -> Option<Grey> {
        None
    }

    /// Whether [`Self::grey`] ever has one.
    fn has_grey(&self) -> bool {
        false
    }
}

/// How long to wait for a picture that something can be looked for in, in milliseconds.
const PATIENCE: u64 = 5_000;
/// How long JPEGs are made after the last time that something was looked for.
const STILLS: u64 = 60_000;
/// How many dots a picture has at most that something is looked for in: 1920 x 1200.
const DOTS: usize = 1920 * 1200;

/// Something that is being looked for.
struct Seeks {
    which: (Member, u32),
    since: u64,
    /// The newest picture there was then.
    newest: u32,
}

/// A camera, as a device's machine.
pub struct Camera<E> {
    eye: E,
    setup: Option<fn(&Setup<'_>)>,
    settings: m::Settings,
    recorder: Recorder,
    /// For other devices that look through it.
    shower: hs_look::Shower,
    seeks: Option<Seeks>,
    /// Until when JPEGs are wanted.
    stills: u64,
    /// The settings are not those that were kept last.
    changed: bool,
    /// Counts what the app should look at again.
    news: bool,
    told: Option<(Stands, m::Card, u32)>,
}

impl<E: Eye> Camera<E> {
    /// With an eye.
    pub fn new(eye: E) -> Self {
        Self {
            eye,
            setup: None,
            settings: m::Settings::default(),
            recorder: Recorder::new(),
            shower: hs_look::Shower::default(),
            seeks: None,
            stills: 0,
            changed: false,
            news: false,
            told: None,
        }
    }

    /// Has this told how the device stands with being set up ([`Machine::setup`]).
    pub fn on_setup(mut self, tell: fn(&Setup<'_>)) -> Self {
        self.setup = Some(tell);
        self
    }

    /// The eye.
    pub fn eye(&mut self) -> &mut E {
        &mut self.eye
    }

    fn stands(&self) -> Stands {
        match self.settings.off {
            true => Stands::None,
            false => self.eye.stands(),
        }
    }

    /// Records what there is. Called all the time.
    fn tend(&mut self) {
        let records = !self.settings.off && !self.settings.live_only && self.recorder.can();
        let now = self.eye.now();
        self.eye.allow(!self.settings.off);
        self.recorder.keep_for(self.settings.days);
        if records {
            let recorder = &mut self.recorder;
            self.eye.with_reel(&mut |reel| recorder.tend(now, reel));
        } else {
            self.recorder.end();
        }
        self.show();
    }

    /// Takes the pictures that other devices want. Off means off for them too.
    fn show(&mut self) {
        if !self.settings.off && self.shower.is_needed(self.eye.now()) {
            let shower = &mut self.shower;
            self.eye.with_reel(&mut |reel| shower.tend(reel));
        }
        self.seek();
    }

    /// Looks for what another device wants to know the place of, once there is a picture that
    /// was taken after it said so.
    fn seek(&mut self) {
        let now = self.eye.now();
        let which = self.shower.seeks().filter(|_| !self.settings.off);
        if which.is_some() {
            self.stills = now + STILLS;
        }
        self.eye.stills(now < self.stills);
        let Some(which) = which else {
            self.seeks = None;
            return;
        };
        if self.seeks.as_ref().is_none_or(|seeks| seeks.which != which) {
            let mut newest = 0;
            self.eye.with_reel(&mut |reel| {
                newest = reel.newest().map_or(0, |frame| frame.number);
            });
            self.seeks = Some(Seeks {
                which,
                since: now,
                newest,
            });
        }
        let Some(seeks) = &self.seeks else {
            return;
        };
        let picture = if self.eye.has_grey() {
            self.eye.grey(seeks.since)
        } else {
            let mut jpeg = None;
            // The first one had begun before.
            self.eye.with_reel(&mut |reel| {
                let frame = reel.whole_after(seeks.newest + 1);
                jpeg = frame.filter(|frame| frame.kind == Kind::Jpeg).cloned();
            });
            jpeg.and_then(|frame| hs_see::jpeg::grey(&frame.bytes, DOTS).ok())
        };
        if picture.is_some() || now.saturating_sub(seeks.since) > PATIENCE {
            self.shower.look(which, picture);
            self.seeks = None;
        }
    }

    /// How it stands, for other devices.
    fn shows(&self) -> hs_look::Stands {
        use hs_look::Eye;
        let (eye, sees) = match self.eye.stands() {
            _ if self.settings.off => (Eye::OFF, None),
            Stands::None | Stands::Fails(_) => (Eye::NONE, None),
            Stands::Begins => (Eye::BEGINS, None),
            Stands::Works(sees) => (Eye::WORKS, Some(sees)),
        };
        hs_look::Stands {
            eye,
            width: sees.map_or(0, |sees| sees.width.into()),
            height: sees.map_or(0, |sees| sees.height.into()),
            film: sees.is_some_and(|sees| sees.is_film),
        }
    }

    fn state(&self, owner: bool) -> m::State {
        let mut state = m::State {
            settings: Some(self.settings),
            card: self.recorder.card(),
            films: self.recorder.films(),
            now: self.recorder.time(self.eye.now()),
            owner,
            recording: self.recorder.recording(),
            ..Default::default()
        };
        state.eye = match self.stands() {
            _ if self.settings.off => m::Eye::OFF,
            Stands::None => m::Eye::NONE,
            Stands::Begins => m::Eye::BEGINS,
            Stands::Works(sees) => {
                state.width = sees.width.into();
                state.height = sees.height.into();
                state.a_second = sees.a_second.into();
                state.film = sees.is_film;
                m::Eye::WORKS
            }
            Stands::Fails(why) => {
                state.trouble = why;
                m::Eye::FAILS
            }
        };
        state
    }

    fn answer(&mut self, owner: bool, ask: m::RequestAsk) -> m::AnswerAnswer {
        use m::RequestAsk as Ask;
        match ask {
            Ask::State => {}
            Ask::Read(read) => {
                let from = read
                    .ms
                    .map_or(recorder::From::At(read.at), recorder::From::Ms);
                return match self.recorder.read(read.film, from, PIECE) {
                    Some((at, bytes, over)) => m::AnswerAnswer::Piece(m::Piece { at, bytes, over }),
                    None => m::AnswerAnswer::Refused(m::Refusal::NOT_THERE),
                };
            }
            _ if !owner => return m::AnswerAnswer::Refused(m::Refusal::NOT_THE_OWNER),
            Ask::Set(settings) => {
                self.changed |= settings != self.settings;
                self.settings = settings;
                // At once: "off" means that the last thing is over now.
                self.tend();
            }
            Ask::Forget(films) => films.number.iter().for_each(|n| self.recorder.forget(*n)),
            Ask::ForgetAll => self.recorder.forget_all(),
        }
        self.news |= owner;
        m::AnswerAnswer::State(self.state(owner))
    }
}

impl<E: Eye> Machine for Camera<E> {
    fn request_from(&mut self, asker: &Asker<'_>, request: &[u8]) -> Vec<u8> {
        let ask = m::Request::decode(request).and_then(|request| request.ask);
        let may = match ask {
            Some(m::RequestAsk::Read(_)) => asker.may(RECORDINGS),
            _ => asker.may(hs_device::CAMERA) && asker.thing().is_none(),
        };
        if asker.is_admin() || may {
            return self.request(asker.is_admin(), request);
        }
        [app::STATUS_NOT_OWNER].to_vec()
    }

    fn permissions(&self) -> &'static [Permission] {
        &[Permission {
            what: RECORDINGS,
            title: "Watch what it has recorded",
            usual: true,
        }]
    }

    fn may_hear(&self, asker: &Asker<'_>, _event: &[u8]) -> bool {
        asker.may(hs_device::CAMERA) && asker.thing().is_none()
    }

    /// Who may watch one thing, a print say, sees it while a device that this camera looks at is
    /// at work on that, and nothing before or after.
    fn may_watch(&self, asker: &Asker<'_>) -> bool {
        let at = |thing| self.shower.is_at(self.eye.now(), thing);
        asker.may(hs_device::CAMERA) && asker.thing().is_none_or(at)
    }

    fn request(&mut self, owner: bool, request: &[u8]) -> Vec<u8> {
        let Some(ask) = m::Request::decode(request).and_then(|request| request.ask) else {
            return [STATUS_BAD].to_vec();
        };
        let mut answer = [STATUS_OK].to_vec();
        m::Answer {
            answer: Some(self.answer(owner, ask)),
        }
        .encode(&mut answer);
        answer
    }

    fn event(&mut self) -> Option<Vec<u8>> {
        self.tend();
        let now = (self.stands(), self.recorder.card(), self.recorder.changes());
        if self.told.as_ref() != Some(&now) || self.news {
            self.told = Some(now);
            self.news = false;
            // That there is something new. What it is, the app asks for.
            return Some([1].to_vec());
        }
        None
    }

    fn keep(&mut self) -> Option<Vec<u8>> {
        let films = self.recorder.should_keep(self.eye.now());
        if !(films | core::mem::take(&mut self.changed)) {
            return None;
        }
        let mut out = Vec::new();
        m::Kept {
            settings: Some(self.settings),
            films: self.recorder.films(),
            room: self.recorder.room(),
        }
        .encode(&mut out);
        Some(out)
    }

    fn restore(&mut self, kept: &[u8]) {
        if let Some(kept) = m::Kept::decode(kept) {
            self.settings = kept.settings.unwrap_or_default();
            self.recorder.restore(kept.films, kept.room);
        }
    }

    fn hear(&mut self, from: Member, message: &[u8]) {
        self.shower.hear(self.eye.now(), from, message);
        // At once: it may be of a moment that is over soon.
        self.show();
    }

    fn say(&mut self) -> Option<(Member, Vec<u8>)> {
        self.shower.say(self.eye.now(), self.shows())
    }

    fn setup(&mut self, setup: &Setup<'_>) {
        if let Some(tell) = self.setup {
            tell(setup);
        }
    }

    fn clock(&mut self, unix_ms: u64) {
        self.recorder.clock(self.eye.now(), unix_ms);
    }

    fn picture_room(&self) -> Option<u32> {
        // All that the device can do: it does nothing else.
        Some(match self.settings.off {
            true => 0,
            false => 4_000_000,
        })
    }

    fn picture(&mut self, after: Option<u32>, watched: &Watched) -> Option<Frame> {
        if self.settings.off {
            return None;
        }
        self.eye.turn(watched.gets, self.recorder.recording() != 0);
        let mut frame = None;
        self.eye.with_reel(&mut |reel| frame = reel.after(after));
        frame
    }

    fn wants_files(&self) -> bool {
        true
    }

    fn files(&mut self, files: Option<Box<dyn Files>>) {
        self.recorder.files(files);
    }
}

impl core::fmt::Display for Stands {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::None => f.write_str("no camera"),
            Self::Begins => f.write_str("starting"),
            Self::Works(sees) => write!(f, "{}x{}", sees.width, sees.height),
            Self::Fails(why) => f.write_str(why),
        }
    }
}
