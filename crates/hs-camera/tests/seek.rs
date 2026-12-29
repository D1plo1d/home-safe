//! A machine has a camera look for something, and gets only where that is
//! (`docs/protocols/look.md`): with an eye that has its pictures before they are encoded, with
//! one that makes JPEGs, and with one that makes nothing else than H.264.

use hs_camera::{Camera, Eye, Sees, Stands};
use hs_device::Machine;
use hs_film::{Kind, Reel};
use hs_look::Looker;
use hs_see::{For, Found, Grey, Place, Seek, Sought};

const WIDE: usize = 320;
const HIGH: usize = 240;

#[derive(Clone, Copy, PartialEq)]
enum Makes {
    Grey,
    /// H.264, unless it is asked for JPEGs.
    Either,
    Film,
}

/// It sees a round mark that goes to the right by a dot in 50 ms, and from some moment on a box.
struct Moving {
    ms: u64,
    makes: Makes,
    stills: bool,
    box_from: u64,
    reel: Reel,
}

fn mark(ms: u64) -> f32 {
    60.0 + ms as f32 / 50.0
}

impl Moving {
    fn dots(&self) -> Vec<u8> {
        let at = mark(self.ms);
        let bright = |i: usize| {
            let (x, y) = ((i % WIDE) as f32, (i / WIDE) as f32);
            let is_box =
                self.ms >= self.box_from && (x - 240.0).abs() < 25.0 && (y - 180.0).abs() < 15.0;
            match (x - at).hypot(y - 80.0) < 15.0 || is_box {
                true => 200,
                false => 40 + (i % 7) as u8,
            }
        };
        (0..WIDE * HIGH).map(bright).collect()
    }

    fn step(&mut self) {
        self.ms += 1;
        if !self.ms.is_multiple_of(33) {
            return;
        }
        if self.makes == Makes::Either && self.stills {
            let rgb: Vec<u8> = self.dots().iter().flat_map(|v| [*v; 3]).collect();
            let mut jpeg = Vec::new();
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 85)
                .encode(
                    &rgb,
                    WIDE as u32,
                    HIGH as u32,
                    image::ExtendedColorType::Rgb8,
                )
                .unwrap();
            self.reel.push(Kind::Jpeg, self.ms, jpeg);
        } else {
            let kind = match self.reel.wants_key() {
                true => Kind::Key,
                false => Kind::Follows,
            };
            self.reel.push(kind, self.ms, vec![0; 1000]);
        }
    }
}

impl Eye for Moving {
    fn now(&self) -> u64 {
        self.ms
    }
    fn stands(&self) -> Stands {
        Stands::Works(Sees {
            width: WIDE as u16,
            height: HIGH as u16,
            a_second: 30,
            is_film: !self.stills,
        })
    }
    fn with_reel(&mut self, look: &mut dyn FnMut(&mut Reel)) {
        look(&mut self.reel);
    }
    fn stills(&mut self, wanted: bool) {
        self.stills = wanted && self.makes == Makes::Either;
    }
    fn has_grey(&self) -> bool {
        self.makes == Makes::Grey
    }
    fn grey(&mut self, since: u64) -> Option<Grey> {
        (self.ms > since + 80).then(|| Grey::new(WIDE, HIGH, self.dots()))?
    }
}

/// A camera and a machine, and an air between them that loses one word in so many.
struct Room {
    camera: Camera<Moving>,
    looker: Looker,
    loses: u64,
    dice: u64,
}

impl Room {
    fn new(makes: Makes, loses: u64) -> Self {
        let eye = Moving {
            ms: 1000,
            makes,
            stills: false,
            box_from: u64::MAX,
            reel: Reel::new(1 << 20),
        };
        Self {
            camera: Camera::new(eye),
            looker: Looker::new(9),
            loses,
            dice: 3,
        }
    }

    fn gets_through(&mut self) -> bool {
        self.dice = self.dice.wrapping_mul(6364136223846793005).wrapping_add(1);
        self.loses == 0 || !(self.dice >> 33).is_multiple_of(self.loses)
    }

    fn step(&mut self) {
        self.camera.eye().step();
        let now = self.camera.eye().ms;
        self.camera.event();
        if let Some(message) = self.looker.say(now)
            && self.gets_through()
        {
            self.camera.hear([7; 8], &message);
        }
        if let Some((_, message)) = self.camera.say()
            && self.gets_through()
        {
            self.looker.hear(now, &message);
        }
    }

    /// Has it look, and says what came of it and between which moments that was.
    fn seek(&mut self, what: For, near: Option<Place>) -> (Sought, [u64; 2]) {
        let began = self.camera.eye().ms;
        self.looker.seek(began, Seek { what, near });
        loop {
            self.step();
            if let Some((sought, size)) = self.looker.sought() {
                let is_none = matches!(sought, Sought::Late | Sought::Cannot);
                assert_eq!(size[0] == 0, is_none, "{sought:?} {size:?}");
                assert!(!self.looker.is_seeking());
                return (sought, [began, self.camera.eye().ms]);
            }
        }
    }
}

fn there(sought: Sought) -> Found {
    match sought {
        Sought::There(found) => found,
        other => panic!("{other:?}"),
    }
}

#[test]
fn it_says_where_something_is_from_then_on() {
    for (makes, loses) in [
        (Makes::Grey, 0),
        (Makes::Grey, 3),
        (Makes::Either, 0),
        (Makes::Either, 4),
    ] {
        let mut room = Room::new(makes, loses);
        for n in 0..8 {
            let (sought, [began, now]) = room.seek(For::Round(30.0), None);
            let found = there(sought);
            // Where it was in between, and not before.
            let between = mark(began) + 0.3..mark(now) + 0.3;
            assert!(
                between.contains(&found.at[0]),
                "{n}: {found:?}, {between:?}"
            );
            assert!((found.at[1] - 80.0).abs() < 0.3 && (found.size[0] - 30.0).abs() < 1.0);
            assert!(now - began < 3_000, "{}", now - began);
        }
        // Not where nobody said that it is.
        let far = Place {
            at: [280.0, 200.0],
            reach: 20.0,
        };
        let (sought, _) = room.seek(For::Round(30.0), Some(far));
        assert_eq!(sought, Sought::NotThere);
    }
}

#[test]
fn it_remembers_what_was_there_before() {
    let mut room = Room::new(Makes::Grey, 3);
    let place = Place {
        at: [240.0, 180.0],
        reach: 30.0,
    };
    let (sought, _) = room.seek(For::Thing(80.0), Some(place));
    assert_eq!(sought, Sought::Forgotten);
    assert_eq!(room.seek(For::Nothing, None).0, Sought::Remembered);
    let (sought, _) = room.seek(For::Thing(80.0), Some(place));
    assert_eq!(sought, Sought::NotThere);
    room.camera.eye().box_from = 0;
    let found = there(room.seek(For::Thing(80.0), Some(place)).0);
    let off = [found.at[0] - 240.0, found.at[1] - 180.0, found.turn];
    assert!(off.iter().all(|v| v.abs() < 0.5), "{found:?}");
    assert!((found.size[0] - 49.0).abs() < 1.5 && (found.size[1] - 29.0).abs() < 1.5);
}

#[test]
fn a_camera_that_makes_only_film_says_that_it_cannot() {
    let mut room = Room::new(Makes::Film, 0);
    assert_eq!(room.seek(For::Round(30.0), None).0, Sought::Cannot);
    // And one that is not there says nothing.
    let mut room = Room::new(Makes::Grey, 1);
    assert_eq!(room.seek(For::Round(30.0), None).0, Sought::Late);
}
