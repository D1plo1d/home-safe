//! A camera and one or two that look, with messages that get lost on the way.

use std::collections::VecDeque;

use hs_film::{Kind, Reel};
use hs_look::{Eye, Looker, Member, Shower, Stands};

const STANDS: Stands = Stands {
    eye: Eye::WORKS,
    width: 1920,
    height: 1080,
    film: true,
};

struct Room {
    now: u64,
    reel: Reel,
    /// A key frame only every so many pictures, unless it is asked for one.
    asked_keys: u32,
    shower: Shower,
    lookers: Vec<Looker>,
    /// On their way: when they get there, from the camera or to it, whose, and what.
    air: VecDeque<(u64, bool, usize, Vec<u8>)>,
    sent: usize,
    dice: u64,
    /// One in so many gets lost.
    loses: usize,
}

fn who(i: usize) -> Member {
    [i as u8 + 1; 8]
}

/// What is in the picture that was taken then.
fn picture(ms: u64, len: usize) -> Vec<u8> {
    let mut bytes = ms.to_be_bytes().to_vec();
    bytes.extend((8..len).map(|i| (i as u64 ^ ms) as u8));
    bytes
}

impl Room {
    fn new(lookers: usize, loses: usize) -> Self {
        Self {
            now: 1_000,
            reel: Reel::new(4 << 20),
            asked_keys: 0,
            shower: Shower::default(),
            lookers: (0..lookers).map(|i| Looker::new(i as u32 * 77)).collect(),
            air: VecDeque::new(),
            sent: 0,
            dice: 9,
            loses,
        }
    }

    fn send(&mut self, to_camera: bool, i: usize, message: Vec<u8>) {
        assert!(message.len() <= 1100, "{}", message.len());
        self.sent += 1;
        self.dice = self.dice.wrapping_mul(6364136223846793005).wrapping_add(1);
        if self.loses == 0 || !((self.dice >> 33) as usize).is_multiple_of(self.loses) {
            self.air.push_back((self.now + 8, to_camera, i, message));
        }
    }

    /// A millisecond.
    fn step(&mut self) {
        self.now += 1;
        while self.air.front().is_some_and(|(at, ..)| *at <= self.now) {
            let (_, to_camera, i, message) = self.air.pop_front().unwrap();
            if to_camera {
                self.shower.hear(self.now, who(i), &message);
                self.shower.tend(&mut self.reel);
            } else {
                self.lookers[i].hear(self.now, &message);
            }
        }
        if self.now.is_multiple_of(33) {
            let wants = self.reel.wants_key();
            self.asked_keys += u32::from(wants);
            let kind = match wants || self.now.is_multiple_of(33 * 300) {
                true => Kind::Key,
                false => Kind::Follows,
            };
            let len = if kind == Kind::Key { 130_000 } else { 9_000 };
            self.reel.push(kind, self.now, picture(self.now, len));
            self.shower.tend(&mut self.reel);
        }
        if self.now.is_multiple_of(5) {
            for _ in 0..4 {
                if let Some((to, message)) = self.shower.say(self.now, STANDS) {
                    self.send(false, usize::from(to[0]) - 1, message);
                }
            }
        }
        for i in 0..self.lookers.len() {
            if let Some(message) = self.lookers[i].say(self.now) {
                self.send(true, i, message);
            }
        }
    }

    fn run(&mut self, ms: u64) {
        (0..ms).for_each(|_| self.step());
    }

    /// Looks, and says how long after that the picture was taken and was here.
    fn look(&mut self, i: usize) -> (u64, u64) {
        let began = self.now;
        self.lookers[i].look(began);
        while self.lookers[i].is_looking() {
            self.step();
        }
        let come = self.lookers[i].take().expect("a picture");
        assert_eq!(come.kind, Kind::Key);
        let taken = u64::from_be_bytes(come.bytes[..8].try_into().unwrap());
        assert_eq!(come.bytes, picture(taken, 130_000));
        (taken - began, self.now - began)
    }
}

#[test]
fn a_picture_is_of_the_moment_that_it_was_wanted() {
    let mut room = Room::new(1, 0);
    room.run(3_000);
    assert_eq!(room.lookers[0].stands(room.now), Some(STANDS));
    for wait in [10, 700, 41, 333, 2_000] {
        room.run(wait);
        let (after, came) = room.look(0);
        assert!(after < 60, "taken {after} ms late");
        assert!(came < 400, "here after {came} ms");
    }
    // None but those was made for it.
    assert_eq!(room.asked_keys, 5 + 1, "and one that the reel begins with");
}

#[test]
fn what_gets_lost_is_asked_for_again() {
    for loses in [2, 3, 7, 20] {
        let mut room = Room::new(2, loses);
        room.run(4_000);
        for i in [0, 1, 0, 0, 1] {
            let (after, came) = room.look(i);
            // The first word of it may get lost itself.
            assert!(after < 1_000 && came < 5_000, "{loses}: {after}, {came}");
            room.run(100);
        }
        // Nothing goes on for ever.
        room.run(1_000);
        let sent = room.sent;
        room.run(6_000);
        assert!(room.sent - sent < 20, "{}", room.sent - sent);
    }
}

#[test]
fn a_camera_sleeps_when_nobody_needs_it() {
    let mut room = Room::new(1, 0);
    room.run(5_000);
    assert!(!room.shower.is_needed(room.now));
    room.lookers[0].stay_awake(true);
    room.run(50);
    assert!(room.shower.is_needed(room.now));
    room.run(20_000);
    assert!(room.shower.is_needed(room.now));
    // One that is switched off does not keep it awake.
    room.lookers.clear();
    room.air.clear();
    room.run(11_000);
    assert!(!room.shower.is_needed(room.now));
}

#[test]
fn one_that_is_not_there_is_given_up() {
    let mut room = Room::new(1, 1);
    room.run(100);
    assert_eq!(room.lookers[0].stands(room.now), None);
    room.lookers[0].look(room.now);
    room.run(7_000);
    assert!(!room.lookers[0].is_looking());
    assert_eq!(room.lookers[0].take(), None);
}

#[test]
fn nonsense_does_no_harm() {
    let mut looker = Looker::new(1);
    let mut shower = Shower::default();
    looker.look(0);
    let mut seed = 5u64;
    for n in 0..200_000u64 {
        let len = (n % 40) as usize;
        let bytes: Vec<u8> = (0..len)
            .map(|_| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                (seed >> 56) as u8 & 0x3f
            })
            .collect();
        looker.hear(n, &bytes);
        shower.hear(n, who((n % 5) as usize), &bytes);
        shower.say(n, STANDS);
        looker.say(n);
    }
}
