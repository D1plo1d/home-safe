//! Where two phones leave each other letters while one of them lets the other in
//! (`docs/protocols/join.md`).
//!
//! Somebody who may use the device opens a place for it, for ten minutes, and says which
//! identity the other one comes with: it follows from the QR code between the two. Whoever
//! opens a session with that can leave and read letters there, and do nothing else. What is
//! in them is sealed, and the two do not rely on the device for anything but passing them on.
//!
//! A small chip has one connection, so they come by in turns: a letter waits until the other
//! one has said that it has it.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use hs_crypto::identity::Fingerprint;
use hs_crypto::kdf::sha256;
use hs_proto::app::{AnswerResult, Letters, RequestAsk, Status};

use crate::app::{done, status};
use crate::{Instant, Shared};

const LASTS_MS: u64 = 600_000;
const MAX_LETTER: usize = 3500;
/// The letters that wait for one of the two, in bytes.
const ROOM: usize = if cfg!(feature = "compact") {
    8_000
} else {
    24_000
};
/// How many pairs can meet at once.
const PLACES: usize = if cfg!(feature = "compact") { 1 } else { 2 };

/// What waits for one of the two.
#[derive(Default)]
struct Tray {
    letters: VecDeque<Vec<u8>>,
    /// How many have been left here, and the last of them, to know it again.
    left: u32,
    last: [u8; 32],
}

impl Tray {
    fn leave(&mut self, number: u32, letter: &[u8]) -> Status {
        if letter.len() > MAX_LETTER {
            return Status::TOO_LARGE;
        }
        let hash = sha256(&[letter]);
        if number == self.left && hash == self.last {
            // Once more, as the answer was lost.
            return Status::OK;
        }
        if number <= self.left {
            return Status::TAKEN;
        }
        if number != self.left + 1 {
            return Status::BAD_REQUEST;
        }
        if self.letters.iter().map(Vec::len).sum::<usize>() + letter.len() > ROOM {
            return Status::NOT_YET;
        }
        self.letters.push_back(letter.to_vec());
        (self.left, self.last) = (number, hash);
        Status::OK
    }

    /// The number of the last one that has been read.
    fn read(&self) -> u32 {
        self.left - self.letters.len() as u32
    }

    /// The one after `read`, all up to which can go.
    fn next(&mut self, read: u32) -> Option<&[u8]> {
        while self.read() < read.min(self.left) {
            self.letters.pop_front();
        }
        self.letters.front().map(Vec::as_slice)
    }
}

struct Meeting {
    user: Fingerprint,
    guest: Fingerprint,
    until: u64,
    for_user: Tray,
    for_guest: Tray,
}

pub(crate) struct Meetings {
    all: Vec<Meeting>,
    /// Both can be connected at once.
    stay: bool,
}

impl Meetings {
    pub(crate) fn new(stay: bool) -> Self {
        Self {
            all: Vec::new(),
            stay,
        }
    }

    /// Who has opened a place for somebody with this identity.
    pub(crate) fn whose(&self, guest: &Fingerprint, now: u64) -> Option<&Fingerprint> {
        let mut all = self.all.iter().filter(|meeting| now < meeting.until);
        let meeting = all.find(|meeting| meeting.guest == *guest)?;
        Some(&meeting.user)
    }

    /// Forgets those that are over.
    pub(crate) fn tend(&mut self, now: u64) {
        self.all.retain(|meeting| now < meeting.until);
    }

    pub(crate) fn next_due(&self) -> Option<Instant> {
        let due = self.all.iter().map(|meeting| meeting.until).min()?;
        Some(Instant::from_micros(due * 1000))
    }

    fn pass(
        &mut self,
        who: impl Fn(&Meeting) -> bool,
        is_guest: bool,
        new: &Letters<'_>,
    ) -> Vec<u8> {
        let stay = self.stay;
        let Some(meeting) = self.all.iter_mut().find(|meeting| who(meeting)) else {
            return status(Status::NOT_FOUND);
        };
        let (mine, others) = match is_guest {
            true => (&mut meeting.for_guest, &mut meeting.for_user),
            false => (&mut meeting.for_user, &mut meeting.for_guest),
        };
        // First what has been read, which makes room.
        let next = mine.next(new.read);
        let next = next.map(|letter| letter.to_vec());
        let number = mine.read() + 1;
        if !new.letter.is_empty() {
            let left = others.leave(new.number, new.letter);
            if left != Status::OK {
                return status(left);
            }
        }
        let read = others.read();
        let letter = next.as_deref().unwrap_or_default();
        let number = if letter.is_empty() { 0 } else { number };
        done(AnswerResult::Letters(Letters {
            letter,
            number,
            read,
            stay,
        }))
    }
}

/// Answers one of the people who may use the device.
pub(crate) fn request(
    shared: &mut Shared,
    user: &Fingerprint,
    ask: RequestAsk<'_>,
) -> Option<Vec<u8>> {
    shared.meetings.tend(shared.now_ms);
    match ask {
        RequestAsk::Meet(guest) => Some(status(meet(shared, user, guest))),
        RequestAsk::Letters(new) => {
            let who = |meeting: &Meeting| meeting.user == *user;
            Some(shared.meetings.pass(who, false, &new))
        }
        _ => None,
    }
}

fn meet(shared: &mut Shared, user: &Fingerprint, guest: &[u8]) -> Status {
    let meetings = &mut shared.meetings.all;
    if guest.is_empty() {
        meetings.retain(|meeting| meeting.user != *user);
        return Status::OK;
    }
    let Ok(guest) = guest.try_into().map(Fingerprint) else {
        return Status::BAD_REQUEST;
    };
    // Asked again, as the answer was lost: what is there stays.
    if meetings.iter().any(|m| m.user == *user && m.guest == guest) {
        return Status::OK;
    }
    // It is to be somebody that nobody knows.
    if shared.caller(&guest).is_some() {
        return Status::NOT_ALLOWED;
    }
    let until = shared.now_ms + LASTS_MS;
    let meetings = &mut shared.meetings.all;
    meetings.retain(|meeting| meeting.user != *user);
    if meetings.len() >= PLACES {
        return Status::TOO_MANY;
    }
    meetings.push(Meeting {
        user: *user,
        guest,
        until,
        for_user: Tray::default(),
        for_guest: Tray::default(),
    });
    Status::OK
}

/// Answers somebody who comes with the QR code and is not let in yet.
#[inline(never)]
pub(crate) fn from_guest(shared: &mut Shared, guest: &Fingerprint, ask: RequestAsk<'_>) -> Vec<u8> {
    let RequestAsk::Letters(new) = ask else {
        return status(Status::MAY_NOT);
    };
    let who = |meeting: &Meeting| meeting.guest == *guest;
    shared.meetings.pass(who, true, &new)
}
