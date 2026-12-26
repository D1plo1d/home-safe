//! Frames between two devices on one cable, for what cannot wait.
//!
//! What a product's machine says to another device goes through the device core: when it is
//! asked next, in a sealed packet, through a network stack at each end. That takes
//! milliseconds, and many of them while a browser is being let in. Sound for somebody who
//! hears what their own hand does has not got them.
//!
//! So there is a lane beside it. A frame on it goes from an interrupt on one device to an
//! interrupt on the other, over the wire that both are on, sealed with a key that nobody
//! else has. The two agree on the key over the sealed way that they have already
//! (`Machine::say`): there is no handshake here, and no new trust. What the wire is, and
//! what is in a frame, is up to whoever uses it. `docs/protocols/lane.md` has the rules.
//!
//! No waiting, no allocation and no I/O, so that it can run in an interrupt and be tested on
//! a computer.
#![no_std]
#![forbid(unsafe_code)]

use hs_crypto::aead::{self, TAG_LEN};
use hs_crypto::kdf::SymmetricKey;

const VERSION: u8 = 1;
/// The version, the key's name, and which frame it is.
const HEADER: usize = 1 + 4 + 8;
/// How much longer a frame is than what is in it.
pub const OVERHEAD: usize = HEADER + TAG_LEN;
/// What is sealed with it can be nothing else.
const CONTEXT: [u8; 8] = *b"hs-lane\0";

/// A key for one way, from one device to one other, and what it goes by.
#[derive(Clone)]
pub struct Key {
    /// Says which key a frame is sealed with, and nothing about it.
    pub name: u32,
    /// The key.
    pub secret: [u8; 32],
}

fn sealed_with(header: &[u8]) -> [u8; CONTEXT.len() + HEADER] {
    let mut aad = [0; CONTEXT.len() + HEADER];
    let (context, rest) = aad.split_at_mut(CONTEXT.len());
    context.copy_from_slice(&CONTEXT);
    rest.copy_from_slice(header);
    aad
}

/// The keys that whoever *hears* gives to whoever speaks.
///
/// A key must never seal two different frames of the same number, and who speaks may
/// restart and count from nought again. So each key belongs to one question, for which who
/// speaks thinks of a new random number every time it starts: the same question gets the
/// same key, as an answer may be lost, and any other a new one.
#[derive(Default)]
pub struct Giver {
    given: Option<(u64, Key)>,
}

impl Giver {
    /// The key for whoever asks this, and whether it is a new one. `random` has to be good
    /// enough for keys.
    pub fn answer(&mut self, question: u64, random: impl FnOnce(&mut [u8])) -> (Key, bool) {
        if let Some((asked, key)) = &self.given
            && *asked == question
        {
            return (key.clone(), false);
        }
        let mut bytes = [0; 36];
        random(&mut bytes);
        let (name, secret) = bytes.split_at(4);
        let key = Key {
            name: u32::from_le_bytes(name.try_into().expect("four bytes")),
            secret: secret.try_into().expect("the rest"),
        };
        self.given = Some((question, key.clone()));
        (key, true)
    }
}

/// The end that speaks.
pub struct Mouth {
    name: u32,
    key: SymmetricKey,
    count: u64,
}

impl Mouth {
    /// With a key that the other end gave for a question asked since this device started. To
    /// be made once for each: another one would count from nought again.
    pub fn new(key: &Key) -> Self {
        Self {
            name: key.name,
            key: SymmetricKey::from_bytes(key.secret),
            count: 0,
        }
    }

    /// Seals something into `out`. Returns how long the frame is, or `None` if there is no
    /// room for it.
    pub fn say(&mut self, what: &[u8], out: &mut [u8]) -> Option<usize> {
        let length = what.len() + OVERHEAD;
        let (header, rest) = out.get_mut(..length)?.split_at_mut(HEADER);
        let (body, tag) = rest.split_at_mut(what.len());
        let count = self.count;
        self.count = count.checked_add(1)?;
        header[0] = VERSION;
        header[1..5].copy_from_slice(&self.name.to_le_bytes());
        header[5..].copy_from_slice(&count.to_le_bytes());
        body.copy_from_slice(what);
        tag.copy_from_slice(&aead::seal(&self.key, count, &sealed_with(header), body));
        Some(length)
    }
}

/// The end that hears.
pub struct Ear {
    name: u32,
    key: SymmetricKey,
    /// The least that the next frame's number may be.
    next: u64,
}

impl Ear {
    /// For a key that was given.
    pub fn new(key: &Key) -> Self {
        Self {
            name: key.name,
            key: SymmetricKey::from_bytes(key.secret),
            next: 0,
        }
    }

    /// The name of the key it goes by.
    pub fn name(&self) -> u32 {
        self.name
    }

    /// Opens a frame. `None` for one that is not from the other end, was changed on the way,
    /// or is not newer than every one before it: a cable keeps their order. It has to be as
    /// long as [`Mouth::say`] said: a cable pads what is shorter than 60 bytes.
    pub fn hear<'a>(&mut self, frame: &'a mut [u8]) -> Option<&'a [u8]> {
        let (header, rest) = frame.split_at_mut_checked(HEADER)?;
        if header[0] != VERSION || name(header) != Some(self.name) {
            return None;
        }
        let count = u64::from_le_bytes(header[5..].try_into().ok()?);
        if count < self.next {
            return None;
        }
        let (body, tag) = rest.split_at_mut_checked(rest.len().checked_sub(TAG_LEN)?)?;
        let tag: &[u8; TAG_LEN] = (&*tag).try_into().ok()?;
        aead::open(&self.key, count, &sealed_with(header), body, tag).ok()?;
        self.next = count.checked_add(1)?;
        Some(body)
    }
}

/// The name of the key that a frame says it is sealed with, to find its [`Ear`] by.
pub fn name(frame: &[u8]) -> Option<u32> {
    let bytes = frame.get(1..5)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ends(question: u64) -> (Mouth, Ear) {
        let (key, new) = Giver::default().answer(question, |b| {
            for (n, byte) in b.iter_mut().enumerate() {
                *byte = n as u8 ^ question as u8;
            }
        });
        assert!(new);
        (Mouth::new(&key), Ear::new(&key))
    }

    #[test]
    fn what_is_said_is_heard_once() {
        let (mut mouth, mut ear) = ends(1);
        let mut frame = [0; 300];
        for n in 0..5u8 {
            let length = mouth.say(&[n; 200], &mut frame).unwrap();
            assert_eq!(length, 200 + OVERHEAD);
            assert_eq!(name(&frame), Some(ear.name()));
            assert!(!frame.windows(8).any(|w| w == [n; 8]) || n == 0);
            let mut again = frame;
            assert_eq!(ear.hear(&mut frame[..length]), Some(&[n; 200][..]));
            assert_eq!(ear.hear(&mut again[..length]), None, "a second time");
        }
    }

    #[test]
    fn a_lost_frame_holds_up_nobody() {
        let (mut mouth, mut ear) = ends(1);
        let (mut one, mut two) = ([0; 64], [0; 64]);
        let length = mouth.say(b"lost", &mut one).unwrap();
        mouth.say(b"here", &mut two).unwrap();
        assert_eq!(ear.hear(&mut two[..length]), Some(&b"here"[..]));
        assert_eq!(ear.hear(&mut one[..length]), None, "too late");
    }

    #[test]
    fn whatever_is_changed_is_left() {
        let (mut mouth, mut ear) = ends(1);
        let mut frame = [0; 64];
        let length = mouth.say(b"sound", &mut frame).unwrap();
        for at in 0..length {
            let mut other = frame;
            other[at] ^= 1;
            assert_eq!(ear.hear(&mut other[..length]), None, "byte {at}");
        }
        for short in 0..length {
            assert_eq!(ear.hear(&mut { frame }[..short]), None);
        }
        let (mut stranger, _) = ends(2);
        let mut other = [0; 64];
        stranger.say(b"sound", &mut other).unwrap();
        assert_eq!(ear.hear(&mut other[..length]), None);
        assert!(
            ear.hear(&mut frame[..length]).is_some(),
            "none of that harmed it"
        );
    }

    #[test]
    fn a_key_is_never_used_from_the_start_twice() {
        let mut giver = Giver::default();
        let mut dice = 0;
        let mut random = |bytes: &mut [u8]| {
            dice += 1;
            bytes.fill(dice);
        };
        let (first, new) = giver.answer(77, &mut random);
        assert!(new);
        // The answer was lost, and it asks again.
        let (same, new) = giver.answer(77, &mut random);
        assert!(!new && same.secret == first.secret && same.name == first.name);
        // It has restarted.
        let (other, new) = giver.answer(78, &mut random);
        assert!(new && other.secret != first.secret);
    }

    #[test]
    fn there_has_to_be_room() {
        let (mut mouth, mut ear) = ends(1);
        assert_eq!(mouth.say(&[1; 20], &mut [0; 48]), None);
        let mut frame = [0; 49];
        assert_eq!(mouth.say(&[1; 20], &mut frame), Some(49));
        assert!(ear.hear(&mut frame).is_some());
    }
}
