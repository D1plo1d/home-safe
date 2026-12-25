//! What a machine's camera sees, to browsers that watch: `docs/protocols/pictures.md`.
//!
//! A film here is one picture after the other, each whole in itself (JPEG). A browser is sent
//! the newest there is, and the next once that has gone: what it cannot keep up with is
//! never made ready, let alone queued, so it is always close behind. Pictures go as datagrams.
//! They wait for nothing and are held in no buffer of the connection's; pieces that got lost
//! are asked for again and cut anew from the picture, which is still here.
//!
//! Everything else goes first. The machine says how many bytes a second pictures may take,
//! and few go at once, so that the platform's loop comes round.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;

use embedded_quic::Instant;

use crate::machine::{Machine, Picture, Watched};

/// The first byte of a datagram with a piece of a picture. What the session seals begins
/// with a count of 64 bits, which never gets this far.
pub(crate) const PIECE_MARK: u8 = b'P';
/// Bytes of a sealed picture in each piece but the last.
const PIECE: usize = 1120;
/// The mark, the picture, how long it is, which piece.
const HEAD: usize = 1 + 4 + 4 + 2;
/// A picture is encrypted this many bytes at a time, each with a tag.
const CHUNK: usize = 16 * 1024;
const TAG: usize = 16;
/// The largest picture there can be: its pieces are counted with 16 bits, and a browser
/// makes room for it because it is told to.
pub const MAX_PICTURE: usize = 4 << 20;

/// Pieces that go before the platform gets to do something else.
pub(crate) const AT_ONCE: usize = 8;
/// A browser that says nothing for so long is not watching any more.
const SILENCE_MICROS: u64 = 5_000_000;
/// How many bytes pictures may save up, as a part of a second of what they may take.
const SAVED: u64 = 20;

/// A picture on its way to one browser.
struct Going {
    /// Counted for each time somebody watches, as it goes into the nonce.
    number: u32,
    jpeg: Arc<Vec<u8>>,
    /// The chunk that was sealed last.
    sealed: Option<(usize, Vec<u8>)>,
    /// The next piece.
    next: usize,
    began: Instant,
}

impl Going {
    fn len(&self) -> usize {
        sealed_len(self.jpeg.len())
    }

    fn pieces(&self) -> usize {
        self.len().div_ceil(PIECE)
    }

    /// Writes a piece, with its head. Returns how long that is.
    fn piece(&mut self, key: &[u8; 32], index: usize, out: &mut [u8]) -> usize {
        let len = self.len();
        out[0] = PIECE_MARK;
        out[1..5].copy_from_slice(&self.number.to_be_bytes());
        out[5..9].copy_from_slice(&(len as u32).to_be_bytes());
        out[9..11].copy_from_slice(&(index as u16).to_be_bytes());
        let (mut at, end) = (index * PIECE, ((index + 1) * PIECE).min(len));
        let mut to = HEAD;
        while at < end {
            let (chunk, from) = (at / (CHUNK + TAG), at % (CHUNK + TAG));
            let bytes = self.chunk(key, chunk);
            let n = (bytes.len() - from).min(end - at);
            out[to..to + n].copy_from_slice(&bytes[from..from + n]);
            (at, to) = (at + n, to + n);
        }
        to
    }

    /// A chunk, encrypted. The same every time: the nonce is made of the picture and the
    /// chunk, and neither ever has other bytes under this key.
    fn chunk(&mut self, key: &[u8; 32], index: usize) -> &[u8] {
        if self.sealed.as_ref().is_none_or(|(at, _)| *at != index) {
            // Its room is used again.
            let mut bytes = self.sealed.take().map_or_else(Vec::new, |(_, bytes)| bytes);
            bytes.clear();
            bytes.reserve_exact(CHUNK + TAG);
            let end = ((index + 1) * CHUNK).min(self.jpeg.len());
            bytes.extend_from_slice(&self.jpeg[index * CHUNK..end]);
            let mut nonce = [0; 12];
            nonce[..4].copy_from_slice(&self.number.to_be_bytes());
            nonce[4..8].copy_from_slice(&(index as u32).to_be_bytes());
            let whole = (self.jpeg.len() as u32).to_be_bytes();
            let tag = embedded_quic::gcm_seal(key, &nonce, &whole, &mut bytes);
            bytes.extend_from_slice(&tag);
            self.sealed = Some((index, bytes));
        }
        self.sealed.as_ref().map_or(&[], |(_, bytes)| bytes)
    }
}

const fn sealed_len(plain: usize) -> usize {
    plain + plain.div_ceil(CHUNK) * TAG
}

/// One browser that watches.
pub(crate) struct Watcher {
    /// Made for this browser and this time, so a number is never used twice under it.
    key: [u8; 32],
    count: u32,
    /// The machine's number of the picture that was sent last.
    last: Option<u32>,
    /// The one that is going, and before it the one that may still lack pieces.
    going: VecDeque<Going>,
    /// Pieces to send again: of which picture, from which to before which.
    again: VecDeque<(u32, usize, usize)>,
    heard: Option<Instant>,
    /// Bytes a second that got through, while there was something to send.
    gets: u32,
}

impl Watcher {
    pub(crate) fn new(key: [u8; 32]) -> Self {
        Self {
            key,
            count: 0,
            last: None,
            going: VecDeque::new(),
            again: VecDeque::new(),
            heard: None,
            gets: 0,
        }
    }

    pub(crate) fn is_gone(&mut self, now: Instant) -> bool {
        now.since(*self.heard.get_or_insert(now)) > SILENCE_MICROS
    }

    pub(crate) fn gets(&self) -> u32 {
        self.gets
    }

    /// What the browser says has come: the newest picture that it has whole, and pieces of
    /// later ones that it misses.
    pub(crate) fn hear(&mut self, now: Instant, said: &[u8]) {
        let Some((whole, missing)) = said.split_first_chunk::<4>() else {
            return;
        };
        self.heard = Some(now);
        let whole = u32::from_be_bytes(*whole);
        if let Some(going) = self.going.iter().find(|going| going.number == whole) {
            let took = now.since(going.began).max(1000);
            let gets = (going.len() as u64 * 1_000_000 / took).min(u64::from(u32::MAX)) as u32;
            self.gets = match self.gets {
                0 => gets,
                // Slowly, as one picture says little.
                was => was - was / 8 + gets / 8,
            };
        }
        // What is older is of no use to it any more.
        self.going
            .retain(|going| going.number > whole || going.next < going.pieces());
        self.again.retain(|again| again.0 > whole);
        for asked in missing.as_chunks::<8>().0.iter().take(8) {
            let number = u32::from_be_bytes([asked[0], asked[1], asked[2], asked[3]]);
            let from = usize::from(u16::from_be_bytes([asked[4], asked[5]]));
            let to = usize::from(u16::from_be_bytes([asked[6], asked[7]]));
            let Some(going) = self.going.iter().find(|going| going.number == number) else {
                continue;
            };
            // Only what has been sent can be missing.
            let to = to.min(going.next);
            if from < to && !self.again.contains(&(number, from, to)) && self.again.len() < 16 {
                self.again.push_back((number, from, to));
            }
        }
    }

    /// Writes the next piece to send, if there is any. Returns how long it is.
    pub(crate) fn next(
        &mut self,
        now: Instant,
        machine: &mut dyn Machine,
        watched: &Watched,
        out: &mut [u8],
    ) -> Option<usize> {
        while let Some((number, from, to)) = self.again.pop_front() {
            let Some(going) = self.going.iter_mut().find(|going| going.number == number) else {
                continue;
            };
            if from + 1 < to {
                self.again.push_front((number, from + 1, to));
            }
            return Some(going.piece(&self.key, from, out));
        }
        if self
            .going
            .back()
            .is_none_or(|going| going.next >= going.pieces())
        {
            let Picture { number, jpeg } = machine.picture(self.last, watched)?;
            self.last = Some(number);
            if jpeg.is_empty() || jpeg.len() > MAX_PICTURE {
                return None;
            }
            self.count += 1;
            self.going.push_back(Going {
                number: self.count,
                jpeg,
                sealed: None,
                next: 0,
                began: now,
            });
            // Two at most are held.
            while self.going.len() > 2 {
                self.going.pop_front();
            }
        }
        let going = self.going.back_mut()?;
        let index = going.next;
        going.next += 1;
        Some(going.piece(&self.key, index, out))
    }
}

/// How many bytes pictures may still take.
#[derive(Default)]
pub(crate) struct Purse {
    bytes: u64,
    /// When it was filled last.
    at: Option<Instant>,
    /// Pieces sent since the platform last had a turn.
    pub(crate) in_a_row: usize,
}

impl Purse {
    /// `a_second`: what the machine gives them.
    pub(crate) fn fill(&mut self, now: Instant, a_second: u32) {
        let a_second = u64::from(a_second);
        let most = (a_second / SAVED).max((PIECE + HEAD) as u64);
        let since = self.at.map_or(1_000_000, |at| now.since(at));
        let more = a_second * since.min(1_000_000) / 1_000_000;
        // Too little time for a whole byte is not forgotten.
        if more > 0 || a_second == 0 {
            self.at = Some(now);
        }
        self.bytes = (self.bytes + more).min(if a_second == 0 { 0 } else { most });
    }

    pub(crate) fn has_some(&self) -> bool {
        self.bytes >= (PIECE + HEAD) as u64 && self.in_a_row < AT_ONCE
    }

    pub(crate) fn spend(&mut self, bytes: usize) {
        self.bytes = self.bytes.saturating_sub(bytes as u64);
        self.in_a_row += 1;
    }
}

/// Room for a piece with its head.
pub(crate) const PIECE_ROOM: usize = HEAD + PIECE;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::NoMachine;
    use alloc::vec;

    struct Camera(u32, usize);
    impl Machine for Camera {
        fn request(&mut self, _: bool, _: &[u8]) -> Vec<u8> {
            Vec::new()
        }
        fn picture(&mut self, after: Option<u32>, _: &Watched) -> Option<Picture> {
            let number = after.map_or(self.0, |after| after.max(self.0) + 1);
            self.0 = number;
            let jpeg = (0..self.1).map(|i| (i as u32 * 7 + number) as u8).collect();
            let jpeg = Arc::new(jpeg);
            Some(Picture { number, jpeg })
        }
    }

    const KEY: [u8; 32] = [7; 32];
    const WATCHED: Watched = Watched {
        watchers: 1,
        gets: 0,
    };

    fn at(ms: u64) -> Instant {
        Instant::from_micros(ms * 1000)
    }

    /// Pieces, by picture and place, as a browser would put them together.
    fn take(watcher: &mut Watcher, camera: &mut Camera, ms: u64) -> (u32, usize, usize, Vec<u8>) {
        let mut out = [0; PIECE_ROOM];
        let n = watcher.next(at(ms), camera, &WATCHED, &mut out).unwrap();
        let word = |at: usize| u32::from_be_bytes(out[at..at + 4].try_into().unwrap());
        assert_eq!(out[0], PIECE_MARK);
        let index = u16::from_be_bytes([out[9], out[10]]);
        (
            word(1),
            word(5) as usize,
            index.into(),
            out[HEAD..n].to_vec(),
        )
    }

    fn open(number: u32, sealed: &[u8]) -> Vec<u8> {
        use aes_gcm::aead::AeadInOut;
        use aes_gcm::{Aes256Gcm, KeyInit};
        let whole = sealed.len() - sealed.len().div_ceil(CHUNK + TAG) * TAG;
        let cipher = Aes256Gcm::new_from_slice(&KEY).unwrap();
        let mut plain = Vec::new();
        for (i, chunk) in sealed.chunks(CHUNK + TAG).enumerate() {
            let mut nonce = [0; 12];
            nonce[..4].copy_from_slice(&number.to_be_bytes());
            nonce[4..8].copy_from_slice(&(i as u32).to_be_bytes());
            let mut chunk = chunk.to_vec();
            let aad = (whole as u32).to_be_bytes();
            cipher
                .decrypt_in_place(&nonce.into(), &aad, &mut chunk)
                .unwrap();
            plain.extend(chunk);
        }
        plain
    }

    #[test]
    fn a_picture_arrives_whole_and_lost_pieces_come_again() {
        for len in [
            1,
            PIECE,
            CHUNK - 1,
            CHUNK,
            CHUNK + 1,
            3 * CHUNK + 77,
            100_000,
        ] {
            let mut camera = Camera(5, len);
            let mut watcher = Watcher::new(KEY);
            let (number, whole, index, first) = take(&mut watcher, &mut camera, 1);
            assert_eq!((number, index), (1, 0));
            let mut sealed = vec![0; whole];
            sealed[..first.len()].copy_from_slice(&first);
            let pieces = whole.div_ceil(PIECE);
            for want in 1..pieces {
                let (number, _, index, piece) = take(&mut watcher, &mut camera, 1);
                assert_eq!((number, index), (1, want));
                // Every third is lost.
                if want % 3 != 0 {
                    sealed[index * PIECE..][..piece.len()].copy_from_slice(&piece);
                }
            }
            for want in (3..pieces).step_by(3) {
                let mut said = 0u32.to_be_bytes().to_vec();
                said.extend(1u32.to_be_bytes());
                said.extend((want as u16).to_be_bytes());
                said.extend((want as u16 + 1).to_be_bytes());
                watcher.hear(at(2), &said);
                let (number, _, index, piece) = take(&mut watcher, &mut camera, 2);
                assert_eq!((number, index), (1, want), "before the next picture");
                sealed[index * PIECE..][..piece.len()].copy_from_slice(&piece);
            }
            let plain: Vec<u8> = (0..len).map(|i| (i as u32 * 7 + 5) as u8).collect();
            assert!(open(1, &sealed) == plain, "{len}");
            // Then the next, once this one has all gone.
            assert_eq!(take(&mut watcher, &mut camera, 3).0, 2);
        }
    }

    #[test]
    fn it_is_known_what_gets_through() {
        let mut camera = Camera(0, 50_000);
        let mut watcher = Watcher::new(KEY);
        for number in 1..200u32 {
            let ms = u64::from(number) * 100;
            while take(&mut watcher, &mut camera, ms).2 + 1 < 50_064_usize.div_ceil(PIECE) {}
            // 50 kB in 25 ms.
            watcher.hear(at(ms + 25), &number.to_be_bytes());
        }
        assert!(
            (1_900_000..2_100_000).contains(&watcher.gets()),
            "{}",
            watcher.gets()
        );
        assert!(!watcher.is_gone(at(24_900)));
        assert!(watcher.is_gone(at(25_000)));
    }

    #[test]
    fn nonsense_from_a_browser_does_nothing() {
        let mut camera = Camera(0, 5000);
        let mut watcher = Watcher::new(KEY);
        take(&mut watcher, &mut camera, 1);
        watcher.hear(at(1), &[]);
        watcher.hear(at(1), &[0, 0, 0]);
        for (number, from, to) in [(1u32, 1u16, 9u16), (1, 4, 2), (9, 0, 1), (0, 0, 9)] {
            let mut said = 0u32.to_be_bytes().to_vec();
            said.extend(number.to_be_bytes());
            said.extend(from.to_be_bytes());
            said.extend(to.to_be_bytes());
            watcher.hear(at(1), &said);
        }
        // It goes on with what is next: none of that had been sent.
        assert_eq!(take(&mut watcher, &mut camera, 1).2, 1);
        watcher.hear(at(2), &u32::MAX.to_be_bytes());
        assert_eq!(take(&mut watcher, &mut camera, 2).2, 2);
        let mut none = NoMachine;
        let mut watcher = Watcher::new(KEY);
        assert_eq!(
            watcher.next(at(1), &mut none, &WATCHED, &mut [0; PIECE_ROOM]),
            None
        );
    }

    #[test]
    fn pictures_take_no_more_than_they_are_given() {
        let mut purse = Purse::default();
        let mut spent = 0;
        for ms in 0..10_000 {
            purse.fill(at(ms), 300_000);
            purse.in_a_row = 0;
            while purse.has_some() {
                purse.spend(PIECE_ROOM);
                spent += PIECE_ROOM;
            }
        }
        assert!((2_950_000..3_050_000).contains(&spent), "{spent}");
        // Few in a row, however much there is.
        purse.fill(at(20_000), 100_000_000);
        while purse.has_some() {
            purse.spend(PIECE_ROOM);
        }
        assert_eq!(purse.in_a_row, AT_ONCE);
        // And none at all if it says so.
        purse.in_a_row = 0;
        purse.fill(at(30_000), 0);
        assert!(!purse.has_some());
    }
}
