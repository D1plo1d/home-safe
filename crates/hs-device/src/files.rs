//! Files that a machine shares with those of other devices: a job on one
//! printer's card that another is to print (`docs/protocols/files.md`).
//!
//! A file is named by a [`FileRef`], which carries its key. Whoever has that can
//! fetch the file from any device that has it and read it; to everybody else it
//! is ciphertext. So who may read a file is settled by who is given its
//! reference, and the devices that hold it need not know.
//!
//! The one that fetches does all the work: it asks for a few packets at a time,
//! asks again for those that do not come, and goes to another device when one
//! falls silent. The one that gives keeps nothing in mind but what it was asked
//! last. Every packet is sealed by itself, so what somebody without the key made
//! up is noticed at once; the whole has to match the reference at the end, which
//! notices what somebody *with* the key made up.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use hs_crypto::aead::{TAG_LEN, open, seal};
use hs_crypto::identity::Fingerprint;
use hs_crypto::kdf::{SymmetricKey, sha256};
use sha2::{Digest, Sha256};

use crate::machine::{Fetch, FetchProblem, FileId, FileRef, Machine, Member};

/// Message kind: files (`10 ‖ kind[1] ‖ …`).
pub(crate) const MESSAGE_FILES: u8 = 16;
const WANT: u8 = 0;
const PACKET: u8 = 1;
const NOT_HERE: u8 = 2;

/// Bytes of a file in one packet.
const LEN: usize = 1024;
/// The most packets asked for and not come yet.
const WINDOW: usize = 16;
/// How many to begin with: a chip has room for about five.
const FIRST_WINDOW: usize = 4;
/// How long to wait for a packet before asking again, in milliseconds: at first,
/// at least, and at most.
const WAIT: u64 = 300;
const WAIT_LEAST: u64 = 60;
const WAIT_MOST: u64 = 1500;
/// A device from which nothing has come for this long is given up on.
const SILENT: u64 = 8_000;
/// With nobody left but some that are silent or not to be reached just now, it
/// goes on trying for this long after the last packet.
const PATIENCE: u64 = 20_000;
/// Questions kept until there is time for them.
const QUESTIONS: usize = 8;
/// How often a machine without anything to fetch is asked whether it has.
const LOOK: u64 = 200;

impl FileRef {
    /// Bytes in one.
    pub const LEN: usize = 68;

    /// `id ‖ key ‖ length`.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        out[..32].copy_from_slice(&self.id);
        out[32..64].copy_from_slice(&self.key);
        out[64..].copy_from_slice(&self.len.to_be_bytes());
        out
    }

    /// Reads one.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; Self::LEN] = bytes.try_into().ok()?;
        Some(Self {
            id: bytes[..32].try_into().ok()?,
            key: bytes[32..64].try_into().ok()?,
            len: u32::from_be_bytes(bytes[64..].try_into().ok()?),
        })
    }
}

/// Makes a file's reference while it goes by, from its start to its end.
#[derive(Clone)]
pub struct FileNaming {
    key: [u8; 32],
    len: u32,
    hash: Sha256,
}

impl FileNaming {
    /// `key` is 32 random bytes, new for every file.
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            key,
            len: 0,
            hash: Sha256::new(),
        }
    }

    /// The next bytes of the file.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.len += bytes.len() as u32;
        self.hash.update(bytes);
    }

    /// That was all of it.
    pub fn finish(self) -> FileRef {
        let hash: [u8; 32] = self.hash.finalize().into();
        FileRef {
            id: sha256(&[
                b"home-safe/shared-file/v1",
                &self.key,
                &self.len.to_be_bytes(),
                &hash,
            ]),
            key: self.key,
            len: self.len,
        }
    }
}

/// A file on its way here.
struct Coming {
    file: FileRef,
    from: Vec<Member>,
    naming: FileNaming,
    source: Option<Fingerprint>,
    /// Devices that do not have it, or gave something else.
    tried: Vec<Fingerprint>,
    /// Devices that fell silent. The link may be bad, and get better.
    silent: Vec<Fingerprint>,
    /// When there was last a packet of it.
    came: u64,
    /// Where what there is comes from: one of them is to blame if the whole is
    /// wrong.
    used: Vec<Fingerprint>,
    /// Packets asked for: which, when, and whether more than once.
    asked: Vec<(u32, u64, bool)>,
    /// Packets that came before their turn.
    early: Vec<(u32, Vec<u8>)>,
    window: usize,
    /// Packets that came one after the other without a loss.
    smooth: usize,
    wait: u64,
    heard: u64,
}

/// A question to answer when there is time.
struct Question {
    from: Fingerprint,
    id: FileId,
    first: u32,
    wanted: u32,
}

/// Fetching and giving files.
#[derive(Default)]
pub(crate) struct Sharing {
    coming: Option<Coming>,
    questions: VecDeque<Question>,
    look_at: u64,
    outbox: VecDeque<(Fingerprint, Vec<u8>)>,
}

impl Coming {
    fn new(now: u64, fetch: Fetch) -> Self {
        Self {
            naming: FileNaming::new(fetch.file.key),
            file: fetch.file,
            from: fetch.from,
            source: None,
            tried: Vec::new(),
            silent: Vec::new(),
            came: now,
            used: Vec::new(),
            asked: Vec::new(),
            early: Vec::new(),
            window: FIRST_WINDOW,
            smooth: 0,
            wait: WAIT,
            heard: now,
        }
    }

    /// The packet to hand on next, and how many there are.
    fn next(&self) -> u32 {
        self.naming.len / LEN as u32
    }

    fn packets(&self) -> u32 {
        self.file.len.div_ceil(LEN as u32)
    }

    fn is_whole(&self) -> bool {
        self.naming.len == self.file.len
    }

    /// Tries somebody else, from where it was. `silent`: this one can be asked
    /// again later.
    fn leave_source(&mut self, silent: bool) {
        if let Some(source) = self.source.take() {
            if silent {
                self.silent.push(source);
            } else {
                self.tried.push(source);
            }
        }
        self.asked.clear();
        self.window = FIRST_WINDOW;
        self.wait = WAIT;
    }
}

impl Sharing {
    /// A message of kind [`MESSAGE_FILES`], without the kind.
    pub(crate) fn receive(
        &mut self,
        now: u64,
        from: Fingerprint,
        message: &[u8],
        machine: &mut dyn Machine,
    ) {
        match message {
            [WANT, rest @ ..] if rest.len() == 40 => {
                let question = Question {
                    from,
                    id: rest[..32].try_into().expect("32 bytes"),
                    first: u32::from_be_bytes(rest[32..36].try_into().expect("four bytes")),
                    wanted: u32::from_be_bytes(rest[36..].try_into().expect("four bytes")),
                };
                // One device at a time cannot keep the others waiting.
                let of_theirs = self.questions.iter().filter(|q| q.from == from).count();
                if of_theirs < 3 && self.questions.len() < QUESTIONS {
                    self.questions.push_back(question);
                }
            }
            [PACKET, rest @ ..] => self.packet(now, from, rest, machine),
            [NOT_HERE, id @ ..] => {
                if let Some(coming) = &mut self.coming
                    && coming.source == Some(from)
                    && *id == coming.file.id[..8]
                {
                    coming.leave_source(false);
                }
            }
            _ => {}
        }
    }

    fn packet(&mut self, now: u64, from: Fingerprint, rest: &[u8], machine: &mut dyn Machine) {
        let Some(coming) = &mut self.coming else {
            return;
        };
        let Some((id, rest)) = rest.split_first_chunk::<8>() else {
            return;
        };
        let Some((number, rest)) = rest.split_first_chunk::<4>() else {
            return;
        };
        let Some((sealed, tag)) = rest.split_last_chunk::<TAG_LEN>() else {
            return;
        };
        let number = u32::from_be_bytes(*number);
        if coming.source != Some(from) || *id != coming.file.id[..8] {
            return;
        }
        let Some(at) = coming.asked.iter().position(|(n, _, _)| *n == number) else {
            return;
        };
        let len = (coming.file.len - number * LEN as u32).min(LEN as u32) as usize;
        let mut bytes = sealed.to_vec();
        let key = SymmetricKey::from_bytes(coming.file.key);
        if bytes.len() != len
            || open(&key, u64::from(number), &coming.file.id, &mut bytes, tag).is_err()
        {
            // Nobody who has the file sends that.
            coming.leave_source(false);
            return;
        }
        let (_, asked_at, again) = coming.asked.swap_remove(at);
        coming.heard = now;
        coming.came = now;
        if !again {
            // Three times what it takes, so that a little slower is not lost.
            let took = (now - asked_at) * 3;
            coming.wait = ((coming.wait * 7 + took) / 8).clamp(WAIT_LEAST, WAIT_MOST);
            coming.smooth += 1;
            if coming.smooth >= coming.window && coming.window < WINDOW {
                coming.window += 1;
                coming.smooth = 0;
            }
        }
        if !coming.used.contains(&from) {
            coming.used.push(from);
        }
        coming.early.push((number, bytes));
        while let Some(at) = coming
            .early
            .iter()
            .position(|(number, _)| *number == coming.next())
            && !coming.is_whole()
        {
            let (_, bytes) = coming.early.swap_remove(at);
            let start = coming.naming.len;
            coming.naming.feed(&bytes);
            if !machine.fetched(&coming.file.id, start, &bytes) {
                self.end(Err(FetchProblem::Stopped), machine);
                return;
            }
        }
        if coming.is_whole() {
            self.finish(now, machine);
        }
    }

    /// All of it is there: is it what the reference says?
    fn finish(&mut self, now: u64, machine: &mut dyn Machine) {
        let Some(coming) = &mut self.coming else {
            return;
        };
        if coming.naming.clone().finish() == coming.file {
            self.end(Ok(()), machine);
            return;
        }
        // Somebody who has the key made something up. From the start, without
        // any of those it came from.
        let mut tried = core::mem::take(&mut coming.tried);
        tried.append(&mut coming.used);
        let fetch = Fetch {
            file: coming.file.clone(),
            from: core::mem::take(&mut coming.from),
        };
        *coming = Coming::new(now, fetch);
        coming.tried = tried;
    }

    fn end(&mut self, how: Result<(), FetchProblem>, machine: &mut dyn Machine) {
        if let Some(coming) = self.coming.take() {
            machine.fetch_over(&coming.file.id, how);
            self.look_at = 0;
        }
    }

    /// When to call [`Sharing::tick`] next, at the latest.
    pub(crate) fn next_due(&self) -> Option<u64> {
        if !self.outbox.is_empty() || !self.questions.is_empty() {
            return Some(0);
        }
        let Some(coming) = &self.coming else {
            return Some(self.look_at);
        };
        if coming.source.is_none() {
            return Some(self.look_at);
        }
        let asked = coming.asked.iter().map(|(_, at, _)| at + coming.wait).min();
        Some(asked.unwrap_or(0).min(self.look_at))
    }

    /// Fetches what the machine wants from those of its cell that are there
    /// (`up`), and answers one question. Called when there is nothing else to
    /// send.
    pub(crate) fn tick(&mut self, now: u64, up: &[Fingerprint], machine: &mut dyn Machine) {
        if now >= self.look_at {
            self.look_at = now + LOOK;
            let wanted = machine.fetch();
            let same = match (&wanted, &self.coming) {
                (Some(fetch), Some(coming)) => fetch.file == coming.file,
                (None, None) => true,
                _ => false,
            };
            if !same {
                self.coming = wanted.map(|fetch| Coming::new(now, fetch));
            }
        }
        self.ask(now, up, machine);
        if let Some(question) = self.questions.pop_front() {
            self.answer(&question, machine);
        }
    }

    fn ask(&mut self, now: u64, up: &[Fingerprint], machine: &mut dyn Machine) {
        let Some(coming) = &mut self.coming else {
            return;
        };
        if coming.is_whole() {
            // An empty file.
            self.finish(now, machine);
            return;
        }
        if let Some(source) = coming.source
            && (now >= coming.heard + SILENT || !up.contains(&source))
        {
            coming.leave_source(true);
        }
        if coming.source.is_none() {
            // Those that should have it first.
            let named = |peer: &Fingerprint| coming.from.iter().any(|m| m[..] == peer.0[..8]);
            let best = |but: &[Fingerprint]| {
                let left = || {
                    up.iter()
                        .filter(|peer| !coming.tried.contains(peer) && !but.contains(peer))
                };
                left()
                    .find(|peer| named(peer))
                    .or_else(|| left().next())
                    .copied()
            };
            let mut source = best(&coming.silent);
            if source.is_none() && !coming.silent.is_empty() {
                source = best(&[]);
                if source.is_none() && now < coming.came + PATIENCE {
                    // They are not even there; the next time, perhaps.
                    return;
                }
                source = source.filter(|_| now < coming.came + PATIENCE);
                coming.silent.clear();
            }
            let Some(source) = source else {
                self.end(Err(FetchProblem::NotFound), machine);
                return;
            };
            coming.source = Some(source);
            coming.heard = now;
        }
        let Some(source) = coming.source else {
            return;
        };
        let mut wanted: Vec<u32> = Vec::new();
        let mut late = false;
        for (number, at, again) in &mut coming.asked {
            if now >= *at + coming.wait {
                (*at, *again, late) = (now, true, true);
                wanted.push(*number);
            }
        }
        if late {
            coming.window = (coming.window / 2).max(2);
            coming.wait = (coming.wait * 2).min(WAIT_MOST);
            coming.smooth = 0;
        }
        // In batches, not one by one as they come.
        let first = coming.next();
        if coming.asked.len() <= coming.window / 2 {
            let mut number = first;
            while coming.asked.len() < coming.window
                && number < coming.packets()
                && number < first + 32
            {
                if !coming.asked.iter().any(|(n, _, _)| *n == number)
                    && !coming.early.iter().any(|(n, _)| *n == number)
                {
                    coming.asked.push((number, now, false));
                    wanted.push(number);
                }
                number += 1;
            }
        }
        if wanted.is_empty() {
            return;
        }
        let bits = wanted
            .iter()
            .fold(0u32, |bits, number| bits | 1 << (number - first));
        let mut message = alloc::vec![MESSAGE_FILES, WANT];
        message.extend_from_slice(&coming.file.id);
        message.extend_from_slice(&first.to_be_bytes());
        message.extend_from_slice(&bits.to_be_bytes());
        self.outbox.push_back((source, message));
    }

    fn answer(&mut self, question: &Question, machine: &mut dyn Machine) {
        let mut bits = question.wanted;
        let mut most = WINDOW;
        while bits != 0 && most > 0 {
            // A run of them at a time, as the card likes to be read.
            let skip = bits.trailing_zeros();
            let run = ((bits >> skip).trailing_ones() as usize).min(most);
            most -= run;
            bits &= !(((1u64 << run) - 1) as u32) << skip | ((1u64 << skip) - 1) as u32;
            let Some(first) = question.first.checked_add(skip) else {
                return;
            };
            let Some(at) = first.checked_mul(LEN as u32) else {
                return;
            };
            let mut bytes = alloc::vec![0; run * LEN];
            let given = machine.give(&question.id, at, &mut bytes);
            let Some((key, count)) = given else {
                let mut message = alloc::vec![MESSAGE_FILES, NOT_HERE];
                message.extend_from_slice(&question.id[..8]);
                self.outbox.push_back((question.from, message));
                return;
            };
            let key = SymmetricKey::from_bytes(key);
            for (i, bytes) in bytes[..count.min(run * LEN)].chunks_mut(LEN).enumerate() {
                let number = first + i as u32;
                let tag = seal(&key, u64::from(number), &question.id, bytes);
                let mut message = Vec::with_capacity(14 + bytes.len() + TAG_LEN);
                message.extend_from_slice(&[MESSAGE_FILES, PACKET]);
                message.extend_from_slice(&question.id[..8]);
                message.extend_from_slice(&number.to_be_bytes());
                message.extend_from_slice(bytes);
                message.extend_from_slice(&tag);
                self.outbox.push_back((question.from, message));
            }
        }
    }

    pub(crate) fn poll(&mut self) -> Option<(Fingerprint, Vec<u8>)> {
        self.outbox.pop_front()
    }
}
