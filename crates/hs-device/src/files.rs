//! Files in the fleet, of any size (`docs/protocols/files.md`): kept by devices
//! that have a card, in pieces, a few copies of each, so that a file outlives the
//! devices it was on.
//!
//! A file is named by a [`FileRef`], which carries its key. Whoever has that can
//! fetch the file and read it; to everybody else, the devices that keep it
//! included, it is ciphertext. So who may read a file is settled by who is given
//! its reference.
//!
//! There is no list of who has what. A device that wants to know asks those it is
//! linked with and those nearest the file's id in the fleet's DHT, which are also
//! the ones that are asked to keep it. The one that fetches does all the work: it
//! asks for a few packets at a time, asks again for those that do not come, and
//! goes to another device when one falls silent. The one that gives answers
//! questions and keeps nothing in mind.
//!
//! Devices whose machine wants a file kept ([`Machine::kept_file`]) look after it:
//! they count its copies every few minutes, and ask others to keep what is
//! missing, which then fetch that for themselves.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use hs_crypto::aead::{TAG_LEN, open, seal};
use hs_crypto::identity::Fingerprint;
use hs_crypto::kdf::{SymmetricKey, sha256};
use sha2::{Digest, Sha256};

use crate::cluster::Peer;
use crate::depot::{
    Depot, DepotRoom, LEN, MAP_HEAD, PIECES, SEALED, all_pieces, check_map, id_of, packet_len,
    packets, piece_packets, pieces,
};
use crate::machine::{Fetch, FetchProblem, FileId, FileKey, FileRef, Files, Machine, Member};

/// Message kind: files (`10 ‖ kind[1] ‖ …`).
pub(crate) const MESSAGE_FILES: u8 = 16;
const WANT: u8 = 0;
const PACKET: u8 = 1;
const NOT_HERE: u8 = 2;
const ASK: u8 = 3;
const HAVE: u8 = 4;
const ASK_MAP: u8 = 5;
const MAP: u8 = 6;
const KEEP: u8 = 7;
const FORGET: u8 = 8;

/// What is in the first byte of a HAVE's flags.
const WHOLE: u8 = 1;
const HAS_MAP: u8 = 2;

/// Devices that keep each piece, the one it came from included.
pub const COPIES: usize = 3;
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
const PATIENCE: u64 = 45_000;
/// But only for this long if everybody it is linked with has said no, and nobody fell
/// silent.
const PATIENCE_LEAST: u64 = 15_000;
/// Questions kept until there is time for them.
const QUESTIONS: usize = 8;
/// How often a machine is asked whether it wants anything.
const LOOK: u64 = 200;
/// Devices are asked again what they have after this long, and are not waited for
/// longer than that: those there is a link with, and those there is not.
const ASK_AGAIN: u64 = 700;
const SURVEY: u64 = 3_000;
const SURVEY_FAR: u64 = 9_000;
/// How long to wait to hear who is nearest. Some of those that the table asks may
/// be off, and it waits ten seconds for each.
const LOOKUP: u64 = 25_000;
/// How often the copies of a file are counted, if there were enough.
const CARE: u64 = 600_000;
/// How often if others are fetching some.
const CARE_SOON: u64 = 15_000;
/// How often if there are too few and nobody to ask.
const CARE_SHORT: u64 = 60_000;
/// With one copy missing nothing is done for this long: a device may only be
/// starting anew. With two missing it is done at once.
const LATE: u64 = 900_000;
/// Files that machines want kept, at most.
const CARED: usize = 256;
/// How long devices keep a file after they were last asked to.
const KEEP_FOR: u64 = 30 * 86_400_000;
/// Files being forgotten at a time, and how often each is tried.
const FORGETTING: usize = 8;
const FORGET_TIMES: u8 = 6;
const FORGET_AGAIN: u64 = 10_000;
/// Files forgotten lately, which are not to come back.
const GONE: usize = 64;
/// What other devices asked this one to keep, and it has not fetched yet.
const PLANS: usize = 16;
/// Bytes of a machine's file read at once.
const READ: usize = 8 * LEN;
/// The map in packets.
const MAP_PART: usize = 1024;

/// What locks a file against being forgotten, and what opens that. Whoever can
/// read the file has it.
fn forget_secret(key: &FileKey) -> [u8; 32] {
    sha256(&[b"home-safe/file/forget/v1", key])
}

fn lock_of(secret: &[u8; 32]) -> [u8; 32] {
    sha256(&[b"home-safe/file/lock/v1", secret])
}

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
    key: FileKey,
    len: u32,
    got: u32,
    /// Bytes that do not make a packet yet.
    part: Vec<u8>,
    hash: Sha256,
    map: Vec<u8>,
}

impl FileNaming {
    /// `key` is 32 random bytes, new for every file, and `len` how many bytes it
    /// has.
    pub fn new(key: [u8; 32], len: u32) -> Self {
        let mut map = Vec::with_capacity(MAP_HEAD + 32 * pieces(len) as usize);
        map.extend_from_slice(&len.to_be_bytes());
        map.extend_from_slice(&lock_of(&forget_secret(&key)));
        Self {
            key,
            len,
            got: 0,
            part: Vec::new(),
            hash: Sha256::new(),
            map,
        }
    }

    /// The next bytes of the file. More than it has are passed over.
    pub fn feed(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() && self.got < self.len {
            let whole = packet_len(self.len, self.got / LEN as u32);
            let (now, rest) = bytes.split_at(bytes.len().min(whole - self.part.len()));
            self.part.extend_from_slice(now);
            bytes = rest;
            if self.part.len() == whole {
                let mut packet = core::mem::take(&mut self.part);
                let tag = seal_packet(&self.key, self.got / LEN as u32, &mut packet);
                self.sealed(&packet, &tag);
                packet.clear();
                self.part = packet;
            }
        }
    }

    /// The next packet, sealed.
    fn sealed(&mut self, bytes: &[u8], tag: &[u8; TAG_LEN]) {
        self.hash.update(bytes);
        self.hash.update(tag);
        self.got += bytes.len() as u32;
        let size = piece_packets(self.len);
        if self.got == self.len || (self.got / LEN as u32).is_multiple_of(size) {
            let hash = core::mem::take(&mut self.hash);
            self.map.extend_from_slice(&hash.finalize());
        }
    }

    fn is_whole(&self) -> bool {
        self.got == self.len
    }

    /// That was all of it.
    pub fn finish(self) -> FileRef {
        FileRef {
            id: self.finish_map().0,
            key: self.key,
            len: self.len,
        }
    }

    fn finish_map(&self) -> (FileId, Vec<u8>) {
        let mut map = self.map.clone();
        if self.len == 0 {
            map.extend_from_slice(&sha256(&[]));
        }
        (id_of(&map), map)
    }
}

/// Every packet of a file has its number for a nonce, and every file a key of its
/// own, so none is used for two contents.
fn seal_packet(key: &FileKey, number: u32, bytes: &mut [u8]) -> [u8; TAG_LEN] {
    let key = SymmetricKey::from_bytes(*key);
    seal(&key, u64::from(number), b"", bytes)
}

/// Something to send, or to find out.
pub(crate) enum Out {
    /// To a device there is a link with.
    Send(Fingerprint, Vec<u8>),
    /// To one there may be none with.
    Reach(Peer, Vec<u8>),
    /// Which devices are nearest this? [`Sharing::found`] is told, with this tag.
    Find(FileId, u32),
}

/// What a device has of a file.
#[derive(Clone)]
struct Have {
    who: Fingerprint,
    pieces: u128,
    coming: u128,
    whole: bool,
    map: bool,
    /// Bytes it would take of this fleet's files.
    room: u64,
}

/// Asking around who has a file.
struct Survey {
    id: FileId,
    /// Whoever has any of it is to keep it until then, unless it is zero.
    until: u64,
    began: u64,
    tag: u32,
    /// Devices nearest it, once they are known, and since when.
    nearest: Option<(u64, Vec<Peer>)>,
    /// Whom it has asked, when, and whether there was a link.
    asked: Vec<(Fingerprint, u64, bool)>,
    have: Vec<Have>,
}

impl Survey {
    fn tick(&mut self, now: u64, up: &[Fingerprint], outbox: &mut VecDeque<Out>) {
        let far = self
            .nearest
            .iter()
            .flat_map(|(_, nearest)| nearest)
            .filter(|p| !up.contains(&p.identity));
        let all = up
            .iter()
            .map(|who| (*who, None))
            .chain(far.map(|peer| (peer.identity, Some(peer.clone()))));
        for (who, peer) in all {
            if self.have.iter().any(|have| have.who == who) {
                continue;
            }
            match self.asked.iter_mut().find(|(asked, _, _)| *asked == who) {
                // It is asked again only over a link: elsewhere the first
                // question is still waiting for one.
                Some((_, at, _)) if now < *at + ASK_AGAIN || peer.is_some() => continue,
                Some((_, at, linked)) => (*at, *linked) = (now, true),
                None => self.asked.push((who, now, peer.is_none())),
            }
            let mut message = alloc::vec![MESSAGE_FILES, ASK];
            message.extend_from_slice(&self.id);
            message.extend_from_slice(&self.until.to_be_bytes());
            outbox.push_back(match peer {
                Some(peer) => Out::Reach(peer, message),
                None => Out::Send(who, message),
            });
        }
    }

    /// Whether there are devices that have not answered, of those with a link or of
    /// those without.
    fn waits_for(&self, linked: bool) -> bool {
        let mut asked = self.asked.iter().filter(|(_, _, l)| *l == linked);
        asked.any(|(who, _, _)| !self.have.iter().any(|have| have.who == *who))
    }

    /// Whether whoever is there has answered, or had the time to.
    fn is_over(&self, now: u64) -> bool {
        let far = match &self.nearest {
            None => now >= self.began + LOOKUP,
            Some((since, _)) => now >= since + SURVEY_FAR || !self.waits_for(false),
        };
        far && (now >= self.began + SURVEY || !self.waits_for(true))
    }

    fn due(&self, now: u64) -> u64 {
        if self.is_over(now) {
            u64::MAX
        } else {
            now + ASK_AGAIN / 4
        }
    }

    fn heard(&mut self, have: &Have) {
        self.have.retain(|old| old.who != have.who);
        self.have.push(have.clone());
    }
}

/// Where what comes goes.
enum Goal {
    /// To the machine, all of it.
    Machine(FileKey, FileNaming),
    /// One piece of it, to be kept.
    Keep(u32, Sha256),
}

/// Something on its way here.
struct Coming {
    id: FileId,
    len: u32,
    goal: Goal,
    /// Whom the machine named.
    from: Vec<Member>,
    survey: Survey,
    /// The packet to hand on next, and the one where it ends.
    next: u32,
    end: u32,
    source: Option<Fingerprint>,
    /// Devices that do not have it after all, or gave something else.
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
    /// Packets that came before their turn, as they came.
    early: Vec<(u32, Vec<u8>)>,
    window: usize,
    /// Packets that came one after the other without a loss.
    smooth: usize,
    wait: u64,
    heard: u64,
}

impl Coming {
    fn new(now: u64, id: FileId, len: u32, goal: Goal, from: Vec<Member>, survey: Survey) -> Self {
        let size = piece_packets(len);
        let (next, end) = match &goal {
            Goal::Machine(..) => (0, packets(len)),
            Goal::Keep(piece, _) => (piece * size, ((piece + 1) * size).min(packets(len))),
        };
        Self {
            id,
            len,
            goal,
            from,
            survey,
            next,
            end,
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

    fn piece(&self) -> u32 {
        self.next.min(self.end.saturating_sub(1)) / piece_packets(self.len)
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

    /// The best device for the next piece that is not among `but`.
    fn best(&self, up: &[Fingerprint], but: &[Fingerprint]) -> Option<Fingerprint> {
        let bit = 1u128 << self.piece();
        let left = || {
            self.survey.have.iter().filter(|have| {
                (have.whole || have.pieces & bit != 0)
                    && up.contains(&have.who)
                    && !self.tried.contains(&have.who)
                    && !but.contains(&have.who)
            })
        };
        let named = |have: &&Have| self.from.iter().any(|m| m[..] == have.who.0[..8]);
        left()
            .find(named)
            .or_else(|| left().next())
            .map(|have| have.who)
    }
}

/// Pieces that this device has been asked to keep and is to fetch.
struct Plan {
    id: FileId,
    wanted: u128,
    until: u64,
    far: bool,
    survey: Survey,
    /// What there is of the map, and when more of it was asked for, how often.
    map: Vec<u8>,
    asked: u64,
    times: usize,
}

/// A file that the machine wants kept.
struct Cared {
    id: FileId,
    next: u64,
    short_since: Option<u64>,
    /// Others have been asked to keep some, and there are not enough copies yet.
    placing: bool,
    /// The machine still wants it, as of this round.
    round: bool,
}

struct Forgetting {
    file: FileRef,
    survey: Option<Survey>,
    times: u8,
    next: u64,
}

/// A question to answer when there is time.
struct Question {
    from: Fingerprint,
    id: FileId,
    first: u32,
    wanted: u32,
}

/// What is known of the rest of the device.
pub(crate) struct Around<'a> {
    pub(crate) now: u64,
    /// Milliseconds since 1970, or zero if that is not known.
    pub(crate) wall: u64,
    pub(crate) me: Fingerprint,
    /// Devices there is a link with.
    pub(crate) up: &'a [Fingerprint],
}

/// Fetching, giving and keeping files.
#[derive(Default)]
pub(crate) struct Sharing {
    depot: Option<Depot>,
    coming: Option<Coming>,
    /// What is being fetched is from the first of the plans.
    plans: VecDeque<Plan>,
    cared: Vec<Cared>,
    /// Which of the machine's files to look at next.
    walk: usize,
    care: Option<(FileRef, Survey)>,
    /// A file of the machine's that has no map yet.
    mapping: Option<(FileRef, FileNaming)>,
    /// Maps of files that this device does not keep itself.
    maps: VecDeque<(FileId, Vec<u8>)>,
    forgetting: Vec<Forgetting>,
    gone: VecDeque<FileId>,
    questions: VecDeque<Question>,
    look_at: u64,
    due: u64,
    tidy_at: u64,
    next_tag: u32,
    outbox: VecDeque<Out>,
}

/// The machine of a device that has none.
pub(crate) struct NoMachine;

impl Machine for NoMachine {
    fn request(&mut self, _owner: bool, _request: &[u8]) -> Vec<u8> {
        Vec::new()
    }
}

/// Whether a machine has a file whole.
fn has(machine: &mut dyn Machine, id: &FileId) -> bool {
    machine.give(id, 0, &mut [0; 1]).is_some()
}

impl Sharing {
    /// Gives the device room on a card for pieces of its fleet's files, `room`
    /// bytes at most.
    pub(crate) fn set_depot(&mut self, files: Box<dyn Files>, room: DepotRoom) {
        self.depot = Some(Depot::open(files, room));
        self.due = 0;
    }

    /// Bytes of files kept for others, and how many files.
    pub(crate) fn keeps(&self) -> (u64, usize) {
        self.depot.as_ref().map_or((0, 0), |depot| {
            let bytes = depot.kept.iter().map(|k| Depot::takes(k.len, k.have));
            (bytes.sum(), depot.kept.len())
        })
    }

    fn survey(&mut self, now: u64, id: FileId, until: u64) -> Survey {
        self.next_tag = (self.next_tag + 1) & 0x7fff_ffff;
        self.outbox.push_back(Out::Find(id, self.next_tag));
        Survey {
            id,
            until,
            began: now,
            tag: self.next_tag,
            nearest: None,
            asked: Vec::new(),
            have: Vec::new(),
        }
    }

    fn surveys(&mut self) -> impl Iterator<Item = &mut Survey> {
        let coming = self.coming.iter_mut().map(|coming| &mut coming.survey);
        let plans = self.plans.iter_mut().map(|plan| &mut plan.survey);
        let care = self.care.iter_mut().map(|(_, survey)| survey);
        let forgetting = self.forgetting.iter_mut().flat_map(|f| f.survey.as_mut());
        coming.chain(plans).chain(care).chain(forgetting)
    }

    /// The devices nearest a file, for [`Out::Find`].
    pub(crate) fn found(&mut self, now: u64, me: &Fingerprint, tag: u32, mut nodes: Vec<Peer>) {
        nodes.retain(|peer| peer.identity != *me);
        if let Some(survey) = self.surveys().find(|survey| survey.tag == tag) {
            survey.nearest = Some((now, nodes));
        }
        self.due = 0;
    }

    /// A message of kind [`MESSAGE_FILES`], without the kind. `far`: it is not of
    /// this device's cell.
    pub(crate) fn receive(
        &mut self,
        now: u64,
        from: Fingerprint,
        far: bool,
        wall: u64,
        message: &[u8],
        machine: &mut dyn Machine,
    ) {
        // Nobody has a file kept for longer than is usual.
        let until_of = |until: u64| until.min(wall.saturating_add(KEEP_FOR));
        let Some((&kind, rest)) = message.split_first() else {
            return;
        };
        match kind {
            WANT if rest.len() == 40 => {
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
            PACKET => self.packet(now, from, rest, machine),
            NOT_HERE => {
                if let Some(coming) = &mut self.coming
                    && coming.source == Some(from)
                    && *rest == coming.id[..8]
                {
                    coming.leave_source(false);
                }
            }
            ASK if rest.len() == 40 => {
                let id: FileId = rest[..32].try_into().expect("32 bytes");
                let until = u64::from_be_bytes(rest[32..].try_into().expect("eight bytes"));
                let answer = self.have(&id, until_of(until), far, machine);
                self.outbox.push_back(Out::Send(from, answer));
            }
            HAVE if rest.len() == 8 + 16 + 16 + 1 + 4 => {
                let bits = |at: usize| {
                    u128::from_be_bytes(rest[at..at + 16].try_into().expect("16 bytes"))
                };
                let have = Have {
                    who: from,
                    pieces: bits(8),
                    coming: bits(24),
                    whole: rest[40] & WHOLE != 0,
                    map: rest[40] & HAS_MAP != 0,
                    room: u64::from(u32::from_be_bytes(
                        rest[41..].try_into().expect("four bytes"),
                    )) << 10,
                };
                for survey in self.surveys() {
                    if survey.id[..8] == rest[..8]
                        && survey.asked.iter().any(|(who, _, _)| *who == from)
                    {
                        survey.heard(&have);
                    }
                }
            }
            ASK_MAP if rest.len() == 33 => {
                let id: FileId = rest[..32].try_into().expect("32 bytes");
                let at = usize::from(rest[32]) * MAP_PART;
                if let Some(map) = self.map(&id)
                    && at < map.len()
                {
                    let mut message = alloc::vec![MESSAGE_FILES, MAP];
                    message.extend_from_slice(&id[..8]);
                    message.push(rest[32]);
                    message.extend_from_slice(&map[at..map.len().min(at + MAP_PART)]);
                    self.outbox.push_back(Out::Send(from, message));
                }
            }
            MAP if rest.len() > 9 => {
                if let Some(plan) = self.plans.front_mut()
                    && plan.id[..8] == rest[..8]
                    && plan.map.len() == usize::from(rest[8]) * MAP_PART
                {
                    plan.map.extend_from_slice(&rest[9..]);
                    (plan.asked, plan.times) = (0, 0);
                }
            }
            KEEP if rest.len() == 32 + 8 + 16 + 4 => {
                let id: FileId = rest[..32].try_into().expect("32 bytes");
                let until = u64::from_be_bytes(rest[32..40].try_into().expect("eight bytes"));
                let wanted = u128::from_be_bytes(rest[40..56].try_into().expect("16 bytes"));
                let len = u32::from_be_bytes(rest[56..].try_into().expect("four bytes"));
                self.plan(now, id, len, wanted, until_of(until), far);
            }
            FORGET if rest.len() == 64 => {
                let id: FileId = rest[..32].try_into().expect("32 bytes");
                let secret: [u8; 32] = rest[32..].try_into().expect("32 bytes");
                self.forget(&id, &secret);
            }
            _ => return,
        }
        self.due = 0;
    }

    /// What this device has of a file.
    fn have(&mut self, id: &FileId, until: u64, far: bool, machine: &mut dyn Machine) -> Vec<u8> {
        let (mut have, mut coming, mut room, mut flags) = (0, 0, 0, 0);
        if let Some(depot) = &mut self.depot {
            if let Some(at) = depot.find(id) {
                (have, coming) = (depot.kept[at].have, depot.kept[at].coming);
                if until > KEEP_FOR {
                    depot.renew(at, until);
                }
            }
            room = depot.room(far) >> 10;
        }
        if let Some(plan) = self.plans.iter().find(|plan| plan.id == *id) {
            coming |= plan.wanted & !have;
        }
        if self.gone.contains(id) {
            room = 0;
        }
        if has(machine, id) {
            flags |= WHOLE;
        }
        if self.map(id).is_some() {
            flags |= HAS_MAP;
        }
        let mut message = alloc::vec![MESSAGE_FILES, HAVE];
        message.extend_from_slice(&id[..8]);
        message.extend_from_slice(&have.to_be_bytes());
        message.extend_from_slice(&coming.to_be_bytes());
        message.push(flags);
        message.extend_from_slice(&(room.min(u64::from(u32::MAX)) as u32).to_be_bytes());
        message
    }

    fn map(&mut self, id: &FileId) -> Option<Vec<u8>> {
        if let Some((_, map)) = self.maps.iter().find(|(known, _)| known == id) {
            return Some(map.clone());
        }
        let depot = self.depot.as_mut()?;
        let at = depot.find(id)?;
        depot.map(at)
    }

    fn know_map(&mut self, id: FileId, map: Vec<u8>) {
        if self.maps.iter().any(|(known, _)| *known == id) {
            return;
        }
        if self.maps.len() >= 8 {
            self.maps.pop_front();
        }
        self.maps.push_back((id, map));
    }

    /// Somebody asks this device to keep some of a file.
    fn plan(&mut self, now: u64, id: FileId, len: u32, wanted: u128, until: u64, far: bool) {
        let Some(depot) = &self.depot else {
            return;
        };
        let have = depot.find(&id).map_or(0, |at| depot.kept[at].have);
        let wanted = wanted & all_pieces(len) & !have;
        if wanted == 0 || self.gone.contains(&id) {
            return;
        }
        if let Some(plan) = self.plans.iter_mut().find(|plan| plan.id == id) {
            plan.wanted |= wanted;
            return;
        }
        let promised: u64 = self
            .plans
            .iter()
            .map(|p| {
                let len = check_map(&p.id, &p.map).unwrap_or(0);
                Depot::takes(len, p.wanted)
            })
            .sum();
        if self.plans.len() >= PLANS || promised + Depot::takes(len, wanted) > depot.room(far) {
            return;
        }
        let survey = self.survey(now, id, 0);
        self.plans.push_back(Plan {
            id,
            wanted,
            until,
            far,
            survey,
            map: Vec::new(),
            asked: 0,
            times: 0,
        });
    }

    fn forget(&mut self, id: &FileId, secret: &[u8; 32]) {
        let Some(map) = self.map(id) else {
            return;
        };
        if map[4..MAP_HEAD] != lock_of(secret) {
            return;
        }
        if let Some(depot) = &mut self.depot
            && let Some(at) = depot.find(id)
        {
            depot.remove(at);
        }
        self.maps.retain(|(known, _)| known != id);
        self.drop_plan(id);
        if !self.gone.contains(id) {
            if self.gone.len() >= GONE {
                self.gone.pop_front();
            }
            self.gone.push_back(*id);
        }
    }

    /// Stops fetching a file that was to be kept.
    fn drop_plan(&mut self, id: &FileId) {
        self.plans.retain(|plan| plan.id != *id);
        if let Some(coming) = &self.coming
            && coming.id == *id
            && matches!(coming.goal, Goal::Keep(..))
        {
            self.coming = None;
        }
        if let Some(depot) = &mut self.depot
            && let Some(at) = depot.find(id)
        {
            let coming = depot.kept[at].coming;
            for piece in 0..PIECES as u32 {
                if coming & 1 << piece != 0 {
                    depot.give_up(at, piece);
                }
            }
            if depot.kept[at].have == 0 {
                depot.remove(at);
            }
        }
    }

    fn packet(&mut self, now: u64, from: Fingerprint, rest: &[u8], machine: &mut dyn Machine) {
        let Some(coming) = &mut self.coming else {
            return;
        };
        let Some((id, rest)) = rest.split_first_chunk::<8>() else {
            return;
        };
        let Some((number, sealed)) = rest.split_first_chunk::<4>() else {
            return;
        };
        let number = u32::from_be_bytes(*number);
        if coming.source != Some(from) || *id != coming.id[..8] {
            return;
        }
        let Some(at) = coming.asked.iter().position(|(n, _, _)| *n == number) else {
            return;
        };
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
        coming.early.push((number, sealed.to_vec()));
        while let Some(coming) = &mut self.coming {
            let next = coming.next;
            let Some(at) = coming.early.iter().position(|(n, _)| *n == next) else {
                break;
            };
            let (_, sealed) = coming.early.swap_remove(at);
            if !self.take(now, sealed, machine) {
                break;
            }
        }
    }

    /// The next packet, sealed, from wherever. Whether to go on.
    fn take(&mut self, now: u64, mut sealed: Vec<u8>, machine: &mut dyn Machine) -> bool {
        let Some(coming) = &mut self.coming else {
            return false;
        };
        let len = packet_len(coming.len, coming.next);
        if sealed.len() != len + TAG_LEN {
            coming.leave_source(false);
            return false;
        }
        match &mut coming.goal {
            Goal::Machine(key, naming) => {
                let tag: [u8; TAG_LEN] = sealed[len..].try_into().expect("a tag");
                sealed.truncate(len);
                let mut plain = sealed.clone();
                let opened = open(
                    &SymmetricKey::from_bytes(*key),
                    u64::from(coming.next),
                    b"",
                    &mut plain,
                    &tag,
                );
                if opened.is_err() {
                    // Nobody who has the file sends that.
                    coming.leave_source(false);
                    return false;
                }
                let start = naming.got;
                naming.sealed(&sealed, &tag);
                if !machine.fetched(&coming.id, start, &plain) {
                    self.end(Err(FetchProblem::Stopped), machine);
                    return false;
                }
            }
            Goal::Keep(piece, hash) => {
                hash.update(&sealed);
                let size = piece_packets(coming.len);
                let from = (coming.next % size) * SEALED as u32;
                let piece = *piece;
                let id = coming.id;
                let depot = self.depot.as_mut();
                let kept = depot.is_some_and(|depot| {
                    let at = depot.find(&id);
                    at.is_some_and(|at| depot.write(at, piece, from, &sealed))
                });
                if !kept {
                    // The card is full, or gone.
                    self.drop_plan(&id);
                    return false;
                }
            }
        }
        coming_next(&mut self.coming);
        if self.coming.as_ref().is_some_and(|c| c.next == c.end) {
            self.finish(now, machine);
            return false;
        }
        true
    }

    /// All of it is there: is it what it should be?
    fn finish(&mut self, now: u64, machine: &mut dyn Machine) {
        let Some(coming) = &mut self.coming else {
            return;
        };
        let id = coming.id;
        let right = match &coming.goal {
            Goal::Machine(_, naming) => {
                let (found, map) = naming.finish_map();
                let right = found == id;
                if right {
                    self.know_map(id, map);
                    self.end(Ok(()), machine);
                }
                right
            }
            Goal::Keep(piece, hash) => {
                let hash: [u8; 32] = hash.clone().finalize().into();
                let depot = self.depot.as_mut();
                let right = depot.is_some_and(|depot| {
                    let at = depot.find(&id);
                    at.is_some_and(|at| depot.end(at, *piece, &hash))
                });
                if right {
                    if let Some(plan) = self.plans.front_mut() {
                        plan.wanted &= !(1 << piece);
                    }
                    self.coming = None;
                }
                right
            }
        };
        if right {
            return;
        }
        // Somebody made something up. From the start, without any of those it came
        // from.
        let Some(old) = self.coming.take() else {
            return;
        };
        let goal = match old.goal {
            Goal::Machine(key, _) => Goal::Machine(key, FileNaming::new(key, old.len)),
            Goal::Keep(piece, _) => {
                let depot = self.depot.as_mut();
                let begun = depot.is_some_and(|depot| {
                    let at = depot.find(&id);
                    at.is_some_and(|at| depot.begin(at, piece) == Ok(true))
                });
                if !begun {
                    self.drop_plan(&id);
                    return;
                }
                Goal::Keep(piece, Sha256::new())
            }
        };
        let mut tried = old.tried;
        tried.extend(old.used);
        let mut new = Coming::new(now, id, old.len, goal, old.from, old.survey);
        new.tried = tried;
        self.coming = Some(new);
    }

    /// The machine's file is here, or will not come.
    fn end(&mut self, how: Result<(), FetchProblem>, machine: &mut dyn Machine) {
        if let Some(coming) = self.coming.take() {
            machine.fetch_over(&coming.id, how);
            self.look_at = 0;
        }
    }

    /// When to call [`Sharing::tick`] next, at the latest.
    pub(crate) fn next_due(&self) -> u64 {
        if !self.outbox.is_empty() || !self.questions.is_empty() {
            return 0;
        }
        self.due
    }

    pub(crate) fn poll(&mut self) -> Option<Out> {
        self.outbox.pop_front()
    }

    /// Does what there is to do. Called when there is nothing else to send.
    pub(crate) fn tick(&mut self, around: &Around<'_>, machine: &mut dyn Machine) {
        let Around { now, wall, up, .. } = *around;
        if self.depot.as_ref().is_some_and(Depot::is_lost) {
            let ids: Vec<FileId> = self.plans.iter().map(|plan| plan.id).collect();
            self.depot = None;
            ids.iter().for_each(|id| self.drop_plan(id));
        }
        if now >= self.look_at {
            self.look_at = now + LOOK;
            self.look(now, machine);
        }
        if wall != 0 && now >= self.tidy_at {
            self.tidy_at = now + 3_600_000;
            if let Some(depot) = &mut self.depot {
                depot.tidy(wall);
            }
        }
        self.start(now, up);
        self.go_on(around, machine);
        self.care_for(around, machine);
        self.go_forget(around);
        if let Some(question) = self.questions.pop_front() {
            self.answer(&question, machine);
        }
        let mut due = self.look_at;
        let coming = self.coming.as_ref().map(|coming| {
            let asked = coming.asked.iter().map(|(_, at, _)| at + coming.wait);
            asked.min().unwrap_or(now + ASK_AGAIN / 4)
        });
        let mapping = self.mapping.as_ref().map(|_| 0);
        let surveys = self.surveys().map(|survey| survey.due(now)).min();
        for other in [coming, mapping, surveys].into_iter().flatten() {
            due = due.min(other);
        }
        self.due = due;
    }

    /// Asks the machine what it wants.
    fn look(&mut self, now: u64, machine: &mut dyn Machine) {
        let wanted = machine.fetch();
        let of_machine = self
            .coming
            .as_ref()
            .filter(|coming| matches!(coming.goal, Goal::Machine(..)));
        let same = match (&wanted, of_machine) {
            (Some(fetch), Some(coming)) => fetch.file.id == coming.id,
            (None, None) => true,
            _ => false,
        };
        if !same {
            if of_machine.is_some() {
                self.coming = None;
            }
            // What is being fetched to be kept can wait: its piece begins anew.
            if let Some(Fetch { file, from }) = wanted {
                let survey = self.survey(now, file.id, 0);
                let naming = FileNaming::new(file.key, file.len);
                let goal = Goal::Machine(file.key, naming);
                self.coming = Some(Coming::new(now, file.id, file.len, goal, from, survey));
            }
        }
        while self.forgetting.len() < FORGETTING
            && let Some(file) = machine.file_to_forget()
        {
            self.cared.retain(|cared| cared.id != file.id);
            // Here at once.
            self.forget(&file.id, &forget_secret(&file.key));
            self.forgetting.push(Forgetting {
                file,
                survey: None,
                times: 0,
                next: now,
            });
        }
    }

    /// Goes on with what this device was asked to keep: gets the file's map, then
    /// its pieces one by one.
    fn start(&mut self, now: u64, up: &[Fingerprint]) {
        if self.coming.is_some() {
            return;
        }
        let Some(plan) = self.plans.front_mut() else {
            return;
        };
        let id = plan.id;
        let Some(depot) = &mut self.depot else {
            self.plans.clear();
            return;
        };
        let at = match depot.find(&id) {
            Some(at) => at,
            None => {
                if let Some((_, map)) = self.maps.iter().find(|(known, _)| *known == id) {
                    plan.map.clone_from(map);
                }
                if check_map(&id, &plan.map).is_none() {
                    plan.survey.tick(now, up, &mut self.outbox);
                    let len = plan
                        .map
                        .first_chunk::<4>()
                        .map(|len| u32::from_be_bytes(*len));
                    let most = len.map_or(1, |len| MAP_HEAD + 32 * pieces(len) as usize);
                    let has: Vec<Fingerprint> = plan
                        .survey
                        .have
                        .iter()
                        .filter(|have| have.map && up.contains(&have.who))
                        .map(|have| have.who)
                        .collect();
                    if plan.map.len() >= most || plan.times > 12 {
                        // Made up, or it does not come.
                        plan.map.clear();
                        let over = plan.times > 12;
                        plan.times += 13;
                        if over {
                            self.drop_plan(&id);
                        }
                    } else if has.is_empty() {
                        if plan.survey.is_over(now) {
                            self.drop_plan(&id);
                        }
                    } else if now >= plan.asked + ASK_AGAIN {
                        let who = has[plan.times % has.len()];
                        plan.asked = now;
                        plan.times += 1;
                        let mut message = alloc::vec![MESSAGE_FILES, ASK_MAP];
                        message.extend_from_slice(&id);
                        message.push((plan.map.len() / MAP_PART) as u8);
                        self.outbox.push_back(Out::Send(who, message));
                    }
                    return;
                }
                let Some(at) = depot.add(id, &plan.map, plan.until, plan.far) else {
                    self.drop_plan(&id);
                    return;
                };
                at
            }
        };
        let kept = &mut depot.kept[at];
        plan.wanted &= !kept.have & all_pieces(kept.len);
        if plan.wanted == 0 {
            self.plans.pop_front();
            return;
        }
        kept.coming = plan.wanted;
        let (piece, len) = (plan.wanted.trailing_zeros(), kept.len);
        if depot.begin(at, piece) != Ok(true) {
            self.drop_plan(&id);
            return;
        }
        // Who has what may have changed since.
        let survey = self.survey(now, id, 0);
        let goal = Goal::Keep(piece, Sha256::new());
        self.coming = Some(Coming::new(now, id, len, goal, Vec::new(), survey));
    }

    /// Goes on with what is coming.
    fn go_on(&mut self, around: &Around<'_>, machine: &mut dyn Machine) {
        let Around { now, up, .. } = *around;
        let Some(coming) = &mut self.coming else {
            return;
        };
        if coming.next == coming.end {
            // An empty file.
            self.finish(now, machine);
            return;
        }
        // What is here already need not come from elsewhere.
        let mut bytes = Vec::new();
        match &coming.goal {
            Goal::Machine(..) => {
                if let Some(depot) = &mut self.depot
                    && let Some(at) = depot.find(&coming.id)
                {
                    bytes = alloc::vec![0; 8 * SEALED];
                    let count = depot.read(at, coming.next, &mut bytes);
                    bytes.truncate(count);
                }
            }
            Goal::Keep(..) => {
                let mut plain = alloc::vec![0; READ];
                let at = coming.next * LEN as u32;
                if let Some((key, count)) = machine.give(&coming.id, at, &mut plain) {
                    plain.truncate(count.min((coming.end - coming.next) as usize * LEN));
                    for (i, packet) in plain.chunks_mut(LEN).enumerate() {
                        let tag = seal_packet(&key, coming.next + i as u32, packet);
                        bytes.extend_from_slice(packet);
                        bytes.extend_from_slice(&tag);
                    }
                }
            }
        }
        if !bytes.is_empty() {
            coming.asked.clear();
            coming.early.clear();
            coming.came = now;
            for sealed in bytes.chunks(SEALED) {
                if !self.take(now, sealed.to_vec(), machine) {
                    break;
                }
            }
            self.look_at = now;
            return;
        }
        self.ask(now, up, machine);
    }

    fn ask(&mut self, now: u64, up: &[Fingerprint], machine: &mut dyn Machine) {
        let Some(coming) = &mut self.coming else {
            return;
        };
        coming.survey.tick(now, up, &mut self.outbox);
        if let Some(source) = coming.source
            && (now >= coming.heard + SILENT || !up.contains(&source))
        {
            coming.leave_source(true);
        }
        // It may not have the next piece.
        let bit = 1u128 << coming.piece();
        if let Some(source) = coming.source
            && coming.asked.is_empty()
            && !coming
                .survey
                .have
                .iter()
                .any(|have| have.who == source && (have.whole || have.pieces & bit != 0))
        {
            coming.source = None;
        }
        if coming.source.is_none() {
            let waited = coming.from.iter().any(|m| {
                let answered =
                    |who: &Fingerprint| coming.survey.have.iter().any(|have| have.who == *who);
                up.iter().any(|who| who.0[..8] == m[..] && !answered(who))
            });
            if waited && now < coming.survey.began + ASK_AGAIN {
                return;
            }
            let mut source = coming.best(up, &coming.silent);
            if source.is_none() {
                if !coming.survey.is_over(now) {
                    return;
                }
                source = coming.best(up, &[]);
                coming.silent.clear();
            }
            let Some(source) = source else {
                let survey = &coming.survey;
                let all_said_no =
                    survey.is_over(now) && survey.nearest.is_some() && !survey.waits_for(true);
                let patience = if all_said_no {
                    PATIENCE_LEAST
                } else {
                    PATIENCE
                };
                if now < coming.came + patience {
                    // Whoever has it is not even there; the next time, perhaps.
                    if now >= survey.began + ASK_AGAIN * 4 {
                        let id = coming.id;
                        let survey = self.survey(now, id, 0);
                        if let Some(coming) = &mut self.coming {
                            coming.survey = survey;
                        }
                    }
                } else if matches!(coming.goal, Goal::Machine(..)) {
                    self.end(Err(FetchProblem::NotFound), machine);
                } else {
                    let id = coming.id;
                    self.drop_plan(&id);
                }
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
        // In batches, not one by one as they come; and a piece at a time, as the
        // next may be somewhere else.
        let first = coming.next;
        let size = piece_packets(coming.len);
        let end = ((first / size + 1) * size).min(coming.end);
        if coming.asked.len() <= coming.window / 2 {
            let mut number = first;
            while coming.asked.len() < coming.window && number < end && number < first + 32 {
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
        message.extend_from_slice(&coming.id);
        message.extend_from_slice(&first.to_be_bytes());
        message.extend_from_slice(&bits.to_be_bytes());
        self.outbox.push_back(Out::Send(source, message));
    }

    fn answer(&mut self, question: &Question, machine: &mut dyn Machine) {
        let mut bits = question.wanted;
        let mut most = WINDOW;
        while bits != 0 && most > 0 {
            // A run of them at a time, as the card likes to be read.
            let skip = bits.trailing_zeros();
            let run = ((bits >> skip).trailing_ones() as usize).min(most);
            let Some(first) = question.first.checked_add(skip) else {
                return;
            };
            let sealed = self.sealed(&question.id, first, run, machine);
            if sealed.is_empty() {
                let mut message = alloc::vec![MESSAGE_FILES, NOT_HERE];
                message.extend_from_slice(&question.id[..8]);
                self.outbox.push_back(Out::Send(question.from, message));
                return;
            }
            // It may be fewer, at the end of a piece.
            let count = sealed.len().div_ceil(SEALED);
            most -= count;
            bits &= !(((1u64 << count) - 1) as u32) << skip | ((1u64 << skip) - 1) as u32;
            for (i, sealed) in sealed.chunks(SEALED).enumerate() {
                let mut message = Vec::with_capacity(14 + sealed.len());
                message.extend_from_slice(&[MESSAGE_FILES, PACKET]);
                message.extend_from_slice(&question.id[..8]);
                message.extend_from_slice(&(first + i as u32).to_be_bytes());
                message.extend_from_slice(sealed);
                self.outbox.push_back(Out::Send(question.from, message));
            }
        }
    }

    /// Up to `count` packets of a file from `first` on, sealed, one after the other.
    fn sealed(
        &mut self,
        id: &FileId,
        first: u32,
        count: usize,
        machine: &mut dyn Machine,
    ) -> Vec<u8> {
        if let Some(depot) = &mut self.depot
            && let Some(at) = depot.find(id)
        {
            let mut out = alloc::vec![0; count * SEALED];
            let read = depot.read(at, first, &mut out);
            if read > 0 {
                out.truncate(read);
                return out;
            }
        }
        let mut plain = alloc::vec![0; count * LEN];
        let Some(from) = first.checked_mul(LEN as u32) else {
            return Vec::new();
        };
        let Some((key, read)) = machine.give(id, from, &mut plain) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(count * SEALED);
        for (i, packet) in plain[..read.min(count * LEN)].chunks_mut(LEN).enumerate() {
            let tag = seal_packet(&key, first + i as u32, packet);
            out.extend_from_slice(packet);
            out.extend_from_slice(&tag);
        }
        out
    }

    // ---- Keeping enough copies ----

    /// Looks after the files that the machine wants kept, one at a time.
    fn care_for(&mut self, around: &Around<'_>, machine: &mut dyn Machine) {
        let Around { now, wall, up, .. } = *around;
        if let Some((file, mut naming)) = self.mapping.take() {
            // Its map is needed so that others can check what they are given.
            let mut bytes = alloc::vec![0; READ];
            match machine.give(&file.id, naming.got, &mut bytes) {
                Some((_, count)) if count > 0 => {
                    naming.feed(&bytes[..count]);
                    if naming.is_whole() {
                        let (id, map) = naming.finish_map();
                        if id == file.id {
                            self.know_map(id, map);
                        }
                    } else {
                        self.mapping = Some((file, naming));
                    }
                }
                _ => {}
            }
            return;
        }
        if let Some((file, mut survey)) = self.care.take() {
            survey.tick(now, up, &mut self.outbox);
            if !survey.is_over(now) {
                self.care = Some((file, survey));
                return;
            }
            self.count(around, &file, &survey, machine);
            return;
        }
        // Without the time there is no saying until when.
        if wall == 0 {
            return;
        }
        // A few at a time, all of them every few seconds: new ones are seen soon.
        for _ in 0..16 {
            if self.look_after(around, machine) {
                return;
            }
        }
    }

    /// Looks at the next of the files the machine wants kept. Whether that is
    /// enough for now.
    fn look_after(&mut self, around: &Around<'_>, machine: &mut dyn Machine) -> bool {
        let Around { now, wall, .. } = *around;
        let Some(file) = machine.kept_file(self.walk) else {
            self.walk = 0;
            self.cared
                .retain_mut(|cared| core::mem::take(&mut cared.round));
            return true;
        };
        self.walk += 1;
        let at = match self.cared.iter().position(|cared| cared.id == file.id) {
            Some(at) => at,
            None if self.cared.len() >= CARED || self.gone.contains(&file.id) => return false,
            None => {
                self.cared.push(Cared {
                    id: file.id,
                    next: now,
                    short_since: None,
                    placing: false,
                    round: true,
                });
                self.cared.len() - 1
            }
        };
        self.cared[at].round = true;
        if now < self.cared[at].next {
            return false;
        }
        if self.map(&file.id).is_none() && file.len > 0 && has(machine, &file.id) {
            let naming = FileNaming::new(file.key, file.len);
            self.mapping = Some((file, naming));
            return true;
        }
        let survey = self.survey(now, file.id, wall + KEEP_FOR);
        self.care = Some((file, survey));
        true
    }

    /// Counts a file's copies, and has more made if there are too few.
    fn count(
        &mut self,
        around: &Around<'_>,
        file: &FileRef,
        survey: &Survey,
        machine: &mut dyn Machine,
    ) {
        let Around { now, wall, me, .. } = *around;
        let until = wall + KEEP_FOR;
        let mut all = survey.have.clone();
        let mine = self.have(&file.id, until, false, machine);
        let bits = |at: usize| u128::from_be_bytes(mine[at..at + 16].try_into().expect("16 bytes"));
        let room = self.depot.as_ref().map_or(0, |depot| depot.room(false));
        all.push(Have {
            who: me,
            pieces: bits(10),
            coming: bits(26),
            whole: mine[42] & WHOLE != 0,
            map: false,
            room: if self.gone.contains(&file.id) {
                0
            } else {
                room
            },
        });
        let Some(at) = self.cared.iter().position(|cared| cared.id == file.id) else {
            return;
        };
        // A machine that has all of it may let go of it any time: such count for one
        // at most.
        let copies = |piece: u32, coming: bool| -> usize {
            let bit = 1u128 << piece;
            let keeps = |have: &&Have| have.pieces & bit != 0 || (coming && have.coming & bit != 0);
            let kept = all.iter().filter(keeps).count();
            let whole = all.iter().any(|have| have.whole && !keeps(&have));
            kept + usize::from(whole)
        };
        let fewest = (0..pieces(file.len))
            .map(|piece| copies(piece, false))
            .min();
        machine.file_copies(&file.id, fewest.unwrap_or(0));
        // Somebody has to have it to give it.
        let missing: Vec<(u32, usize)> = (0..pieces(file.len))
            .map(|piece| (piece, copies(piece, true)))
            .filter(|(piece, count)| *count < COPIES && copies(*piece, false) > 0)
            .collect();
        let is_full = fewest.is_some_and(|fewest| fewest >= COPIES);
        let cared = &mut self.cared[at];
        if missing.is_empty() {
            cared.short_since = None;
            cared.placing &= !is_full;
            // Not all of them at the same moment.
            let apart = u64::from(file.id[0] ^ me.0[0]) * (CARE / 1024);
            cared.next = now + if is_full { CARE + apart } else { CARE_SOON };
            return;
        }
        let since = *cared.short_since.get_or_insert(now);
        if !cared.placing && fewest.is_some_and(|fewest| fewest > 1) && now < since + LATE {
            cared.next = now + CARE_SHORT;
            return;
        }
        // Whoever looks for the file asks those nearest it. So they are to have it, if
        // they can.
        let nearest = survey.nearest.iter().flat_map(|(_, nearest)| nearest);
        let nearest: Vec<Fingerprint> = nearest.map(|peer| peer.identity).collect();
        let is_near = |who: &Fingerprint| nearest.contains(who);
        // For each piece, those that come first in an order of its own. So several
        // devices that look after the same file ask the same ones, and pieces are
        // spread evenly.
        let size = |piece: u32| Depot::takes(file.len, 1 << piece);
        let wholes = all.iter().filter(|have| have.whole).count();
        let mut asks: Vec<(usize, u128, u64)> = Vec::new();
        for (piece, count) in missing {
            let bit = 1u128 << piece;
            let mut order: Vec<(bool, FileId, usize)> = all
                .iter()
                .enumerate()
                .filter(|(_, have)| (have.pieces | have.coming) & bit == 0)
                // It counts already.
                .filter(|(_, have)| !(have.whole && wholes == 1))
                .map(|(i, have)| {
                    let turn = sha256(&[&file.id, &piece.to_be_bytes(), &have.who.0]);
                    (!is_near(&have.who), turn, i)
                })
                .collect();
            order.sort_unstable();
            let mut need = COPIES - count;
            for (_, _, i) in order {
                if need == 0 {
                    break;
                }
                let ask = match asks.iter_mut().find(|(who, _, _)| *who == i) {
                    Some(ask) => ask,
                    None => {
                        asks.push((i, 0, 0));
                        asks.last_mut().expect("just added")
                    }
                };
                if ask.2 + size(piece) > all[i].room {
                    continue;
                }
                ask.1 |= bit;
                ask.2 += size(piece);
                need -= 1;
            }
        }
        asks.retain(|(_, bits, _)| *bits != 0);
        self.cared[at].placing |= !asks.is_empty();
        self.cared[at].next = now
            + if asks.is_empty() {
                CARE_SHORT
            } else {
                CARE_SOON
            };
        for (i, bits, _) in asks {
            let who = all[i].who;
            if who == me {
                self.plan(now, file.id, file.len, bits, until, false);
                continue;
            }
            let mut message = alloc::vec![MESSAGE_FILES, KEEP];
            message.extend_from_slice(&file.id);
            message.extend_from_slice(&until.to_be_bytes());
            message.extend_from_slice(&bits.to_be_bytes());
            message.extend_from_slice(&file.len.to_be_bytes());
            self.outbox.push_back(Out::Send(who, message));
        }
    }

    /// Has files forgotten by whoever has them.
    fn go_forget(&mut self, around: &Around<'_>) {
        let Around { now, up, .. } = *around;
        let Some(at) = self
            .forgetting
            .iter()
            .position(|f| f.survey.is_some() || now >= f.next)
        else {
            return;
        };
        let mut this = self.forgetting.swap_remove(at);
        let Some(mut survey) = this.survey.take() else {
            this.survey = Some(self.survey(now, this.file.id, 0));
            self.forgetting.push(this);
            return;
        };
        survey.tick(now, up, &mut self.outbox);
        if !survey.is_over(now) {
            this.survey = Some(survey);
            self.forgetting.push(this);
            return;
        }
        let mut any = false;
        for have in survey.have.iter().filter(|h| (h.pieces | h.coming) != 0) {
            any = true;
            let mut message = alloc::vec![MESSAGE_FILES, FORGET];
            message.extend_from_slice(&this.file.id);
            message.extend_from_slice(&forget_secret(&this.file.key));
            self.outbox.push_back(Out::Send(have.who, message));
        }
        this.times += 1;
        // Those that are off keep it until its time is over.
        if any && this.times < FORGET_TIMES {
            this.next = now + FORGET_AGAIN;
            self.forgetting.push(this);
        }
    }
}

/// On to the next packet; those of the piece before that are not needed any more.
fn coming_next(coming: &mut Option<Coming>) {
    if let Some(coming) = coming {
        coming.next += 1;
        let next = coming.next;
        coming.early.retain(|(number, _)| *number >= next);
        coming.asked.retain(|(number, _, _)| *number >= next);
    }
}
