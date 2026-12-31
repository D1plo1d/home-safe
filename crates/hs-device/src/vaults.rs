//! Logs of people's vaults (`docs/protocols/vault.md`): what a person's browsers leave
//! with their devices for each other, so that each has what the others changed with no
//! server between them.
//!
//! A log is a set of entries that never change. They are ciphertext to every device, and
//! signed with a key made from the vault's, which names the log ([`hs_card::vault`]). So
//! two devices that compare what they have and take what they lack end up with the same,
//! in whatever order they meet, and neither has to believe the other.
//!
//! Devices with a card keep them, three of the fleet if there are as many: those that have
//! the log already, or else those nearest its name in the DHT. One without a card has them
//! only in passing, from a browser to one that has, or from there to a browser. Where
//! nobody has a card there is nowhere to keep a log, and browsers are told so.
//!
//! Who has what is not written down anywhere. A device that wants to know asks those it is
//! linked with and those nearest the log's name: a *round*.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use hs_card::vault::{BODY_AT, Entry, EntryId, Head, LogId, MAX_ENTRY_LEN};
use hs_crypto::identity::Fingerprint;
use hs_proto::Message as _;
use hs_proto::cluster::{self as proto, PeerMessageSay, VaultSay as Say};

use crate::cluster::Peer;
use crate::machine::{FileProblem, Files};

/// Devices that keep a log.
const COPIES: usize = 3;
/// Entries a log has at most. Browsers put them together long before.
const IN_A_LOG: usize = 64;
/// A log that no browser has asked for in so many days makes room for a new one, if there
/// is no other room.
const IDLE_DAYS: u32 = 180;
const DAY: u64 = 86_400_000;
/// Bytes of an entry in one packet.
const PART: usize = 1024;
/// Parts asked for and not come yet, at most: a chip has room for about five packets.
const WINDOW: usize = 3;
/// A question is asked again after this long, in milliseconds.
const AGAIN: u64 = 700;
/// A device that gives nothing for this long is given up on.
const SILENT: u64 = 6_000;
/// Devices with a link are not waited for longer than this, and those without.
const ROUND: u64 = 3_000;
const ROUND_FAR: u64 = 9_000;
/// How long to wait to hear who is nearest.
const LOOKUP: u64 = 12_000;
/// For how long what a round has found is good enough for a browser, and for whom to give
/// new entries to.
const FRESH: u64 = 10_000;
const KNOWN_FOR: u64 = 600_000;
/// Rounds remembered.
const ROUNDS: usize = 4;
/// How often a log's copies are looked after, and how long to leave between two logs.
const CARE: u64 = 600_000;
const CARE_LEAST: u64 = 15_000;
/// Entries on their way here, at most.
const PULLS: usize = 64;
/// Entries held in memory: up to 8 kB each.
const LOOSE: usize = if cfg!(feature = "compact") { 1 } else { 4 };
const LOOSE_FOR: u64 = 60_000;
/// For how long an entry is not fetched again that no device could give, though they said that
/// they have it; and one from a device that did not answer, which may be starting. A browser
/// that waits for it hears of it in that time. Until it is over, browsers are not told of the
/// entry, and what they do not know of they take not to be there.
const NOT_THERE: u64 = 30_000;
const NO_ANSWER: u64 = 2_000;
/// Questions of other devices kept until there is time for them.
const QUESTIONS: usize = 8;
/// What is said lately to be on a card, or of no use, by its id.
const REMEMBERED: usize = 64;
/// The file that says when each log was last used; entries are in the others.
const TABLE: u32 = 0;
/// An entry's id and its log, in bytes.
const ID: usize = 16;
const ROW: usize = 32 + 4;

/// How much a device keeps of vaults' logs ([`crate::Device::set_vaults`]).
#[derive(Clone, Copy, Debug)]
pub struct VaultRoom {
    /// People's logs.
    pub logs: usize,
    /// Entries of all of them together. Each takes up to 8 kB of the card, and about 120
    /// bytes of memory.
    pub entries: usize,
}

struct Kept {
    id: EntryId,
    head: Head,
    file: u32,
    len: u32,
}

struct Log {
    id: LogId,
    /// The last day on which a browser asked for it, since 1970, or zero.
    day: u32,
    entries: Vec<Kept>,
}

/// What came of keeping an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Put {
    /// It is on the card, or need not be: what it says is in others there.
    Done,
    /// There is no room for it.
    Full,
    /// The card is gone.
    Lost,
}

/// The logs on the card.
struct Shelf {
    files: Box<dyn Files>,
    room: VaultRoom,
    logs: Vec<Log>,
}

impl Shelf {
    /// Finds what is there.
    fn open(files: Box<dyn Files>, room: VaultRoom) -> Self {
        let mut shelf = Self {
            files,
            room,
            logs: Vec::new(),
        };
        let mut bytes = Vec::new();
        for (file, len) in shelf.files.list() {
            if file == TABLE {
                continue;
            }
            // It was checked before it was put there, and nobody else can write there.
            let entry = (len as usize <= MAX_ENTRY_LEN)
                .then(|| {
                    bytes.resize(len as usize, 0);
                    (shelf.files.read(file, 0, &mut bytes) == Ok(bytes.len()))
                        .then(|| Entry::read(&bytes))
                        .flatten()
                })
                .flatten();
            match entry {
                Some(entry) if shelf.kept(&entry.log, &entry.id).is_none() => {
                    let Entry { log, id, head } = entry;
                    let kept = Kept {
                        id,
                        head,
                        file,
                        len,
                    };
                    shelf.log(log).entries.push(kept);
                }
                _ => {
                    let _ = shelf.files.remove(file);
                }
            }
        }
        let mut table = alloc::vec![0; ROW * shelf.logs.len().max(room.logs)];
        let len = shelf.files.read(TABLE, 0, &mut table).unwrap_or(0);
        for row in table[..len].as_chunks::<ROW>().0 {
            if let Some(log) = shelf.logs.iter_mut().find(|log| log.id == row[..32]) {
                log.day = u32::from_be_bytes(row[32..].try_into().expect("four bytes"));
            }
        }
        // The power may have gone between a new entry and what it makes superfluous.
        for at in 0..shelf.logs.len() {
            shelf.tidy(at);
        }
        shelf
    }

    fn find(&self, log: &LogId) -> Option<&Log> {
        self.logs.iter().find(|known| known.id == *log)
    }

    fn kept(&self, log: &LogId, id: &EntryId) -> Option<&Kept> {
        self.find(log)?.entries.iter().find(|kept| kept.id == *id)
    }

    /// The log, which is begun if there is none.
    fn log(&mut self, id: LogId) -> &mut Log {
        let at = self.logs.iter().position(|log| log.id == id);
        let at = at.unwrap_or_else(|| {
            self.logs.push(Log {
                id,
                day: 0,
                entries: Vec::new(),
            });
            self.logs.len() - 1
        });
        &mut self.logs[at]
    }

    fn entries(&self) -> usize {
        self.logs.iter().map(|log| log.entries.len()).sum()
    }

    /// A log that nobody has used for long, if today is known.
    fn idle(&self, today: u32) -> Option<usize> {
        let idle = |log: &&Log| today != 0 && log.day + IDLE_DAYS < today;
        let oldest = self.logs.iter().filter(idle).min_by_key(|log| log.day)?;
        self.logs.iter().position(|log| log.id == oldest.id)
    }

    /// Whether there is room for more of a log, or could be.
    fn has_room(&self, log: &LogId, today: u32) -> bool {
        match self.find(log) {
            Some(log) => log.entries.len() < IN_A_LOG,
            None => {
                (self.logs.len() < self.room.logs && self.entries() < self.room.entries)
                    || self.idle(today).is_some()
            }
        }
    }

    fn put(&mut self, entry: Entry, bytes: &[u8], today: u32) -> Put {
        if self.kept(&entry.log, &entry.id).is_some() {
            return Put::Done;
        }
        if let Some(log) = self.find(&entry.log) {
            let heads = log.entries.iter().map(|kept| &kept.head);
            if entry.head.is_covered(heads) {
                return Put::Done;
            }
            // Those that put a log together may go over what it is to have, or it would
            // stay full for ever.
            let most = IN_A_LOG * if entry.head.parts > 0 { 2 } else { 1 };
            if log.entries.len() >= most {
                return Put::Full;
            }
        }
        let new = self.find(&entry.log).is_none();
        while (new && self.logs.len() >= self.room.logs) || self.entries() >= self.room.entries {
            let idle = self.idle(today).filter(|at| self.logs[*at].id != entry.log);
            let Some(at) = idle else {
                // Here too: a little over, for what makes room.
                if entry.head.parts > 0 && !new && self.entries() < self.room.entries * 5 / 4 {
                    break;
                }
                return Put::Full;
            };
            for kept in self.logs.remove(at).entries {
                let _ = self.files.remove(kept.file);
            }
        }
        let used = |file: &u32| {
            let mut all = self.logs.iter().flat_map(|log| &log.entries);
            all.any(|kept| kept.file == *file)
        };
        let file = (TABLE + 1..).find(|file| !used(file)).expect("a number");
        let len = bytes.len() as u32;
        let done = match self.files.create(file, len) {
            Ok(true) => self.files.write(file, 0, bytes),
            other => other,
        };
        match done {
            Ok(true) => {}
            Ok(false) | Err(FileProblem::Full) => {
                let _ = self.files.remove(file);
                return Put::Full;
            }
            Err(FileProblem::Lost) => return Put::Lost,
        }
        let Entry { log, id, head } = entry;
        let kept = Kept {
            id,
            head,
            file,
            len,
        };
        self.log(log).entries.push(kept);
        if new {
            self.use_on(&log, today);
        }
        let at = self.logs.iter().position(|known| known.id == log);
        self.tidy(at.expect("it is there"));
        Put::Done
    }

    /// Removes what others make superfluous.
    fn tidy(&mut self, at: usize) {
        let entries = &self.logs[at].entries;
        let heads = entries.iter().map(|kept| &kept.head);
        let gone: Vec<EntryId> = entries
            .iter()
            .filter(|kept| kept.head.is_covered(heads.clone()))
            .map(|kept| kept.id)
            .collect();
        for id in gone {
            let entries = &mut self.logs[at].entries;
            if let Some(kept) = entries.iter().position(|kept| kept.id == id) {
                let kept = entries.swap_remove(kept);
                let _ = self.files.remove(kept.file);
            }
        }
    }

    /// Notes that a log was used today, which is written down once a day.
    fn use_on(&mut self, log: &LogId, today: u32) {
        let Some(log) = self.logs.iter_mut().find(|known| known.id == *log) else {
            return;
        };
        if log.day >= today {
            return;
        }
        log.day = today;
        let mut table = Vec::with_capacity(self.logs.len() * ROW);
        for log in &self.logs {
            table.extend_from_slice(&log.id);
            table.extend_from_slice(&log.day.to_be_bytes());
        }
        if self.files.create(TABLE, table.len() as u32) == Ok(true) {
            let _ = self.files.write(TABLE, 0, &table);
        }
    }

    /// All of an entry, or the part of it from `at` on that fits `most`; and its length.
    fn read(
        &mut self,
        log: &LogId,
        id: &EntryId,
        at: usize,
        most: usize,
    ) -> Option<(Vec<u8>, u32)> {
        let kept = self.kept(log, id)?;
        let (file, len) = (kept.file, kept.len);
        let count = (len as usize).checked_sub(at)?.min(most);
        let mut out = alloc::vec![0; count];
        (self.files.read(file, at as u32, &mut out) == Ok(count)).then_some((out, len))
    }
}

/// Something to send, or to find out.
pub(crate) enum Out {
    /// To a device there is a link with.
    Send(Fingerprint, Vec<u8>),
    /// To one there may be none with.
    Reach(Peer, Vec<u8>),
    /// Which devices are nearest this? [`Vaults::found`] is told, with this tag.
    Find(LogId, u32),
}

/// What another device has of a log.
struct Heard {
    who: Fingerprint,
    card: bool,
    room: bool,
    entries: Vec<EntryId>,
}

impl Heard {
    fn keeps(&self) -> bool {
        self.card && !self.entries.is_empty()
    }
}

/// Asking around who has what of a log.
struct Round {
    log: LogId,
    /// A browser wants to know.
    used: bool,
    began: u64,
    tag: u32,
    /// The devices nearest it, once they are known, and since when.
    nearest: Option<(u64, Vec<Peer>)>,
    /// Whom it has asked, when, and whether there was a link.
    asked: Vec<(Fingerprint, u64, bool)>,
    heard: Vec<Heard>,
    /// Since when it is over.
    over: Option<u64>,
}

impl Round {
    fn waits_for(&self, linked: bool) -> bool {
        let mut asked = self.asked.iter().filter(|(_, _, l)| *l == linked);
        asked.any(|(who, _, _)| !self.heard.iter().any(|heard| heard.who == *who))
    }

    /// Those with a link have answered, or had the time to.
    fn is_near_over(&self, now: u64) -> bool {
        // They are asked in the next moment.
        now > self.began && (now >= self.began + ROUND || !self.waits_for(true))
    }

    fn is_over(&self, now: u64) -> bool {
        self.is_near_over(now)
            && match &self.nearest {
                None => now >= self.began + LOOKUP,
                Some((since, _)) => {
                    now >= since + ROUND_FAR || (now > *since && !self.waits_for(false))
                }
            }
    }
}

/// An entry in memory.
struct Loose {
    log: LogId,
    id: EntryId,
    bytes: Vec<u8>,
    /// From a browser, for whoever has a card; or the other way.
    to_keep: bool,
    told: u64,
    until: u64,
}

/// An entry on its way here.
struct Pull {
    log: LogId,
    id: EntryId,
    from: Vec<Fingerprint>,
    /// A browser waits for it.
    wanted: bool,
    /// It is from one without a card, which has it only until somebody else does.
    passing: bool,
    bytes: Vec<u8>,
    have: u16,
    asked: Vec<(u32, u64)>,
    heard: u64,
    /// One that should have it did not answer.
    unheard: bool,
}

impl Pull {
    fn parts(&self) -> u32 {
        self.bytes.len().div_ceil(PART) as u32
    }

    fn is_whole(&self) -> bool {
        !self.bytes.is_empty() && self.have.count_ones() == self.parts()
    }

    /// From the start again, from the next that should have it.
    fn leave_source(&mut self, now: u64) {
        self.from.remove(0);
        self.bytes = Vec::new();
        self.asked.clear();
        (self.have, self.heard) = (0, now);
    }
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

/// The answer to a browser that asks for something.
pub(crate) enum Told<T> {
    Yes(T),
    NotYet,
    No,
}

/// What came of an entry that a browser gave.
pub(crate) enum Added {
    Kept,
    NotYet,
    /// It is not what it says.
    Wrong,
    Full,
    /// There is no card.
    Nowhere,
}

/// A device's part in keeping people's logs.
#[derive(Default)]
pub(crate) struct Vaults {
    shelf: Option<Shelf>,
    rounds: Vec<Round>,
    loose: Vec<Loose>,
    pulls: VecDeque<Pull>,
    /// Entries that another device has said it has on its card.
    landed: VecDeque<EntryId>,
    /// Entries that are not to be fetched, and until when.
    useless: VecDeque<(EntryId, u64)>,
    questions: VecDeque<(Fingerprint, LogId, EntryId, u32)>,
    care_at: u64,
    care_next: usize,
    due: u64,
    next_tag: u32,
    outbox: VecDeque<Out>,
}

fn message(say: Say<'_>) -> Vec<u8> {
    hs_proto::within(PeerMessageSay::VAULT, &proto::Vault { say: Some(say) })
}

fn remember<T>(ring: &mut VecDeque<T>, what: T) {
    if ring.len() >= REMEMBERED {
        ring.pop_front();
    }
    ring.push_back(what);
}

fn day_of(wall: u64) -> u32 {
    (wall / DAY) as u32
}

impl Vaults {
    /// Gives the device room for them on a card.
    pub(crate) fn set_shelf(&mut self, files: Box<dyn Files>, room: VaultRoom) {
        self.shelf = Some(Shelf::open(files, room));
        self.due = 0;
    }

    /// How many logs there are here, and how many entries of them.
    pub(crate) fn keeps(&self) -> (usize, usize) {
        let shelf = self.shelf.as_ref();
        shelf.map_or((0, 0), |shelf| (shelf.logs.len(), shelf.entries()))
    }

    /// What this device says it has of a log.
    fn has(&self, log: &LogId, today: u32, keep: bool, answer: bool, used: bool) -> Vec<u8> {
        let shelf = self.shelf.as_ref();
        let mut entries = Vec::new();
        if let Some(log) = shelf.and_then(|shelf| shelf.find(log)) {
            for kept in log.entries.iter().take(IN_A_LOG) {
                entries.extend_from_slice(&kept.id);
            }
        } else {
            let of_log = self.loose.iter().filter(|l| l.log == *log && l.to_keep);
            of_log.for_each(|loose| entries.extend_from_slice(&loose.id));
        }
        message(Say::Has(proto::VaultHas {
            log,
            entries: &entries,
            card: shelf.is_some(),
            room: shelf.is_some_and(|shelf| shelf.has_room(log, today)),
            keep,
            answer,
            used,
        }))
    }

    /// Asks around about a log, in place of what was known of it.
    fn ask_around(&mut self, now: u64, log: LogId, used: bool) {
        self.rounds.retain(|round| round.log != log);
        while self.rounds.len() >= ROUNDS {
            self.rounds.remove(0);
        }
        self.next_tag = (self.next_tag + 1) & 0x7fff_ffff;
        self.outbox.push_back(Out::Find(log, self.next_tag));
        self.rounds.push(Round {
            log,
            used,
            began: now,
            tag: self.next_tag,
            nearest: None,
            asked: Vec::new(),
            heard: Vec::new(),
            over: None,
        });
        self.due = 0;
    }

    /// The devices nearest a log, for [`Out::Find`].
    pub(crate) fn found(&mut self, now: u64, me: &Fingerprint, tag: u32, mut nodes: Vec<Peer>) {
        nodes.retain(|peer| peer.identity != *me);
        if let Some(round) = self.rounds.iter_mut().find(|round| round.tag == tag) {
            round.nearest = Some((now, nodes));
        }
        self.due = 0;
    }

    /// A browser asks what there is of its log: how many devices keep it, or could, and the
    /// ids of its entries. `alone`: the device is in no fleet.
    pub(crate) fn log(
        &mut self,
        now: u64,
        wall: u64,
        alone: bool,
        log: &LogId,
    ) -> Told<(usize, Vec<u8>)> {
        self.look_at_card();
        let mut entries: Vec<EntryId> = Vec::new();
        let mut keepers = 0;
        if let Some(shelf) = &mut self.shelf {
            shelf.use_on(log, day_of(wall));
            let keeps = shelf.find(log).is_some() || shelf.has_room(log, day_of(wall));
            keepers += usize::from(keeps);
            let kept = shelf.find(log).into_iter().flat_map(|log| &log.entries);
            entries.extend(kept.map(|kept| kept.id));
        }
        if !alone {
            let known = self.rounds.iter().find(|round| {
                round.log == *log && round.over.is_none_or(|since| now < since + FRESH)
            });
            let Some(round) = known else {
                self.ask_around(now, *log, true);
                return Told::NotYet;
            };
            let some = !entries.is_empty() || round.heard.iter().any(Heard::keeps);
            if !(round.over.is_some() || some && round.is_near_over(now)) {
                return Told::NotYet;
            }
            for heard in &round.heard {
                keepers += usize::from(heard.keeps() || (heard.card && heard.room));
                if heard.card {
                    for id in &heard.entries {
                        if !entries.contains(id) && !self.is_useless(now, id) {
                            entries.push(*id);
                        }
                    }
                }
            }
        }
        Told::Yes((keepers, entries.concat()))
    }

    /// Whether the card is still there.
    fn look_at_card(&mut self) {
        if self
            .shelf
            .as_ref()
            .is_some_and(|shelf| shelf.files.is_lost())
        {
            self.shelf = None;
        }
    }

    fn is_useless(&self, now: u64, id: &EntryId) -> bool {
        self.useless
            .iter()
            .any(|(u, until)| u == id && now < *until)
    }

    /// A browser wants an entry.
    pub(crate) fn entry(&mut self, now: u64, log: &LogId, id: &EntryId) -> Told<Vec<u8>> {
        let shelf = self.shelf.as_mut();
        if let Some((bytes, _)) = shelf.and_then(|s| s.read(log, id, 0, MAX_ENTRY_LEN)) {
            return Told::Yes(bytes);
        }
        if let Some(loose) = self.loose.iter().find(|l| l.log == *log && l.id == *id) {
            return Told::Yes(loose.bytes.clone());
        }
        if let Some(pull) = self.pulls.iter_mut().find(|p| p.log == *log && p.id == *id) {
            pull.wanted = true;
            return Told::NotYet;
        }
        if self.is_useless(now, id) {
            return Told::No;
        }
        let rounds = self.rounds.iter().filter(|round| round.log == *log);
        let has = |heard: &&Heard| heard.entries.contains(id);
        let from: Vec<Fingerprint> = rounds
            .flat_map(|round| &round.heard)
            .filter(has)
            .map(|heard| heard.who)
            .collect();
        if from.is_empty() {
            return Told::No;
        }
        if self.pulls.len() < PULLS {
            self.pull(now, *log, *id, from, true);
        }
        Told::NotYet
    }

    fn pull(&mut self, now: u64, log: LogId, id: EntryId, from: Vec<Fingerprint>, wanted: bool) {
        let pull = Pull {
            log,
            id,
            from,
            wanted,
            passing: false,
            bytes: Vec::new(),
            have: 0,
            asked: Vec::new(),
            heard: now,
            unheard: false,
        };
        // A browser is not to wait for what this device wants for itself.
        if wanted && self.pulls.front().is_some_and(|front| !front.wanted) {
            self.pulls.push_front(pull);
        } else {
            self.pulls.push_back(pull);
        }
        self.due = 0;
    }

    /// A browser gives an entry to be kept. It asks again with the same until it is.
    #[inline(never)]
    pub(crate) fn add(&mut self, now: u64, wall: u64, alone: bool, bytes: &[u8]) -> Added {
        let Some(entry) = Entry::read(bytes) else {
            return Added::Wrong;
        };
        let (log, id) = (entry.log, entry.id);
        let on_card = self
            .shelf
            .as_ref()
            .is_some_and(|s| s.kept(&log, &id).is_some());
        if on_card || self.landed.contains(&id) {
            return Added::Kept;
        }
        if self.loose.iter().any(|l| l.id == id && l.to_keep) {
            return Added::NotYet;
        }
        if Entry::verify(bytes).is_none() {
            return Added::Wrong;
        }
        if let Some(shelf) = &mut self.shelf {
            match shelf.put(entry, bytes, day_of(wall)) {
                Put::Done => {
                    if !alone {
                        self.spread(now, wall, log);
                    }
                    return Added::Kept;
                }
                Put::Full => return Added::Full,
                Put::Lost => self.shelf = None,
            }
        }
        if alone {
            return Added::Nowhere;
        }
        // Without a card it goes on to those that have one.
        if self.loose.len() >= LOOSE {
            let Some(at) = self.loose.iter().position(|loose| !loose.to_keep) else {
                return Added::NotYet;
            };
            self.loose.remove(at);
        }
        self.loose.push(Loose {
            log,
            id,
            bytes: bytes.to_vec(),
            to_keep: true,
            told: 0,
            until: now + LOOSE_FOR,
        });
        self.due = 0;
        Added::NotYet
    }

    /// Tells those that keep a log, or are to, that there is more of it. `false`: it is not
    /// known yet who that is.
    fn spread(&mut self, now: u64, wall: u64, log: LogId) -> bool {
        let known = self.rounds.iter().find(|round| {
            round.log == log && round.over.is_none_or(|since| now < since + KNOWN_FOR)
        });
        let Some(round) = known else {
            self.ask_around(now, log, true);
            return false;
        };
        let near = |who: &Fingerprint| {
            let nearest = round.nearest.iter().flat_map(|(_, nearest)| nearest);
            nearest
                .enumerate()
                .find(|(_, peer)| peer.identity == *who)
                .map_or(usize::MAX, |(place, _)| place)
        };
        let mut there: Vec<(Fingerprint, bool)> = round
            .heard
            .iter()
            .filter(|heard| heard.keeps())
            .map(|heard| (heard.who, false))
            .collect();
        let copies = there.len() + usize::from(self.shelf.is_some());
        if copies < COPIES {
            if round.over.is_none() {
                return false;
            }
            let free = round
                .heard
                .iter()
                .filter(|h| h.card && h.room && !h.keeps());
            let mut free: Vec<Fingerprint> = free.map(|heard| heard.who).collect();
            free.sort_by_key(near);
            there.extend(free.iter().take(COPIES - copies).map(|who| (*who, true)));
        }
        for (who, keep) in there {
            let has = self.has(&log, day_of(wall), keep, false, true);
            self.outbox.push_back(Out::Send(who, has));
        }
        true
    }

    /// What another device says about logs.
    pub(crate) fn receive(&mut self, now: u64, wall: u64, from: Fingerprint, said: &[u8]) {
        let Some(say) = proto::Vault::decode(said).and_then(|vault| vault.say) else {
            return;
        };
        match say {
            Say::Has(has) => self.hear(now, wall, from, &has),
            Say::Want(want) => {
                if let (Ok(log), Ok(id)) = (want.log.try_into(), want.entry.try_into())
                    && self.questions.len() < QUESTIONS
                {
                    self.questions.push_back((from, log, id, want.part));
                }
            }
            Say::Part(part) => self.part(now, from, &part),
        }
        self.due = 0;
    }

    fn hear(&mut self, now: u64, wall: u64, from: Fingerprint, has: &proto::VaultHas<'_>) {
        let Ok(log) = LogId::try_from(has.log) else {
            return;
        };
        let ids = has.entries.as_chunks::<ID>().0.iter().take(2 * IN_A_LOG);
        let ids: Vec<EntryId> = ids.copied().collect();
        let today = day_of(wall);
        if has.card {
            let mut landed = Vec::new();
            self.loose.retain(|loose| {
                let there = loose.to_keep && loose.log == log && ids.contains(&loose.id);
                if there {
                    landed.push(loose.id);
                }
                !there
            });
            landed
                .into_iter()
                .for_each(|id| remember(&mut self.landed, id));
        }
        if let Some(shelf) = &mut self.shelf {
            if has.used {
                shelf.use_on(&log, today);
            }
            let mine = shelf.find(&log).is_some();
            if mine || (has.keep && shelf.has_room(&log, today)) {
                for id in &ids {
                    let shelf = self.shelf.as_ref().expect("it is there");
                    if self.pulls.len() >= PULLS {
                        break;
                    }
                    if shelf.kept(&log, id).is_some() || self.is_useless(now, id) {
                        continue;
                    }
                    match self.pulls.iter_mut().find(|pull| pull.id == *id) {
                        Some(pull) => {
                            if !pull.from.contains(&from) {
                                pull.from.push(from);
                            }
                        }
                        None => {
                            self.pull(now, log, *id, alloc::vec![from], false);
                            if let Some(pull) = self.pulls.back_mut() {
                                pull.passing = !has.card;
                            }
                        }
                    }
                }
            }
        }
        if let Some(round) = self.rounds.iter_mut().find(|round| round.log == log) {
            round.heard.retain(|heard| heard.who != from);
            round.heard.push(Heard {
                who: from,
                card: has.card,
                room: has.room,
                entries: ids,
            });
        }
        if !has.answer {
            let answer = self.has(&log, today, false, true, false);
            self.outbox.push_back(Out::Send(from, answer));
        }
    }

    fn part(&mut self, now: u64, from: Fingerprint, part: &proto::VaultPart<'_>) {
        let Some(pull) = self.pulls.front_mut() else {
            return;
        };
        if pull.id != *part.entry || pull.from.first() != Some(&from) {
            return;
        }
        let Some(asked) = pull.asked.iter().position(|(n, _)| *n == part.part) else {
            return;
        };
        pull.asked.swap_remove(asked);
        pull.heard = now;
        let len = part.length as usize;
        if pull.bytes.is_empty() && len > BODY_AT && len <= MAX_ENTRY_LEN {
            pull.bytes = alloc::vec![0; len];
        }
        let at = part.part as usize * PART;
        let there = pull.bytes.get_mut(at..len.min(at + PART));
        match there {
            Some(there) if there.len() == part.content.len() && !there.is_empty() => {
                there.copy_from_slice(part.content);
                pull.have |= 1 << part.part;
            }
            // It does not have it, or makes something up.
            _ => pull.leave_source(now),
        }
    }

    pub(crate) fn next_due(&self) -> u64 {
        if !self.outbox.is_empty() || !self.questions.is_empty() {
            return 0;
        }
        self.due
    }

    pub(crate) fn poll(&mut self) -> Option<Out> {
        self.outbox.pop_front()
    }

    /// Does what there is to do. Called when there is nothing else to send, while the
    /// device is in a fleet.
    pub(crate) fn tick(&mut self, around: &Around<'_>) {
        let Around { now, wall, .. } = *around;
        self.look_at_card();
        self.look_after(now);
        self.go_round(around);
        self.fetch(around);
        self.place(now, wall);
        if let Some((from, log, id, part)) = self.questions.pop_front() {
            self.answer(from, &log, &id, part);
        }
        let mut due = if self.shelf.is_some() {
            self.care_at
        } else {
            u64::MAX
        };
        if !self.pulls.is_empty() {
            due = due.min(now + AGAIN / 7);
        }
        if self.rounds.iter().any(|round| round.over.is_none()) || !self.loose.is_empty() {
            due = due.min(now + AGAIN / 4);
        }
        self.due = due;
    }

    /// Sees now and then that each log here is where it is to be.
    fn look_after(&mut self, now: u64) {
        let Some(shelf) = &self.shelf else {
            return;
        };
        if now < self.care_at {
            return;
        }
        let logs = shelf.logs.len();
        self.care_at = now + (CARE / logs.max(1) as u64).max(CARE_LEAST);
        self.care_next = (self.care_next + 1) % logs.max(1);
        let Some(log) = shelf.logs.get(self.care_next).map(|log| log.id) else {
            return;
        };
        // A browser is not to lose its round to this.
        if !self.rounds.iter().any(|round| round.over.is_none()) {
            self.ask_around(now, log, false);
        }
    }

    fn go_round(&mut self, around: &Around<'_>) {
        let Around { now, wall, me, up } = *around;
        let today = day_of(wall);
        let mut ended = Vec::new();
        for at in 0..self.rounds.len() {
            if self.rounds[at].over.is_some() {
                continue;
            }
            let (log, used) = (self.rounds[at].log, self.rounds[at].used);
            let has = self.has(&log, today, false, false, used);
            let round = &mut self.rounds[at];
            let far = round.nearest.iter().flat_map(|(_, nearest)| nearest);
            let far = far.filter(|p| !up.contains(&p.identity));
            let all = up.iter().map(|who| (*who, None));
            let all: Vec<_> = all
                .chain(far.map(|peer| (peer.identity, Some(peer.clone()))))
                .filter(|(who, _)| *who != me)
                .collect();
            for (who, peer) in all {
                if round.heard.iter().any(|heard| heard.who == who) {
                    continue;
                }
                match round.asked.iter_mut().find(|(asked, _, _)| *asked == who) {
                    // Again only over a link: elsewhere the first question still waits
                    // for one.
                    Some((_, at, _)) if now < *at + AGAIN || peer.is_some() => continue,
                    Some((_, at, linked)) => (*at, *linked) = (now, true),
                    None => round.asked.push((who, now, peer.is_none())),
                }
                self.outbox.push_back(match peer {
                    Some(peer) => Out::Reach(peer, has.clone()),
                    None => Out::Send(who, has.clone()),
                });
            }
            if round.is_over(now) {
                round.over = Some(now);
                ended.push(log);
            }
        }
        // Whoever has it here sees to it that there are enough of them.
        for log in ended {
            if self.shelf.as_ref().is_some_and(|s| s.find(&log).is_some()) {
                self.spread(now, wall, log);
            }
        }
        self.rounds
            .retain(|round| round.over.is_none_or(|since| now < since + KNOWN_FOR));
    }

    /// Goes on with the first of what is on its way here.
    fn fetch(&mut self, around: &Around<'_>) {
        let Around { now, wall, up, .. } = *around;
        let Some(pull) = self.pulls.front_mut() else {
            return;
        };
        if pull.is_whole() {
            let pull = self.pulls.pop_front().expect("it is there");
            self.arrived(now, wall, pull);
            return;
        }
        while let Some(from) = pull.from.first() {
            // Its turn has just come.
            if pull.asked.is_empty() && pull.bytes.is_empty() {
                pull.heard = now;
            }
            if up.contains(from) && now < pull.heard + SILENT {
                break;
            }
            pull.unheard = true;
            pull.leave_source(now);
        }
        let Some(from) = pull.from.first().copied() else {
            let pull = self.pulls.pop_front().expect("it is there");
            if pull.wanted {
                let wait = if pull.unheard { NO_ANSWER } else { NOT_THERE };
                remember(&mut self.useless, (pull.id, now + wait));
            }
            return;
        };
        // How long it is comes with the first of it.
        let parts = pull.parts().max(1);
        for part in 0..parts {
            let again = match pull.asked.iter_mut().find(|(n, _)| *n == part) {
                Some((_, at)) if now >= *at + AGAIN => {
                    *at = now;
                    true
                }
                Some(_) => false,
                None => {
                    let next = pull.have & 1 << part == 0 && pull.asked.len() < WINDOW;
                    if next {
                        pull.asked.push((part, now));
                    }
                    next
                }
            };
            if again {
                let (log, entry) = (&pull.log[..], &pull.id[..]);
                let want = message(Say::Want(proto::VaultWant { log, entry, part }));
                self.outbox.push_back(Out::Send(from, want));
            }
        }
    }

    /// All of an entry is here: it is kept, or given to the browser that asked.
    #[inline(never)]
    fn arrived(&mut self, now: u64, wall: u64, mut pull: Pull) {
        let entry = Entry::verify(&pull.bytes);
        let Some(entry) = entry.filter(|e| e.log == pull.log && e.id == pull.id) else {
            // Somebody made something up.
            pull.leave_source(now);
            self.pulls.push_front(pull);
            return;
        };
        let (log, id) = (pull.log, pull.id);
        if let Some(shelf) = &mut self.shelf {
            // What a browser wants is kept too if the log is here.
            if !pull.wanted || shelf.find(&log).is_some() {
                let done = shelf.put(entry, &pull.bytes, day_of(wall));
                if done == Put::Lost {
                    self.shelf = None;
                } else if done == Put::Done && shelf.kept(&log, &id).is_none() {
                    // What it says is in others already.
                    remember(&mut self.useless, (id, now + CARE));
                }
                // Whoever it is from may wait to hear that it is on a card.
                if let Some(from) = pull.from.first() {
                    let has = self.has(&log, day_of(wall), false, true, false);
                    self.outbox.push_back(Out::Send(*from, has));
                }
                // From here it goes on to the others that keep the log.
                if pull.passing && !self.pulls.iter().any(|next| next.log == log) {
                    self.spread(now, wall, log);
                }
            }
        }
        let here = self
            .shelf
            .as_ref()
            .is_some_and(|s| s.kept(&log, &id).is_some());
        if pull.wanted && !here {
            while self.loose.len() >= LOOSE {
                // What is to be kept is not lost: the browser gives it again.
                let at = self.loose.iter().position(|loose| !loose.to_keep);
                self.loose.remove(at.unwrap_or(0));
            }
            self.loose.push(Loose {
                log,
                id,
                bytes: pull.bytes,
                to_keep: false,
                told: now,
                until: now + LOOSE_FOR / 4,
            });
        }
    }

    /// Has those with a card take what is only in memory here.
    fn place(&mut self, now: u64, wall: u64) {
        self.loose.retain(|loose| now < loose.until);
        let waits = |loose: &&mut Loose| loose.to_keep && now >= loose.told + 4 * AGAIN;
        let Some(loose) = self.loose.iter_mut().find(waits) else {
            return;
        };
        let log = loose.log;
        let id = loose.id;
        if self.spread(now, wall, log)
            && let Some(loose) = self.loose.iter_mut().find(|loose| loose.id == id)
        {
            loose.told = now;
        }
    }

    fn answer(&mut self, from: Fingerprint, log: &LogId, id: &EntryId, part: u32) {
        let at = (part as usize).saturating_mul(PART);
        let shelf = self.shelf.as_mut();
        let found = shelf.and_then(|shelf| shelf.read(log, id, at, PART));
        let found = found.or_else(|| {
            let loose = self.loose.iter().find(|l| l.log == *log && l.id == *id)?;
            let rest = loose.bytes.get(at..)?;
            Some((
                rest[..rest.len().min(PART)].to_vec(),
                loose.bytes.len() as u32,
            ))
        });
        let (content, length) = found.unwrap_or_default();
        let part = message(Say::Part(proto::VaultPart {
            entry: id,
            part,
            length,
            content: &content,
        }));
        self.outbox.push_back(Out::Send(from, part));
    }
}
