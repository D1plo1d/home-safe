//! The papers a device holds, and which of them it takes.

use alloc::vec::Vec;

use hs_card::FleetPublic;
use hs_proto::Message;
use hs_proto::access::{Access, Admins, Kind, Pass, Person, Role, Signed, Sort};

use crate::asker::{Asker, Who, covers, is_at};
use crate::{Hash, MAX_ADMINS, MAX_DEPTH, MAX_PAPER, PassId, sha256, signers};

/// The permission to give agents, guests and codes a part of one's own.
pub const SHARE: &str = "device.share";
/// How many versions of the admins are kept, for others that were away meanwhile.
const KEPT_ADMINS: usize = 4;
/// How many passes that are over are remembered, so that no copy of one comes back.
const KEPT_ENDED: usize = 128;
/// How many days a device lets people in without word from its group, unless its
/// admins say otherwise.
const DAYS_APART: u32 = 30;
const DAY: u64 = 86_400_000;
const STORED: u8 = 2;
/// How many uses of a code are told apart from new ones when they are asked for again.
const LATELY: usize = 4;
const USED: usize = 16 + 4 + LATELY * 16;

/// Where a decision is made: the device that keeps these papers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Here {
    /// The first eight bytes of its identity.
    pub device: [u8; 8],
    /// Its cell.
    pub cell: u16,
}

/// What came of a paper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    /// It is kept, and others are to hear of it.
    New,
    /// It was here, or a newer one.
    Old,
}

/// Why a paper was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// It is none, or too long, or says something that makes no sense.
    Broken,
    /// Whoever signed it may not, or is not known.
    NotAllowed,
    /// It rests on one that is not here yet.
    Gap,
    /// Nobody could get in any more.
    LocksOut,
    /// It is a pass for other devices.
    Elsewhere,
    /// There is no room for another pass.
    Full,
}

/// A pass by what others need to know to ask for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Known {
    /// Which.
    pub id: PassId,
    /// Of which version.
    pub serial: u64,
}

impl Known {
    /// `id[16] ‖ serial[8]`.
    pub fn to_bytes(self) -> [u8; 24] {
        let mut out = [0; 24];
        out[..16].copy_from_slice(&self.id);
        out[16..].copy_from_slice(&self.serial.to_be_bytes());
        out
    }

    /// Reads what [`Known::to_bytes`] gave.
    pub fn from_bytes(bytes: &[u8; 24]) -> Self {
        let (id, serial) = bytes.split_first_chunk::<16>().expect("it is longer");
        Self {
            id: *id,
            serial: u64::from_be_bytes(serial.try_into().expect("eight bytes")),
        }
    }
}

/// One version of the admins.
#[derive(Clone, Debug)]
struct Council {
    version: u32,
    /// Of its body; what the next one names. Of version 0 nothing.
    hash: Hash,
    /// Those who have signed it, by how long they have been admins, the longest first.
    rank: usize,
    keys: Vec<Hash>,
    need: usize,
    /// As it was signed; nothing for version 0.
    bytes: Vec<u8>,
}

impl Council {
    /// Version 0: the fleet's own key.
    fn first(root: Hash) -> Self {
        Self {
            version: 0,
            hash: [0; 32],
            rank: 0,
            keys: alloc::vec![root],
            need: 1,
            bytes: Vec::new(),
        }
    }
}

/// What the admins have said.
#[derive(Clone, Debug)]
struct Said {
    bytes: Vec<u8>,
    serial: u64,
    hash: Hash,
    /// Those who have signed it.
    by: Vec<Hash>,
}

#[derive(Clone, Debug)]
struct Held {
    known: Known,
    hash: Hash,
    bytes: Vec<u8>,
}

/// How often a code has been used here.
#[derive(Clone, Copy, Debug)]
struct Used {
    id: PassId,
    count: u32,
    /// The last uses, by what whoever asked for them called them.
    lately: [[u8; 16]; LATELY],
}

/// What comes of using a code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    /// It is to be done now.
    New,
    /// That is one that has been done.
    Again,
    /// It has been used as often as it can be, or is none.
    Over,
}

/// All papers of a fleet that a device holds.
#[derive(Clone)]
pub struct People {
    fleet: [u8; 8],
    /// Of the fleet's own key.
    root: Hash,
    here: Here,
    /// The newest is the last. Never empty.
    councils: Vec<Council>,
    access: Option<Said>,
    passes: Vec<Held>,
    used: Vec<Used>,
    room: usize,
    ended: Vec<Known>,
    /// When the device was last in touch with its group, in Unix milliseconds.
    company: u64,
    /// That was too long ago.
    apart: bool,
}

impl core::fmt::Debug for People {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("People")
            .field("versions", &self.versions())
            .field("passes", &self.passes.len())
            .finish_non_exhaustive()
    }
}

fn is_for(pass: &Pass<'_>, here: Here) -> bool {
    covers(pass.place.iter().map(|place| is_at(&place, here)))
}

fn is_for_one(pass: &Pass<'_>) -> bool {
    let mut places = pass.place.iter();
    places.next().is_some_and(|place| !place.device.is_empty()) && places.next().is_none()
}

fn body(signed: &[u8]) -> Option<&[u8]> {
    Some(Signed::decode(signed)?.body)
}

impl People {
    /// None yet: the fleet's own key is its only admin. `room`: for how many passes.
    pub fn new(fleet: &FleetPublic, here: Here, room: usize) -> Self {
        let root = sha256(fleet.as_bytes());
        Self {
            fleet: fleet.id().0,
            root,
            here,
            councils: alloc::vec![Council::first(root)],
            access: None,
            passes: Vec::new(),
            used: Vec::new(),
            room,
            ended: Vec::new(),
            company: 0,
            apart: false,
        }
    }

    /// The device is of another cell now.
    pub fn set_here(&mut self, here: Here) {
        self.here = here;
    }

    /// Where decisions are made.
    pub fn here(&self) -> Here {
        self.here
    }

    fn council(&self) -> &Council {
        self.councils.last().expect("there is always one")
    }

    /// Whether an admin has said who may do what. Until then a device has an owner.
    pub fn is_ruled(&self) -> bool {
        self.access.is_some()
    }

    /// What the admins have said.
    pub fn access(&self) -> Option<Access<'_>> {
        Access::decode(body(&self.access.as_ref()?.bytes)?)
    }

    /// The version of the admins, and the serial of what they said last.
    pub fn versions(&self) -> (u32, u64) {
        (
            self.council().version,
            self.newest().map_or(0, |said| said.serial),
        )
    }

    /// What the admins have said, for comparing it with something else. What was signed by
    /// somebody who is none any more stands until there is something else, whatever serial
    /// that one gave it.
    fn newest(&self) -> Option<&Said> {
        let keys = &self.council().keys;
        let said = self.access.as_ref()?;
        said.by.iter().all(|key| keys.contains(key)).then_some(said)
    }

    /// Four bytes of what this device goes by, for others to see whether they have the same
    /// under the same versions.
    pub fn mark(&self) -> u32 {
        let access = self.newest().map_or([0; 32], |said| said.hash);
        let mut both = [0; 64];
        both[..32].copy_from_slice(&self.council().hash);
        both[32..].copy_from_slice(&access);
        let hash = sha256(&both);
        u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]])
    }

    /// The admins of this version, as they were signed, if they are still here.
    pub fn admins_paper(&self, version: u32) -> Option<&[u8]> {
        let one = self.councils.iter().find(|one| one.version == version)?;
        (version > 0).then_some(&one.bytes)
    }

    /// What the admins have said, as it was signed.
    pub fn access_paper(&self) -> Option<&[u8]> {
        self.newest().map(|said| &said.bytes[..])
    }

    /// The passes that are here, and those that are over.
    pub fn known(&self) -> impl Iterator<Item = Known> {
        let ended = self.ended.iter().copied();
        self.passes.iter().map(|held| held.known).chain(ended)
    }

    /// The passes that are here.
    pub fn passes_here(&self) -> impl Iterator<Item = PassId> {
        self.passes.iter().map(|held| held.known.id)
    }

    /// The passes that are for this device and for that one, and four bytes that are the
    /// same on both if they have the same of those.
    pub fn shared_with(&self, there: Here) -> (Vec<Known>, u32) {
        let both = self.passes.iter().filter(|held| {
            let pass = body(&held.bytes).and_then(Pass::decode);
            pass.is_some_and(|pass| is_for(&pass, there))
        });
        let mut both: Vec<Known> = both.map(|held| held.known).collect();
        both.sort_unstable();
        let mut all = Vec::with_capacity(24 * both.len());
        for known in &both {
            all.extend_from_slice(&known.to_bytes());
        }
        let hash = sha256(&all);
        let mark = u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]);
        (both, mark)
    }

    /// Whether a pass is over.
    pub fn is_over(&self, id: &PassId) -> bool {
        self.ended.iter().any(|over| over.id == *id)
    }

    /// Another device of the fleet says that a pass is over. Whether it was here.
    pub fn end_pass(&mut self, id: &PassId) -> bool {
        let Some(at) = self.passes.iter().position(|held| held.known.id == *id) else {
            return false;
        };
        let known = self.passes.remove(at).known;
        self.end(known);
        self.drop_orphans();
        true
    }

    /// Whether another device has a pass that this one wants.
    pub fn wants(&self, theirs: Known) -> bool {
        !self
            .known()
            .any(|mine| mine.id == theirs.id && mine.serial >= theirs.serial)
    }

    /// A pass as it was signed.
    pub fn pass_paper(&self, id: &PassId) -> Option<&[u8]> {
        let held = self.passes.iter().find(|held| held.known.id == *id)?;
        Some(&held.bytes)
    }

    /// What a pass says.
    pub fn pass(&self, id: &PassId) -> Option<Pass<'_>> {
        Pass::decode(body(self.pass_paper(id)?)?)
    }

    /// Takes a paper, however it came.
    pub fn take(&mut self, bytes: &[u8]) -> Result<Taken, Refused> {
        if bytes.len() > MAX_PAPER {
            return Err(Refused::Broken);
        }
        let signed = Signed::decode(bytes).ok_or(Refused::Broken)?;
        match signed.kind {
            Kind::ADMINS => self.take_admins(bytes, &signed),
            Kind::ACCESS => self.take_access(bytes, &signed),
            Kind::PASS => self.take_pass(bytes, &signed),
            _ => Err(Refused::Broken),
        }
    }

    fn take_admins(&mut self, bytes: &[u8], signed: &Signed<'_>) -> Result<Taken, Refused> {
        let admins = Admins::decode(signed.body).ok_or(Refused::Broken)?;
        let mut keys: Vec<Hash> = Vec::new();
        for key in admins.key.iter() {
            let key = key.hash.try_into().map_err(|_| Refused::Broken)?;
            if keys.contains(&key) || keys.len() == MAX_ADMINS {
                return Err(Refused::Broken);
            }
            keys.push(key);
        }
        let need = admins.need as usize;
        if admins.fleet != self.fleet || need == 0 || need > keys.len() {
            return Err(Refused::Broken);
        }
        let now = self.council().version;
        let hash = sha256(signed.body);
        if admins.version < now || (admins.version == now && hash == self.council().hash) {
            return Ok(Taken::Old);
        }
        // The next one, or another in place of the last one.
        let instead = admins.version == now;
        let on = self
            .councils
            .iter()
            .rfind(|c| c.version + 1 == admins.version);
        let on = on.ok_or(Refused::Gap)?;
        let after = if on.version == 0 { &[][..] } else { &on.hash };
        if admins.after != after {
            return Err(if instead {
                Refused::NotAllowed
            } else {
                Refused::Gap
            });
        }
        let by = signers(signed).ok_or(Refused::NotAllowed)?;
        let ranks: Option<Vec<usize>> = by
            .iter()
            .map(|key| on.keys.iter().position(|k| k == key))
            .collect();
        let ranks = ranks.ok_or(Refused::NotAllowed)?;
        if ranks.len() < on.need {
            return Err(Refused::NotAllowed);
        }
        let rank = ranks.into_iter().min().expect("there is one");
        if instead {
            // Two admins each made the next one, without knowing of the other's. That of
            // whoever has been one longer counts, everywhere: so one that was sent away
            // cannot undo it with a version of their own.
            let last = self.council();
            if (rank, last.hash) >= (last.rank, hash) {
                return Ok(Taken::Old);
            }
        }
        if let Some(access) = self.access()
            && !access
                .person
                .iter()
                .any(|p| keys.iter().any(|k| p.key == k))
        {
            return Err(Refused::LocksOut);
        }
        if instead {
            self.councils.pop();
        }
        self.councils.push(Council {
            version: admins.version,
            hash,
            rank,
            keys,
            need,
            bytes: bytes.to_vec(),
        });
        if self.councils.len() > KEPT_ADMINS {
            self.councils.remove(0);
        }
        Ok(Taken::New)
    }

    fn take_access(&mut self, bytes: &[u8], signed: &Signed<'_>) -> Result<Taken, Refused> {
        let access = Access::decode(signed.body).ok_or(Refused::Broken)?;
        if access.fleet != self.fleet || access.serial == 0 {
            return Err(Refused::Broken);
        }
        let hash = sha256(signed.body);
        if let Some(last) = self.newest()
            && (access.serial, hash) <= (last.serial, last.hash)
        {
            return Ok(Taken::Old);
        }
        // Everybody once, and with a key.
        for (at, person) in access.person.iter().enumerate() {
            let twice =
                |other: &Person<'_>| other.identity == person.identity || other.key == person.key;
            if person.identity.len() != 32
                || person.key.len() != 32
                || access.person.iter().take(at).any(|other| twice(&other))
            {
                return Err(Refused::Broken);
            }
        }
        for (at, role) in access.role.iter().enumerate() {
            if role.id == 0 || access.role.iter().take(at).any(|other| other.id == role.id) {
                return Err(Refused::Broken);
            }
        }
        let by = signers(signed).ok_or(Refused::NotAllowed)?;
        let council = self.council();
        if !by.iter().all(|key| council.keys.contains(key)) {
            return Err(Refused::NotAllowed);
        }
        if !access
            .person
            .iter()
            .any(|p| council.keys.iter().any(|k| p.key == k))
        {
            return Err(Refused::LocksOut);
        }
        self.access = Some(Said {
            bytes: bytes.to_vec(),
            serial: access.serial,
            hash,
            by,
        });
        self.drop_orphans();
        Ok(Taken::New)
    }

    /// Passes of people who are gone are of no use, and take room.
    fn drop_orphans(&mut self) {
        // As often as they can hang on each other.
        for _ in 0..MAX_DEPTH {
            let stays: Vec<bool> = self
                .passes
                .iter()
                .map(|held| {
                    let pass = body(&held.bytes).and_then(Pass::decode);
                    pass.is_some_and(|pass| self.key_of(pass.by).is_some())
                })
                .collect();
            let mut stays = stays.into_iter();
            self.passes.retain(|_| stays.next().unwrap_or(false));
        }
    }

    /// The key that somebody signs passes with.
    fn key_of(&self, by: &[u8]) -> Option<Hash> {
        match by.len() {
            32 => self.person(by)?.key.try_into().ok(),
            16 => self.pass(by.try_into().ok()?)?.key.try_into().ok(),
            _ => None,
        }
    }

    fn take_pass(&mut self, bytes: &[u8], signed: &Signed<'_>) -> Result<Taken, Refused> {
        let pass = Pass::decode(signed.body).ok_or(Refused::Broken)?;
        let id: PassId = pass.id.try_into().map_err(|_| Refused::Broken)?;
        let fits = pass.fleet == self.fleet
            && pass.serial != 0
            && pass.holder.len() == 32
            && matches!(pass.key.len(), 0 | 32)
            && pass.by != pass.id
            && (pass.sort == Sort::CODE) == pass.deed.is_some()
            // Only one device can count.
            && (pass.times == 0 || is_for_one(&pass));
        if !fits {
            return Err(Refused::Broken);
        }
        if !is_for(&pass, self.here) {
            return Err(Refused::Elsewhere);
        }
        let hash = sha256(signed.body);
        if let Some(held) = self.passes.iter().find(|held| held.known.id == id) {
            if (pass.serial, hash) <= (held.known.serial, held.hash) {
                return Ok(Taken::Old);
            }
            // It stays whose it is, and with whom.
            let last = body(&held.bytes).and_then(Pass::decode);
            let last = last.ok_or(Refused::Broken)?;
            if last.by != pass.by
                || last.holder != pass.holder
                || !last.place.iter().eq(pass.place.iter())
            {
                return Err(Refused::NotAllowed);
            }
        }
        let known = Known {
            id,
            serial: pass.serial,
        };
        // Over is over.
        if self.ended.iter().any(|over| over.id == id) {
            return Ok(Taken::Old);
        }
        let key = self.key_of(pass.by).ok_or(Refused::NotAllowed)?;
        // One more than hangs together, or in a circle.
        if self.depth(pass.by) >= MAX_DEPTH {
            return Err(Refused::NotAllowed);
        }
        let by = signers(signed).ok_or(Refused::NotAllowed)?;
        // An admin can end what somebody else has given, and nothing more.
        let ends = pass.ended && by.len() == 1 && self.is_admin_key(&by[0]);
        if by != [key] && !ends {
            return Err(Refused::NotAllowed);
        }
        if pass.ended {
            self.passes.retain(|held| held.known.id != id);
            self.end(known);
            self.drop_orphans();
            return Ok(Taken::New);
        }
        // The holder is known by this alone, so nobody else may be called the same.
        let taken = |held: &Held| {
            let other = body(&held.bytes).and_then(Pass::decode);
            held.known.id != id && other.is_some_and(|other| other.holder == pass.holder)
        };
        if self.person(pass.holder).is_some() || self.passes.iter().any(taken) {
            return Err(Refused::NotAllowed);
        }
        let held = Held {
            known,
            hash,
            bytes: bytes.to_vec(),
        };
        match self.passes.iter().position(|held| held.known.id == id) {
            Some(at) => self.passes[at] = held,
            None if self.passes.len() >= self.room => return Err(Refused::Full),
            None => self.passes.push(held),
        }
        Ok(Taken::New)
    }

    /// How often a code has been used, of those that are counted.
    pub fn times_used(&self, id: &PassId) -> u32 {
        let used = self.used.iter().find(|used| used.id == *id);
        used.map_or(0, |used| used.count)
    }

    /// Uses a code once more. `once`: another one each time, and the same when the same
    /// use is asked for again.
    pub fn use_code(&mut self, id: &PassId, once: &[u8; 16]) -> Use {
        let Some(times) = self.pass(id).map(|pass| pass.times) else {
            return Use::Over;
        };
        let here: Vec<PassId> = self.passes_here().collect();
        self.used.retain(|used| here.contains(&used.id));
        let at = match self.used.iter().position(|used| used.id == *id) {
            Some(at) => at,
            None => {
                self.used.push(Used {
                    id: *id,
                    count: 0,
                    lately: [[0; 16]; LATELY],
                });
                self.used.len() - 1
            }
        };
        let used = &mut self.used[at];
        if used.lately[..LATELY.min(used.count as usize)].contains(once) {
            return Use::Again;
        }
        if times != 0 && used.count >= times {
            return Use::Over;
        }
        used.count = used.count.saturating_add(1);
        used.lately.rotate_right(1);
        used.lately[0] = *once;
        Use::New
    }

    /// The last use came to nothing, and does not count.
    pub fn take_back_use(&mut self, id: &PassId) {
        if let Some(used) = self.used.iter_mut().find(|used| used.id == *id) {
            used.count = used.count.saturating_sub(1);
            used.lately.rotate_left(1);
        }
    }

    fn end(&mut self, known: Known) {
        self.ended.retain(|over| over.id != known.id);
        if self.ended.len() >= KEPT_ENDED {
            self.ended.remove(0);
        }
        self.ended.push(known);
    }

    /// On how many passes this one hangs.
    fn depth(&self, by: &[u8]) -> usize {
        let mut by = by;
        for depth in 0..MAX_DEPTH {
            let above = by.try_into().ok().and_then(|id: &PassId| self.pass(id));
            match above {
                None => return depth,
                Some(pass) => by = pass.by,
            }
        }
        MAX_DEPTH
    }

    /// Forgets passes whose time is over. Whether there were any.
    pub fn tidy(&mut self, unix_ms: u64) -> bool {
        let over: Vec<Known> = self
            .passes
            .iter()
            .filter(|held| {
                let pass = body(&held.bytes).and_then(Pass::decode);
                // Not at once: a clock can be off, and whoever comes late is to be told.
                pass.is_none_or(|p| p.until != 0 && p.until.saturating_add(DAY) < unix_ms)
            })
            .map(|held| held.known)
            .collect();
        for known in &over {
            self.passes.retain(|held| held.known.id != known.id);
            self.end(*known);
        }
        if !over.is_empty() {
            self.drop_orphans();
        }
        !over.is_empty()
    }

    // ---- In touch with the others ----

    /// How the device stands with its group: whether it has one, and hears more than half
    /// of it. `unix_ms`: if it knows the time. Whether something changed that is to be kept.
    pub fn in_touch(&mut self, has_group: bool, hears: bool, unix_ms: Option<u64>) -> bool {
        let Some(now) = unix_ms else {
            // It cannot tell how long it has been.
            return false;
        };
        if !has_group || hears || self.company == 0 || self.company > now {
            self.apart = false;
            let kept = self.company;
            // Once a day is enough, and spares the flash.
            if now.abs_diff(kept) >= DAY {
                self.company = now;
                return true;
            }
            return false;
        }
        let days = self.access().map_or(0, |access| access.days_apart);
        let days = if days == 0 { DAYS_APART } else { days };
        self.apart = now - self.company > (u64::from(days) + 1) * DAY;
        false
    }

    /// The device has been without its group for too long: only admins get in.
    pub fn is_apart(&self) -> bool {
        self.apart
    }

    // ---- Who is who ----

    /// The person with this identity.
    pub fn person(&self, identity: &[u8]) -> Option<Person<'_>> {
        self.access()?
            .person
            .iter()
            .find(|p| p.identity == identity)
    }

    pub(crate) fn role(&self, id: u32) -> Option<Role<'_>> {
        self.access()?.role.iter().find(|role| role.id == id)
    }

    pub(crate) fn is_admin_key(&self, key: &[u8]) -> bool {
        self.council().keys.iter().any(|admin| admin == key)
    }

    /// Who opens a session with this identity, if they are to be let in at all.
    pub fn admits(&self, identity: &Hash, unix_ms: Option<u64>) -> Option<Who> {
        let who = if self.person(identity).is_some() {
            Who::Person(*identity)
        } else {
            let held = self.passes.iter().find(|held| {
                let pass = body(&held.bytes).and_then(Pass::decode);
                pass.is_some_and(|pass| pass.holder == identity)
            })?;
            Who::Pass(held.known.id)
        };
        self.asker(who, unix_ms).map(|asker| asker.who())
    }

    /// Who asks for something, to ask what they may. `None`: nobody that is let in now.
    pub fn asker(&self, who: Who, unix_ms: Option<u64>) -> Option<Asker<'_>> {
        Asker::new(self, who, unix_ms, self.here)
    }

    /// The same about another device of the fleet, going by the papers that are here. A pass that
    /// is only for others is not known here.
    pub fn asker_at(&self, who: Who, at: Here, unix_ms: Option<u64>) -> Option<Asker<'_>> {
        Asker::new(self, who, unix_ms, at)
    }

    // ---- Flash ----

    /// All of it, to keep. The signatures are not checked again when it comes back.
    pub fn to_bytes(&self) -> Vec<u8> {
        let papers = self.councils.iter().filter(|c| c.version > 0);
        let papers: Vec<(u8, &[u8])> = papers
            .map(|c| (c.rank as u8, &c.bytes[..]))
            .chain(self.access.iter().map(|said| (0, &said.bytes[..])))
            .chain(self.passes.iter().map(|held| (0, &held.bytes[..])))
            .collect();
        let length: usize = papers.iter().map(|(_, paper)| 4 + paper.len()).sum();
        let length = length + 24 * self.ended.len() + USED * self.used.len();
        let mut out = Vec::with_capacity(1 + 8 + 2 + length);
        out.push(STORED);
        out.extend_from_slice(&self.company.to_be_bytes());
        out.push(self.ended.len() as u8);
        for over in &self.ended {
            out.extend_from_slice(&over.to_bytes());
        }
        out.push(self.used.len() as u8);
        for used in &self.used {
            out.extend_from_slice(&used.id);
            out.extend_from_slice(&used.count.to_be_bytes());
            out.extend_from_slice(used.lately.as_flattened());
        }
        for (rank, paper) in papers {
            out.push(rank);
            out.extend_from_slice(&(paper.len() as u32).to_be_bytes()[1..]);
            out.extend_from_slice(paper);
        }
        out
    }

    /// Takes back what [`People::to_bytes`] gave. `false`: it was not that, and nothing is
    /// changed.
    pub fn restore(&mut self, bytes: &[u8]) -> bool {
        let mut back = Self {
            councils: alloc::vec![Council::first(self.root)],
            access: None,
            passes: Vec::new(),
            ended: Vec::new(),
            used: Vec::new(),
            ..self.clone()
        };
        let whole = back.restore_all(bytes).is_some();
        if whole {
            *self = back;
        }
        whole
    }

    fn restore_all(&mut self, bytes: &[u8]) -> Option<()> {
        let (head, rest) = bytes.split_first_chunk::<10>()?;
        if head[0] != STORED {
            return None;
        }
        self.company = u64::from_be_bytes(head[1..9].try_into().ok()?);
        let (ended, rest) = rest.split_at_checked(24 * usize::from(head[9]))?;
        let (count, rest) = rest.split_first()?;
        let (used, mut rest) = rest.split_at_checked(USED * usize::from(*count))?;
        let lately = |used: &[u8; USED]| {
            let mut lately = [[0; 16]; LATELY];
            lately.as_flattened_mut().copy_from_slice(&used[20..]);
            lately
        };
        let used = used.as_chunks::<USED>().0.iter().map(|used| Used {
            id: used[..16].try_into().expect("sixteen bytes"),
            count: u32::from_be_bytes(used[16..20].try_into().expect("four bytes")),
            lately: lately(used),
        });
        self.used = used.collect();
        self.ended = ended
            .as_chunks::<24>()
            .0
            .iter()
            .map(Known::from_bytes)
            .collect();
        while let Some((head, more)) = rest.split_first_chunk::<4>() {
            let length = u32::from_be_bytes([0, head[1], head[2], head[3]]) as usize;
            if length == 0 {
                // What flash has been filled up with.
                break;
            }
            let (paper, more) = more.split_at_checked(length)?;
            rest = more;
            let signed = Signed::decode(paper)?;
            let hash = sha256(signed.body);
            match signed.kind {
                Kind::ADMINS => {
                    let admins = Admins::decode(signed.body)?;
                    if admins.fleet != self.fleet {
                        return None;
                    }
                    let keys: Option<Vec<Hash>> =
                        admins.key.iter().map(|k| k.hash.try_into().ok()).collect();
                    // The first of those that are kept has the fleet's key before it only
                    // if it is version 1.
                    if self.councils[0].version == 0
                        && admins.version > 1
                        && self.councils.len() == 1
                    {
                        self.councils.clear();
                    }
                    self.councils.push(Council {
                        version: admins.version,
                        hash,
                        rank: usize::from(head[0]),
                        keys: keys?,
                        need: admins.need as usize,
                        bytes: paper.to_vec(),
                    });
                }
                Kind::ACCESS => {
                    let access = Access::decode(signed.body)?;
                    if access.fleet != self.fleet {
                        return None;
                    }
                    let by = signed.signature.iter().map(|one| sha256(one.key));
                    self.access = Some(Said {
                        bytes: paper.to_vec(),
                        serial: access.serial,
                        hash,
                        by: by.collect(),
                    });
                }
                Kind::PASS => {
                    let pass = Pass::decode(signed.body)?;
                    let known = Known {
                        id: pass.id.try_into().ok()?,
                        serial: pass.serial,
                    };
                    self.passes.push(Held {
                        known,
                        hash,
                        bytes: paper.to_vec(),
                    });
                }
                _ => return None,
            }
        }
        rest.iter().all(|byte| *byte == 0).then_some(())
    }
}
