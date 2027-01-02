//! Who may do what on this device: the papers of its fleet's admins and people
//! ([`hs_access`]), passing them on, and letting somebody new leave a letter
//! (`docs/protocols/access.md`).
//!
//! Every device tells those it is linked with what it goes by, when that changes and
//! every half minute. One that sees that another has something newer asks for it, a piece
//! at a time, and takes it only if the signatures are right. So nothing depends on who
//! passes a paper on.

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use hs_access::{Asker, Here, Known, PassId, People, Refused, Taken, Who};
use hs_card::FleetId;
use hs_crypto::identity::Fingerprint;
use hs_proto::Message as _;
use hs_proto::app::{
    Allowed, AnswerResult, Choice, Invite, Letter, Offered, Permission as Told, RequestAsk, Status,
    WhichLetter, WhichPaper, WhichPaperIs,
};
use hs_proto::cluster::{
    self as wire, AccessSay, HavePapers, PaperPart, PassList, PeerMessage, PeerMessageSay,
};
use sha2::{Digest, Sha256};

use crate::Shared;
use crate::app::{done, status};
use crate::fleet::Fleet;

/// Whether there are papers at all. Everything below is left out of a firmware without.
pub(crate) const ON: bool = cfg!(feature = "access");
/// For how many passes there is room.
const PASSES: usize = if cfg!(feature = "compact") { 4 } else { 24 };
/// Bytes of a paper that go in one message.
const PIECE: usize = 1000;
/// How often the others are told what this one goes by, and how long one waits for a piece.
const TELL_EVERY: u64 = 30_000;
const WAIT: u64 = 1_000;
/// How often it is looked whether there are other links.
const TICK: u64 = 1_000;
const TRIES: u32 = 4;
/// How often it is looked whether time has changed anything.
const LOOK_EVERY: u64 = 10_000;
/// Letters for somebody new.
const INVITED: usize = 4;
const INVITED_FOR: u32 = 24 * 3600;
const LETTER_PIECE: usize = 3_000;
const LETTER_PIECES: usize = 8;

/// The use of the device's own switch.
pub const SWITCH: &str = "device.switch";
/// Reading and changing what the devices share, and what they write of their own.
pub const DATA: &str = "device.data";
/// The programs that run on it.
pub const PROGRAMS: &str = "device.programs";
/// Seeing what its camera sees.
pub const CAMERA: &str = "device.camera";
/// Giving agents and guests a part of one's own.
pub const SHARE: &str = hs_access::SHARE;

/// Something that can be allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Permission {
    /// What papers call it, beginning with its product's name: "printer.take-back". Never
    /// changes its meaning.
    pub what: &'static str,
    /// What the app calls it: "Take work back from other printers".
    pub title: &'static str,
    /// Whether members usually may, for the app to suggest.
    pub usual: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Which {
    Admins(u32),
    Access,
    Pass(PassId),
}

impl Which {
    fn told(which: Option<wire::WhichPaper<'_>>) -> Option<Self> {
        use wire::WhichPaperIs as Is;
        Some(match which?.is? {
            Is::Admins(version) => Self::Admins(version),
            Is::Access => Self::Access,
            Is::Pass(id) => Self::Pass(id.try_into().ok()?),
        })
    }

    fn tell(&self) -> Option<wire::WhichPaper<'_>> {
        use wire::WhichPaperIs as Is;
        let is = Some(match self {
            Self::Admins(version) => Is::Admins(*version),
            Self::Access => Is::Access,
            Self::Pass(id) => Is::Pass(id),
        });
        Some(wire::WhichPaper { is })
    }
}

/// Another device, and what it goes by.
struct Peer {
    who: Fingerprint,
    here: Here,
    /// Its admins' version, what they said last, and the mark of both.
    has: Option<(u32, u64, u32)>,
    /// What it has not given, or what was no good, while it goes by the same.
    tried: Vec<Which>,
    /// Passes that it has and this one wants.
    offers: Vec<Known>,
}

struct Fetching {
    from: Fingerprint,
    which: Which,
    /// Four bytes of its hash, and the pieces, once the first is here.
    mark: u32,
    pieces: usize,
    bytes: Vec<u8>,
    got: usize,
    asked: u64,
    tries: u32,
}

/// Somebody new, whom an admin has given a code.
struct Invited {
    identity: Fingerprint,
    until: u64,
    /// To them, and from them: the pieces.
    letters: [Vec<Option<Vec<u8>>>; 2],
}

#[derive(Default)]
pub(crate) struct Desk {
    people: Option<(FleetId, Rc<RefCell<People>>)>,
    peers: Vec<Peer>,
    fetching: Option<Fetching>,
    tell_at: u64,
    look_at: u64,
    tick_at: u64,
    invited: Vec<Invited>,
    out: Vec<(Fingerprint, Vec<u8>)>,
    /// Something is different for those who are connected.
    pub(crate) changed: bool,
    /// They are to be kept.
    pub(crate) unsaved: bool,
    /// The machine is to be told of them.
    pub(crate) replaced: bool,
}

/// Who a request comes from.
pub(crate) enum Caller {
    Known(Who),
    /// Somebody new, who may only read and leave a letter.
    New(Fingerprint),
    /// Somebody with their backup code and no phone, who may only have what brings them back.
    #[cfg(recovery)]
    Returning(Fingerprint),
    /// One of the two that meet here, and is not let in yet.
    Meeting(Fingerprint),
}

fn mark(bytes: &[u8]) -> u32 {
    let hash = Sha256::digest(bytes);
    u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]])
}

pub(crate) fn message(say: AccessSay<'_>) -> Vec<u8> {
    let access = wire::Access { say: Some(say) }.to_bytes();
    PeerMessage {
        say: Some(PeerMessageSay::Access(&access)),
    }
    .to_bytes()
}

pub(crate) fn place(who: &Fingerprint, cell: u16) -> Here {
    Here {
        device: who.0[..8].try_into().expect("eight bytes"),
        cell,
    }
}

impl Desk {
    /// The papers of the fleet, if the device is in one.
    pub(crate) fn people(&self) -> Option<Rc<RefCell<People>>> {
        let people = self.people.as_ref().filter(|_| ON);
        people.map(|(_, people)| people.clone())
    }

    /// Keeps up with which fleet and cell the device is in.
    pub(crate) fn settle(&mut self, me: &Fingerprint, fleet: Option<&Fleet>) {
        if !ON {
            return;
        }
        let Some(fleet) = fleet else {
            if self.people.take().is_some() {
                self.peers.clear();
                self.fetching = None;
                (self.changed, self.replaced) = (true, true);
            }
            return;
        };
        let here = place(me, fleet.card.cell);
        match &self.people {
            Some((id, people)) if *id == fleet.public.id() => {
                let elsewhere = people.borrow().here() != here;
                if elsewhere {
                    people.borrow_mut().set_here(here);
                    (self.changed, self.replaced) = (true, true);
                }
            }
            _ => {
                let people = People::new(&fleet.public, here, PASSES);
                self.people = Some((fleet.public.id(), Rc::new(RefCell::new(people))));
                self.peers.clear();
                self.fetching = None;
                (self.changed, self.replaced) = (true, true);
            }
        }
    }

    fn is_new(&self, who: &Fingerprint) -> bool {
        ON && self.invited.iter().any(|new| new.identity == *who)
    }

    /// Takes a paper from an app or another device. Whoever that was does not matter.
    fn take(&mut self, bytes: &[u8]) -> Result<Taken, Refused> {
        let Some(people) = self.people() else {
            return Err(Refused::Gap);
        };
        let taken = people.borrow_mut().take(bytes);
        if taken == Ok(Taken::New) {
            self.changed();
        }
        taken
    }

    fn changed(&mut self) {
        (self.changed, self.unsaved, self.replaced) = (true, true, true);
        (self.tell_at, self.tick_at) = (0, 0);
        for peer in &mut self.peers {
            peer.tried.clear();
            // One that was wanted may have come from somebody else.
            peer.offers.clear();
        }
    }

    fn have(people: &People, there: Here, answer: bool) -> Vec<u8> {
        let (admins, access) = people.versions();
        message(AccessSay::Have(HavePapers {
            admins,
            access,
            mark: people.mark(),
            passes: people.shared_with(there).1,
            answer,
        }))
    }

    fn list(people: &People, there: Here, over: &[PassId], answer: bool) -> Vec<u8> {
        let both = people.shared_with(there).0;
        let here: Vec<u8> = both.iter().take(40).flat_map(|k| k.to_bytes()).collect();
        let over = over.iter().map(|id| Known { id: *id, serial: 0 });
        let over: Vec<u8> = over.flat_map(Known::to_bytes).collect();
        message(AccessSay::Passes(PassList {
            here: &here,
            over: &over,
            answer,
        }))
    }

    /// Hears what another device says about papers.
    pub(crate) fn receive(&mut self, from: Fingerprint, say: AccessSay<'_>) {
        let Some(people) = self.people() else {
            return;
        };
        let Some(at) = self.peers.iter().position(|peer| peer.who == from) else {
            return;
        };
        let there = self.peers[at].here;
        match say {
            AccessSay::Have(have) => {
                let peer = &mut self.peers[at];
                let has = Some((have.admins, have.access, have.mark));
                if peer.has != has {
                    peer.has = has;
                    peer.tried.clear();
                }
                let people = people.borrow();
                if have.answer {
                    self.out.push((from, Self::have(&people, there, false)));
                }
                if people.shared_with(there).1 != have.passes {
                    self.out.push((from, Self::list(&people, there, &[], true)));
                }
            }
            AccessSay::Passes(list) => {
                let theirs = list.here.as_chunks::<24>().0.iter().map(Known::from_bytes);
                let theirs: Vec<Known> = theirs.take(40).collect();
                let mut news = false;
                for over in list.over.as_chunks::<24>().0.iter().take(40) {
                    news |= people.borrow_mut().end_pass(&Known::from_bytes(over).id);
                }
                let people = people.borrow();
                let over = theirs.iter().map(|known| known.id);
                let over: Vec<PassId> = over.filter(|id| people.is_over(id)).collect();
                let peer = &mut self.peers[at];
                peer.offers = theirs.into_iter().filter(|k| people.wants(*k)).collect();
                if list.answer || !over.is_empty() {
                    self.out
                        .push((from, Self::list(&people, there, &over, false)));
                }
                if news {
                    self.changed();
                }
            }
            AccessSay::Ask(ask) => {
                let Some(which) = Which::told(ask.which) else {
                    return;
                };
                let people = people.borrow();
                let paper = match &which {
                    Which::Admins(version) => people.admins_paper(*version),
                    Which::Access => people.access_paper(),
                    Which::Pass(id) => people.pass_paper(id),
                };
                let paper = paper.unwrap_or_default();
                let piece = ask.piece as usize;
                let content = paper.chunks(PIECE).nth(piece).unwrap_or_default();
                let part = PaperPart {
                    which: which.tell(),
                    piece: ask.piece,
                    pieces: paper.len().div_ceil(PIECE) as u32,
                    mark: mark(paper),
                    content,
                };
                self.out.push((from, message(AccessSay::Part(part))));
            }
            AccessSay::Part(part) => self.part(from, &part),
            // Not for papers (`crate::deeds`).
            AccessSay::Follow(_) | AccessSay::Followed(_) => {}
        }
    }

    fn part(&mut self, from: Fingerprint, part: &PaperPart<'_>) {
        let which = Which::told(part.which);
        let Some(fetching) = &mut self.fetching else {
            return;
        };
        if fetching.from != from || which != Some(fetching.which) {
            return;
        }
        let pieces = part.pieces as usize;
        if pieces == 0 || pieces > hs_access::MAX_PAPER.div_ceil(PIECE) {
            return self.give_up();
        }
        if fetching.got > 0 && (fetching.mark, fetching.pieces) != (part.mark, pieces) {
            // It has another one by now.
            fetching.got = 0;
            fetching.bytes.clear();
            fetching.asked = 0;
            return;
        }
        if part.piece as usize != fetching.got {
            return;
        }
        (fetching.mark, fetching.pieces) = (part.mark, pieces);
        fetching.bytes.extend_from_slice(part.content);
        fetching.got += 1;
        // The next one at once.
        (fetching.asked, fetching.tries) = (0, 0);
        self.tick_at = 0;
        if fetching.got == pieces {
            let bytes = core::mem::take(&mut fetching.bytes);
            if self.take(&bytes) == Ok(Taken::New) {
                self.fetching = None;
            } else {
                self.give_up();
            }
        }
    }

    /// What was asked for does not come, or was no good: not again from the same one, as
    /// long as that goes by the same.
    fn give_up(&mut self) {
        if let Some(fetching) = self.fetching.take()
            && let Some(peer) = self.peers.iter_mut().find(|p| p.who == fetching.from)
        {
            if let Which::Pass(id) = fetching.which {
                peer.offers.retain(|known| known.id != id);
            } else {
                peer.tried.push(fetching.which);
            }
        }
    }

    /// What to ask one of the others for.
    fn next(&self, people: &People) -> Option<(Fingerprint, Which)> {
        let (admins, access) = people.versions();
        let ours = people.mark();
        self.peers.iter().find_map(|peer| {
            let (their_admins, their_access, theirs) = peer.has?;
            let same = (their_admins, their_access) == (admins, access) && theirs != ours;
            let wants = [
                (their_admins > admins).then_some(Which::Admins(admins + 1)),
                // Two of the same version: one of them counts.
                (their_admins == admins && same && admins > 0).then_some(Which::Admins(admins)),
                (their_access > access || same).then_some(Which::Access),
                peer.offers.first().map(|known| Which::Pass(known.id)),
            ];
            let mut wants = wants.into_iter().flatten();
            let which = wants.find(|which| !peer.tried.contains(which))?;
            Some((peer.who, which))
        })
    }

    /// When there is something to do again.
    pub(crate) fn next_due(&self) -> Option<u64> {
        self.people()?;
        if !self.out.is_empty() {
            return Some(0);
        }
        let asked = self.fetching.as_ref().map(|fetching| fetching.asked + WAIT);
        Some(asked.map_or(self.tick_at, |asked| self.tick_at.min(asked)))
    }

    /// `links`: those the device is linked with.
    pub(crate) fn tick(&mut self, ms: u64, links: &[(Fingerprint, u16)]) {
        self.tick_at = ms + TICK;
        self.invited.retain(|new| new.until > ms);
        let Some(people) = self.people() else {
            return;
        };
        let people = people.borrow();
        // Where no admin has ever said anything, there is nothing to tell.
        let says_something = people.versions() != (0, 0);
        let there = |peer: &Peer| links.iter().any(|(who, _)| *who == peer.who);
        self.peers.retain(there);
        for (who, cell) in links {
            let here = place(who, *cell);
            match self.peers.iter_mut().find(|peer| peer.who == *who) {
                Some(peer) => peer.here = here,
                None => {
                    self.peers.push(Peer {
                        who: *who,
                        here,
                        has: None,
                        tried: Vec::new(),
                        offers: Vec::new(),
                    });
                    if says_something {
                        self.out.push((*who, Self::have(&people, here, true)));
                    }
                }
            }
        }
        if ms >= self.tell_at {
            self.tell_at = ms + TELL_EVERY;
            for peer in self.peers.iter().filter(|_| says_something) {
                self.out
                    .push((peer.who, Self::have(&people, peer.here, false)));
            }
        }
        if let Some(fetching) = &self.fetching {
            let gone = !self.peers.iter().any(|peer| peer.who == fetching.from);
            if gone {
                self.fetching = None;
            } else if ms >= fetching.asked + WAIT && fetching.tries >= TRIES {
                self.give_up();
            }
        }
        if self.fetching.is_none()
            && let Some((from, which)) = self.next(&people)
        {
            self.fetching = Some(Fetching {
                from,
                which,
                mark: 0,
                pieces: 0,
                bytes: Vec::new(),
                got: 0,
                asked: 0,
                tries: 0,
            });
        }
        if let Some(fetching) = &mut self.fetching
            && (fetching.asked == 0 || ms >= fetching.asked + WAIT)
        {
            fetching.asked = ms.max(1);
            fetching.tries += 1;
            let ask = wire::PaperAsk {
                which: fetching.which.tell(),
                piece: fetching.got as u32,
            };
            self.out.push((fetching.from, message(AccessSay::Ask(ask))));
        }
    }

    pub(crate) fn poll(&mut self) -> Option<(Fingerprint, Vec<u8>)> {
        (!self.out.is_empty()).then(|| self.out.remove(0))
    }

    /// Looks every few seconds what time has changed. Whether to keep it. `group`: the
    /// device has one, and hears more than half of it.
    pub(crate) fn look(
        &mut self,
        ms: u64,
        unix: Option<u64>,
        group: impl FnOnce() -> (bool, bool),
    ) -> bool {
        if ms < self.look_at {
            return false;
        }
        self.look_at = ms + LOOK_EVERY;
        // Somebody's time may be over.
        self.changed = true;
        let Some(people) = self.people() else {
            return false;
        };
        let mut people = people.borrow_mut();
        if !people.is_ruled() {
            return false;
        }
        let (has, hears) = group();
        let was = people.is_apart();
        let keep = people.in_touch(has, hears, unix);
        self.replaced |= was != people.is_apart();
        unix.is_some_and(|unix| people.tidy(unix)) || keep
    }

    // ---- Letters ----

    fn invite(&mut self, ms: u64, identity: Fingerprint, seconds: u32) -> Status {
        self.invited.retain(|new| new.identity != identity);
        if seconds == 0 {
            return Status::OK;
        }
        if self.invited.len() >= INVITED {
            self.invited.remove(0);
        }
        self.invited.push(Invited {
            identity,
            until: ms + u64::from(seconds.min(INVITED_FOR)) * 1000,
            letters: [Vec::new(), Vec::new()],
        });
        Status::OK
    }

    fn letter(&mut self, letter: &Letter<'_>) -> Status {
        let (piece, pieces) = (letter.piece as usize, letter.pieces as usize);
        let new = self.invited.iter_mut();
        let Some(new) = new
            .into_iter()
            .find(|new| new.identity.0 == letter.identity)
        else {
            return Status::NOT_FOUND;
        };
        // One is enough for who they are.
        let most = if letter.from_them { 1 } else { LETTER_PIECES };
        if piece >= pieces || pieces > most || letter.content.len() > LETTER_PIECE {
            return Status::TOO_LARGE;
        }
        let there = &mut new.letters[usize::from(letter.from_them)];
        if there.len() != pieces {
            *there = alloc::vec![None; pieces];
        }
        there[piece] = Some(letter.content.to_vec());
        Status::OK
    }

    fn read_letter(&self, which: &WhichLetter<'_>) -> Vec<u8> {
        let mut new = self.invited.iter();
        let Some(new) = new.find(|new| new.identity.0 == which.identity) else {
            return status(Status::NOT_FOUND);
        };
        let there = &new.letters[usize::from(which.from_them)];
        if there.is_empty() || there.iter().any(Option::is_none) {
            return status(Status::NOT_YET);
        }
        let Some(Some(content)) = there.get(which.piece as usize) else {
            return status(Status::NOT_FOUND);
        };
        let letter = Letter {
            identity: which.identity,
            from_them: which.from_them,
            piece: which.piece,
            pieces: there.len() as u32,
            content,
        };
        done(AnswerResult::Letter(&letter.to_bytes()))
    }
}

impl Shared {
    /// The time of day in Unix milliseconds, if the device knows it.
    pub(crate) fn unix_ms(&self) -> Option<u64> {
        (self.wall_millis != 0).then_some(self.wall_millis)
    }

    /// Whether an admin has said who may do what here.
    pub(crate) fn is_ruled(&self) -> bool {
        let people = self.desk.people();
        people.is_some_and(|people| people.borrow().is_ruled())
    }

    /// Who opens a session with this identity, if they are let in.
    pub(crate) fn caller(&self, who: &Fingerprint) -> Option<Caller> {
        if self.desk.is_new(who) {
            return Some(Caller::New(*who));
        }
        let known = self.known(who).map(Caller::Known);
        #[cfg(recovery)]
        let known = known.or_else(|| {
            // Only while they may use the device themselves.
            self.known(self.recoveries.whose(who)?)?;
            Some(Caller::Returning(*who))
        });
        known.or_else(|| {
            self.known(self.meetings.whose(who, self.now_ms)?)?;
            Some(Caller::Meeting(*who))
        })
    }

    /// Who this is of those who may use the device.
    pub(crate) fn known(&self, who: &Fingerprint) -> Option<Who> {
        let people = self.desk.people();
        let people = people.as_ref().map(|people| people.borrow());
        match people.filter(|people| people.is_ruled()) {
            Some(people) => people.admits(&who.0, self.unix_ms()),
            None => (self.state.users.first() == Some(who)).then_some(Who::Owner),
        }
    }

    /// Whether somebody who is connected may what `what` asks the machine about.
    pub(crate) fn hears(
        &self,
        user: Option<&Fingerprint>,
        what: impl FnOnce(&dyn crate::Machine, &Asker<'_>) -> bool,
    ) -> bool {
        let Some(Caller::Known(who)) = user.and_then(|user| self.caller(user)) else {
            return false;
        };
        let people = self.desk.people();
        let people = people.as_ref().map(|people| people.borrow());
        let asker = crate::app::asker(people.as_deref(), who, self.unix_ms());
        match (&self.machine, asker) {
            (Some(machine), Some(asker)) => what(&**machine, &asker),
            _ => false,
        }
    }

    /// Whether it is one of the people, not a guest or an agent.
    pub(crate) fn is_person(&self, user: Option<&Fingerprint>) -> bool {
        let caller = user.and_then(|user| self.caller(user));
        matches!(caller, Some(Caller::Known(Who::Owner | Who::Person(_))))
    }
}

/// What it takes to ask for something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Need {
    /// Whoever is let in, guests too.
    Nothing,
    /// To be one of the people.
    Person,
    May(&'static str),
    /// To be an admin. Everything that is not named below, so that nothing new is open by
    /// mistake.
    Admin,
}

fn need(ask: &RequestAsk<'_>) -> Need {
    use RequestAsk as Ask;
    use hs_proto::app::How;
    match ask {
        Ask::Info | Ask::App | Ask::Addresses | Ask::Allowed | Ask::Paper(_) | Ask::UseCode(_) => {
            Need::Nothing
        }
        Ask::Lookup
        | Ask::Roots
        | Ask::Peers
        | Ask::Leader
        | Ask::Standing
        | Ask::Signer
        | Ask::Programs
        | Ask::Updates
        | Ask::UpdateRecord(_)
        | Ask::UpdatePiece(_)
        | Ask::Tailscale
        | Ask::Nearby
        | Ask::Introduce(_)
        | Ask::OwnWifi
        | Ask::VaultLog(_)
        | Ask::VaultEntry(_)
        | Ask::VaultAdd(_)
        | Ask::WhichPaper(_)
        | Ask::Recovery
        | Ask::SetRecovery(_)
        | Ask::Meet(_)
        | Ask::Letters(_)
        | Ask::Where(_)
        | Ask::Passes
        | Ask::Switch(How::REPORT) => Need::Person,
        Ask::Switch(_) => Need::May(SWITCH),
        Ask::Install(_) | Ask::Follow(_) | Ask::Call(_) => Need::May(PROGRAMS),
        Ask::Get(_)
        | Ask::Set(_)
        | Ask::Delete(_)
        | Ask::List(_)
        | Ask::Post(_)
        | Ask::Claim(_)
        | Ask::Renew(_)
        | Ask::Done(_)
        | Ask::Release(_)
        | Ask::Write(_)
        | Ask::Read(_)
        | Ask::Branches
        | Ask::Items(_) => Need::May(DATA),
        // The machine says who.
        Ask::Watch(_) => Need::Nothing,
        _ => Need::Admin,
    }
}

/// Why a request is refused, if it is.
pub(crate) fn refusal(asker: &Asker<'_>, ask: &RequestAsk<'_>) -> Option<Status> {
    match need(ask) {
        // Whoever is let in is its owner.
        _ if !ON || asker.is_admin() => None,
        Need::Nothing => None,
        Need::Person => (!asker.is_person()).then_some(Status::MAY_NOT),
        Need::May(what) => (!asker.may(what)).then_some(Status::MAY_NOT),
        Need::Admin => Some(Status::NOT_OWNER),
    }
}

/// What the device itself has to be allowed.
fn own(shared: &Shared) -> impl Iterator<Item = Permission> {
    let machine = shared.machine.is_some();
    let of = |what, title, usual| Permission { what, title, usual };
    let sees = {
        #[cfg(feature = "pictures")]
        {
            let room = shared.machine.as_ref().map(|m| m.picture_room().is_some());
            room.unwrap_or_default()
        }
        #[cfg(not(feature = "pictures"))]
        false
    };
    let all = [
        (!machine).then_some(of(SWITCH, "Switch it on and off", true)),
        sees.then_some(of(CAMERA, "See what its camera sees", true)),
        Some(of(SHARE, "Give agents and guests access", false)),
        (!machine).then_some(of(DATA, "Read and change what devices share", false)),
        (!machine && cfg!(feature = "programs")).then_some(of(
            PROGRAMS,
            "Change the programs that run on it",
            false,
        )),
    ];
    all.into_iter().flatten()
}

/// What the one who asks may, and what there is.
#[inline(never)]
fn allowed(shared: &Shared, asker: &Asker<'_>) -> Vec<u8> {
    let theirs = shared.machine.iter().flat_map(|m| m.permissions());
    let all: Vec<Told<'_>> = own(shared)
        .chain(theirs.copied())
        .map(|one| Told {
            what: one.what,
            title: one.title,
            usual: one.usual,
            may: asker.may(one.what),
        })
        .collect();
    let people = shared.desk.people();
    let people = people.as_ref().map(|people| people.borrow());
    let (admins, access) = people.as_ref().map_or((0, 0), |p| p.versions());
    let here = place(
        &shared.fingerprint,
        shared.fleet.as_ref().map_or(0, |fleet| fleet.card.cell),
    );
    // Rules are for admins to make, and codes for whoever may do what they are for.
    let events = if asker.is_admin() {
        crate::deeds::events(shared)
    } else {
        Vec::new()
    };
    let mut actions = crate::deeds::actions(shared);
    actions.retain(|offer| asker.may(offer.needs));
    let choices: Vec<Vec<Choice<'_>>> = actions
        .iter()
        .map(|offer| {
            let all = offer.choices.iter();
            all.map(|(title, with)| Choice { title, with }).collect()
        })
        .collect();
    let events: Vec<Offered<'_>> = events
        .iter()
        .map(|offer| Offered {
            what: offer.what,
            title: offer.title,
            choice: hs_proto::Repeated::default(),
        })
        .collect();
    let actions: Vec<Offered<'_>> = actions
        .iter()
        .zip(&choices)
        .map(|(offer, choices)| Offered {
            what: offer.what,
            title: offer.title,
            choice: hs_proto::Repeated::Of(choices),
        })
        .collect();
    let pass = asker.pass();
    let left = pass.as_ref().filter(|pass| pass.times != 0).map(|pass| {
        let id = pass.id.try_into().ok();
        let used = people
            .as_ref()
            .zip(id)
            .map_or(0, |(p, id)| p.times_used(&id));
        pass.times.saturating_sub(used)
    });
    let allowed = Allowed {
        ruled: people.as_ref().is_some_and(|people| people.is_ruled()),
        admin: asker.is_admin(),
        person: asker.is_person(),
        name: asker.name(),
        from: asker.for_whom().unwrap_or_default(),
        pass: pass.as_ref().map_or(&[], |pass| pass.id),
        until: pass.as_ref().map_or(0, |pass| pass.until),
        thing: asker.thing().unwrap_or_default(),
        permission: hs_proto::Repeated::Of(&all),
        event: hs_proto::Repeated::Of(&events),
        action: hs_proto::Repeated::Of(&actions),
        left,
        admins,
        access,
        mark: people.as_ref().map_or(0, |people| people.mark()),
        device: &here.device,
        cell: here.cell.into(),
    };
    done(AnswerResult::Allowed(&allowed.to_bytes()))
}

/// The requests about who may do what; `None` for any other. Whoever asks may.
#[inline(never)]
pub(crate) fn request(
    shared: &mut Shared,
    asker: &Asker<'_>,
    ask: RequestAsk<'_>,
) -> Option<Vec<u8>> {
    if !ON {
        return None;
    }
    Some(match ask {
        RequestAsk::Allowed => allowed(shared, asker),
        RequestAsk::WhichPaper(which) => {
            let which = WhichPaper::decode(which)?;
            let people = shared.desk.people();
            let people = people.as_ref().map(|people| people.borrow());
            let paper = people.as_ref().and_then(|people| match which.is? {
                WhichPaperIs::Admins(version) => people.admins_paper(version),
                WhichPaperIs::Access => people.access_paper(),
                WhichPaperIs::Pass(id) => people.pass_paper(id.try_into().ok()?),
            });
            match paper {
                Some(paper) => done(AnswerResult::Paper(paper)),
                None => status(Status::NOT_FOUND),
            }
        }
        RequestAsk::Passes => {
            let people = shared.desk.people();
            let people = people.as_ref().map(|people| people.borrow());
            let mut out = Vec::new();
            for id in people.iter().flat_map(|people| people.passes_here()) {
                let given = people.as_ref().and_then(|people| people.pass(&id));
                let theirs = |by: &[u8]| matches!(asker.who(), Who::Person(who) if who == *by);
                if asker.is_admin() || given.is_some_and(|pass| theirs(pass.by)) {
                    let used = people.as_ref().map_or(0, |people| people.times_used(&id));
                    out.extend_from_slice(&id);
                    out.extend_from_slice(&used.to_be_bytes());
                }
            }
            done(AnswerResult::Passes(&out))
        }
        RequestAsk::Invite(invite) => {
            let invite = Invite::decode(invite)?;
            let identity = Fingerprint(invite.identity.try_into().ok()?);
            status(shared.desk.invite(shared.now_ms, identity, invite.seconds))
        }
        RequestAsk::Letter(letter) => status(shared.desk.letter(&Letter::decode(letter)?)),
        RequestAsk::WhichLetter(which) => shared.desk.read_letter(&WhichLetter::decode(which)?),
        _ => return None,
    })
}

#[cfg(feature = "access")]
/// Takes a paper from an app. Not while anybody looks something up in those that are here.
pub(crate) fn paper(shared: &mut Shared, bytes: &[u8]) -> Vec<u8> {
    let outcome = shared.desk.take(bytes);
    status(match outcome {
        Ok(Taken::New) => Status::OK,
        Ok(Taken::Old) => Status::NOT_NEWER,
        Err(Refused::Broken | Refused::LocksOut) => Status::BAD_REQUEST,
        Err(Refused::NotAllowed) => Status::NOT_ALLOWED,
        Err(Refused::Gap) => Status::NOT_YET,
        Err(Refused::Elsewhere) => Status::NOT_FOR_THIS,
        Err(Refused::Full) => Status::TOO_MANY,
    })
}

/// What somebody new may ask: their own letters, and nothing else.
pub(crate) fn from_new(shared: &mut Shared, new: &Fingerprint, ask: RequestAsk<'_>) -> Vec<u8> {
    let done = match ask {
        RequestAsk::Letter(letter) => Letter::decode(letter)
            .filter(|letter| letter.identity == new.0 && letter.from_them)
            .map(|letter| status(shared.desk.letter(&letter))),
        RequestAsk::WhichLetter(which) => WhichLetter::decode(which)
            .filter(|which| which.identity == new.0 && !which.from_them)
            .map(|which| shared.desk.read_letter(&which)),
        _ => None,
    };
    done.unwrap_or_else(|| status(Status::MAY_NOT))
}
