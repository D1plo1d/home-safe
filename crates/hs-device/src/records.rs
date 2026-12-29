//! Records that the devices of a cell agree on ([`hs_cluster::ledger`]), for the
//! device's machine: which of them does what, say, each thing once
//! (`docs/protocols/records.md`).
//!
//! This carries what the ledger says between devices, keeps it in the device's flash
//! with its own data, and gives the machine what comes of it. It works only in a cell
//! of two devices or more; one that is by itself has nobody to agree with.
//!
//! A message is a [`hs_proto::cluster::RecordsMessage`] in packets of
//! [`hs_cluster::pipe`]. A statement goes before the hello that rests on it. In flash:
//!
//! ```text
//! record 06 = fleet[8] ‖ cell[2] ‖ what the ledger saves
//! record 07 = statement
//! statement = hs_card::CarryOn, signed
//! ```

use alloc::vec::Vec;

use hs_card::{CarryOn, FleetId};
use hs_cluster::Replica;
use hs_cluster::election::Election;
use hs_cluster::ledger::{Era, Ledger, Proposal};
use hs_cluster::pipe::{Event, Pipe};
use hs_crypto::identity::Fingerprint;
use hs_proto::Message as _;
use hs_proto::cluster::{PeerMessageSay, RecordsMessage, RecordsMessageSay as Say};

use crate::fleet::Fleet;
use crate::machine::{Machine, Member, Standing};
use crate::replica;

/// Kinds of records in the journal.
pub(crate) const LEDGER: u8 = 6;
pub(crate) const STATEMENT: u8 = 7;
/// How much there may be, unless the platform says otherwise.
const ROOM: usize = 8 * 1024;
/// How often the ledger is asked whether there is something to say again.
const TICK: u64 = 500;
/// Changes of the machine's that wait for an answer.
const ASKED: usize = 8;

pub(crate) struct Records {
    me: Fingerprint,
    room: usize,
    /// Which cell of which fleet it is about.
    cell: Option<(FleetId, u16)>,
    ledger: Ledger,
    pipes: Vec<(Fingerprint, Pipe)>,
    /// The statement that its era rests on, and one that another device has shown.
    /// Checked.
    statement: Option<(Era, Vec<u8>)>,
    offered: Option<(Era, Vec<u8>)>,
    unsaved_statement: bool,
    /// All that was saved is of no use any more.
    afresh: bool,
    asked_to_save: bool,
    asked: Vec<(u32, Proposal)>,
    /// Records of a cell that this device has left, that its machine is to forget.
    left: Vec<Vec<u8>>,
    /// In a cell with others.
    works: bool,
    told: Option<Option<Standing>>,
    tick_at: u64,
}

impl Records {
    pub(crate) fn new(me: Fingerprint) -> Self {
        Self {
            me,
            room: ROOM,
            cell: None,
            ledger: Ledger::new(replica(&me), ROOM),
            pipes: Vec::new(),
            statement: None,
            offered: None,
            unsaved_statement: false,
            afresh: false,
            asked_to_save: false,
            asked: Vec::new(),
            left: Vec::new(),
            works: false,
            told: None,
            tick_at: 0,
        }
    }

    /// To be called before anything else.
    pub(crate) fn set_room(&mut self, room: usize) {
        self.room = room;
        self.ledger = Ledger::new(replica(&self.me), room);
    }

    // ---- Flash ----

    /// Takes a record from the journal back.
    pub(crate) fn restore(&mut self, kind: u8, body: &[u8]) {
        match kind {
            LEDGER => {
                if let Some((id, rest)) = body.split_first_chunk::<8>()
                    && let Some((cell, saved)) = rest.split_first_chunk::<2>()
                {
                    let cell = (FleetId(*id), u16::from_be_bytes(*cell));
                    if self.cell != Some(cell) {
                        self.ledger = Ledger::new(replica(&self.me), self.room);
                        self.cell = Some(cell);
                    }
                    self.ledger.restore(saved);
                }
            }
            STATEMENT => {
                // Checked when it came. Which it is follows from the ledger's era.
                self.offered = Some((Era::default(), body.to_vec()));
            }
            _ => {}
        }
    }

    /// After all of them.
    pub(crate) fn restored(&mut self) {
        if self.ledger.era() != Era::default() {
            let statement = self.offered.take();
            self.statement = statement.map(|(_, bytes)| (self.ledger.era(), bytes));
        }
        self.offered = None;
    }

    /// Whether the platform is to be asked to save.
    pub(crate) fn asks_to_save(&mut self) -> bool {
        let unsaved = self.ledger.is_unsaved() || self.unsaved_statement || self.afresh;
        let asks = unsaved && !self.asked_to_save;
        self.asked_to_save |= asks;
        asks
    }

    /// What is to be added to the journal. `None`: all of it is to be written anew.
    pub(crate) fn changes(&self) -> Option<Vec<(u8, Vec<u8>)>> {
        if self.afresh {
            return None;
        }
        let mut out = Vec::new();
        // First, so that there is no era without one.
        if self.unsaved_statement {
            out.extend(self.stated());
        }
        if let Some((_, saved)) = self.ledger.to_save() {
            out.extend(self.about(&saved));
        }
        Some(out)
    }

    /// All of it.
    pub(crate) fn all(&self) -> impl Iterator<Item = (u8, Vec<u8>)> {
        let there = self.cell.is_some();
        self.stated()
            .into_iter()
            .chain(there.then(|| self.about(&self.ledger.snapshot())).flatten())
    }

    fn stated(&self) -> Option<(u8, Vec<u8>)> {
        let (_, bytes) = self.statement.as_ref()?;
        Some((STATEMENT, bytes.clone()))
    }

    fn about(&self, saved: &[u8]) -> Option<(u8, Vec<u8>)> {
        let (fleet, cell) = self.cell?;
        let mut body = Vec::with_capacity(10 + saved.len());
        body.extend_from_slice(&fleet.0);
        body.extend_from_slice(&cell.to_be_bytes());
        body.extend_from_slice(saved);
        Some((LEDGER, body))
    }

    /// It is all in flash now.
    pub(crate) fn saved(&mut self) {
        self.asked_to_save = false;
        self.unsaved_statement = false;
        self.afresh = false;
        self.ledger.saved();
    }

    // ---- The cell ----

    /// Who votes, for the election.
    pub(crate) fn voters(&self) -> Option<&[Replica]> {
        self.works.then(|| self.ledger.voters())
    }

    /// Votes are about something else in another era.
    pub(crate) fn era(&self) -> Option<Era> {
        self.works.then(|| self.ledger.era())
    }

    /// The one of two that has two votes.
    pub(crate) fn casting(&self) -> Option<Replica> {
        self.ledger.casting().filter(|_| self.works)
    }

    /// Whether this device and these are enough to decide something. `None`: it is not
    /// for the records to say.
    pub(crate) fn is_enough(&self, others: &[Fingerprint]) -> Option<bool> {
        let these = |voter: &Replica| others.iter().any(|other| replica(other) == *voter);
        self.works.then(|| self.ledger.is_enough(these))
    }

    /// Whether this device may stand for election.
    pub(crate) fn votes(&self) -> bool {
        !self.works || self.ledger.votes()
    }

    /// Whether a device's vote is about something else than this one's: they have gone
    /// separate ways, or this one has and does not know of the other.
    pub(crate) fn is_apart_from(&self, peer: &Fingerprint) -> bool {
        self.works && self.ledger.era_of(replica(peer)).unwrap_or_default() != self.ledger.era()
    }

    /// Looks who is in the cell, and there. `up`: whom there is a link with.
    fn settle(&mut self, fleet: Option<&Fleet>, up: &[Fingerprint], entropy: fn(&mut [u8])) {
        let Some(fleet) = fleet else {
            self.unlink(|_| false);
            self.works = false;
            return;
        };
        let cell = (fleet.public.id(), fleet.card.cell);
        if self.cell != Some(cell) {
            self.unlink(|_| false);
            if self.cell.is_some() {
                // What another cell agreed on is not for this one.
                self.afresh = true;
            }
            self.cell = Some(cell);
            let records = self.ledger.state().records.iter();
            self.left.extend(records.map(|(key, _)| key.clone()));
            self.ledger = Ledger::new(replica(&self.me), self.room);
            (self.statement, self.offered) = (None, None);
            self.asked.clear();
            self.told = None;
        }
        let me = replica(&self.me);
        // Who only helps knows nothing of what the others agree on.
        let deciders = fleet.roster.iter().flat_map(|roster| roster.deciders());
        let mut group: Vec<Replica> = deciders.copied().collect();
        // One that is alone in its cell agrees with itself, so that others can join it, and
        // other cells can rely on what it says.
        self.works = group.contains(&me);
        if !self.works {
            self.unlink(|_| false);
            return;
        }
        crate::sort_few(&mut group);
        self.ledger.set_group(&group);
        let there = |peer: &Fingerprint| up.contains(peer) && fleet.decides(peer);
        self.unlink(there);
        for peer in up.iter().filter(|peer| there(peer)) {
            if *peer != self.me && !self.pipes.iter().any(|(who, _)| who == peer) {
                let dials = self.me.0 < peer.0;
                // With what says that it is a packet.
                let most = crate::cluster::MAX_MESSAGE_LEN - 5;
                let pipe = Pipe::new(dials, most, number(entropy));
                self.pipes.push((*peer, pipe));
            }
        }
    }

    fn unlink(&mut self, stays: impl Fn(&Fingerprint) -> bool) {
        let ledger = &mut self.ledger;
        self.pipes.retain(|(peer, _)| {
            let stays = stays(peer);
            if !stays {
                ledger.unlinked(replica(peer));
            }
            stays
        });
    }

    /// An admin says that this device goes on without the others that are gone.
    pub(crate) fn carry_on(&mut self, statement: &[u8], fleet: &Fleet) -> bool {
        let Some(said) = CarryOn::verify(statement, &fleet.public) else {
            return false;
        };
        let era = self.ledger.era();
        let right = self.works
            && said.cell == fleet.card.cell
            && said.device == self.me
            && said.after == era.name
            && said.count == era.count + 1;
        if !right {
            return false;
        }
        let era = Era {
            count: said.count,
            name: said.name(fleet.public.id()),
        };
        self.statement = Some((era, statement.to_vec()));
        self.unsaved_statement = true;
        self.told = None;
        self.ledger.carry_on(era)
    }

    /// The owner says which of two goes on without the other. `false`: not now.
    pub(crate) fn prefer(&mut self, who: Member) -> bool {
        self.works && self.ledger.prefer(Replica(who))
    }

    // ---- What devices say ----

    /// A packet from a device.
    pub(crate) fn receive(
        &mut self,
        peer: Fingerprint,
        packet: &[u8],
        fleet: Option<&Fleet>,
        entropy: fn(&mut [u8]),
    ) {
        let Some(fleet) = fleet else {
            return;
        };
        let Some((_, pipe)) = self.pipes.iter_mut().find(|(who, _)| *who == peer) else {
            return;
        };
        let mut events = Vec::new();
        pipe.receive(packet, number(entropy), |event| events.push(event));
        let from = replica(&peer);
        for event in events {
            match event {
                Event::Linked => self.ledger.linked(from),
                Event::Message(message) => match said(&message) {
                    Some(Say::Statement(statement)) => self.offer(statement, fleet),
                    Some(Say::Ledger(said)) => {
                        if let Some(era) = Ledger::era_in(said)
                            && era > self.ledger.era()
                            && self.offered.as_ref().is_none_or(|(known, _)| *known != era)
                        {
                            // Nobody has said so that may.
                            continue;
                        }
                        self.ledger.receive(from, said);
                        self.note_era();
                    }
                    None => {}
                },
            }
        }
    }

    /// Another device shows why its cell has gone on.
    fn offer(&mut self, statement: &[u8], fleet: &Fleet) {
        let known = |known: &Option<(Era, Vec<u8>)>| {
            known.as_ref().is_some_and(|(_, bytes)| bytes == statement)
        };
        if known(&self.statement) || known(&self.offered) {
            return;
        }
        if let Some(said) = CarryOn::verify(statement, &fleet.public)
            && said.cell == fleet.card.cell
        {
            let era = Era {
                count: said.count,
                name: said.name(fleet.public.id()),
            };
            if era > self.ledger.era()
                && self.offered.as_ref().is_none_or(|(known, _)| era > *known)
            {
                self.offered = Some((era, statement.to_vec()));
            }
        }
    }

    /// Its era may be another now: it keeps what that rests on.
    fn note_era(&mut self) {
        let era = self.ledger.era();
        if self
            .statement
            .as_ref()
            .is_some_and(|(known, _)| *known == era)
            || era == Era::default()
        {
            return;
        }
        if self
            .offered
            .as_ref()
            .is_some_and(|(known, _)| *known == era)
        {
            self.statement = self.offered.take();
            self.unsaved_statement = true;
        }
    }

    /// Does what there is to do. `free`: what was to be sent already has gone. `kept`:
    /// there is flash for it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn tick(
        &mut self,
        now: u64,
        fleet: Option<&Fleet>,
        up: &[Fingerprint],
        free: bool,
        kept: bool,
        entropy: fn(&mut [u8]),
        election: Option<&mut Election>,
        machine: &mut dyn Machine,
        mut send: impl FnMut(&Fingerprint, &[u8]),
    ) {
        // With nowhere to keep it, nothing it says could be relied on.
        self.settle(fleet.filter(|_| kept), up, entropy);
        if self.works
            && let Some(election) = election
        {
            if let Some(term) = self.ledger.outrun() {
                election.pass(term, now);
            }
            self.ledger.elected(election.term(), election.leader());
        }
        if now >= self.tick_at && self.works {
            self.tick_at = now + TICK;
            self.ledger.tick();
        }
        self.serve(machine);
        if !free {
            return;
        }
        let pipes = &self.pipes;
        let ready = |to: Replica| {
            pipes
                .iter()
                .any(|(p, pipe)| replica(p) == to && pipe.is_idle())
        };
        // A bound, as each may be large.
        let mut said = Vec::new();
        while said.len() < 4
            && let Some((to, message)) = self.ledger.poll(ready)
        {
            said.push((to, message));
        }
        for (to, message) in said {
            let Some((_, pipe)) = self.pipes.iter_mut().find(|(p, _)| replica(p) == to) else {
                continue;
            };
            if Ledger::era_in(&message).is_some()
                && let Some((_, statement)) = &self.statement
            {
                let field = Say::STATEMENT;
                pipe.push(bytes_in(field, statement));
            }
            pipe.push(bytes_in(Say::LEDGER, &message));
        }
        for (peer, pipe) in &mut self.pipes {
            while let Some(packet) = pipe.poll(now) {
                send(peer, &bytes_in(PeerMessageSay::RECORDS, &packet));
            }
        }
    }

    /// Asks the machine what it wants, and tells it what there is.
    fn serve(&mut self, machine: &mut dyn Machine) {
        let standing = self.works.then(|| self.standing());
        if self.told.as_ref() != Some(&standing) {
            machine.standing(standing.as_ref());
            self.told = Some(standing);
        }
        for key in self.left.drain(..) {
            machine.record(&key, None);
        }
        while let Some(conflict) = self.ledger.merge_next() {
            let value = machine.merge(
                &conflict.key,
                conflict.ours.as_deref(),
                conflict.theirs.as_deref(),
            );
            self.ledger.merged(value);
        }
        while let Some((key, now)) = self.ledger.news() {
            let now = now.as_ref().map(|(value, version)| (&value[..], *version));
            machine.record(&key, now);
        }
        while let Some((id, outcome)) = self.ledger.outcome() {
            if let Some(at) = self.asked.iter().position(|(asked, _)| *asked == id) {
                let (_, proposal) = self.asked.swap_remove(at);
                machine.decided(&proposal, outcome);
            }
        }
        while self.works
            && self.asked.len() < ASKED
            && let Some(proposal) = machine.propose()
        {
            let id = self.ledger.propose(proposal.clone());
            self.asked.push((id, proposal));
        }
    }

    fn standing(&self) -> Standing {
        Standing {
            decides: self.ledger.decides(),
            alone: self.ledger.era().count,
            voters: self.ledger.voters().iter().map(|v| v.0).collect(),
            casting: self.ledger.casting().map(|v| v.0),
        }
    }

    /// For the app: the answer that says how the cell stands.
    pub(crate) fn told(&self, fleet: Option<&Fleet>, up: &[Fingerprint]) -> Vec<u8> {
        use hs_proto::app::{AnswerResult, Member as Told, Standing as State, StandingState};

        let state = match (self.works, self.ledger.decides()) {
            (false, _) => StandingState::ALONE,
            (true, false) => StandingState::UNDECIDED,
            (true, true) => StandingState::DECIDES,
        };
        let era = self.ledger.era();
        let me: Member = replica(&self.me).0;
        let members = fleet.and_then(|fleet| fleet.roster.as_ref());
        let members = members.iter().flat_map(|roster| roster.deciders());
        let members: Vec<_> = members
            .map(|member| Told {
                device: &member.0,
                linked: up.iter().any(|peer| replica(peer) == *member),
                votes: self.works && self.ledger.voters().contains(member),
                here: member.0 == me,
                goes_first: self.casting() == Some(*member),
            })
            .collect();
        crate::app::done(AnswerResult::Standing(State {
            state,
            count: era.count,
            name: &era.name,
            member: hs_proto::Repeated::Of(&members),
        }))
    }

    /// When to call [`Records::tick`] next, at the latest.
    pub(crate) fn next_due(&self) -> Option<u64> {
        if !self.works {
            return None;
        }
        let pipes = self.pipes.iter().map(|(_, pipe)| pipe.next_due());
        Some(pipes.min().unwrap_or(u64::MAX).min(self.tick_at))
    }

    /// Everything the machine has to be told again, as it is another one.
    pub(crate) fn new_machine(&mut self) {
        self.told = None;
    }
}

fn number(entropy: fn(&mut [u8])) -> u32 {
    let mut number = [0; 4];
    entropy(&mut number);
    u32::from_be_bytes(number)
}

fn said(message: &[u8]) -> Option<Say<'_>> {
    RecordsMessage::decode(message)?.say
}

/// A message with nothing in it but a field with these bytes, which may be a message
/// themselves.
fn bytes_in(field: u32, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + bytes.len());
    hs_proto::put_bytes(&mut out, field, bytes);
    out
}
