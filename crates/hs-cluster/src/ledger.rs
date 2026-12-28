//! Records that a group agrees on: each is made once, or changed only by whoever
//! has seen what it is now, whatever drops off the network.
//!
//! This is the rest of what [`crate::election`] leaves out. The elected leader puts
//! changes in order; a change counts once more than half of the voters have it.
//! Any two such halves share a device, so no two devices are ever both told that
//! they made the same record.
//!
//! **State, not a log.** There are few records, so what devices exchange is all of
//! them, with a [`Version`]: the leader's term, and how many changes it has made in
//! it. Of one term's states each is the one before with one change more. A new
//! leader asks the voters for theirs, and once it has those of more than half, its
//! own included, goes on from the one with the highest version: that has every
//! change that counted.
//!
//! **Voters** are part of the state and change one at a time, which counts once more
//! than half of the *new* voters have it. The leader makes voters of members that
//! have caught up, and takes those out that are no longer in the group. At the very
//! beginning there are none; then all of the group have to be there once, and have
//! nothing yet. Otherwise some that have just been added could think that they are the
//! group.
//!
//! **Of two, one has a second vote.** More than half of two is both, so either would
//! stop the other by being off. In a group of two one of them, the leader at the time
//! it became two, therefore has two votes of three ([`State::casting`]): it goes on
//! without the other, and the other never without it. Any two sets of devices that
//! may decide still share one. That it gets this vote, or loses it when there are
//! more than two, is a change like any other of who votes, one vote at a time: a third
//! that joins has its vote before the second one goes. While both are there a change
//! counts only once both have it, unless one does not answer for [`PATIENCE`]; so the
//! one without knows all that was decided until they lost touch.
//!
//! **Carrying on without the others.** With half of the voters or more gone nothing
//! can be decided. An admin can say then that one of those who are left carries on
//! without the others: a new [`Era`], signed, with that one as its only voter; whoever it
//! can reach joins it. If the others were only cut off and an admin did the same
//! there, there are two groups that go their own ways. When
//! devices of different eras meet, the one of the lower era hands over what it has, the
//! leader of the other merges that ([`Ledger::merge_next`]), and it joins in.
//! Nothing is thrown away unseen: what only one side changed is taken as it is, and
//! what both did is put to whoever knows what the records mean.
//!
//! No I/O of its own. Messages have to arrive in order or not at all, and
//! [`Ledger::linked`] is to be told when some may have been lost
//! ([`crate::pipe`] sees to both). Nothing that [`Ledger::poll`] gives may leave
//! before everything is saved ([`Ledger::to_save`]).

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::Replica;
use crate::small::Map;

mod wire;

/// The longest key.
pub const MAX_KEY: usize = 64;
/// The longest value.
pub const MAX_VALUE: usize = 2048;
/// Records deleted are remembered, so that merging knows of them; this many.
const DELETED: usize = 64;
/// Changes that others asked for and that wait to count.
const WAITING: usize = 64;
/// Changes for a device that does not take them, past which it gets all there is
/// instead.
const BEHIND: usize = 32;
/// How many [`Ledger::tick`]s the one of two that can go on by itself waits for the
/// other while there is a link.
pub const PATIENCE: u8 = 10;
/// How many ticks somebody's wish for who is to have the second vote is good for.
const WISH: u8 = 20;

/// Where a state is in the order of all states.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    /// The term of the leader that made it.
    pub term: u64,
    /// How many changes it had made.
    pub count: u32,
}

/// Which group this is, if it was ever told to carry on without some of it. The
/// higher number wins; of two with the same, the higher name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Era {
    /// How many times it was told so.
    pub count: u32,
    /// A hash of what the admin signed; zeros at first.
    pub name: [u8; 32],
}

/// "I follow nobody of an earlier term than this, and in this one only that device."
///
/// A device that has not heard yet that there are more voters could otherwise be
/// elected in the same term as another.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Promise {
    /// The term.
    pub term: u64,
    /// Its leader.
    pub to: Option<Replica>,
}

/// A record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// `None`: it was deleted.
    pub value: Option<Vec<u8>>,
    /// When it became so.
    pub version: Version,
}

/// All that a group agrees on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// Where it is in the order.
    pub version: Version,
    /// The last that every device of the group had, as far as is known: whatever
    /// somebody who was away brings back that is newer than this, was changed there.
    /// More than half is not enough here: what they made before they parted would look
    /// as old as what all of them know.
    pub split: Version,
    /// Who decides. None yet: everybody in the group.
    pub voters: Vec<Replica>,
    /// Whether the first of them has two votes.
    pub casting: bool,
    /// The records, deleted ones too.
    pub records: Map<Vec<u8>, Record>,
}

/// What somebody wants a record to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    /// Which.
    pub key: Vec<u8>,
    /// What it has to be now: `None` if there is not to be one.
    pub was: Option<Version>,
    /// What it is to become; `None`: deleted.
    pub value: Option<Vec<u8>>,
}

/// What became of a [`Proposal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It is so, and stays so until somebody who has seen it changes it.
    Done,
    /// It was something else by then; or it was so, but somebody has changed it since,
    /// before the answer was here.
    Changed,
    /// There is no room for more.
    Full,
}

/// What devices say to one another.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Message {
    /// "This is my era." First, and when it changes.
    Hello {
        /// Which.
        era: Era,
    },
    /// "I lead this term: what do you have?"
    Ask {
        /// The leader's term.
        term: u64,
        /// It has nothing itself: whoever has something is not to follow it.
        new: bool,
    },
    /// The answer.
    Have {
        /// The term it was asked in.
        term: u64,
        /// All of it.
        state: State,
    },
    /// "This is how it is."
    Follow {
        /// The leader's term.
        term: u64,
        /// In place of whatever there was.
        state: State,
    },
    /// One change more.
    Write {
        /// The leader's term.
        term: u64,
        /// The state after it. Its count is one more than before.
        version: Version,
        /// What changed.
        change: Change,
    },
    /// "I have saved everything up to this."
    Saved {
        /// The leader's term.
        term: u64,
        /// This.
        version: Version,
    },
    /// "Everything up to this counts."
    Counts {
        /// The leader's term.
        term: u64,
        /// This.
        version: Version,
        /// What every device of the group has saved.
        all: Version,
    },
    /// "I would like this."
    Propose {
        /// A number for the answer.
        id: u32,
        /// What.
        proposal: Proposal,
    },
    /// "Of the two of us, this one is to have the second vote." To the leader.
    Prefer {
        /// Which.
        who: Replica,
    },
    /// The answer.
    Answer {
        /// The number.
        id: u32,
        /// What became of it.
        outcome: Outcome,
    },
    /// "I am of a lower era than you. This is what I have."
    Mine {
        /// All of it.
        state: State,
    },
    /// "What you had is in this now. Join in."
    Taken {
        /// All of it: there is no moment at which that device has nothing.
        state: State,
    },
    /// "I may not follow you in this term. In this one I might."
    Later {
        /// This one.
        term: u64,
    },
}

/// A change.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Change {
    /// A record, or that it is gone.
    Record(Vec<u8>, Option<Vec<u8>>),
    /// Who decides, and whether the first of them has two votes.
    Voters(Vec<Replica>, bool),
}

/// What is to be sent. Those with a state take it when they go out: it can only have
/// become newer, and there is one copy of it.
enum Say {
    Message(Message),
    Have(u64),
    Follow(u64),
    Mine,
    Taken,
}

/// What of the state is not saved.
#[derive(PartialEq, Eq)]
enum Unsaved {
    Nothing,
    /// These records, and what goes with them.
    Some(Vec<Vec<u8>>),
    All,
}

/// A change that the leader has made and that does not count yet.
struct Waiting {
    version: Version,
    /// Who asked, and the number for the answer. `None`: this device.
    asked: Option<(Option<Replica>, u32, Outcome)>,
}

/// A device of a lower era whose state is in this one.
struct Taken {
    who: Replica,
    /// Which state of its own that was. It can have gone on since, if it did not hear
    /// that it was taken.
    had: Version,
    /// It is told to join in once everything up to this counts; `None`: it has been.
    told_at: Option<Version>,
}

/// Records that differ.
type Different = VecDeque<(Vec<u8>, Record)>;

struct Leading {
    term: u64,
    /// What the voters had when it began; `None` once it has gone on from there.
    gathered: Option<Vec<(Replica, State)>>,
    /// What each has saved, of those that follow it.
    saved: Vec<(Replica, Version)>,
    /// Those of them that something new was sent to, and for how long they have saved
    /// nothing since.
    late: Vec<(Replica, u8)>,
    waiting: VecDeque<Waiting>,
    /// What a device of a lower era had, still to be merged, and that device once
    /// all of it is.
    merging: Option<(Replica, Version, Different)>,
    taken: Vec<Taken>,
}

/// A difference between two groups that both went on: what to make of it?
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    /// Which record.
    pub key: Vec<u8>,
    /// What it is here.
    pub ours: Option<Vec<u8>>,
    /// What it is there.
    pub theirs: Option<Vec<u8>>,
}

/// A record's key, and what it is by now: its value and when it became so.
pub type News = (Vec<u8>, Option<(Vec<u8>, Version)>);

/// One device's part.
pub struct Ledger {
    me: Replica,
    era: Era,
    state: State,
    /// Whom this device follows, and nobody of an earlier term.
    promise: Promise,
    /// Everything up to this counts, as far as it knows.
    counts: Version,
    leading: Option<Leading>,
    leader: Option<Replica>,
    /// Members of the group, this device included.
    group: Vec<Replica>,
    /// Those there is a link with, and their era once they have said it.
    links: Vec<(Replica, Option<Era>)>,
    /// It has handed over what it has to a group of a higher era.
    handing: Option<Replica>,
    /// Keys changed that do not count yet, or have not been told of.
    changed: Vec<Vec<u8>>,
    mine: VecDeque<(u32, Proposal)>,
    outcomes: VecDeque<(u32, Outcome)>,
    next_id: u32,
    /// Who is to have the second vote, and how long ago somebody said so.
    wish: Option<(Replica, u8)>,
    room: usize,
    unsaved: Unsaved,
    /// A term that somebody has promised to follow nobody before.
    later: u64,
    outbox: VecDeque<(Replica, Say)>,
}

fn term_of(message: &Message) -> u64 {
    match message {
        Message::Ask { term, .. } | Message::Follow { term, .. } => *term,
        _ => 0,
    }
}

/// Whether those are more than half of the votes. `casting`: the first voter has two.
fn enough(voters: &[Replica], casting: bool, mut these: impl FnMut(&Replica) -> bool) -> bool {
    let votes = |i: usize| 1 + usize::from(casting && i == 0);
    let all: usize = (0..voters.len()).map(votes).sum();
    let of = |(i, voter)| if these(voter) { votes(i) } else { 0 };
    let these: usize = voters.iter().enumerate().map(of).sum();
    these * 2 > all
}

/// How many votes are given or taken away between the two. With more than one, those who
/// were enough before and those who are after could have nobody in common.
fn votes_changed(before: &[Replica], casting: bool, after: &[Replica], casting_after: bool) -> u32 {
    let votes = |voters: &[Replica], casting: bool, who: &Replica| {
        let at = voters.iter().position(|voter| voter == who);
        at.map_or(0, |at| 1 + u32::from(casting && at == 0))
    };
    let left = before.iter().filter(|voter| !after.contains(voter));
    let all = after.iter().chain(left);
    all.map(|who| votes(before, casting, who).abs_diff(votes(after, casting_after, who)))
        .sum()
}

impl State {
    /// About how many bytes it takes.
    pub fn size(&self) -> usize {
        let records = self
            .records
            .iter()
            .map(|(key, record)| 16 + key.len() + record.value.as_ref().map_or(0, Vec::len));
        records.sum()
    }

    fn apply(&mut self, version: Version, change: &Change) {
        self.version = version;
        match change {
            Change::Voters(voters, casting) => {
                self.voters.clone_from(voters);
                self.casting = *casting;
            }
            Change::Record(key, value) => {
                let record = Record {
                    value: value.clone(),
                    version,
                };
                self.records.insert(key.clone(), record);
                if value.is_none() {
                    self.tidy();
                }
            }
        }
    }

    /// Forgets the records that were deleted longest ago.
    fn tidy(&mut self) {
        let gone = |state: &Self| {
            let all = || state.records.iter().filter(|(_, r)| r.value.is_none());
            let first = || all().min_by_key(|(_, r)| r.version).map(|(k, _)| k.clone());
            (all().count() > DELETED).then(first).flatten()
        };
        while let Some(key) = gone(self) {
            self.records.remove(&key);
        }
    }
}

impl Ledger {
    /// One with nothing in it. `room`: how many bytes of records at most.
    pub fn new(me: Replica, room: usize) -> Self {
        Self {
            me,
            era: Era::default(),
            state: State::default(),
            promise: Promise::default(),
            counts: Version::default(),
            leading: None,
            leader: None,
            group: Vec::new(),
            links: Vec::new(),
            handing: None,
            changed: Vec::new(),
            mine: VecDeque::new(),
            outcomes: VecDeque::new(),
            wish: None,
            next_id: 0,
            room,
            unsaved: Unsaved::Nothing,
            later: 0,
            outbox: VecDeque::new(),
        }
    }

    /// Goes on from what was saved: to be called with each part of it, in order, before
    /// anything else.
    pub fn restore(&mut self, saved: &[u8]) {
        let mut state = core::mem::take(&mut self.state);
        if let Some((era, promise)) = wire::restore(saved, &mut state) {
            (self.era, self.promise) = (era, promise);
        }
        self.state = state;
        self.changed = self.state.records.iter().map(|(k, _)| k.clone()).collect();
        // It has it, and mostly it counted: the leader says so again.
        self.counts = Version::default();
    }

    /// Whether something is to be saved.
    pub fn is_unsaved(&self) -> bool {
        self.unsaved != Unsaved::Nothing
    }

    /// What is to be saved, if anything, and whether it takes the place of all that was
    /// saved before; otherwise it goes after that. Call [`Ledger::saved`] then.
    pub fn to_save(&self) -> Option<(bool, Vec<u8>)> {
        match &self.unsaved {
            Unsaved::Nothing => None,
            Unsaved::Some(keys) => {
                let some = wire::save_some(self.era, self.promise, &self.state, keys);
                Some((false, some))
            }
            Unsaved::All => Some((true, self.snapshot())),
        }
    }

    /// All there is to save, whether it is already or not.
    pub fn snapshot(&self) -> Vec<u8> {
        wire::save_all(self.era, self.promise, &self.state)
    }

    /// All of it is saved.
    pub fn saved(&mut self) {
        self.unsaved = Unsaved::Nothing;
        self.count();
    }

    /// Something else than a record is to be saved.
    fn unsave(&mut self) {
        if self.unsaved == Unsaved::Nothing {
            self.unsaved = Unsaved::Some(Vec::new());
        }
    }

    fn say(&mut self, to: Replica, message: Message) {
        self.outbox.push_back((to, Say::Message(message)));
    }

    /// The state, whether it counts or not.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Its era.
    pub fn era(&self) -> Era {
        self.era
    }

    /// Who decides.
    pub fn voters(&self) -> &[Replica] {
        if self.state.voters.is_empty() {
            &self.group
        } else {
            &self.state.voters
        }
    }

    /// The one of them that has two votes, if one has: it can decide without the other.
    pub fn casting(&self) -> Option<Replica> {
        let first = self.state.voters.first().copied();
        first.filter(|_| self.state.casting)
    }

    /// Whether this device and `others` have more than half of the votes.
    pub fn is_enough(&self, others: impl Fn(&Replica) -> bool) -> bool {
        let these = |voter: &Replica| *voter == self.me || others(voter);
        enough(self.voters(), self.state.casting, these)
    }

    /// Whether this device's vote counts.
    pub fn votes(&self) -> bool {
        self.voters().contains(&self.me) && self.handing.is_none()
    }

    /// Whether this device goes on in the same era as another, so that their votes
    /// are about the same thing.
    pub fn is_with(&self, peer: Replica) -> bool {
        self.links
            .iter()
            .any(|(who, era)| *who == peer && *era == Some(self.era))
    }

    /// Whether something can be decided now, as far as this device knows: somebody
    /// leads who has shown that more than half follow.
    pub fn decides(&self) -> bool {
        let term = match &self.leading {
            Some(leading) => leading.term,
            None if self.leader.is_some_and(|leader| self.is_with(leader)) => self.promise.term,
            None => return false,
        };
        self.counts.count > 0 && self.counts.term == term && self.state.version.term == term
    }

    /// The era of a device there is a link with, once it has said it.
    pub fn era_of(&self, peer: Replica) -> Option<Era> {
        let (_, era) = self.links.iter().find(|(who, _)| *who == peer)?;
        *era
    }

    // ---- What goes on around it ----

    /// Who is in the group, this device included.
    pub fn set_group(&mut self, group: &[Replica]) {
        if self.group != group {
            self.group = group.to_vec();
            self.voters_as_group();
        }
    }

    /// There is a new link with a device of the group: whatever was said before may
    /// not have arrived.
    pub fn linked(&mut self, peer: Replica) {
        self.unlinked(peer);
        self.links.push((peer, None));
        self.say(peer, Message::Hello { era: self.era });
    }

    /// And one that is gone.
    pub fn unlinked(&mut self, peer: Replica) {
        self.links.retain(|(who, _)| *who != peer);
        self.outbox.retain(|(to, _)| *to != peer);
        if self.handing == Some(peer) {
            self.handing = None;
        }
        if let Some(leading) = &mut self.leading {
            leading.saved.retain(|(who, _)| *who != peer);
            leading.late.retain(|(who, _)| *who != peer);
            // If it started anew, the same number is of another question now. If not,
            // it asks again.
            for waiting in &mut leading.waiting {
                let theirs = |(who, _, _): &(Option<Replica>, u32, Outcome)| *who == Some(peer);
                if waiting.asked.as_ref().is_some_and(theirs) {
                    waiting.asked = None;
                }
            }
            // It may go on by itself for a while and hand over more then.
            leading.taken.retain(|taken| taken.who != peer);
            if leading
                .merging
                .as_ref()
                .is_some_and(|(who, _, _)| *who == peer)
            {
                leading.merging = None;
            }
            if let Some(gathered) = &mut leading.gathered {
                gathered.retain(|(who, _)| *who != peer);
            }
        }
    }

    /// The term that the next leader has to be past, if this one is not: the election
    /// is to be told ([`crate::election::Election::pass`]).
    pub fn outrun(&mut self) -> Option<u64> {
        let later = core::mem::take(&mut self.later);
        (later > 0).then_some(later)
    }

    /// What the election says: the term, and who leads it, if that is known. Every
    /// device of the group takes part in it, those that have no vote yet too, as the
    /// others may know already that they do; but only one that
    /// [votes](Ledger::votes) stands.
    pub fn elected(&mut self, term: u64, leader: Option<Replica>) {
        if leader.is_none() && !self.voters().contains(&self.me) {
            // Leaders say so only to voters.
            return;
        }
        self.leader = leader;
        let lead = leader == Some(self.me) && self.votes();
        if !lead {
            // Whoever asked it asks the next one.
            self.leading = None;
            return;
        }
        let leads = |leading: &Leading| leading.term == term;
        if self.leading.as_ref().is_some_and(leads) {
            return;
        }
        if !self.may_follow(term, self.me) {
            // It has promised to follow somebody else since.
            self.later = self.later.max(self.no_earlier_than(term));
            return;
        }
        if term > 0 && self.state.version.term == term {
            // It has led this one already, and stepped aside for another group since.
            // What it writes now may not look like what it wrote then.
            self.later = term + 1;
            return;
        }
        self.leading = None;
        self.follow(term, self.me);
        self.leading = Some(Leading {
            term,
            gathered: Some(Vec::new()),
            saved: Vec::new(),
            late: Vec::new(),
            waiting: VecDeque::new(),
            merging: None,
            taken: Vec::new(),
        });
        let new = self.is_new();
        for i in 0..self.links.len() {
            if self.links[i].1 == Some(self.era) {
                let to = self.links[i].0;
                self.say(to, Message::Ask { term, new });
            }
        }
        self.go_on();
    }

    /// Follows only this leader in this term, itself perhaps, and nobody of an earlier
    /// one.
    fn follow(&mut self, term: u64, leader: Replica) {
        if self.leading.as_ref().is_some_and(|l| l.term != term) {
            self.leading = None;
        }
        let to = Some(leader);
        let promise = Promise { term, to };
        if promise != self.promise {
            self.promise = promise;
            self.unsave();
        }
    }

    /// Whether it may. One that has nothing yet may follow anybody: what it promised
    /// was to nobody that could decide.
    fn may_follow(&self, term: u64, leader: Replica) -> bool {
        let Promise { term: least, to } = self.promise;
        term > least || term == least && to.is_none_or(|to| to == leader) || self.is_new()
    }

    /// The term that somebody it may not follow in this one has to get to, at least.
    fn no_earlier_than(&self, term: u64) -> u64 {
        self.promise.term.max(term + 1)
    }

    /// Whether it has nothing yet that anybody agreed on.
    fn is_new(&self) -> bool {
        self.state.version == Version::default()
    }

    /// Takes another state in place of its own.
    fn replace(&mut self, state: State) {
        let old = core::mem::replace(&mut self.state, state);
        let differs = |a: &State, b: &State, changed: &mut Vec<Vec<u8>>| {
            for (key, record) in a.records.iter() {
                if b.records.get(key) != Some(record) && !changed.contains(key) {
                    changed.push(key.clone());
                }
            }
        };
        differs(&old, &self.state, &mut self.changed);
        differs(&self.state, &old, &mut self.changed);
        self.unsaved = Unsaved::All;
    }

    /// An admin says that this device decides by itself from now on, in a new era. The
    /// others that it can reach join it then one after the other, and get their votes
    /// back. Whether that is news.
    pub fn carry_on(&mut self, era: Era) -> bool {
        if era <= self.era {
            return false;
        }
        self.era = era;
        // What it was about to say was about the one before.
        self.outbox.clear();
        // Whatever it led before is over: versions go on from here.
        self.promise = Promise {
            term: self.promise.term + 1,
            to: Some(self.me),
        };
        self.counts = Version::default();
        self.state.voters = alloc::vec![self.me];
        self.state.casting = false;
        self.wish = None;
        self.leading = None;
        self.leader = None;
        self.handing = None;
        self.unsave();
        let peers: Vec<Replica> = self.links.iter().map(|(peer, _)| *peer).collect();
        for peer in peers {
            self.say(peer, Message::Hello { era });
        }
        true
    }

    // ---- What devices say ----

    /// What there is to send, once everything is saved, to a device that is `ready` for
    /// more: what is for the others waits, and takes no room until then.
    pub fn poll(&mut self, ready: impl Fn(Replica) -> bool) -> Option<(Replica, Vec<u8>)> {
        while !self.is_unsaved() {
            let at = self.outbox.iter().position(|(to, _)| ready(*to))?;
            let (to, say) = self.outbox.remove(at)?;
            let state = &self.state;
            let bytes = match say {
                Say::Message(message) => message.to_bytes(),
                // To somebody it follows no more, it does not say so.
                Say::Have(term) if term != self.promise.term && !self.is_new() => continue,
                Say::Follow(term) if term != self.promise.term => continue,
                Say::Have(term) => wire::with_state(wire::HAVE, Some(term), state),
                Say::Follow(term) => wire::with_state(wire::FOLLOW, Some(term), state),
                Say::Mine => wire::with_state(wire::MINE, None, state),
                Say::Taken => wire::with_state(wire::TAKEN, None, state),
            };
            return Some((to, bytes));
        }
        None
    }

    /// The era in a message, if it is the one that says so. A higher one than this
    /// device's is to be let through only if an admin has signed it.
    pub fn era_in(message: &[u8]) -> Option<Era> {
        wire::hello(message)
    }

    /// A message from a device of the group.
    pub fn receive(&mut self, from: Replica, message: &[u8]) {
        let Some(message) = Message::from_bytes(message) else {
            return;
        };
        if let Message::Hello { era } = message {
            for (who, theirs) in &mut self.links {
                if *who == from {
                    *theirs = Some(era);
                }
            }
            match era.cmp(&self.era) {
                core::cmp::Ordering::Equal => {
                    if let Some(leading) = &self.leading {
                        let (term, new) = (leading.term, self.is_new());
                        self.say(from, Message::Ask { term, new });
                    } else if self.leader == Some(from) {
                        self.ask_again();
                    }
                }
                // The other group is the one that goes on: this device decides
                // nothing more.
                core::cmp::Ordering::Greater => {
                    self.leading = None;
                    self.handing = Some(from);
                    self.outbox.push_back((from, Say::Mine));
                }
                core::cmp::Ordering::Less => {}
            }
            return;
        }
        let same = self.is_with(from);
        match message {
            Message::Mine { state } if self.era_of(from).is_some_and(|era| era < self.era) => {
                self.take_in(from, state);
            }
            Message::Taken { state } if self.handing == Some(from) => {
                // From now on it is of that era, and what it promised in its own is
                // over. It decides nothing before it is among the voters there.
                self.handing = None;
                self.era = self.era_of(from).unwrap_or(self.era);
                self.outbox.clear();
                self.promise = Promise {
                    term: state.version.term,
                    to: Some(from),
                };
                self.leader = None;
                self.replace(state);
                self.counts = Version::default();
                let peers: Vec<Replica> = self.links.iter().map(|(peer, _)| *peer).collect();
                for peer in peers {
                    let era = self.era;
                    self.say(peer, Message::Hello { era });
                }
            }
            _ if !same || self.handing.is_some() => {}
            Message::Ask { new: true, .. } if !self.is_new() => {}
            Message::Ask { .. } | Message::Follow { .. }
                if !self.may_follow(term_of(&message), from) =>
            {
                let term = self.no_earlier_than(term_of(&message));
                self.say(from, Message::Later { term });
            }
            Message::Ask { term, .. } => {
                self.follow(term, from);
                self.outbox.push_back((from, Say::Have(term)));
            }
            Message::Have { term, state } => {
                let Some(leading) = self.leading.as_mut().filter(|l| l.term == term) else {
                    return;
                };
                match &mut leading.gathered {
                    Some(gathered) => {
                        gathered.retain(|(who, _)| *who != from);
                        gathered.push((from, state));
                        self.go_on();
                    }
                    None => self.bring_up(from),
                }
            }
            Message::Later { term } => self.later = self.later.max(term),
            Message::Follow { term, state } => {
                self.follow(term, from);
                self.leader = Some(from);
                let version = state.version;
                self.replace(state);
                self.counts = Version::default();
                self.say(from, Message::Saved { term, version });
                self.ask_again();
            }
            Message::Write {
                term,
                version,
                change,
            } if term == self.promise.term && self.promise.to == Some(from) => {
                let next = Version {
                    term,
                    count: self.state.version.count + 1,
                };
                if self.state.version.term != term || version != next {
                    return;
                }
                self.apply(version, &change);
                self.say(from, Message::Saved { term, version });
            }
            Message::Saved { term, version } => {
                let Some(leading) = self.leading.as_mut().filter(|l| l.term == term) else {
                    return;
                };
                if let Some((_, saved)) = leading.saved.iter_mut().find(|(who, _)| *who == from) {
                    let first = *saved == Version::default();
                    if version > *saved {
                        leading.late.retain(|(who, _)| *who != from);
                    }
                    *saved = version.max(*saved);
                    self.count();
                    if first && self.counts.term == term {
                        let (version, all) = (self.counts, self.state.split);
                        let counts = Message::Counts { term, version, all };
                        self.say(from, counts);
                    }
                }
            }
            Message::Counts { term, version, all }
                if term == self.promise.term && self.state.version.term == term =>
            {
                self.counts = self.counts.max(version);
                self.state.split = self.state.split.max(all);
            }
            Message::Propose { id, proposal } => self.decide(Some(from), id, &proposal),
            Message::Prefer { who } => {
                self.wish = Some((who, 0));
                self.voters_as_group();
            }
            Message::Answer { id, outcome } => self.answered(id, outcome),
            _ => {}
        }
    }

    fn apply(&mut self, version: Version, change: &Change) {
        self.state.apply(version, change);
        self.unsave();
        if let Change::Record(key, _) = change {
            if !self.changed.contains(key) {
                self.changed.push(key.clone());
            }
            if let Unsaved::Some(keys) = &mut self.unsaved
                && !keys.contains(key)
            {
                keys.push(key.clone());
            }
        }
    }

    // ---- Leading ----

    /// Goes on from the newest state there is, once more than half of its voters
    /// have said what they have.
    fn go_on(&mut self) {
        let Some(leading) = &mut self.leading else {
            return;
        };
        let Some(gathered) = &leading.gathered else {
            return;
        };
        let newest = gathered
            .iter()
            .max_by_key(|(_, state)| state.version)
            .filter(|(_, state)| state.version > self.state.version)
            .map(|(_, state)| state.clone());
        let state = newest.as_ref().unwrap_or(&self.state);
        // Its voters are the ones to ask, and may be others than those before.
        let voters = if state.voters.is_empty() {
            &self.group
        } else {
            &state.voters
        };
        let casting = state.casting;
        let heard = |v: &Replica| *v == self.me || gathered.iter().any(|(who, _)| who == v);
        let go = if state.voters.is_empty() {
            voters.iter().all(heard)
        } else {
            enough(voters, casting, heard)
        };
        if !go {
            return;
        }
        if !voters.contains(&self.me) {
            // It should not lead.
            self.leading = None;
            return;
        }
        let voters = voters.clone();
        let term = leading.term;
        leading.gathered = None;
        if let Some(state) = newest {
            self.replace(state);
        }
        self.state.version = Version { term, count: 1 };
        self.state.voters = voters;
        self.state.casting = casting;
        self.unsave();
        let peers: Vec<Replica> = self.links.iter().map(|(peer, _)| *peer).collect();
        for peer in peers {
            if self.is_with(peer) {
                self.bring_up(peer);
            }
        }
        self.voters_as_group();
        self.ask_again();
    }

    /// Gives a device all there is; from then on it gets every change.
    fn bring_up(&mut self, peer: Replica) {
        let Some(leading) = &mut self.leading else {
            return;
        };
        let term = leading.term;
        leading.saved.retain(|(who, _)| *who != peer);
        leading.saved.push((peer, Version::default()));
        self.outbox.push_back((peer, Say::Follow(term)));
    }

    /// Makes a change, as the leader.
    fn write(&mut self, change: Change, asked: Option<(Option<Replica>, u32, Outcome)>) {
        let Some(leading) = &mut self.leading else {
            return;
        };
        let term = leading.term;
        let version = Version {
            term,
            count: self.state.version.count + 1,
        };
        leading.waiting.push_back(Waiting { version, asked });
        for (peer, _) in &leading.saved {
            let is_write = |(to, say): &(Replica, Say)| {
                to == peer && matches!(say, Say::Message(Message::Write { .. }))
            };
            if self.outbox.iter().filter(|out| is_write(out)).count() >= BEHIND {
                self.outbox.retain(|out| !is_write(out));
                self.outbox.push_back((*peer, Say::Follow(term)));
                continue;
            }
            let change = change.clone();
            let write = Message::Write {
                term,
                version,
                change,
            };
            self.outbox.push_back((*peer, Say::Message(write)));
        }
        self.apply(version, &change);
    }

    /// Finds out what counts by now, and tells whoever waits for it.
    fn count(&mut self) {
        if self.is_unsaved() {
            return;
        }
        let me = self.me;
        let Some(leading) = &mut self.leading else {
            return;
        };
        if leading.gathered.is_some() {
            return;
        }
        let has = |member: &Replica| {
            if *member == me {
                return self.state.version;
            }
            let theirs = leading.saved.iter().find(|(who, _)| who == member);
            theirs.map_or(Version::default(), |(_, version)| *version)
        };
        // The newest that those who have it are enough for.
        let (voters, casting) = (&self.state.voters, self.state.casting);
        let more_than_half = |least: &Version| enough(voters, casting, |v| has(v) >= *least);
        let newest = voters.iter().map(has).filter(more_than_half).max();
        let mut counts = newest.unwrap_or_default();
        if casting {
            // One could be enough. The other is to have it all the same, if it is there.
            let given_up = |who: &Replica| {
                let late = leading.late.iter();
                late.clone()
                    .any(|(l, ticks)| l == who && *ticks >= PATIENCE)
            };
            let there = |(who, _): &&(Replica, Version)| voters.contains(who) && !given_up(who);
            let theirs = leading
                .saved
                .iter()
                .filter(there)
                .map(|(_, version)| *version);
            counts = counts.min(theirs.min().unwrap_or(counts));
        }
        if counts.term != leading.term {
            return;
        }
        // It need not be written down at once: an earlier one is as true.
        let all = self.group.iter().map(has).min().unwrap_or_default();
        let news = counts > self.counts || self.counts.term != counts.term;
        let split = self.state.split.max(all);
        if !news && (split == self.state.split || split != counts) {
            return;
        }
        self.counts = counts;
        self.state.split = split;
        let term = leading.term;
        for (peer, _) in &leading.saved {
            let (version, all) = (counts, split);
            self.outbox
                .push_back((*peer, Say::Message(Message::Counts { term, version, all })));
        }
        let mut answers = Vec::new();
        while leading
            .waiting
            .front()
            .is_some_and(|waiting| waiting.version <= counts)
        {
            if let Some(waiting) = leading.waiting.pop_front()
                && let Some(asked) = waiting.asked
            {
                answers.push(asked);
            }
        }
        for taken in &mut leading.taken {
            if taken.told_at.is_some_and(|version| version <= counts) {
                taken.told_at = None;
                self.outbox.push_back((taken.who, Say::Taken));
            }
        }
        for (who, id, outcome) in answers {
            self.answer(who, id, outcome);
        }
        self.voters_as_group();
    }

    /// Makes voters of members that have caught up, and takes those out that are not
    /// in the group any more; and gives one of two a second vote, or takes it away. One
    /// vote more or less at a time, each once the one before counts: then more than half
    /// of the votes before and more than half of those after share a device.
    fn voters_as_group(&mut self) {
        if self.is_unsaved() || self.counts != self.state.version || self.group.is_empty() {
            return;
        }
        let Some(leading) = &self.leading else {
            return;
        };
        if leading.gathered.is_some() {
            return;
        }
        let voters = &self.state.voters;
        let new = self.group.iter().find(|member| {
            !voters.contains(member)
                && leading
                    .saved
                    .iter()
                    .any(|(who, version)| who == *member && *version == self.state.version)
        });
        let gone = voters.iter().find(|voter| !self.group.contains(voter));
        let mut casting = self.state.casting;
        let mut voters = voters.clone();
        // (It can lead and have no vote, if it has just taken itself out.)
        let two =
            self.group.len() == 2 && self.group.contains(&self.me) && voters.contains(&self.me);
        // Somebody would like the other one to have the second vote.
        let wish = self.wish.map(|(who, _)| who);
        let wish = wish.filter(|who| two && voters.len() == 2 && voters.contains(who));
        if casting && gone == voters.first() {
            casting = false;
        } else if casting && wish.is_some_and(|who| voters.first() != Some(&who)) {
            // It is taken from the one first. Until the other has it both are needed, so
            // not unless both are there.
            let there = |(who, version): &(Replica, Version)| {
                voters.contains(who) && *version == self.state.version
            };
            if !leading.saved.iter().any(there) {
                return;
            }
            casting = false;
        } else if two && !casting {
            // Before anybody goes, so that whoever is left of the two is enough.
            let first = wish.unwrap_or(self.me);
            voters.retain(|voter| *voter != first);
            voters.insert(0, first);
            casting = true;
        } else if let Some(gone) = gone.filter(|_| voters.len() > 1) {
            let gone = *gone;
            voters.retain(|voter| *voter != gone);
        } else if let Some(new) = new {
            voters.push(*new);
        } else if casting && !two && voters.len() == self.group.len() {
            casting = false;
        } else {
            return;
        }
        if votes_changed(&self.state.voters, self.state.casting, &voters, casting) == 1 {
            self.write(Change::Voters(voters, casting), None);
        }
    }

    /// Decides on a proposal, if it leads. The answer waits until all that it rests
    /// on counts.
    fn decide(&mut self, who: Option<Replica>, id: u32, proposal: &Proposal) {
        let Some(leading) = &mut self.leading else {
            return;
        };
        let asked = |w: &Waiting| w.asked.is_some_and(|(a, i, _)| (a, i) == (who, id));
        if leading.gathered.is_some()
            || leading.waiting.len() >= WAITING
            || leading.waiting.iter().any(asked)
        {
            // It is asked again.
            return;
        }
        let now = self.state.records.get(&proposal.key);
        let there = now.filter(|record| record.value.is_some());
        let outcome = if there.map(|record| &record.value) == Some(&proposal.value)
            || there.is_none() && proposal.value.is_none()
        {
            // So it is, perhaps from the same proposal the first time.
            Outcome::Done
        } else if there.map(|record| record.version) != proposal.was {
            Outcome::Changed
        } else {
            let more = proposal.value.as_ref().map_or(0, Vec::len) + proposal.key.len() + 16;
            let fits = proposal.key.len() <= MAX_KEY
                && proposal.value.as_ref().is_none_or(|v| v.len() <= MAX_VALUE)
                && (proposal.value.is_none() || self.state.size() + more <= self.room);
            if fits {
                let change = Change::Record(proposal.key.clone(), proposal.value.clone());
                self.write(change, Some((who, id, Outcome::Done)));
                return;
            }
            Outcome::Full
        };
        if self.counts == self.state.version {
            self.answer(who, id, outcome);
        } else {
            let version = self.state.version;
            leading.waiting.push_back(Waiting {
                version,
                asked: Some((who, id, outcome)),
            });
        }
    }

    fn answer(&mut self, who: Option<Replica>, id: u32, outcome: Outcome) {
        match who {
            None => self.answered(id, outcome),
            Some(peer) => self.say(peer, Message::Answer { id, outcome }),
        }
    }

    // ---- Asking ----

    /// Would like a record to be something. [`Ledger::outcome`] says what became of
    /// it, however long that takes, with the number this returns.
    pub fn propose(&mut self, proposal: Proposal) -> u32 {
        self.next_id = self.next_id.wrapping_add(1);
        self.mine.push_back((self.next_id, proposal));
        self.ask_again();
        self.next_id
    }

    /// Does not wait for an answer any more. It may still happen.
    pub fn drop_proposal(&mut self, id: u32) {
        self.mine.retain(|(mine, _)| *mine != id);
    }

    fn ask_again(&mut self) {
        let proposals: Vec<_> = self.mine.iter().cloned().collect();
        for (id, proposal) in proposals {
            if self.leading.is_some() {
                self.decide(None, id, &proposal);
            } else if let Some(leader) = self.leader
                && self.is_with(leader)
                && self.handing.is_none()
            {
                self.say(leader, Message::Propose { id, proposal });
            }
        }
    }

    /// Of a group of two, this one is to have the [second vote](State::casting) from now
    /// on. `false`: not now. Both have to be there, as it is taken from the one before
    /// the other gets it; should they lose touch in that moment, neither can go on
    /// without the other. Look at [`Ledger::casting`] for what came of it: it takes a
    /// moment, and if something breaks meanwhile nothing may.
    pub fn prefer(&mut self, who: Replica) -> bool {
        let voters = self.voters();
        let there = |voter: &Replica| *voter == self.me || self.is_with(*voter);
        let two = self.group.len() == 2 && voters.len() == 2;
        if !two || !voters.contains(&who) || !voters.iter().all(there) || !self.decides() {
            return false;
        }
        self.wish = Some((who, 0));
        self.wish_again();
        self.voters_as_group();
        true
    }

    /// Tells the leader, until it is so or was too long ago.
    fn wish_again(&mut self) {
        let Some((who, ticks)) = self.wish else {
            return;
        };
        if self.casting() == Some(who) || ticks >= WISH {
            self.wish = None;
            return;
        }
        self.wish = Some((who, ticks + 1));
        if self.leading.is_none()
            && let Some(leader) = self.leader
            && self.is_with(leader)
            && self.handing.is_none()
        {
            self.say(leader, Message::Prefer { who });
        }
    }

    /// To be called now and then: asks again for what has no answer.
    pub fn tick(&mut self) {
        self.ask_again();
        if let Some(leading) = &mut self.leading {
            for (who, version) in &leading.saved {
                if *version == self.state.version {
                    continue;
                }
                match leading.late.iter_mut().find(|(late, _)| late == who) {
                    Some((_, ticks)) => *ticks = ticks.saturating_add(1),
                    None => leading.late.push((*who, 1)),
                }
            }
            self.count();
        }
        self.wish_again();
        self.voters_as_group();
        if let Some(leading) = &self.leading {
            // Some may have followed somebody else for a moment, and not have answered.
            let term = leading.term;
            let (era, new) = (self.era, self.is_new());
            let gathered = leading.gathered.iter().flatten().map(|(who, _)| *who);
            let known: Vec<Replica> = leading
                .saved
                .iter()
                .map(|(w, _)| *w)
                .chain(gathered)
                .collect();
            for (peer, theirs) in &self.links {
                if *theirs == Some(era) && !known.contains(peer) {
                    let ask = Message::Ask { term, new };
                    self.outbox.push_back((*peer, Say::Message(ask)));
                }
            }
        }
        // Whoever is of a lower era hands over what it has when it hears this.
        if let Some(leading) = &self.leading
            && leading.gathered.is_none()
            && leading.merging.is_none()
        {
            let lower = self.links.iter().find(|(who, era)| {
                era.is_some_and(|era| era < self.era)
                    && !leading
                        .taken
                        .iter()
                        .any(|taken| taken.who == *who && taken.told_at.is_some())
            });
            if let Some((peer, _)) = lower {
                let era = self.era;
                let peer = *peer;
                self.say(peer, Message::Hello { era });
            }
        }
    }

    fn answered(&mut self, id: u32, outcome: Outcome) {
        if self.mine.iter().any(|(mine, _)| *mine == id) {
            self.mine.retain(|(mine, _)| *mine != id);
            self.outcomes.push_back((id, outcome));
        }
    }

    /// What became of one of this device's proposals. Only once everything is saved.
    pub fn outcome(&mut self) -> Option<(u32, Outcome)> {
        if self.is_unsaved() {
            return None;
        }
        self.outcomes.pop_front()
    }

    /// A record that has changed and counts, or did when the device was off: what it
    /// is now.
    pub fn news(&mut self) -> Option<News> {
        let at = self.changed.iter().position(|key| {
            let record = self.state.records.get(key);
            // At first nothing is known to count, but it was all saved.
            self.counts == Version::default() && self.leader.is_none()
                || self.counts.term == self.state.version.term
                    && record.is_none_or(|record| record.version <= self.counts)
        })?;
        let key = self.changed.swap_remove(at);
        let record = self.state.records.get(&key);
        let now = record.and_then(|r| Some((r.value.clone()?, r.version)));
        Some((key, now))
    }

    // ---- Two groups that become one ----

    /// A device of a lower era hands over what it has.
    fn take_in(&mut self, from: Replica, theirs: State) {
        let split = self.state.split;
        let records = &self.state.records;
        // What it has that is newer than where this era began, and other than here.
        let differs: VecDeque<_> = theirs
            .records
            .iter()
            .filter(|(key, record)| {
                record.version > split
                    && records.get(*key).map(|ours| &ours.value) != Some(&record.value)
            })
            .map(|(key, record)| (key.clone(), record.clone()))
            .collect();
        if let Some(leading) = &mut self.leading
            && leading.gathered.is_none()
            && leading.merging.is_none()
        {
            if let Some(at) = leading.taken.iter().position(|taken| taken.who == from) {
                if leading.taken[at].had == theirs.version {
                    // It says it again, as it was asked again.
                    if leading.taken[at].told_at.is_none() {
                        self.outbox.push_back((from, Say::Taken));
                    }
                    return;
                }
                leading.taken.swap_remove(at);
            }
            leading.merging = Some((from, theirs.version, differs));
        }
    }

    /// The next record that both groups changed, if two are becoming one. Answer it
    /// with [`Ledger::merged`]. What only one of them changed is not asked about.
    pub fn merge_next(&mut self) -> Option<Conflict> {
        loop {
            let leading = self.leading.as_mut()?;
            let (from, had, left) = leading.merging.as_mut()?;
            let Some((key, theirs)) = left.front().cloned() else {
                let (who, had) = (*from, *had);
                leading.merging = None;
                let version = self.state.version;
                let told_at = (self.counts != version).then_some(version);
                if told_at.is_none() {
                    self.outbox.push_back((who, Say::Taken));
                }
                leading.taken.push(Taken { who, had, told_at });
                return None;
            };
            let ours = self.state.records.get(&key);
            if ours.is_some_and(|ours| ours.version > self.state.split) {
                return Some(Conflict {
                    key,
                    ours: ours.and_then(|record| record.value.clone()),
                    theirs: theirs.value,
                });
            }
            left.pop_front();
            self.write(Change::Record(key, theirs.value), None);
        }
    }

    /// What a record that both changed is to be.
    pub fn merged(&mut self, value: Option<Vec<u8>>) {
        let Some((_, _, left)) = self.leading.as_mut().and_then(|l| l.merging.as_mut()) else {
            return;
        };
        let Some((key, _)) = left.pop_front() else {
            return;
        };
        if self.state.records.get(&key).map(|record| &record.value) != Some(&value) {
            self.write(Change::Record(key, value), None);
        }
    }
}
