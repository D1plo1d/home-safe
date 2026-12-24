//! Choosing one leader among devices that come and go.
//!
//! This is the leader election of the Raft protocol, on its own. Time is
//! divided into numbered terms. A device that hears nothing from a leader
//! for a while starts a new term and asks the others for their vote; each
//! device votes once per term; a device with votes from more than half of
//! the cluster is the leader for that term. Because two majorities always
//! share a member, and a member votes once, **no term has two leaders**.
//!
//! A leader that can no longer hear from more than half of the cluster
//! stops being leader, so a device cut off from the rest does not go on
//! believing it leads.
//!
//! What this is not: agreement on a sequence of changes. It tells the
//! cluster who may decide, not what was decided. Data that needs more than
//! "one device at a time may do this" needs the rest of Raft on top.
//!
//! **Of two.** More than half of two is both. One of them can be given a second vote
//! ([`Election::with_casting`]): it leads by itself if the other is gone, and the other
//! never does without it. Two that win still always share a member. Everybody has to
//! know the same of it, like who the members are.
//!
//! **Pre-vote.** Before standing, a device asks whether it would win
//! ([`Message::PreVote`]), without raising its term. A device that has heard
//! from a leader recently says no. Only with a majority of yeses does it
//! raise its term and stand. So a device cut off from the rest asks and
//! asks, but its term stays where it was: it does not wear out flash
//! storing ever higher terms, and when it comes back it does not unseat a
//! leader that was doing fine.
//!
//! **Restarts.** A device must not vote twice in a term. It can either
//! store its term and its vote ([`Election::to_store`]) before acting on
//! them and hand them back to [`Election::new`], or, to write less often,
//! keep a *ceiling*: a term it has not reached yet, raised well ahead
//! whenever its term reaches it ([`Election::ceiling_to_store`]). After a
//! restart it starts at the ceiling ([`Election::resume`]), above every
//! term it may have voted in.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use crate::Replica;

/// How often a leader makes itself heard, in milliseconds, unless told
/// otherwise ([`Timing`]).
pub const HEARTBEAT_MILLIS: u64 = 100;
/// The shortest silence after which a device calls an election, unless told
/// otherwise. Each device waits between one and two of these, chosen at
/// random, so that they rarely all call one at once.
pub const ELECTION_TIMEOUT_MILLIS: u64 = 500;
/// How far ahead of its term a device keeps its stored ceiling.
pub const CEILING_STEP: u64 = 16;

/// How quickly an election reacts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    /// How often a leader makes itself heard.
    pub heartbeat_millis: u64,
    /// The shortest silence after which a device stands. Each waits between
    /// one and two of these.
    pub timeout_millis: u64,
}

impl Timing {
    /// Ten heartbeats a second; a new leader within about a second.
    pub const FAST: Self = Self {
        heartbeat_millis: HEARTBEAT_MILLIS,
        timeout_millis: ELECTION_TIMEOUT_MILLIS,
    };
}

/// What devices say to one another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    /// "Would you vote for me in this term?" Changes nobody's term.
    PreVote {
        /// The term the sender would stand in: one above its own.
        term: u64,
    },
    /// The answer to a pre-vote.
    PreVoteReply {
        /// The answering device's term.
        term: u64,
        /// Whether it would vote for the sender.
        granted: bool,
    },
    /// "Vote for me in this term."
    RequestVote {
        /// The term the sender wants to lead.
        term: u64,
    },
    /// The answer to a request for a vote, or to anything from an old term.
    Vote {
        /// The answering device's term.
        term: u64,
        /// Whether the vote was given.
        granted: bool,
    },
    /// "I am the leader of this term."
    Heartbeat {
        /// The leader's term.
        term: u64,
    },
    /// "I hear you", to the leader.
    HeartbeatSeen {
        /// The term of the heartbeat.
        term: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Follower,
    /// Asking whether it would win, before standing.
    PreCandidate,
    Candidate,
    Leader,
}

/// One device's part in the election.
pub struct Election {
    me: Replica,
    members: Vec<Replica>,
    /// The one that has two votes, if one has.
    casting: Option<Replica>,
    term: u64,
    voted_for: Option<Replica>,
    role: Role,
    leader: Option<Replica>,
    /// Candidates: who has voted for us. Leaders: who has been heard from
    /// since the last check.
    heard: BTreeSet<Replica>,
    /// When to call an election (followers, candidates) or to check that a
    /// majority is still there (leaders).
    deadline: u64,
    next_heartbeat: u64,
    random: u64,
    timing: Timing,
    /// When this device last heard from a leader of the current term.
    leader_heard: Option<u64>,
}

impl Election {
    /// A device named `me` in a cluster of `members` (which includes it).
    ///
    /// `stored` is what [`Election::to_store`] last returned, if the device
    /// has run before. `seed` should differ between devices.
    pub fn new(
        me: Replica,
        members: &[Replica],
        stored: Option<(u64, Option<Replica>)>,
        now_millis: u64,
        seed: u64,
    ) -> Self {
        let (term, voted_for) = stored.unwrap_or((0, None));
        let mut election = Self {
            me,
            members: members.to_vec(),
            casting: None,
            term,
            voted_for,
            role: Role::Follower,
            leader: None,
            heard: BTreeSet::new(),
            deadline: 0,
            next_heartbeat: 0,
            random: seed | 1,
            timing: Timing::FAST,
            leader_heard: None,
        };
        election.deadline = now_millis + election.timeout();
        election
    }

    /// A device that keeps a ceiling instead of its term and vote, after a
    /// restart: it starts at the ceiling, above every term it may have
    /// voted in, with no vote given.
    pub fn resume(
        me: Replica,
        members: &[Replica],
        ceiling: u64,
        now_millis: u64,
        seed: u64,
    ) -> Self {
        Self::new(me, members, Some((ceiling, None)), now_millis, seed)
    }

    /// Reacts at this pace instead of [`Timing::FAST`].
    pub fn with_timing(mut self, timing: Timing, now_millis: u64) -> Self {
        self.timing = timing;
        self.deadline = now_millis + self.timeout();
        self
    }

    /// This member has two votes.
    pub fn with_casting(mut self, casting: Option<Replica>) -> Self {
        self.casting = casting;
        self
    }

    /// Others vote from now on, and whoever leads goes on. Only for a change of one vote
    /// at a time that those before have agreed on, as in [`crate::ledger`]: more than
    /// half before and more than half after share a member then, so a term still has
    /// one leader. Anything else needs a new election.
    pub fn change(&mut self, members: &[Replica], casting: Option<Replica>, now_millis: u64) {
        self.members = members.to_vec();
        self.casting = casting;
        self.heard.retain(|heard| members.contains(heard));
        if !members.contains(&self.me) && self.role != Role::Follower {
            self.become_follower(self.term, now_millis);
        }
    }

    /// For a device that keeps a ceiling: the new ceiling to store, when
    /// its term has reached the one it stored. Store it before sending the
    /// messages that came with the change.
    pub fn ceiling_to_store(&self, stored: u64) -> Option<u64> {
        (self.term >= stored).then_some(self.term + CEILING_STEP)
    }

    /// When [`Election::tick`] next has something to do.
    pub fn next_due(&self) -> u64 {
        match self.role {
            Role::Leader => self.deadline.min(self.next_heartbeat),
            _ => self.deadline,
        }
    }

    /// The term and vote to keep across restarts. Store them whenever they
    /// change, before sending the messages returned alongside.
    pub fn to_store(&self) -> (u64, Option<Replica>) {
        (self.term, self.voted_for)
    }

    /// The current term.
    pub fn term(&self) -> u64 {
        self.term
    }

    /// Whether this device is the leader of the current term.
    pub fn is_leader(&self) -> bool {
        self.role == Role::Leader
    }

    /// The leader of the current term, as far as this device knows.
    pub fn leader(&self) -> Option<Replica> {
        self.leader
    }

    fn timeout(&mut self) -> u64 {
        // xorshift: spreads the devices' timeouts apart.
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.timing.timeout_millis + self.random % self.timing.timeout_millis
    }

    /// Whether this device and those it has `heard` have more than half of the votes.
    fn has_most(&self, heard: impl Fn(&Replica) -> bool) -> bool {
        let votes = |member: &Replica| 1 + usize::from(self.casting == Some(*member));
        let all: usize = self.members.iter().map(votes).sum();
        let these = self.members.iter().filter(|m| **m == self.me || heard(m));
        these.map(votes).sum::<usize>() * 2 > all
    }

    fn hears_most(&self) -> bool {
        self.has_most(|member| self.heard.contains(member))
    }

    /// Whether it needs nobody.
    fn is_enough(&self) -> bool {
        self.has_most(|_| false)
    }

    fn to_others(&self, message: Message) -> Vec<(Replica, Message)> {
        self.members
            .iter()
            .filter(|&&member| member != self.me)
            .map(|&member| (member, message))
            .collect()
    }

    fn become_follower(&mut self, term: u64, now_millis: u64) {
        if term > self.term {
            self.term = term;
            self.voted_for = None;
            self.leader = None;
            self.leader_heard = None;
        }
        if self.role == Role::Leader {
            self.leader = None;
        }
        self.role = Role::Follower;
        self.deadline = now_millis + self.timeout();
    }

    fn become_leader(&mut self, now_millis: u64) -> Vec<(Replica, Message)> {
        self.role = Role::Leader;
        self.leader = Some(self.me);
        self.heard.clear();
        self.deadline = now_millis + self.timing.timeout_millis;
        self.next_heartbeat = now_millis + self.timing.heartbeat_millis;
        self.to_others(Message::Heartbeat { term: self.term })
    }

    /// Stands for the next term in earnest.
    fn stand(&mut self, now_millis: u64) -> Vec<(Replica, Message)> {
        self.term += 1;
        self.role = Role::Candidate;
        self.voted_for = Some(self.me);
        self.leader = None;
        self.leader_heard = None;
        self.heard.clear();
        self.deadline = now_millis + self.timeout();
        if self.is_enough() {
            return self.become_leader(now_millis);
        }
        self.to_others(Message::RequestVote { term: self.term })
    }

    /// Goes on in this term, if it is later than its own: somebody it needs follows
    /// nobody of an earlier one.
    pub fn pass(&mut self, term: u64, now_millis: u64) {
        if term > self.term {
            self.become_follower(term, now_millis);
        }
    }

    /// Call regularly (every few tens of milliseconds). Returns messages
    /// to send.
    pub fn tick(&mut self, now_millis: u64) -> Vec<(Replica, Message)> {
        match self.role {
            Role::Leader => {
                if now_millis >= self.deadline {
                    // Still in touch with most of the cluster?
                    if !self.hears_most() {
                        self.become_follower(self.term, now_millis);
                        return Vec::new();
                    }
                    self.heard.clear();
                    self.deadline = now_millis + self.timing.timeout_millis;
                }
                if now_millis >= self.next_heartbeat {
                    self.next_heartbeat = now_millis + self.timing.heartbeat_millis;
                    return self.to_others(Message::Heartbeat { term: self.term });
                }
                Vec::new()
            }
            Role::Follower | Role::PreCandidate | Role::Candidate => {
                if now_millis < self.deadline {
                    return Vec::new();
                }
                if self.is_enough() {
                    return self.stand(now_millis);
                }
                // Nothing from a leader: ask whether standing would work.
                self.role = Role::PreCandidate;
                self.leader = None;
                self.heard.clear();
                self.deadline = now_millis + self.timeout();
                self.to_others(Message::PreVote {
                    term: self.term + 1,
                })
            }
        }
    }

    /// Handles a message from another member. Returns messages to send.
    pub fn receive(
        &mut self,
        now_millis: u64,
        from: Replica,
        message: Message,
    ) -> Vec<(Replica, Message)> {
        if !self.members.contains(&from) || from == self.me {
            return Vec::new();
        }
        // A pre-vote is a question about a term nobody has reached. It
        // changes nothing here.
        if let Message::PreVote { term } = message {
            let leader_recent = self.role == Role::Leader
                || self
                    .leader_heard
                    .is_some_and(|heard| now_millis < heard + self.timing.timeout_millis);
            return alloc::vec![(
                from,
                Message::PreVoteReply {
                    term: self.term,
                    granted: term > self.term && !leader_recent,
                },
            )];
        }
        let term = match message {
            Message::PreVote { term }
            | Message::PreVoteReply { term, .. }
            | Message::RequestVote { term }
            | Message::Vote { term, .. }
            | Message::Heartbeat { term }
            | Message::HeartbeatSeen { term } => term,
        };
        if term > self.term {
            self.become_follower(term, now_millis);
        }
        let stale = term < self.term;
        match message {
            Message::PreVote { .. } => Vec::new(),
            Message::PreVoteReply { granted, .. } => {
                // Whoever answers may be behind: it would come up to the term it is
                // asked to vote in.
                if granted && self.role == Role::PreCandidate {
                    self.heard.insert(from);
                    if self.hears_most() {
                        return self.stand(now_millis);
                    }
                }
                Vec::new()
            }
            Message::RequestVote { .. } => {
                let granted = !stale && self.voted_for.is_none_or(|candidate| candidate == from);
                if granted {
                    self.voted_for = Some(from);
                    self.deadline = now_millis + self.timeout();
                }
                alloc::vec![(
                    from,
                    Message::Vote {
                        term: self.term,
                        granted,
                    },
                )]
            }
            Message::Vote { granted, .. } => {
                if !stale && granted && self.role == Role::Candidate {
                    self.heard.insert(from);
                    if self.hears_most() {
                        return self.become_leader(now_millis);
                    }
                }
                Vec::new()
            }
            Message::Heartbeat { .. } => {
                if stale {
                    // Tell an old leader that the cluster has moved on.
                    return alloc::vec![(
                        from,
                        Message::Vote {
                            term: self.term,
                            granted: false,
                        },
                    )];
                }
                self.become_follower(term, now_millis);
                self.leader = Some(from);
                self.leader_heard = Some(now_millis);
                alloc::vec![(from, Message::HeartbeatSeen { term })]
            }
            Message::HeartbeatSeen { .. } => {
                if !stale && self.role == Role::Leader {
                    self.heard.insert(from);
                }
                Vec::new()
            }
        }
    }
}
