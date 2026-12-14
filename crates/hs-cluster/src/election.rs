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
//! A device must store its term and its vote ([`Election::to_store`]) before
//! acting on them, and hand them back after a restart, or it could vote
//! twice in a term.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use crate::Replica;

/// How often a leader makes itself heard, in milliseconds.
pub const HEARTBEAT_MILLIS: u64 = 100;
/// The shortest silence after which a device calls an election. Each
/// device waits between one and two of these, chosen at random, so that
/// they rarely all call one at once.
pub const ELECTION_TIMEOUT_MILLIS: u64 = 500;

/// What devices say to one another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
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
    Candidate,
    Leader,
}

/// One device's part in the election.
pub struct Election {
    me: Replica,
    members: Vec<Replica>,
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
            term,
            voted_for,
            role: Role::Follower,
            leader: None,
            heard: BTreeSet::new(),
            deadline: 0,
            next_heartbeat: 0,
            random: seed | 1,
        };
        election.deadline = now_millis + election.timeout();
        election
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
        ELECTION_TIMEOUT_MILLIS + self.random % ELECTION_TIMEOUT_MILLIS
    }

    fn majority(&self) -> usize {
        self.members.len() / 2 + 1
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
        self.deadline = now_millis + ELECTION_TIMEOUT_MILLIS;
        self.next_heartbeat = now_millis + HEARTBEAT_MILLIS;
        self.to_others(Message::Heartbeat { term: self.term })
    }

    /// Call regularly (every few tens of milliseconds). Returns messages
    /// to send.
    pub fn tick(&mut self, now_millis: u64) -> Vec<(Replica, Message)> {
        match self.role {
            Role::Leader => {
                if now_millis >= self.deadline {
                    // Still in touch with most of the cluster?
                    if self.heard.len() + 1 < self.majority() {
                        self.become_follower(self.term, now_millis);
                        return Vec::new();
                    }
                    self.heard.clear();
                    self.deadline = now_millis + ELECTION_TIMEOUT_MILLIS;
                }
                if now_millis >= self.next_heartbeat {
                    self.next_heartbeat = now_millis + HEARTBEAT_MILLIS;
                    return self.to_others(Message::Heartbeat { term: self.term });
                }
                Vec::new()
            }
            Role::Follower | Role::Candidate => {
                if now_millis < self.deadline {
                    return Vec::new();
                }
                // Nothing from a leader: stand for the next term.
                self.term += 1;
                self.role = Role::Candidate;
                self.voted_for = Some(self.me);
                self.leader = None;
                self.heard.clear();
                self.deadline = now_millis + self.timeout();
                if self.majority() == 1 {
                    return self.become_leader(now_millis);
                }
                self.to_others(Message::RequestVote { term: self.term })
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
        let term = match message {
            Message::RequestVote { term }
            | Message::Vote { term, .. }
            | Message::Heartbeat { term }
            | Message::HeartbeatSeen { term } => term,
        };
        if term > self.term {
            self.become_follower(term, now_millis);
        }
        let stale = term < self.term;
        match message {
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
                    if self.heard.len() + 1 >= self.majority() {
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
