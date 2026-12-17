//! Who each device keeps in touch with, in a cluster too large for everyone
//! to know everyone: HyParView (Leitão, Pereira and Rodrigues, 2007).
//!
//! Each device keeps two lists. Its *active* view is a handful of devices
//! it has links with and passes everything through: few enough that the
//! cost per device stays flat however large the cluster, and chosen so
//! that the links of all devices together form one connected network with
//! no centre. Its *passive* view is a few dozen more devices it has heard
//! of, ready to replace an active one that drops off.
//!
//! - A device joins through any one member (its *contact*), which takes it
//!   into its active view and sends word of it on random walks through the
//!   network, so that a few devices far apart take it in too.
//! - Links are symmetric: when one side takes the other into its active
//!   view, the other takes it into its own.
//! - When an active link fails, the device asks devices from its passive
//!   view, one at a time, to take its place; one with no active links at
//!   all asks in a way that cannot be refused.
//! - Every so often a device swaps a few names with a device at the end of
//!   a random walk, which keeps passive views fresh and mixed.
//!
//! No I/O of its own: messages to send come out of [`Membership::poll`], and
//! whoever carries them reports failed links with [`Membership::failed`].
//! A device is described by an `N` (its name and how to reach it); the
//! descriptions a device hears of others are hearsay, so whoever links to
//! one checks that it is a member.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// What membership needs of a description of a device.
pub trait Node: Clone + core::fmt::Debug {
    /// Its name: equal for two descriptions of one device.
    type Id: Copy + Ord + core::fmt::Debug;
    /// Its name.
    fn id(&self) -> Self::Id;
}

/// Sizes and lengths of walks.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The most devices in the active view.
    pub active: usize,
    /// The most devices in the passive view.
    pub passive: usize,
    /// How far word of a new device walks.
    pub active_walk: u8,
    /// At which step of the walk a device puts a new one in its passive
    /// view.
    pub passive_walk: u8,
    /// How often to swap names, in milliseconds.
    pub shuffle_every: u64,
    /// Names sent in a swap from the active view, and from the passive.
    pub shuffle_active: usize,
    /// See [`Config::shuffle_active`].
    pub shuffle_passive: usize,
    /// How long to wait for an answer to a request to link, in
    /// milliseconds.
    pub neighbor_wait: u64,
    /// After a device declines to link, how long to wait before asking
    /// another, while this device has some links already.
    pub retry_after: u64,
}

impl Config {
    /// The paper's choice, for clusters up to some ten thousand devices:
    /// five active, thirty passive.
    pub const DEFAULT: Self = Self {
        active: 5,
        passive: 30,
        active_walk: 6,
        passive_walk: 3,
        shuffle_every: 60_000,
        shuffle_active: 3,
        shuffle_passive: 4,
        neighbor_wait: 5_000,
        retry_after: 30_000,
    };
}

/// A message between two devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message<N> {
    /// "Let me in": to a contact.
    Join,
    /// Word of a new device, on a random walk.
    ForwardJoin {
        /// The new device.
        node: N,
        /// Steps left.
        ttl: u8,
    },
    /// "I have taken you into my active view": the receiver does the same.
    Joined,
    /// "I have dropped you from my active view": the receiver does the same,
    /// and keeps the sender in its passive view.
    Disconnect,
    /// "Will you link with me?" `high`: the sender has no links at all, so
    /// the answer must be yes.
    Neighbor {
        /// Whether it may not be refused.
        high: bool,
    },
    /// The answer to [`Message::Neighbor`].
    NeighborReply {
        /// Yes or no.
        accepted: bool,
    },
    /// Names to swap, on a random walk.
    Shuffle {
        /// Which swap this is, to route the answer back.
        id: u32,
        /// Who started it.
        origin: N,
        /// The names it offers, itself included.
        nodes: Vec<N>,
        /// Steps left.
        ttl: u8,
    },
    /// The other half of a swap, back along the walk.
    ShuffleReply {
        /// Which swap.
        id: u32,
        /// The names given in return.
        nodes: Vec<N>,
    },
}

/// A change to the active view, for whatever passes messages over it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event<N: Node> {
    /// Now linked with this device.
    Up(N),
    /// No longer linked.
    Down(N::Id),
}

/// One device's views.
pub struct Membership<N: Node> {
    me: N,
    config: Config,
    active: Vec<N>,
    passive: Vec<N>,
    random: u64,
    /// A passive device asked to link, and when.
    asking: Option<(N, u64)>,
    /// Swaps passing through: id, who it came from, and when.
    shuffles: VecDeque<(u32, N, u64)>,
    /// Swaps this device started, and the names it sent.
    started: Option<(u32, Vec<N::Id>)>,
    next_shuffle: u64,
    /// No asking to link before then, unless there are no links at all.
    retry_at: u64,
    outbox: VecDeque<(N, Message<N>)>,
    events: VecDeque<Event<N>>,
}

impl<N: Node> Membership<N> {
    /// A device's views, empty. `seed` should differ between devices.
    pub fn new(me: N, config: Config, seed: u64) -> Self {
        let mut membership = Self {
            me,
            config,
            active: Vec::new(),
            passive: Vec::new(),
            random: seed | 1,
            asking: None,
            shuffles: VecDeque::new(),
            started: None,
            next_shuffle: 0,
            retry_at: 0,
            outbox: VecDeque::new(),
            events: VecDeque::new(),
        };
        membership.next_shuffle = membership.below(config.shuffle_every.max(1));
        membership
    }

    /// The devices this one is linked with.
    pub fn active(&self) -> &[N] {
        &self.active
    }

    /// The devices it could link with.
    pub fn passive(&self) -> &[N] {
        &self.passive
    }

    /// The next message to send, and to whom.
    pub fn poll(&mut self) -> Option<(N, Message<N>)> {
        self.outbox.pop_front()
    }

    /// The next change to the active view.
    pub fn poll_event(&mut self) -> Option<Event<N>> {
        self.events.pop_front()
    }

    /// Joins the cluster through `contact`, a member.
    pub fn join(&mut self, contact: N) {
        if contact.id() == self.me.id() {
            return;
        }
        self.outbox.push_back((contact, Message::Join));
    }

    /// Learns of devices without linking with them, such as members the
    /// app named to start from.
    pub fn hear_of(&mut self, nodes: impl IntoIterator<Item = N>) {
        for node in nodes {
            self.add_passive(node);
        }
    }

    /// A message from `from`.
    pub fn receive(&mut self, now: u64, from: N, message: Message<N>) {
        if from.id() == self.me.id() {
            return;
        }
        match message {
            Message::Join => {
                self.add_active(from.clone(), true);
                let others: Vec<N> = self
                    .active
                    .iter()
                    .filter(|node| node.id() != from.id())
                    .cloned()
                    .collect();
                for other in others {
                    self.outbox.push_back((
                        other,
                        Message::ForwardJoin {
                            node: from.clone(),
                            ttl: self.config.active_walk,
                        },
                    ));
                }
            }
            Message::ForwardJoin { node, ttl } => {
                if node.id() == self.me.id() {
                    return;
                }
                if ttl == 0 || self.active.len() <= 1 {
                    self.add_active(node, true);
                    return;
                }
                if ttl == self.config.passive_walk {
                    self.add_passive(node.clone());
                }
                match self.random_active_except(&[from.id(), node.id()]) {
                    Some(next) => self
                        .outbox
                        .push_back((next, Message::ForwardJoin { node, ttl: ttl - 1 })),
                    None => self.add_active(node, true),
                }
            }
            Message::Joined => self.add_active(from, false),
            Message::Disconnect => {
                if self.remove_active(from.id()) {
                    self.add_passive(from);
                }
                self.fill(now);
            }
            Message::Neighbor { high } => {
                let accepted =
                    high || self.active.len() < self.config.active || self.is_active(from.id());
                if accepted {
                    self.add_active(from.clone(), false);
                }
                self.outbox
                    .push_back((from, Message::NeighborReply { accepted }));
            }
            Message::NeighborReply { accepted } => {
                let asked = self
                    .asking
                    .as_ref()
                    .is_some_and(|(node, _)| node.id() == from.id());
                if asked {
                    self.asking = None;
                }
                if accepted {
                    self.passive.retain(|node| node.id() != from.id());
                    // It has taken this device in; do the same, even if full.
                    self.add_active(from, false);
                } else if asked {
                    self.retry_at = now + self.config.retry_after;
                    self.fill(now);
                }
            }
            Message::Shuffle {
                id,
                origin,
                nodes,
                ttl,
            } => {
                if origin.id() == self.me.id() {
                    return;
                }
                let next = if ttl > 1 && self.active.len() > 1 {
                    self.random_active_except(&[from.id(), origin.id()])
                } else {
                    None
                };
                match next {
                    Some(next) => {
                        self.remember_shuffle(now, id, from);
                        self.outbox.push_back((
                            next,
                            Message::Shuffle {
                                id,
                                origin,
                                nodes,
                                ttl: ttl - 1,
                            },
                        ));
                    }
                    None => {
                        let give = self.sample_passive(nodes.len());
                        self.outbox.push_back((
                            from,
                            Message::ShuffleReply {
                                id,
                                nodes: give.clone(),
                            },
                        ));
                        let gave: Vec<N::Id> = give.iter().map(Node::id).collect();
                        self.take_names(nodes, &gave);
                    }
                }
            }
            Message::ShuffleReply { id, nodes } => {
                if let Some(at) = self.shuffles.iter().position(|(sid, ..)| *sid == id) {
                    let (_, back, _) = self.shuffles.remove(at).expect("found");
                    self.outbox
                        .push_back((back, Message::ShuffleReply { id, nodes }));
                } else if let Some((started, sent)) = self.started.take() {
                    if started == id {
                        self.take_names(nodes, &sent);
                    } else {
                        self.started = Some((started, sent));
                    }
                }
            }
        }
    }

    /// The link with an active device has failed (it stopped answering).
    pub fn failed(&mut self, now: u64, id: N::Id) {
        if self.remove_active(id) {
            self.fill(now);
        }
        if self
            .asking
            .as_ref()
            .is_some_and(|(node, _)| node.id() == id)
        {
            self.asking = None;
            self.passive.retain(|node| node.id() != id);
            self.fill(now);
        }
    }

    /// When [`Membership::tick`] next has something to do.
    pub fn next_due(&self) -> u64 {
        let asking = self
            .asking
            .as_ref()
            .map(|(_, since)| since + self.config.neighbor_wait);
        let retry = (self.asking.is_none()
            && self.active.len() < self.config.active
            && !self.passive.is_empty())
        .then_some(self.retry_at);
        [asking, retry]
            .into_iter()
            .flatten()
            .fold(self.next_shuffle, u64::min)
    }

    /// Swaps names when it is time to, and gives up on a request to link
    /// that has gone unanswered.
    pub fn tick(&mut self, now: u64) {
        if let Some((node, since)) = &self.asking
            && now >= since + self.config.neighbor_wait
        {
            let id = node.id();
            self.asking = None;
            self.passive.retain(|node| node.id() != id);
            self.fill(now);
        }
        // Forget swaps that never came back.
        while self
            .shuffles
            .front()
            .is_some_and(|(_, _, at)| now > at + self.config.shuffle_every)
        {
            self.shuffles.pop_front();
        }
        if now >= self.next_shuffle {
            self.next_shuffle = now + self.config.shuffle_every;
            self.shuffle();
        }
        self.fill(now);
    }

    fn shuffle(&mut self) {
        let Some(to) = self.random_active_except(&[]) else {
            return;
        };
        let mut nodes = alloc::vec![self.me.clone()];
        let mut actives: Vec<N> = self
            .active
            .iter()
            .filter(|node| node.id() != to.id())
            .cloned()
            .collect();
        for _ in 0..self.config.shuffle_active.min(actives.len()) {
            let at = self.below(actives.len() as u64) as usize;
            nodes.push(actives.swap_remove(at));
        }
        nodes.extend(self.sample_passive(self.config.shuffle_passive));
        let id = self.next() as u32;
        self.started = Some((id, nodes.iter().map(Node::id).collect()));
        self.outbox.push_back((
            to,
            Message::Shuffle {
                id,
                origin: self.me.clone(),
                nodes,
                ttl: self.config.active_walk,
            },
        ));
    }

    /// Takes names from a swap into the passive view, making room by
    /// dropping first the names this device gave away.
    fn take_names(&mut self, nodes: Vec<N>, gave: &[N::Id]) {
        for node in nodes {
            if node.id() == self.me.id()
                || self.is_active(node.id())
                || self.passive.iter().any(|known| known.id() == node.id())
            {
                continue;
            }
            if self.passive.len() >= self.config.passive {
                let at = self
                    .passive
                    .iter()
                    .position(|known| gave.contains(&known.id()))
                    .unwrap_or_else(|| self.below(self.passive.len() as u64) as usize);
                self.passive.swap_remove(at);
            }
            self.passive.push(node);
        }
    }

    fn remember_shuffle(&mut self, now: u64, id: u32, from: N) {
        if self.shuffles.len() >= 32 {
            self.shuffles.pop_front();
        }
        self.shuffles.push_back((id, from, now));
    }

    /// Asks a passive device to link, if the active view has room and no
    /// request is out.
    fn fill(&mut self, now: u64) {
        if self.active.len() >= self.config.active || self.asking.is_some() {
            return;
        }
        if !self.active.is_empty() && now < self.retry_at {
            return;
        }
        if self.passive.is_empty() {
            return;
        }
        let at = self.below(self.passive.len() as u64) as usize;
        let node = self.passive[at].clone();
        let high = self.active.is_empty();
        self.asking = Some((node.clone(), now));
        self.outbox.push_back((node, Message::Neighbor { high }));
    }

    fn is_active(&self, id: N::Id) -> bool {
        self.active.iter().any(|node| node.id() == id)
    }

    /// Takes a device into the active view, dropping a random one if full.
    /// `tell`: let it know, so that it does the same.
    fn add_active(&mut self, node: N, tell: bool) {
        if node.id() == self.me.id() || self.is_active(node.id()) {
            return;
        }
        if self.active.len() >= self.config.active {
            let at = self.below(self.active.len() as u64) as usize;
            let dropped = self.active.swap_remove(at);
            self.events.push_back(Event::Down(dropped.id()));
            self.outbox
                .push_back((dropped.clone(), Message::Disconnect));
            self.add_passive(dropped);
        }
        self.passive.retain(|known| known.id() != node.id());
        if self
            .asking
            .as_ref()
            .is_some_and(|(asked, _)| asked.id() == node.id())
        {
            self.asking = None;
        }
        self.active.push(node.clone());
        self.events.push_back(Event::Up(node.clone()));
        if tell {
            self.outbox.push_back((node, Message::Joined));
        }
    }

    fn remove_active(&mut self, id: N::Id) -> bool {
        let Some(at) = self.active.iter().position(|node| node.id() == id) else {
            return false;
        };
        self.active.swap_remove(at);
        self.events.push_back(Event::Down(id));
        true
    }

    fn add_passive(&mut self, node: N) {
        if node.id() == self.me.id()
            || self.is_active(node.id())
            || self.passive.iter().any(|known| known.id() == node.id())
        {
            return;
        }
        if self.passive.len() >= self.config.passive {
            let at = self.below(self.passive.len() as u64) as usize;
            self.passive.swap_remove(at);
        }
        self.passive.push(node);
    }

    fn sample_passive(&mut self, count: usize) -> Vec<N> {
        let mut pool = self.passive.clone();
        let mut out = Vec::new();
        for _ in 0..count.min(pool.len()) {
            let at = self.below(pool.len() as u64) as usize;
            out.push(pool.swap_remove(at));
        }
        out
    }

    fn random_active_except(&mut self, not: &[N::Id]) -> Option<N> {
        let choices: Vec<usize> = (0..self.active.len())
            .filter(|&i| !not.contains(&self.active[i].id()))
            .collect();
        if choices.is_empty() {
            return None;
        }
        let at = choices[self.below(choices.len() as u64) as usize];
        Some(self.active[at].clone())
    }

    fn next(&mut self) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound.max(1)
    }
}
