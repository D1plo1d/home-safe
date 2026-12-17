//! Ten thousand devices on a simulated network: membership and broadcast
//! together, with every byte counted as it would go over the air.
//!
//! Sizes are those of the device protocol: a sealed packet costs 34 bytes
//! besides its content (kind, link id, tag and UDP framing as the device
//! sends it), a description of a device 103 bytes (identity fingerprint,
//! transport key, address). Each new link costs a handshake, about ten
//! kilobytes both ways together, and each link carries a 50-byte hello
//! each way every thirty seconds.

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, VecDeque};

use hs_cluster::broadcast::{self, Broadcast};
use hs_cluster::membership::{self, Event, Membership, Message, Node};

const PACKET: u64 = 34;
const DESCRIPTION: u64 = 103;
const HANDSHAKE: u64 = 10_000;
const HELLO: u64 = 50 + PACKET;
const SECOND: u64 = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Peer(u32);

impl Node for Peer {
    type Id = u32;
    fn id(&self) -> u32 {
        self.0
    }
}

#[derive(Debug)]
enum Wire {
    Membership(Message<Peer>),
    Broadcast(broadcast::Message),
}

fn size(wire: &Wire) -> u64 {
    PACKET
        + match wire {
            Wire::Membership(message) => match message {
                Message::Join | Message::Joined | Message::Disconnect => 0,
                Message::Neighbor { .. } | Message::NeighborReply { .. } => 1,
                Message::ForwardJoin { .. } => DESCRIPTION + 1,
                Message::Shuffle { nodes, .. } => {
                    4 + DESCRIPTION + 1 + DESCRIPTION * nodes.len() as u64
                }
                Message::ShuffleReply { nodes, .. } => 4 + DESCRIPTION * nodes.len() as u64,
            },
            Wire::Broadcast(message) => match message {
                broadcast::Message::Gossip { payload, .. } => 1 + payload.len() as u64,
                broadcast::Message::IHave(ids) | broadcast::Message::Graft(ids) => {
                    8 * ids.len() as u64
                }
                broadcast::Message::Prune => 0,
            },
        }
}

enum What {
    Deliver { from: u32, wire: Wire },
    Tick,
    Failed(u32),
}

struct Item {
    at: u64,
    seq: u64,
    to: u32,
    what: What,
}

impl PartialEq for Item {
    fn eq(&self, other: &Self) -> bool {
        (self.at, self.seq) == (other.at, other.seq)
    }
}
impl Eq for Item {}
impl PartialOrd for Item {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Item {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.at, self.seq).cmp(&(other.at, other.seq))
    }
}

struct Device {
    membership: Membership<Peer>,
    broadcast: Broadcast<u32>,
    alive: bool,
    /// Bytes sent, and how many times each broadcast message arrived whole.
    sent: u64,
    gossip_received: u64,
    hops: Vec<u8>,
    /// When its next tick is scheduled; ticks at other times are stale.
    tick_at: u64,
    /// Every message it has had.
    had: BTreeSet<broadcast::Id>,
}

struct Sim {
    now: u64,
    devices: Vec<Device>,
    queue: BinaryHeap<Reverse<Item>>,
    seq: u64,
    random: u64,
    links_made: u64,
    config: membership::Config,
}

impl Sim {
    fn new(config: membership::Config) -> Self {
        Self {
            now: 0,
            devices: Vec::new(),
            queue: BinaryHeap::new(),
            seq: 0,
            random: 0x1234_5678_9abc_def1,
            links_made: 0,
            config,
        }
    }

    fn rand(&mut self, bound: u64) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random % bound.max(1)
    }

    fn schedule(&mut self, at: u64, to: u32, what: What) {
        self.seq += 1;
        self.queue.push(Reverse(Item {
            at,
            seq: self.seq,
            to,
            what,
        }));
    }

    fn add(&mut self) -> u32 {
        let id = self.devices.len() as u32;
        let seed = self.rand(u64::MAX) | 1;
        self.devices.push(Device {
            membership: Membership::new(Peer(id), self.config, seed),
            broadcast: Broadcast::new(broadcast::Config::DEFAULT),
            alive: true,
            sent: 0,
            gossip_received: 0,
            hops: Vec::new(),
            tick_at: u64::MAX,
            had: BTreeSet::new(),
        });
        id
    }

    /// Sends what a device has to send, and makes sure it ticks in time.
    fn flush(&mut self, id: u32) {
        loop {
            let device = &mut self.devices[id as usize];
            let mut out = Vec::new();
            while let Some((to, message)) = device.membership.poll() {
                out.push((to.0, Wire::Membership(message)));
            }
            let mut changes = Vec::new();
            while let Some(event) = device.membership.poll_event() {
                changes.push(event);
            }
            while let Some((to, message)) = device.broadcast.poll() {
                out.push((to, Wire::Broadcast(message)));
            }
            if out.is_empty() && changes.is_empty() {
                break;
            }
            for event in changes {
                match event {
                    Event::Up(peer) => {
                        self.links_made += 1;
                        self.devices[id as usize].broadcast.up(peer.0);
                    }
                    Event::Down(peer) => self.devices[id as usize].broadcast.down(peer),
                }
            }
            for (to, wire) in out {
                self.devices[id as usize].sent += size(&wire);
                if self.devices[to as usize].alive {
                    // Each link has its own delay, with a little jitter.
                    let pair = u64::from(id.min(to)) << 32 | u64::from(id.max(to));
                    let latency = 2 + pair.wrapping_mul(0x9e37_79b9_7f4a_7c15) % 18 + self.rand(3);
                    self.schedule(self.now + latency, to, What::Deliver { from: id, wire });
                } else if matches!(wire, Wire::Membership(_)) {
                    // Nothing answers; the link, if any, fails within the
                    // ninety seconds hellos take to notice.
                    let after = 30 * SECOND + self.rand(60 * SECOND);
                    self.schedule(self.now + after, id, What::Failed(to));
                }
            }
        }
        let device = &self.devices[id as usize];
        let due = [
            Some(device.membership.next_due()),
            device.broadcast.next_due(),
        ]
        .into_iter()
        .flatten()
        .min();
        if let Some(due) = due {
            let due = due.max(self.now);
            let device = &mut self.devices[id as usize];
            if due < device.tick_at || device.tick_at < self.now {
                device.tick_at = due;
                self.schedule(due, id, What::Tick);
            }
        }
    }

    fn run_until(&mut self, until: u64) {
        while self
            .queue
            .peek()
            .is_some_and(|Reverse(item)| item.at <= until)
        {
            let Reverse(Item { at, to, what, .. }) = self.queue.pop().expect("peeked");
            self.now = at;
            if !self.devices[to as usize].alive {
                continue;
            }
            let device = &mut self.devices[to as usize];
            match what {
                What::Deliver { from, wire } => match wire {
                    Wire::Membership(message) => device.membership.receive(at, Peer(from), message),
                    Wire::Broadcast(message) => {
                        if let broadcast::Message::Gossip { hops, .. } = &message {
                            device.gossip_received += 1;
                            let hops = *hops;
                            device.broadcast.receive(at, from, message);
                            if let Some(payload) = device.broadcast.poll_delivered() {
                                device.hops.push(hops);
                                device.had.insert(broadcast::id_of(&payload));
                            }
                        } else {
                            device.broadcast.receive(at, from, message);
                        }
                    }
                },
                What::Tick => {
                    if device.tick_at != at {
                        continue;
                    }
                    device.tick_at = u64::MAX;
                    if device.membership.next_due() <= at {
                        device.membership.tick(at);
                    }
                    if device.broadcast.next_due().is_some_and(|due| due <= at) {
                        device.broadcast.tick(at);
                    }
                }
                What::Failed(peer) => device.membership.failed(at, peer),
            }
            self.flush(to);
        }
        self.now = until;
    }

    fn alive(&self) -> impl Iterator<Item = (usize, &Device)> {
        self.devices.iter().enumerate().filter(|(_, d)| d.alive)
    }

    /// Whether the live devices' links connect them all.
    fn connected(&self) -> bool {
        let start = self.alive().next().map(|(i, _)| i).unwrap();
        let mut seen = BTreeSet::from([start]);
        let mut queue = VecDeque::from([start]);
        while let Some(at) = queue.pop_front() {
            for peer in self.devices[at].membership.active() {
                let peer = peer.0 as usize;
                if self.devices[peer].alive && seen.insert(peer) {
                    queue.push_back(peer);
                }
            }
        }
        seen.len() == self.alive().count()
    }

    fn bytes_sent(&self) -> u64 {
        self.devices.iter().map(|d| d.sent).sum()
    }

    /// Ten thousand devices join, each through a random earlier one, one
    /// every ten milliseconds, then everything settles for five minutes.
    fn fleet(count: u32, config: membership::Config) -> Self {
        let mut sim = Self::new(config);
        sim.add();
        sim.flush(0);
        for _ in 1..count {
            let id = sim.add();
            let contact = sim.rand(u64::from(id)) as u32;
            sim.devices[id as usize].membership.join(Peer(contact));
            sim.flush(id);
            let next = sim.now + 10;
            sim.run_until(next);
        }
        let settled = sim.now + 300 * SECOND;
        sim.run_until(settled);
        sim
    }

    /// Broadcasts `count` messages from random live devices, one every
    /// `every` ms, and lets them finish. Returns their payloads.
    fn broadcast(&mut self, count: usize, every: u64) -> Vec<Vec<u8>> {
        let mut payloads = Vec::new();
        for n in 0..count {
            let live: Vec<usize> = self.alive().map(|(i, _)| i).collect();
            let from = live[self.rand(live.len() as u64) as usize];
            let mut payload = vec![0u8; 60];
            payload[..8].copy_from_slice(&(self.now + n as u64).to_be_bytes());
            payload[8..12].copy_from_slice(&(from as u32).to_be_bytes());
            self.devices[from]
                .broadcast
                .broadcast(self.now, payload.clone());
            self.devices[from].had.insert(broadcast::id_of(&payload));
            self.flush(from as u32);
            payloads.push(payload);
            let next = self.now + every;
            self.run_until(next);
        }
        let done = self.now + 10 * SECOND;
        self.run_until(done);
        payloads
    }

    fn reached(&self, payload: &[u8]) -> usize {
        let id = broadcast::id_of(payload);
        self.alive().filter(|(_, d)| d.had.contains(&id)).count()
    }
}

/// A fleet's default: the paper's views, names swapped every five minutes.
const FLEET: membership::Config = membership::Config {
    shuffle_every: 300 * SECOND,
    ..membership::Config::DEFAULT
};

const DEVICES: u32 = 10_000;

#[test]
fn ten_thousand_devices() {
    let mut sim = Sim::fleet(DEVICES, FLEET);

    // One network, a handful of links each.
    assert!(sim.connected(), "the links connect every device");
    let sizes: Vec<usize> = sim
        .alive()
        .map(|(_, d)| d.membership.active().len())
        .collect();
    let mean = sizes.iter().sum::<usize>() as f64 / sizes.len() as f64;
    assert!(sizes.iter().all(|&n| (1..=FLEET.active).contains(&n)));
    assert!(mean > 4.0, "mean active view {mean}");
    let passive = sim
        .alive()
        .map(|(_, d)| d.membership.passive().len())
        .sum::<usize>() as f64
        / f64::from(DEVICES);
    eprintln!("links per device: {mean:.2} active, {passive:.1} passive");

    // Quiet: what membership alone costs, with hellos on every link.
    let before = sim.bytes_sent();
    let links_before = sim.links_made;
    let quiet = 600 * SECOND;
    let until = sim.now + quiet;
    sim.run_until(until);
    let links: u64 = sim
        .alive()
        .map(|(_, d)| d.membership.active().len() as u64)
        .sum();
    let membership_bytes = sim.bytes_sent() - before;
    let handshakes = (sim.links_made - links_before) * HANDSHAKE / 2;
    let hellos = links * HELLO * (quiet / (30 * SECOND));
    let quiet_rate = (membership_bytes + handshakes + hellos) as f64
        / f64::from(DEVICES)
        / (quiet / SECOND) as f64;
    eprintln!(
        "quiet: {quiet_rate:.1} bytes/s per device sent (membership {:.1}, new links {:.1}, hellos {:.1})",
        membership_bytes as f64 / f64::from(DEVICES) / 600.0,
        handshakes as f64 / f64::from(DEVICES) / 600.0,
        hellos as f64 / f64::from(DEVICES) / 600.0,
    );
    assert!(quiet_rate < 100.0, "quiet costs {quiet_rate} bytes/s");

    // Changes: the first few build the tree; after that each device
    // receives each change about once.
    let warmup = sim.broadcast(20, 200);
    for payload in &warmup {
        assert_eq!(sim.reached(payload), DEVICES as usize);
    }
    for device in &mut sim.devices {
        device.gossip_received = 0;
        device.hops.clear();
    }
    let before = sim.bytes_sent();
    let measured = 100;
    let payloads = sim.broadcast(measured, 100);
    for payload in &payloads {
        assert_eq!(
            sim.reached(payload),
            DEVICES as usize,
            "every device has it"
        );
    }
    let copies = sim.devices.iter().map(|d| d.gossip_received).sum::<u64>() as f64
        / (f64::from(DEVICES) * measured as f64);
    let hops: Vec<u8> = sim
        .devices
        .iter()
        .flat_map(|d| d.hops.iter().copied())
        .collect();
    let max_hops = hops.iter().max().copied().unwrap_or(0);
    let mean_hops = hops.iter().map(|&h| f64::from(h)).sum::<f64>() / hops.len() as f64;
    // Quiet traffic over those seconds is small next to this; count it in.
    let per_change = (sim.bytes_sent() - before) as f64 / f64::from(DEVICES) / measured as f64;
    eprintln!(
        "a change: {copies:.3} whole copies per device, {mean_hops:.1} hops on average, {max_hops} at most, {per_change:.0} bytes per device"
    );
    assert!(copies < 1.15, "{copies} copies per device");
    assert!(
        per_change < 300.0,
        "{per_change} bytes per device per change"
    );

    // A fifth of the devices drop off at once.
    let mut dropped = 0;
    while dropped < DEVICES / 5 {
        let victim = sim.rand(u64::from(DEVICES)) as usize;
        if sim.devices[victim].alive {
            sim.devices[victim].alive = false;
            dropped += 1;
            // Those linked with it notice within thirty to ninety seconds.
            let linked: Vec<u32> = (0..DEVICES)
                .filter(|&d| {
                    sim.devices[d as usize]
                        .membership
                        .active()
                        .iter()
                        .any(|p| p.0 as usize == victim)
                })
                .collect();
            for d in linked {
                let after = 30 * SECOND + sim.rand(60 * SECOND);
                sim.schedule(sim.now + after, d, What::Failed(victim as u32));
            }
        }
    }
    let live = (DEVICES - dropped) as usize;
    // Changes made while the network mends still reach everyone left.
    let during = sim.broadcast(10, 1000);
    let mended = sim.now + 180 * SECOND;
    sim.run_until(mended);
    assert!(sim.connected(), "the survivors are still one network");
    let after = sim.broadcast(10, 200);
    // While links are failing, a device may be cut off for a moment as a
    // change goes by; the store's hellos make that up within thirty
    // seconds. Broadcast alone still reaches nearly everyone.
    let missed: usize = during.iter().map(|p| live - sim.reached(p)).sum();
    eprintln!(
        "while mending: {missed} of {} deliveries missed",
        live * during.len()
    );
    assert!(missed * 1000 <= live * during.len(), "{missed} missed");
    for payload in &after {
        assert_eq!(sim.reached(payload), live, "every survivor has it");
    }
    let sizes: Vec<usize> = sim
        .alive()
        .map(|(_, d)| d.membership.active().len())
        .collect();
    let mean = sizes.iter().sum::<usize>() as f64 / sizes.len() as f64;
    eprintln!("after a fifth dropped off: {mean:.2} links per device");
    assert!(mean > 4.0);
}
