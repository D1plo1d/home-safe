//! Ten thousand devices (two thousand in a debug build) on a simulated
//! network, finding and keeping keys
//! with the DHT, and passing messages on band by band; every byte counted
//! as the device would send it (as in `fleet.rs`: 34 bytes a packet, 103 a
//! description of a device).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use hs_cluster::dht::{self, Dht, Entry, Event, Key, Message};
use hs_cluster::membership::Node;

const PACKET: u64 = 34;
const DESCRIPTION: u64 = 103;
const SECOND: u64 = 1000;
const MINUTE: u64 = 60 * SECOND;
/// Ten thousand in an optimised build (about a minute); two thousand in a
/// debug build, so that the ordinary test run stays quick.
const DEVICES: usize = if cfg!(debug_assertions) {
    2_000
} else {
    10_000
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Peer(u32, Key);

impl Node for Peer {
    type Id = Key;
    fn id(&self) -> Key {
        self.1
    }
}

enum Wire {
    Dht(Message<Peer>),
    /// A message passed on band by band: its number, and the height.
    Spread(u32, u16),
}

fn size(wire: &Wire) -> u64 {
    PACKET
        + match wire {
            Wire::Dht(message) => match message {
                Message::Ping { .. } | Message::Pong { .. } => 4,
                Message::Find { .. } => 4 + 32 + 1,
                Message::Found { nodes, entries, .. } => {
                    4 + 1
                        + DESCRIPTION * nodes.len() as u64
                        + entries
                            .iter()
                            .map(|e| 8 + 8 + 4 + 2 + e.data.len() as u64)
                            .sum::<u64>()
                }
                Message::Store { entry, .. } => 32 + 8 + 8 + 4 + 2 + entry.data.len() as u64,
            },
            // A 60-byte change and the height.
            Wire::Spread(..) => 2 + 60,
        }
}

enum What {
    Deliver { from: u32, wire: Wire },
    Tick,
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
    dht: Dht<Peer>,
    alive: bool,
    sent: u64,
    tick_at: u64,
    /// Messages passed on band by band that it has had, and how often.
    had: BTreeMap<u32, u32>,
}

struct Sim {
    now: u64,
    devices: Vec<Device>,
    peers: Vec<Peer>,
    queue: BinaryHeap<Reverse<Item>>,
    seq: u64,
    random: u64,
    /// Lookups finished: (device, lookup id) → event, and when started.
    results: BTreeMap<(u32, u32), Event<Peer>>,
    /// Messages sent per lookup, counted while one lookup runs alone.
    messages: u64,
    per_band: usize,
}

impl Sim {
    fn rand(&mut self, bound: u64) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random % bound.max(1)
    }

    fn key(&mut self) -> Key {
        core::array::from_fn(|_| self.rand(256) as u8)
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

    fn send(&mut self, from: u32, to: u32, wire: Wire) {
        self.devices[from as usize].sent += size(&wire);
        self.messages += 1;
        if self.devices[to as usize].alive {
            let pair = u64::from(from.min(to)) << 32 | u64::from(from.max(to));
            let latency = 2 + pair.wrapping_mul(0x9e37_79b9_7f4a_7c15) % 18 + self.rand(3);
            self.schedule(self.now + latency, to, What::Deliver { from, wire });
        }
        // To a device that is gone, nothing arrives; the asker's own timer
        // gives up on it.
    }

    fn flush(&mut self, id: u32) {
        loop {
            let device = &mut self.devices[id as usize];
            let mut out = Vec::new();
            while let Some((to, message)) = device.dht.poll() {
                out.push((to.0, Wire::Dht(message)));
            }
            let mut events = Vec::new();
            while let Some(event) = device.dht.poll_event() {
                events.push(event);
            }
            if out.is_empty() && events.is_empty() {
                break;
            }
            for event in events {
                if let Event::Nodes { lookup, .. } | Event::Entries { lookup, .. } = &event {
                    self.results.insert((id, *lookup), event.clone());
                }
            }
            for (to, wire) in out {
                self.send(id, to, wire);
            }
        }
        let due = self.devices[id as usize].dht.next_due().max(self.now);
        let device = &mut self.devices[id as usize];
        if due < device.tick_at || device.tick_at < self.now {
            device.tick_at = due;
            self.schedule(due, id, What::Tick);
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
            match what {
                What::Deliver { from, wire } => match wire {
                    Wire::Dht(message) => {
                        let peer = self.peers[from as usize];
                        self.devices[to as usize].dht.receive(at, peer, message);
                    }
                    Wire::Spread(number, height) => {
                        let count = self.devices[to as usize].had.entry(number).or_default();
                        *count += 1;
                        if *count == 1 {
                            self.spread(to, number, height);
                        }
                    }
                },
                What::Tick => {
                    let device = &mut self.devices[to as usize];
                    if device.tick_at != at {
                        continue;
                    }
                    device.tick_at = u64::MAX;
                    if device.dht.next_due() <= at {
                        device.dht.tick(at);
                    }
                }
            }
            self.flush(to);
        }
        self.now = until;
    }

    fn spread(&mut self, from: u32, number: u32, height: u16) {
        let per_band = self.per_band;
        let targets = self.devices[from as usize].dht.spread(height, per_band);
        for (to, below) in targets {
            self.send(from, to.0, Wire::Spread(number, below));
        }
    }

    fn live(&self) -> Vec<u32> {
        (0..self.devices.len() as u32)
            .filter(|&i| self.devices[i as usize].alive)
            .collect()
    }

    /// The live devices truly nearest a key.
    fn truly_nearest(&self, key: &Key, count: usize) -> Vec<u32> {
        let mut live = self.live();
        live.sort_by_key(|&i| {
            let id = self.peers[i as usize].1;
            let d: Key = core::array::from_fn(|b| id[b] ^ key[b]);
            d
        });
        live.truncate(count);
        live
    }
}

fn fleet() -> Sim {
    let mut sim = Sim {
        now: 0,
        devices: Vec::new(),
        peers: Vec::new(),
        queue: BinaryHeap::new(),
        seq: 0,
        random: 0x1234_5678_9abc_def1,
        results: BTreeMap::new(),
        messages: 0,
        per_band: 1,
    };
    for i in 0..DEVICES as u32 {
        let id = sim.key();
        let peer = Peer(i, id);
        sim.peers.push(peer);
        let seed = sim.rand(u64::MAX) | 1;
        sim.devices.push(Device {
            dht: Dht::new(peer, dht::Config::DEFAULT, seed),
            alive: true,
            sent: 0,
            tick_at: u64::MAX,
            had: BTreeMap::new(),
        });
        if i > 0 {
            let at = sim.rand(u64::from(i)) as usize;
            let through = sim.peers[at];
            let now = sim.now;
            sim.devices[i as usize].dht.join(now, through);
            sim.flush(i);
        }
        let next = sim.now + 10;
        sim.run_until(next);
    }
    let settled = sim.now + 20 * MINUTE;
    sim.run_until(settled);
    sim
}

fn mean(values: impl Iterator<Item = f64>) -> f64 {
    let all: Vec<f64> = values.collect();
    all.iter().sum::<f64>() / all.len() as f64
}

#[test]
fn ten_thousand_devices_find_and_keep_keys() {
    let mut sim = fleet();

    let contacts: Vec<usize> = sim
        .devices
        .iter()
        .map(|d| d.dht.contacts().count())
        .collect();
    let most = *contacts.iter().max().unwrap();
    eprintln!(
        "contacts per device: {:.1} on average, {most} at most ({} bytes of descriptions at most)",
        mean(contacts.iter().map(|&c| c as f64)),
        most as u64 * DESCRIPTION
    );
    assert!(most <= 60, "{most} contacts");

    // Quiet upkeep: refreshes and pings, over two hours.
    let before: u64 = sim.devices.iter().map(|d| d.sent).sum();
    let until = sim.now + 120 * MINUTE;
    sim.run_until(until);
    let upkeep = (sim.devices.iter().map(|d| d.sent).sum::<u64>() - before) as f64
        / DEVICES as f64
        / (120.0 * 60.0);
    eprintln!("quiet upkeep: {upkeep:.1} bytes/s per device");
    assert!(upkeep < 30.0, "{upkeep}");

    // Lookups for random keys find the true nearest devices.
    let mut exact = 0;
    let mut messages = Vec::new();
    let mut bytes = Vec::new();
    let mut times = Vec::new();
    for _ in 0..300 {
        let key = sim.key();
        let from = sim.rand(DEVICES as u64) as u32;
        let (start, sent_before, messages_before) = (
            sim.now,
            sim.devices.iter().map(|d| d.sent).sum::<u64>(),
            sim.messages,
        );
        let lookup = sim.devices[from as usize].dht.find(start, key);
        sim.flush(from);
        let mut finished = None;
        while finished.is_none() && sim.now < start + 20 * SECOND {
            let next = sim.now + 5;
            sim.run_until(next);
            finished = sim.results.remove(&(from, lookup));
        }
        let Some(Event::Nodes { nodes, .. }) = finished else {
            panic!("lookup did not finish");
        };
        times.push((sim.now - start) as f64);
        messages.push((sim.messages - messages_before) as f64);
        bytes.push((sim.devices.iter().map(|d| d.sent).sum::<u64>() - sent_before) as f64);
        let found: BTreeSet<u32> = nodes.iter().take(3).map(|p| p.0).collect();
        let truth: BTreeSet<u32> = sim.truly_nearest(&key, 3).into_iter().collect();
        exact += usize::from(found == truth);
    }
    eprintln!(
        "a lookup: {:.0} messages, {:.1} kB in all, {:.0} ms; nearest three exact in {exact} of 300",
        mean(messages.into_iter()),
        mean(bytes.into_iter()) / 1000.0,
        mean(times.into_iter()),
    );
    assert!(exact >= 290, "{exact}");

    band_by_band(&mut sim, "with everyone here");

    // Keys stored, then a fifth of the devices drop off at once.
    let mut keys = Vec::new();
    for n in 0..300u32 {
        let key = dht::key_of(&n.to_be_bytes());
        let from = sim.rand(DEVICES as u64) as u32;
        let entry = Entry {
            writer: sim.peers[from as usize].1,
            stamp: 1,
            ttl: 3600,
            data: n.to_be_bytes().to_vec(),
        };
        let now = sim.now;
        sim.devices[from as usize].dht.put(now, key, entry);
        sim.flush(from);
        keys.push((key, n, from));
        let next = sim.now + 20;
        sim.run_until(next);
    }
    let settle = sim.now + 10 * SECOND;
    sim.run_until(settle);
    let get_all = |sim: &mut Sim| {
        let mut got = 0;
        for &(key, n, _) in &keys {
            let live = sim.live();
            let from = live[sim.rand(live.len() as u64) as usize];
            let now = sim.now;
            let lookup = sim.devices[from as usize].dht.get(now, key);
            sim.flush(from);
            let start = sim.now;
            let mut finished = None;
            while finished.is_none() && sim.now < start + 30 * SECOND {
                let next = sim.now + 10;
                sim.run_until(next);
                finished = sim.results.remove(&(from, lookup));
            }
            if let Some(Event::Entries { entries, .. }) = finished
                && entries.iter().any(|e| e.data == n.to_be_bytes())
            {
                got += 1;
            }
        }
        got
    };
    let before = get_all(&mut sim);
    eprintln!("stored keys found: {before} of 300");
    assert_eq!(before, 300);
    let mut dropped = 0;
    while dropped < DEVICES / 5 {
        let victim = sim.rand(DEVICES as u64) as usize;
        if sim.devices[victim].alive {
            sim.devices[victim].alive = false;
            dropped += 1;
        }
    }
    let after = get_all(&mut sim);
    eprintln!("after a fifth dropped off: {after} of 300");
    assert!(after >= 290, "{after}");
    // Writers that are still here write again, as they do every so often;
    // that puts every key back on three live devices.
    for &(key, n, from) in &keys {
        if !sim.devices[from as usize].alive {
            continue;
        }
        let entry = Entry {
            writer: sim.peers[from as usize].1,
            stamp: 2,
            ttl: 3600,
            data: n.to_be_bytes().to_vec(),
        };
        let now = sim.now;
        sim.devices[from as usize].dht.put(now, key, entry);
        sim.flush(from);
    }
    let settle = sim.now + 30 * SECOND;
    sim.run_until(settle);
    let live_writers = keys
        .iter()
        .filter(|(_, _, from)| sim.devices[*from as usize].alive)
        .count();
    let again = get_all(&mut sim);
    eprintln!("after writing again: {again} of 300 ({live_writers} writers left)");
    assert!(again >= live_writers);

    band_by_band(&mut sim, "after a fifth dropped off");
}

/// Passes twenty messages on band by band, with one contact a band and with
/// two, and says how far they got.
fn band_by_band(sim: &mut Sim, when: &str) {
    for per_band in [1, 2] {
        sim.per_band = per_band;
        for device in &mut sim.devices {
            device.had.clear();
        }
        let before: u64 = sim.devices.iter().map(|d| d.sent).sum();
        let live = sim.live();
        for number in 0..20u32 {
            let from = live[sim.rand(live.len() as u64) as usize];
            sim.devices[from as usize].had.insert(number, 1);
            sim.spread(from, number, 256);
            let next = sim.now + 200;
            sim.run_until(next);
        }
        let settle = sim.now + 5 * SECOND;
        sim.run_until(settle);
        let reached = mean((0..20u32).map(|n| {
            live.iter()
                .filter(|&&i| sim.devices[i as usize].had.contains_key(&n))
                .count() as f64
                / live.len() as f64
        }));
        let copies = mean(live.iter().flat_map(|&i| {
            sim.devices[i as usize]
                .had
                .values()
                .map(|&c| f64::from(c))
                .collect::<Vec<_>>()
        }));
        let cost = (sim.devices.iter().map(|d| d.sent).sum::<u64>() - before) as f64
            / live.len() as f64
            / 20.0;
        eprintln!(
            "band by band {when}, {per_band} a band: {:.3}% reached, {copies:.2} copies each, {cost:.0} bytes per device per change",
            reached * 100.0
        );
    }
}
