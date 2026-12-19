//! Branches kept in shards across a simulated fleet (ten thousand devices
//! in an optimised build, two thousand in a debug one), found through the
//! DHT, and read one item at a time; every byte counted as the device
//! would send it, in packets of at most 1,100 bytes with 34 bytes of
//! overhead each, as in `dht.rs`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

use hs_cluster::dht::{self, Dht, Key};
use hs_cluster::membership::Node;
use hs_cluster::shards::{BranchRef, Config, Event, Out, Read, Shards};
use hs_proof::checkpoint::{Signer, branch_of};
use hs_proof::{Change, key_of};

const PACKET: u64 = 34;
const PAYLOAD: u64 = 1_100;
const DESCRIPTION: u64 = 103;
const SECOND: u64 = 1000;
const MINUTE: u64 = 60 * SECOND;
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
    Dht(dht::Message<Peer>),
    Shards(Vec<u8>),
}

fn size(wire: &Wire) -> u64 {
    match wire {
        Wire::Dht(message) => {
            PACKET
                + match message {
                    dht::Message::Ping { .. } | dht::Message::Pong { .. } => 4,
                    dht::Message::Find { .. } => 4 + 32 + 1,
                    dht::Message::Found { nodes, entries, .. } => {
                        5 + DESCRIPTION * nodes.len() as u64
                            + entries
                                .iter()
                                .map(|e| 22 + e.data.len() as u64)
                                .sum::<u64>()
                    }
                    dht::Message::Store { entry, .. } => 54 + entry.data.len() as u64,
                }
        }
        Wire::Shards(bytes) => {
            let len = bytes.len() as u64;
            len + PACKET * len.div_ceil(PAYLOAD)
        }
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
    shards: Shards,
    signer: Option<Signer>,
    /// DHT lookups started for the shards: lookup id → tag.
    finding: BTreeMap<u32, u32>,
    alive: bool,
    tick_at: u64,
}

struct Sim {
    now: u64,
    devices: Vec<Device>,
    peers: Vec<Peer>,
    index: BTreeMap<Key, u32>,
    queue: BinaryHeap<Reverse<Item>>,
    seq: u64,
    random: u64,
    sent: u64,
    /// Of `sent`, what went on DHT lookups and upkeep.
    sent_dht: u64,
    reads: BTreeMap<(u32, u32), Option<Read>>,
}

impl Sim {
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

    fn send(&mut self, from: u32, to: u32, wire: Wire) {
        self.sent += size(&wire);
        if matches!(wire, Wire::Dht(_)) {
            self.sent_dht += size(&wire);
        }
        if self.devices[to as usize].alive {
            let pair = u64::from(from.min(to)) << 32 | u64::from(from.max(to));
            let latency = 2 + pair.wrapping_mul(0x9e37_79b9_7f4a_7c15) % 18 + self.rand(3);
            self.schedule(self.now + latency, to, What::Deliver { from, wire });
        }
    }

    fn flush(&mut self, id: u32) {
        loop {
            let now = self.now;
            let device = &mut self.devices[id as usize];
            // Checkpoints are signed at once.
            while let Some(checkpoint) = device.shards.poll_sign() {
                let bytes = device.signer.as_ref().expect("a writer").sign(&checkpoint);
                device.shards.signed(now, bytes);
            }
            let mut out = Vec::new();
            while let Some(next) = device.shards.poll() {
                match next {
                    Out::Send { to, message } => out.push((to, Wire::Shards(message.encode()))),
                    Out::Find { tag, key } => {
                        let lookup = device.dht.find(now, key);
                        device.finding.insert(lookup, tag);
                    }
                }
            }
            while let Some((to, message)) = device.dht.poll() {
                out.push((to.1, Wire::Dht(message)));
            }
            let mut found = Vec::new();
            while let Some(event) = device.dht.poll_event() {
                if let dht::Event::Nodes { lookup, nodes } = event
                    && let Some(tag) = device.finding.remove(&lookup)
                {
                    found.push((tag, nodes.iter().map(|n| n.1).collect::<Vec<_>>()));
                }
            }
            for (tag, nodes) in &found {
                device.shards.found(now, *tag, nodes);
            }
            let mut events = Vec::new();
            while let Some(event) = device.shards.poll_event() {
                events.push(event);
            }
            if out.is_empty() && found.is_empty() && events.is_empty() {
                break;
            }
            for Event::Read { id: read, result } in events {
                self.reads.insert((id, read), result);
            }
            for (to, wire) in out {
                let to = self.index[&to];
                self.send(id, to, wire);
            }
        }
        let device = &mut self.devices[id as usize];
        let due = device
            .dht
            .next_due()
            .min(device.shards.next_due())
            .max(self.now);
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
                    Wire::Shards(bytes) => {
                        let message = hs_cluster::shards::Message::decode(&bytes).expect("decodes");
                        let from = self.peers[from as usize].1;
                        self.devices[to as usize].shards.receive(at, from, message);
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
                    if device.shards.next_due() <= at {
                        device.shards.tick(at);
                    }
                }
            }
            self.flush(to);
        }
        self.now = until;
    }

    fn write(&mut self, writer: u32, branch: &[u8], changes: Vec<Change>) {
        self.devices[writer as usize]
            .shards
            .write(branch_of(branch), changes);
        self.flush(writer);
    }

    /// Reads one item, alone on the network, and returns it with the bytes
    /// it took, those of DHT lookups apart, and the time.
    fn read(
        &mut self,
        reader: u32,
        writer: u32,
        branch: &[u8],
        name: &[u8],
    ) -> (Option<Read>, Cost) {
        let (start, before, before_dht) = (self.now, self.sent, self.sent_dht);
        let branch = BranchRef {
            writer: self.peers[writer as usize].1,
            branch: branch_of(branch),
        };
        let id = self.devices[reader as usize]
            .shards
            .read(start, branch, key_of(name));
        self.flush(reader);
        let mut until = start;
        while !self.reads.contains_key(&(reader, id)) && until < start + 30 * SECOND {
            until += 20;
            self.run_until(until);
        }
        let result = self.reads.remove(&(reader, id)).flatten();
        let took = self.now - start;
        // Let anything still in flight land before the next is counted.
        let settle = self.now + 3 * SECOND;
        self.run_until(settle);
        let dht = self.sent_dht - before_dht;
        let cost = Cost {
            read: self.sent - before - dht,
            dht,
            took,
        };
        (result, cost)
    }
}

#[derive(Clone, Copy, Debug)]
struct Cost {
    /// Bytes of the read itself: heads, questions, items and proofs.
    read: u64,
    /// Bytes of DHT lookups to find whom to ask.
    dht: u64,
    took: u64,
}

fn median(mut values: Vec<u64>) -> (u64, u64) {
    values.sort();
    (values[values.len() / 2], values[values.len() - 1])
}

fn fleet() -> Sim {
    let mut sim = Sim {
        now: 0,
        devices: Vec::new(),
        peers: Vec::new(),
        index: BTreeMap::new(),
        queue: BinaryHeap::new(),
        seq: 0,
        random: 0x5eed_0f5a_4d5e_ed01,
        sent: 0,
        sent_dht: 0,
        reads: BTreeMap::new(),
    };
    let config = dht::Config {
        // Shard holders are found by lookup only; nothing is stored in the
        // table itself.
        ..dht::Config::DEFAULT
    };
    for i in 0..DEVICES as u32 {
        let id: Key = core::array::from_fn(|_| sim.rand(256) as u8);
        let peer = Peer(i, id);
        sim.peers.push(peer);
        sim.index.insert(id, i);
        let seed = sim.rand(u64::MAX) | 1;
        sim.devices.push(Device {
            dht: Dht::new(peer, config, seed),
            shards: Shards::new(id, Config::DEFAULT),
            signer: None,
            finding: BTreeMap::new(),
            alive: true,
            tick_at: u64::MAX,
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

/// How deep a branch of `count` items is cut, at the default 64 a shard.
fn depth_for(count: usize) -> usize {
    (0..).find(|d| count >> d <= 64).unwrap()
}

fn value(i: usize, round: usize) -> Vec<u8> {
    format!("print job {i}: 3 h 12 min, PLA, round {round}").into_bytes()
}

#[test]
fn a_fleet_keeps_and_proves_a_busy_day_of_print_jobs() {
    let mut sim = fleet();
    let jobs: usize = if cfg!(debug_assertions) {
        4_000
    } else {
        20_000
    };

    // Two writers: a printer's day of jobs, and a hot tub's status.
    let (printer, tub) = (7u32, 11u32);
    for writer in [printer, tub] {
        let signer = Signer::from_seed(&[writer as u8; 32]);
        let public = signer.public();
        let id = sim.peers[writer as usize].1;
        for device in &mut sim.devices {
            device.shards.add_signer(id, public.clone());
        }
        sim.devices[writer as usize].signer = Some(signer);
    }
    let day = b"jobs/2026-12-19".as_slice();
    let before = sim.sent;
    for batch in 0..jobs / 1000 {
        let changes = (batch * 1000..(batch + 1) * 1000)
            .map(|i| Change::Set(key_of(format!("job {i}").as_bytes()), value(i, 0)))
            .collect();
        sim.write(printer, day, changes);
    }
    sim.write(
        tub,
        b"status",
        (0..40)
            .map(|i| Change::Set(key_of(format!("sensor {i}").as_bytes()), value(i, 0)))
            .collect(),
    );
    let until = sim.now + 10 * SECOND;
    sim.run_until(until);
    let published = sim.sent - before;
    let held: Vec<usize> = sim.devices.iter().map(|d| d.shards.held_bytes()).collect();
    let holding = held.iter().filter(|&&b| b > 0).count();
    eprintln!(
        "{jobs} jobs published: {:.1} MB sent; {holding} devices hold some, {} kB at most",
        published as f64 / 1e6,
        held.iter().max().unwrap() / 1024
    );

    // Readers anywhere read single jobs.
    let mut costs = Vec::new();
    for n in 0..100 {
        let reader = 100 + sim.rand(DEVICES as u64 - 100) as u32;
        let i = sim.rand(jobs as u64) as usize;
        let (read, cost) = sim.read(reader, printer, day, format!("job {i}").as_bytes());
        let read = read.unwrap_or_else(|| panic!("read {n} of job {i} failed"));
        assert_eq!(read.value, Some(value(i, 0)));
        assert!(read.newest);
        costs.push(cost);
    }
    let (read, most) = median(costs.iter().map(|c| c.read).collect());
    let (dht, _) = median(costs.iter().map(|c| c.dht).collect());
    let (took, slowest) = median(costs.iter().map(|c| c.took).collect());
    eprintln!(
        "a first read of a job from a new reader: {read} B median ({most} B at most), \
         and {dht} B of DHT lookups; {took} ms median, {slowest} ms at most"
    );

    // One reader browsing the day.
    let reader = 5000.min(DEVICES as u32 - 1);
    let mut browsing = Vec::new();
    for i in 0..30 {
        let (read, cost) = sim.read(reader, printer, day, format!("job {i}").as_bytes());
        assert_eq!(read.unwrap().value, Some(value(i, 0)));
        browsing.push(cost);
    }
    let later: Vec<u64> = browsing[1..].iter().map(|c| c.read).collect();
    let (later_read, _) = median(later);
    let (later_dht, _) = median(browsing[1..].iter().map(|c| c.dht).collect());
    eprintln!(
        "one reader browsing thirty jobs: the first {} B (+{} B DHT), then {later_read} B \
         median (+{later_dht} B DHT)",
        browsing[0].read, browsing[0].dht
    );
    // Thirty items of the same shard: found once, proofs trimmed.
    let shard_mates: Vec<usize> = {
        let first = key_of(b"job 0");
        let depth = depth_for(jobs);
        (0..jobs)
            .filter(|i| {
                hs_proof::Prefix::of(&first, depth).contains(&key_of(format!("job {i}").as_bytes()))
            })
            .take(10)
            .collect()
    };
    let mut same_shard = Vec::new();
    for i in &shard_mates {
        let (read, cost) = sim.read(reader, printer, day, format!("job {i}").as_bytes());
        assert_eq!(read.unwrap().value, Some(value(*i, 0)));
        same_shard.push(cost.read + cost.dht);
    }
    eprintln!("ten jobs of one shard, one after another: {same_shard:?} B");

    // A name never written is proved absent.
    let (read, _) = sim.read(reader, printer, day, b"job that never was");
    let read = read.unwrap();
    assert_eq!(read.value, None);
    assert!(read.newest);

    // The printer updates some jobs; readers see the new values, holders
    // of quiet shards catching up from the head's updates.
    let before = sim.sent;
    for round in 1..=5 {
        let changes = (0..10)
            .map(|k| {
                let i = (round * 977 + k * 131) % jobs;
                Change::Set(key_of(format!("job {i}").as_bytes()), value(i, round))
            })
            .collect();
        sim.write(printer, day, changes);
        let until = sim.now + 3 * SECOND;
        sim.run_until(until);
    }
    eprintln!(
        "five checkpoints of ten changes: {:.0} kB sent",
        (sim.sent - before) as f64 / 1e3
    );
    for round in 1..=5usize {
        let i = (round * 977) % jobs;
        let (read, _) = sim.read(reader, printer, day, format!("job {i}").as_bytes());
        assert_eq!(read.unwrap().value, Some(value(i, round)), "round {round}");
    }
    // A job nobody changed, from a shard pushed before the changes.
    let (read, cost) = sim.read(reader, printer, day, b"job 3");
    let read = read.unwrap();
    assert_eq!(read.value, Some(value(3, 0)));
    assert!(read.newest, "the holder caught up");
    eprintln!(
        "reading an unchanged job after the changes: {} B",
        cost.read
    );

    // The printer switches off: its last checkpoint is still served.
    sim.devices[printer as usize].alive = false;
    let (read, cost) = sim.read(reader, printer, day, b"job 12");
    let read = read.unwrap();
    assert_eq!(read.value, Some(value(12, 0)));
    assert!(read.newest);
    eprintln!("with the printer off: {} ms", cost.took);

    // A fifth of the fleet drops off; reads still succeed from the
    // copies left.
    for _ in 0..DEVICES / 5 {
        let i = 100 + sim.rand(DEVICES as u64 - 100) as usize;
        sim.devices[i].alive = false;
    }
    sim.devices[reader as usize].alive = true;
    sim.devices[tub as usize].alive = true;
    // An hour on, holders have republished to the devices now nearest.
    let before = sim.sent;
    let until = sim.now + 65 * MINUTE;
    sim.run_until(until);
    eprintln!(
        "an hour of republishing, the printer off: {:.1} MB in all, {:.1} B/s a device",
        (sim.sent - before) as f64 / 1e6,
        (sim.sent - before) as f64 / DEVICES as f64 / 3900.0
    );
    let (mut found, mut lost) = (0, 0);
    for _ in 0..50 {
        let i = sim.rand(jobs as u64) as usize;
        let (read, _) = sim.read(reader, printer, day, format!("job {i}").as_bytes());
        if read.is_none() {
            // Only when every copy is gone: the printer is off, so all
            // three holders must be too.
            let branch = BranchRef {
                writer: sim.peers[printer as usize].1,
                branch: branch_of(day),
            };
            let key = key_of(format!("job {i}").as_bytes());
            let depth = depth_for(jobs);
            let prefix = hs_proof::Prefix::of(&key, depth);
            let live = sim
                .devices
                .iter()
                .filter(|d| d.alive && d.shards.holds(&branch, &prefix).is_some())
                .count();
            assert_eq!(live, 0, "job {i} failed with {live} holders up");
            lost += 1;
        }
        if let Some(read) = read {
            // As the printer last wrote it.
            let truth = sim.devices[printer as usize]
                .shards
                .branch(&branch_of(day))
                .and_then(|branch| branch.get(&key_of(format!("job {i}").as_bytes())))
                .map(<[u8]>::to_vec);
            assert_eq!(read.value, truth);
            found += 1;
        }
    }
    eprintln!(
        "after a fifth dropped off: {found} of 50 reads; {lost} of items whose every copy is gone"
    );
    assert_eq!(found + lost, 50);

    // The hot tub's status, small and lively.
    let (read, cost) = sim.read(reader, tub, b"status", b"sensor 3");
    assert_eq!(read.unwrap().value, Some(value(3, 0)));
    eprintln!(
        "a sensor of the hot tub: {} B (+{} B DHT), {} ms",
        cost.read, cost.dht, cost.took
    );
}
