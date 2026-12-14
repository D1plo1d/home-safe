//! Elections among simulated devices on a network that drops messages and
//! splits apart.

use std::collections::BTreeMap;

use hs_cluster::Replica;
use hs_cluster::election::{Election, Message};

fn name(i: usize) -> Replica {
    Replica([b'd', b'e', b'v', b'i', b'c', b'e', b'-', b'0' + i as u8])
}

/// A cluster and the network between its members.
struct World {
    devices: Vec<Election>,
    /// Messages in flight: (from, to, message).
    wire: Vec<(usize, usize, Message)>,
    /// Which side of a split each device is on. Devices on different sides
    /// cannot hear each other.
    side: Vec<u8>,
    now: u64,
    random: u64,
    /// Percentage of messages lost.
    loss: u64,
    /// Every leader seen, by term. There must never be two.
    leaders: BTreeMap<u64, usize>,
}

impl World {
    fn new(size: usize, seed: u64) -> Self {
        let members: Vec<Replica> = (0..size).map(name).collect();
        Self {
            devices: (0..size)
                .map(|i| Election::new(name(i), &members, None, 0, seed * 31 + i as u64 * 7919 + 1))
                .collect(),
            wire: Vec::new(),
            side: vec![0; size],
            now: 0,
            random: seed | 1,
            loss: 0,
            leaders: BTreeMap::new(),
        }
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random % 100 < percent
    }

    fn index(&self, replica: Replica) -> usize {
        (replica.0[7] - b'0') as usize
    }

    fn post(&mut self, from: usize, out: Vec<(Replica, Message)>) {
        for (to, message) in out {
            let to = self.index(to);
            self.wire.push((from, to, message));
        }
    }

    /// Ten milliseconds pass.
    fn step(&mut self) {
        self.now += 10;
        for (from, to, message) in std::mem::take(&mut self.wire) {
            if self.side[from] != self.side[to] || self.chance(self.loss) {
                continue;
            }
            let out = self.devices[to].receive(self.now, name(from), message);
            self.post(to, out);
        }
        for i in 0..self.devices.len() {
            let out = self.devices[i].tick(self.now);
            self.post(i, out);
        }
        // The property that matters: one leader per term, ever.
        for (i, device) in self.devices.iter().enumerate() {
            if device.is_leader() {
                let first = *self.leaders.entry(device.term()).or_insert(i);
                assert_eq!(first, i, "two leaders in term {}", device.term());
            }
        }
    }

    fn run(&mut self, millis: u64) {
        for _ in 0..millis / 10 {
            self.step();
        }
    }

    fn leaders_now(&self) -> Vec<usize> {
        (0..self.devices.len())
            .filter(|&i| self.devices[i].is_leader())
            .collect()
    }
}

#[test]
fn a_cluster_elects_exactly_one_leader() {
    for seed in 1..40 {
        let mut world = World::new(5, seed);
        world.run(5_000);
        let leaders = world.leaders_now();
        assert_eq!(leaders.len(), 1, "seed {seed}");
        let leader = name(leaders[0]);
        assert!(
            world.devices.iter().all(|d| d.leader() == Some(leader)),
            "seed {seed}"
        );
    }
}

#[test]
fn a_device_alone_leads_itself() {
    let mut world = World::new(1, 3);
    world.run(2_000);
    assert_eq!(world.leaders_now(), [0]);
}

#[test]
fn when_the_leader_drops_off_the_rest_choose_another() {
    for seed in 1..40 {
        let mut world = World::new(5, seed);
        world.run(5_000);
        let old = world.leaders_now()[0];
        let old_term = world.devices[old].term();

        // The leader loses its network.
        world.side[old] = 1;
        world.run(5_000);

        let leaders = world.leaders_now();
        assert_eq!(leaders.len(), 1, "seed {seed}: {leaders:?}");
        assert_ne!(leaders[0], old);
        assert!(world.devices[leaders[0]].term() > old_term);
        // Cut off, the old leader has stopped believing it leads.
        assert!(!world.devices[old].is_leader());
        assert_eq!(world.devices[old].leader(), None);

        // It comes back and follows the new leader.
        world.side[old] = 0;
        world.run(5_000);
        let leaders = world.leaders_now();
        assert_eq!(leaders.len(), 1, "seed {seed}");
        let leader = name(leaders[0]);
        assert!(
            world.devices.iter().all(|d| d.leader() == Some(leader)),
            "seed {seed}"
        );
    }
}

#[test]
fn the_smaller_side_of_a_split_has_no_leader() {
    for seed in 1..40 {
        let mut world = World::new(5, seed);
        world.run(5_000);
        // Two devices on one side, three on the other.
        world.side = vec![1, 1, 0, 0, 0];
        world.run(6_000);

        let leaders = world.leaders_now();
        assert_eq!(leaders.len(), 1, "seed {seed}: {leaders:?}");
        assert!(leaders[0] >= 2, "the leader is on the larger side");
        for small in [0, 1] {
            assert!(!world.devices[small].is_leader());
            assert_eq!(world.devices[small].leader(), None, "seed {seed}");
        }
    }
}

#[test]
fn half_a_cluster_is_not_enough() {
    let mut world = World::new(4, 5);
    world.side = vec![0, 0, 1, 1];
    world.run(10_000);
    assert_eq!(world.leaders_now(), Vec::<usize>::new());
    world.side = vec![0; 4];
    world.run(5_000);
    assert_eq!(world.leaders_now().len(), 1);
}

/// The network loses a third of all messages and keeps splitting in new
/// ways. Throughout, no term ever has two leaders (checked at every step).
/// When the network settles, there is one leader again.
#[test]
fn never_two_leaders_in_a_term_whatever_the_network_does() {
    for seed in 1..25 {
        let mut world = World::new(5, seed);
        world.loss = 30;
        for _ in 0..40 {
            for i in 0..5 {
                world.side[i] = u8::from(world.chance(35));
            }
            world.run(700);
        }
        world.loss = 0;
        world.side = vec![0; 5];
        world.run(6_000);
        let leaders = world.leaders_now();
        assert_eq!(leaders.len(), 1, "seed {seed}");
        let leader = name(leaders[0]);
        assert!(
            world.devices.iter().all(|d| d.leader() == Some(leader)),
            "seed {seed}"
        );
        assert!(
            world.leaders.len() > 1,
            "the chaos caused more than one election"
        );
    }
}

#[test]
fn a_restarted_device_does_not_vote_twice_in_a_term() {
    let members = [name(0), name(1), name(2)];
    let mut voter = Election::new(name(0), &members, None, 0, 1);
    let reply = voter.receive(10, name(1), Message::RequestVote { term: 4 });
    assert_eq!(
        reply,
        [(
            name(1),
            Message::Vote {
                term: 4,
                granted: true
            }
        )]
    );
    let stored = voter.to_store();
    assert_eq!(stored, (4, Some(name(1))));

    // It restarts, with what it stored, and another candidate asks.
    let mut voter = Election::new(name(0), &members, Some(stored), 0, 1);
    let reply = voter.receive(10, name(2), Message::RequestVote { term: 4 });
    assert_eq!(
        reply,
        [(
            name(2),
            Message::Vote {
                term: 4,
                granted: false
            }
        )]
    );
    // The one it voted for may ask again (a lost reply).
    let reply = voter.receive(20, name(1), Message::RequestVote { term: 4 });
    assert_eq!(
        reply,
        [(
            name(1),
            Message::Vote {
                term: 4,
                granted: true
            }
        )]
    );
}

#[test]
fn strangers_and_old_terms_are_ignored() {
    let members = [name(0), name(1), name(2)];
    let mut device = Election::new(name(0), &members, Some((7, None)), 0, 1);
    // Not a member.
    assert_eq!(
        device.receive(10, name(9), Message::RequestVote { term: 99 }),
        []
    );
    assert_eq!(device.term(), 7);
    // From an old term: refused, and told the current term.
    assert_eq!(
        device.receive(10, name(1), Message::RequestVote { term: 3 }),
        [(
            name(1),
            Message::Vote {
                term: 7,
                granted: false
            }
        )]
    );
    assert_eq!(
        device.receive(10, name(1), Message::Heartbeat { term: 3 }),
        [(
            name(1),
            Message::Vote {
                term: 7,
                granted: false
            }
        )]
    );
    assert_eq!(device.leader(), None);
}
