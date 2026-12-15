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

#[test]
fn a_device_cut_off_does_not_raise_its_term_or_unseat_the_leader() {
    for seed in 1..20 {
        let mut world = World::new(3, seed);
        world.run(5_000);
        let leader = world.leaders_now()[0];
        let term = world.devices[leader].term();
        let alone = (leader + 1) % 3;
        let alone_term = world.devices[alone].term();
        // Cut off for ten minutes: it asks again and again whether it
        // would win, and never stands.
        world.side[alone] = 1;
        world.run(600_000);
        assert_eq!(world.devices[alone].term(), alone_term, "seed {seed}");
        assert!(!world.devices[alone].is_leader());
        // Back: the leader carries on in the same term.
        world.side[alone] = 0;
        world.run(5_000);
        assert_eq!(world.leaders_now(), [leader], "seed {seed}");
        assert_eq!(world.devices[leader].term(), term, "seed {seed}");
    }
}

#[test]
fn a_device_restarted_from_its_ceiling_never_votes_in_a_term_it_may_have_voted_in() {
    use hs_cluster::election::CEILING_STEP;

    let members: Vec<Replica> = (0..3).map(name).collect();
    let mut device = Election::new(name(0), &members, None, 0, 7);
    // It keeps a ceiling, stored whenever its term reaches it.
    let mut stored = 0;
    let store = |device: &Election, stored: &mut u64| {
        if let Some(ceiling) = device.ceiling_to_store(*stored) {
            *stored = ceiling;
        }
    };
    store(&device, &mut stored);
    assert_eq!(stored, CEILING_STEP);
    // It votes for device 1 in term 5, then for device 2 in term 9.
    for (term, candidate) in [(5, 1), (9, 2)] {
        let out = device.receive(10, name(candidate), Message::RequestVote { term });
        store(&device, &mut stored);
        assert_eq!(
            out,
            [(
                name(candidate),
                Message::Vote {
                    term,
                    granted: true
                }
            )]
        );
    }
    assert_eq!(stored, CEILING_STEP, "under the ceiling: nothing to store");
    // Power is lost and it comes back from the ceiling. Asked for a vote in
    // term 9 by the other candidate, it does not give one.
    let mut device = Election::resume(name(0), &members, stored, 0, 8);
    let out = device.receive(10, name(1), Message::RequestVote { term: 9 });
    assert_eq!(
        out,
        [(
            name(1),
            Message::Vote {
                term: stored,
                granted: false
            }
        )]
    );
    // Its term reaching the ceiling raises the ceiling.
    let out = device.receive(20, name(1), Message::RequestVote { term: stored + 1 });
    assert!(matches!(out[0].1, Message::Vote { granted: true, .. }));
    assert_eq!(
        device.ceiling_to_store(stored),
        Some(stored + 1 + CEILING_STEP)
    );
}

#[test]
fn a_slower_pace_still_elects_one_leader() {
    use hs_cluster::election::Timing;

    let pace = Timing {
        heartbeat_millis: 1_000,
        timeout_millis: 3_000,
    };
    for seed in 1..20 {
        let mut world = World::new(3, seed);
        world.devices = std::mem::take(&mut world.devices)
            .into_iter()
            .map(|device| device.with_timing(pace, 0))
            .collect();
        world.run(30_000);
        assert_eq!(world.leaders_now().len(), 1, "seed {seed}");
        // The leader drops off; another takes over within a dozen seconds.
        let leader = world.leaders_now()[0];
        world.side[leader] = 1;
        world.run(15_000);
        let rest: Vec<usize> = world
            .leaders_now()
            .into_iter()
            .filter(|&i| i != leader)
            .collect();
        assert_eq!(rest.len(), 1, "seed {seed}");
    }
}
