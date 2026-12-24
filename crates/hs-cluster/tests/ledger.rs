//! Groups that agree on records while devices are cut off, crash and come back, and
//! admins tell parts of them to carry on alone. Every run is another one, from its
//! number.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use hs_cluster::Replica;
use hs_cluster::election::{Election, Message as Vote};
use hs_cluster::ledger::{Era, Ledger, Outcome, Proposal};

struct Dice(u64);

impl Dice {
    fn roll(&mut self, below: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % below
    }
}

/// A key, and what it was on either side.
type Both = (Vec<u8>, Vec<Option<Vec<u8>>>);

struct Device {
    on: bool,
    ledger: Ledger,
    election: Election,
    voters: Vec<Replica>,
    casting: Option<Replica>,
    voted_in: Era,
    /// Who is in the group, as far as it has heard: the owner's list, and its number.
    group: (u32, Vec<Replica>),
    /// What is in flash: the ledger, all of it and changes to that since; and a term
    /// above any it voted in.
    flash: Vec<Vec<u8>>,
    ceiling: u64,
    /// What it asked for and has no answer to.
    asked: BTreeMap<u32, Proposal>,
    /// What it was told of.
    seen: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

enum Said {
    Vote(Vote),
    Ledger(Vec<u8>),
}

struct World {
    now: u64,
    dice: Dice,
    devices: Vec<Device>,
    group: Vec<Replica>,
    list: u32,
    /// Which pairs can hear each other, and what is on its way.
    cut: BTreeSet<(usize, usize)>,
    air: BTreeMap<(usize, usize), VecDeque<(u64, Said)>>,
    era: u32,
    /// Creations that a device was told were done: key, value.
    made: Vec<(Vec<u8>, Vec<u8>)>,
    /// How often adding one was done, and how often nobody knows.
    added: u32,
    unsure: u32,
    /// Both of what was in conflict.
    conflicts: Vec<Both>,
    next: u32,
}

fn name(i: usize) -> Replica {
    Replica([i as u8 + 1; 8])
}

fn number(value: &[u8]) -> u32 {
    u32::from_be_bytes(value.try_into().unwrap())
}

impl World {
    fn new(seed: u64, count: usize, members: usize) -> Self {
        let group: Vec<_> = (0..members).map(name).collect();
        let devices = (0..count)
            .map(|i| Device {
                on: true,
                ledger: Ledger::new(name(i), 4000),
                election: Election::new(name(i), &[name(i)], None, 0, i as u64),
                voters: Vec::new(),
                casting: None,
                voted_in: Era::default(),
                group: (0, Vec::new()),
                flash: Vec::new(),
                ceiling: 0,
                asked: BTreeMap::new(),
                seen: BTreeMap::new(),
            })
            .collect();
        let mut world = Self {
            now: 0,
            dice: Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1),
            devices,
            group: Vec::new(),
            list: 0,
            cut: BTreeSet::new(),
            air: BTreeMap::new(),
            era: 0,
            made: Vec::new(),
            added: 0,
            unsure: 0,
            conflicts: Vec::new(),
            next: 0,
        };
        world.regroup(group);
        world
    }

    fn regroup(&mut self, group: Vec<Replica>) {
        self.new_list(group);
        for i in 0..self.group.len() {
            self.hear_of_it(i);
        }
    }

    /// The owner changes who is in the group. Nobody knows yet.
    fn new_list(&mut self, group: Vec<Replica>) {
        self.group = group;
        self.list += 1;
    }

    /// A device learns who is in the group.
    fn hear_of_it(&mut self, i: usize) {
        self.devices[i].group = (self.list, self.group.clone());
        if self.devices[i].on {
            self.devices[i].ledger.set_group(&self.group);
        }
        for j in 0..self.devices.len() {
            self.relink(i.min(j), i.max(j));
        }
    }

    /// Whether it takes part, as far as it knows.
    fn is_in(&self, i: usize) -> bool {
        self.devices[i].on && self.devices[i].group.1.contains(&name(i))
    }

    fn hears(&self, i: usize, j: usize) -> bool {
        i != j
            && self.is_in(i)
            && self.is_in(j)
            && self.devices[i].group.1.contains(&name(j))
            && self.devices[j].group.1.contains(&name(i))
            && !self.cut.contains(&(i.min(j), i.max(j)))
    }

    /// The link between two is made anew, or is gone.
    fn relink(&mut self, i: usize, j: usize) {
        if i >= j {
            return;
        }
        self.air.remove(&(i, j));
        self.air.remove(&(j, i));
        for (a, b) in [(i, j), (j, i)] {
            if self.devices[a].on {
                if self.hears(a, b) {
                    self.devices[a].ledger.linked(name(b));
                } else {
                    self.devices[a].ledger.unlinked(name(b));
                }
            }
        }
    }

    fn crash(&mut self, i: usize) {
        self.devices[i].on = false;
        let asked = std::mem::take(&mut self.devices[i].asked);
        self.unsure += asked.values().filter(|p| p.key == b"sum").count() as u32;
        for j in 0..self.devices.len() {
            self.relink(i.min(j), i.max(j));
        }
    }

    fn start(&mut self, i: usize) {
        let device = &mut self.devices[i];
        device.on = true;
        device.ledger = Ledger::new(name(i), 4000);
        for saved in &device.flash {
            device.ledger.restore(saved);
        }
        device.seen.clear();
        device.voters.clear();
        device.ledger.set_group(&device.group.1);
        for j in 0..self.devices.len() {
            self.relink(i.min(j), i.max(j));
        }
    }

    fn propose(&mut self, i: usize, proposal: Proposal) {
        let id = self.devices[i].ledger.propose(proposal.clone());
        self.devices[i].asked.insert(id, proposal);
    }

    /// Would like to make a record that nobody made: which copy of a part it prints.
    fn claim(&mut self, i: usize) {
        self.next += 1;
        let key = format!("copy {}", self.dice.roll(30)).into_bytes();
        let value = format!("{i}:{}", self.next).into_bytes();
        let proposal = Proposal {
            key,
            was: None,
            value: Some(value),
        };
        self.propose(i, proposal);
    }

    /// Adds one to a number that everybody adds to.
    fn add(&mut self, i: usize) {
        let now = self.devices[i].ledger.state().records.get(&b"sum".to_vec());
        let (was, sum) = now.map_or((None, 0), |record| {
            (Some(record.version), number(record.value.as_ref().unwrap()))
        });
        let proposal = Proposal {
            key: b"sum".to_vec(),
            was,
            value: Some((sum + 1).to_be_bytes().to_vec()),
        };
        // The same number from two would look like one: so each its own record of it.
        self.propose(i, proposal);
    }

    /// An admin tells one to carry on without those it cannot hear.
    fn carry_on(&mut self, i: usize) {
        let count = self.devices[i].ledger.era().count + 1;
        self.era += 1;
        let mut id = [0; 32];
        id[0] = self.dice.roll(256) as u8;
        id[1..5].copy_from_slice(&self.era.to_be_bytes());
        assert!(self.devices[i].ledger.carry_on(Era { count, name: id }));
    }

    /// Ten milliseconds.
    fn step(&mut self) {
        self.now += 10;
        let now = self.now;
        for i in 0..self.devices.len() {
            if !self.is_in(i) {
                continue;
            }
            // Votes are among those that decide.
            let device = &mut self.devices[i];
            let mut voters = device.ledger.voters().to_vec();
            voters.sort_unstable();
            let casting = device.ledger.casting();
            if (&voters, casting) != (&device.voters, device.casting) {
                let (term, vote) = if device.voters.is_empty() {
                    (device.ceiling, None)
                } else {
                    device.election.to_store()
                };
                let seed = self.dice.roll(1 << 30);
                if !device.voters.is_empty() && device.voted_in == device.ledger.era() {
                    device.election.change(&voters, casting, now);
                } else {
                    device.election =
                        Election::new(name(i), &voters, Some((term, vote)), now, seed)
                            .with_casting(casting);
                }
                device.voted_in = device.ledger.era();
                device.casting = casting;
                device.voters = voters;
            }
            let mut out = if device.ledger.votes() {
                device.election.tick(now)
            } else {
                Vec::new()
            };
            // What has arrived.
            for j in 0..self.devices.len() {
                while self
                    .air
                    .get(&(j, i))
                    .and_then(|q| q.front())
                    .is_some_and(|(at, _)| *at <= now)
                {
                    let (_, said) = self.air.get_mut(&(j, i)).unwrap().pop_front().unwrap();
                    let device = &mut self.devices[i];
                    match said {
                        Said::Ledger(message) => device.ledger.receive(name(j), &message),
                        Said::Vote(vote) => {
                            if device.ledger.is_with(name(j)) {
                                out.extend(device.election.receive(now, name(j), vote));
                            }
                        }
                    }
                }
            }
            let device = &mut self.devices[i];
            if let Some(term) = device.ledger.outrun() {
                device.election.pass(term, now);
            }
            let election = &device.election;
            if let Some(ceiling) = election.ceiling_to_store(device.ceiling) {
                device.ceiling = ceiling;
            }
            let (term, leader) = (election.term(), election.leader());
            device.ledger.elected(term, leader);
            if now.is_multiple_of(500) {
                device.ledger.tick();
            }
            while let Some(conflict) = device.ledger.merge_next() {
                let (ours, theirs) = (conflict.ours.clone(), conflict.theirs.clone());
                self.conflicts
                    .push((conflict.key.clone(), vec![ours.clone(), theirs.clone()]));
                let value = if conflict.key == b"sum" {
                    // Whichever is more: what is in both is not known here.
                    ours.max(theirs)
                } else {
                    ours.or(theirs)
                };
                device.ledger.merged(value);
            }
            // Flash takes a moment, now and then a long one.
            if device.ledger.is_unsaved() && self.dice.roll(4) > 0 {
                let device = &mut self.devices[i];
                let (all, saved) = device.ledger.to_save().unwrap();
                if all {
                    device.flash.clear();
                } else if device.flash.len() > 50 {
                    device.flash = vec![device.ledger.snapshot()];
                }
                device.flash.push(saved);
                device.ledger.saved();
            }
            let device = &mut self.devices[i];
            while let Some((id, outcome)) = device.ledger.outcome() {
                let proposal = device.asked.remove(&id).unwrap();
                if outcome == Outcome::Changed && proposal.key == b"sum" {
                    self.unsure += 1;
                }
                if outcome != Outcome::Done {
                    continue;
                }
                if proposal.key == b"sum" {
                    self.added += 1;
                } else if let Some(value) = proposal.value {
                    self.made.push((proposal.key, value));
                }
            }
            while let Some((key, value)) = device.ledger.news() {
                device.seen.insert(key, value.map(|(value, _)| value));
            }
            let mut said: Vec<_> = out.into_iter().map(|(to, v)| (to, Said::Vote(v))).collect();
            while let Some((to, message)) = device.ledger.poll(|_| true) {
                said.push((to, Said::Ledger(message)));
            }
            for (to, said) in said {
                let j = usize::from(to.0[0]) - 1;
                if self.hears(i, j) {
                    let queue = self.air.entry((i, j)).or_default();
                    let at = now + 10 * (1 + self.dice.roll(5));
                    let at = queue.back().map_or(at, |(last, _)| at.max(*last));
                    queue.push_back((at, said));
                }
            }
        }
    }

    fn run(&mut self, millis: u64) {
        for _ in 0..millis / 10 {
            self.step();
        }
    }

    /// Everything is as it should be, and all agree.
    fn heal(&mut self, seed: u64) {
        self.cut.clear();
        for i in 0..self.devices.len() {
            self.devices[i].group = (self.list, self.group.clone());
            if self.devices[i].on {
                self.devices[i].ledger.set_group(&self.group);
            }
        }
        for i in 0..self.devices.len() {
            if !self.devices[i].on {
                self.start(i);
            }
        }
        for i in 0..self.devices.len() {
            for j in 0..self.devices.len() {
                self.relink(i, j);
            }
        }
        self.run(40_000);
        let first = self.devices[0].ledger.state().clone();
        let mut voters = first.voters.clone();
        voters.sort_unstable();
        assert_eq!(voters, self.group, "run {seed}: everybody decides again");
        assert_eq!(first.casting, voters.len() == 2, "run {seed}");
        for device in &self.devices[..self.group.len()] {
            assert_eq!(*device.ledger.state(), first, "run {seed}");
            assert!(device.ledger.decides(), "run {seed}");
            for (key, record) in first.records.iter() {
                assert_eq!(
                    device.seen.get(key),
                    Some(&record.value),
                    "run {seed}: told"
                );
            }
        }
    }
}

/// Breaks something, mends something, or has somebody want something.
fn happen(world: &mut World) {
    let count = world.devices.len() as u64;
    let i = world.dice.roll(count) as usize;
    let j = world.dice.roll(count) as usize;
    match world.dice.roll(20) {
        0 | 1 if i != j => {
            world.cut.insert((i.min(j), i.max(j)));
            world.relink(i.min(j), i.max(j));
        }
        2..=4 if i != j => {
            world.cut.remove(&(i.min(j), i.max(j)));
            world.relink(i.min(j), i.max(j));
        }
        5 if world.devices[i].on => world.crash(i),
        6 | 7 if !world.devices[i].on => world.start(i),
        8 => {
            // One is cut off from all the others.
            for j in 0..count as usize {
                if i != j {
                    world.cut.insert((i.min(j), i.max(j)));
                    world.relink(i.min(j), i.max(j));
                }
            }
        }
        9..=13 if world.devices[i].on => world.claim(i),
        14..=17 if world.devices[i].on => {
            let waits = |p: &Proposal| p.key == b"sum";
            if !world.devices[i].asked.values().any(waits) {
                world.add(i);
            }
        }
        _ => {}
    }
}

fn start() -> u64 {
    std::env::var("START").map_or(0, |start| start.parse().unwrap())
}

fn runs() -> u64 {
    std::env::var("RUNS").map_or(300, |runs| runs.parse().unwrap())
}

#[test]
fn nothing_is_made_twice_or_lost_whatever_happens() {
    let (mut claims, mut sums) = (0, 0);
    for seed in start()..start() + runs() {
        let count = 1 + seed as usize % 5;
        let mut world = World::new(seed, count, count);
        // The first time all of them have to be there.
        world.run(5_000);
        for _ in 0..200 {
            happen(&mut world);
            let millis = world.dice.roll(400);
            world.run(millis);
        }
        world.heal(seed);
        let state = world.devices[0].ledger.state().clone();
        let mut keys = BTreeSet::new();
        for (key, value) in &world.made {
            assert!(keys.insert(key.clone()), "run {seed}: made twice");
            let now = state.records.get(key).and_then(|r| r.value.clone());
            assert_eq!(now.as_ref(), Some(value), "run {seed}: lost");
        }
        // Two that wrote the same number are both told that it is so; so the sum is
        // compared from below only by what is certain to be different.
        let sum = state.records.get(&b"sum".to_vec());
        let sum = sum.map_or(0, |record| number(record.value.as_ref().unwrap()));
        assert!(sum <= world.added + world.unsure, "run {seed}: {sum}");
        claims += world.made.len();
        sums += sum;
    }
    println!("{claims} made, {sums} added");
    assert!(claims > 1000 * runs() as usize / 300 && sums > 1000 * runs() as u32 / 300);
}

#[test]
fn groups_told_to_carry_on_alone_become_one_again() {
    let (mut both, mut eras) = (0, 0);
    for seed in start()..start() + runs() {
        let count = 2 + seed as usize % 4;
        let mut world = World::new(seed ^ 0xabcd, count, count);
        world.run(5_000);
        for _ in 0..200 {
            happen(&mut world);
            let i = world.dice.roll(count as u64) as usize;
            if world.dice.roll(25) == 0 && world.devices[i].on && !world.devices[i].ledger.decides()
            {
                world.carry_on(i);
                eras += 1;
            }
            let millis = world.dice.roll(400);
            world.run(millis);
        }
        world.heal(seed);
        // Whatever anybody was told was made is there, or was put to somebody who
        // knows what it means.
        let state = world.devices[0].ledger.state();
        for (key, value) in &world.made {
            let now = state.records.get(key).and_then(|r| r.value.clone());
            let asked = world
                .conflicts
                .iter()
                .any(|(k, sides)| k == key && sides.contains(&Some(value.clone())));
            assert!(
                now.as_ref() == Some(value) || asked,
                "run {seed}: {key:?} is lost"
            );
        }
        both += world.conflicts.len();
    }
    println!("{eras} times alone, {both} conflicts");
    assert!(eras > 100 && both > 20);
}

fn claim(world: &mut World, i: usize, key: &str, value: &str) {
    let proposal = Proposal {
        key: key.into(),
        was: None,
        value: Some(value.into()),
    };
    world.propose(i, proposal);
}

/// Which of two has the second vote, and which has not.
fn first_of_two(world: &World) -> (usize, usize) {
    let casting = world.devices[0].ledger.casting().unwrap();
    assert_eq!(world.devices[1].ledger.casting(), Some(casting));
    let first = usize::from(casting.0[0]) - 1;
    (first, 1 - first)
}

#[test]
fn of_two_one_goes_on_by_itself_and_the_other_does_not() {
    for seed in 0..40 {
        let mut world = World::new(seed, 2, 2);
        world.run(5_000);
        let (first, other) = first_of_two(&world);
        claim(&mut world, other, "before", "both");
        world.run(1_000);
        assert_eq!(world.made.len(), 1);
        // They lose touch, whichever leads. One goes on within seconds.
        world.cut.insert((0, 1));
        world.relink(0, 1);
        claim(&mut world, first, "a", "first");
        claim(&mut world, other, "a", "second");
        claim(&mut world, other, "b", "second");
        world.run(10_000);
        assert!(world.devices[first].ledger.decides());
        assert!(!world.devices[other].ledger.decides());
        assert_eq!(world.made.len(), 2);
        assert_eq!(world.made[1], (b"a".to_vec(), b"first".to_vec()));
        // Also after a power cut.
        world.crash(first);
        world.start(first);
        claim(&mut world, first, "c", "first");
        world.run(10_000);
        assert_eq!(world.made.len(), 3);
        // The other one is told that it was too late with one, and makes the other.
        world.cut.clear();
        world.relink(0, 1);
        world.run(5_000);
        assert_eq!(world.made.len(), 4);
        assert_eq!(world.made[3], (b"b".to_vec(), b"second".to_vec()));
        assert!(world.conflicts.is_empty());
        world.heal(seed);
        assert_eq!(first_of_two(&world), (first, other));
    }
}

#[test]
fn the_owner_can_say_which_of_two_goes_on() {
    for seed in 0..40 {
        let mut world = World::new(seed, 2, 2);
        world.run(5_000);
        let (first, other) = first_of_two(&world);
        // Said to either of them, whoever leads.
        let told = seed as usize % 2;
        assert!(world.devices[told].ledger.prefer(name(other)));
        world.run(2_000);
        assert_eq!(first_of_two(&world), (other, first));
        // The same again changes nothing.
        assert!(world.devices[told].ledger.prefer(name(other)));
        world.run(2_000);
        assert_eq!(first_of_two(&world), (other, first));

        world.cut.insert((0, 1));
        world.relink(0, 1);
        world.run(10_000);
        assert!(world.devices[other].ledger.decides());
        assert!(!world.devices[first].ledger.decides());
        // Not while they are apart, on neither of them.
        assert!(!world.devices[first].ledger.prefer(name(first)));
        assert!(!world.devices[other].ledger.prefer(name(first)));
        world.heal(seed);
        assert_eq!(first_of_two(&world), (other, first));
    }
    // Of three nobody is first.
    let mut world = World::new(1, 3, 3);
    world.run(5_000);
    assert!(!world.devices[0].ledger.prefer(name(1)));
}

#[test]
fn what_two_decided_together_both_have() {
    for seed in 0..200 {
        let mut world = World::new(seed, 2, 2);
        world.run(5_000);
        let (first, other) = first_of_two(&world);
        let mut made = 0;
        for n in 0..20 {
            claim(&mut world, first, &format!("{n}"), "first");
            let millis = world.dice.roll(100);
            world.run(millis);
            if world.made.len() > made {
                made = world.made.len();
                // That moment the first one burns down.
                let state = world.devices[other].ledger.state();
                for (key, _) in &world.made {
                    assert!(state.records.get(key).is_some(), "run {seed}");
                }
            }
        }
        assert!(made > 5);
    }
}

#[test]
fn one_that_does_not_answer_is_not_waited_for_long() {
    let mut world = World::new(3, 2, 2);
    world.run(5_000);
    let (first, other) = first_of_two(&world);
    // The link is there, and nothing comes back.
    world.devices[other].on = false;
    claim(&mut world, first, "a", "first");
    world.run(20_000);
    assert_eq!(world.made.len(), 1);
    // From then on not at all.
    claim(&mut world, first, "b", "first");
    world.run(300);
    assert_eq!(world.made.len(), 2);
}

#[test]
fn of_two_the_one_without_goes_on_once_it_is_told_to() {
    let mut world = World::new(1, 2, 2);
    world.run(5_000);
    let (first, other) = first_of_two(&world);
    // The first is switched off. The other decides nothing.
    world.crash(first);
    claim(&mut world, other, "a", "other");
    world.run(20_000);
    assert!(!world.devices[other].ledger.decides());
    assert_eq!(world.made.len(), 0);
    // Until it is told that it is all there is.
    world.carry_on(other);
    world.run(3_000);
    assert_eq!(world.made.len(), 1);
    // When the first one is back it hears what there is, and the second vote is the
    // other's now.
    world.heal(0);
    claim(&mut world, first, "a", "first");
    world.run(3_000);
    assert_eq!(world.made.len(), 1);
    assert_eq!(first_of_two(&world), (other, first));

    // Told so while the first one goes on by itself. Then there are two of it.
    let (first, other) = (other, first);
    world.cut.insert((0, 1));
    world.relink(0, 1);
    world.run(10_000);
    world.carry_on(other);
    claim(&mut world, first, "b", "first");
    claim(&mut world, other, "b", "other");
    claim(&mut world, first, "c", "only here");
    world.run(5_000);
    assert_eq!(world.made.len(), 4);
    world.heal(0);
    assert_eq!(
        world.conflicts.len(),
        1,
        "only what both did is asked about"
    );
    let state = world.devices[0].ledger.state();
    let c = state.records.get(&b"c".to_vec()).unwrap();
    assert_eq!(c.value.as_deref(), Some(&b"only here"[..]));
}

/// Members come and go, two of them now and then, and devices hear of it at different
/// times, if at all, while everything else happens as well.
#[test]
fn nothing_is_made_twice_while_the_group_changes() {
    let (mut claims, mut alone, mut wishes) = (0, 0, 0);
    // The last one is where a leader that had been taken out gave itself two votes.
    for seed in (start()..start() + runs()).chain([9_063_122]) {
        let count = 2 + seed as usize % 3;
        let mut world = World::new(seed ^ 0x5a5a, count, 2);
        world.run(5_000);
        for _ in 0..200 {
            happen(&mut world);
            if world.dice.roll(12) == 0 {
                // One more or one less, and always at least two.
                let i = name(world.dice.roll(count as u64) as usize);
                let mut group = world.group.clone();
                if !group.contains(&i) {
                    group.push(i);
                } else if group.len() > 2 {
                    group.retain(|member| *member != i);
                }
                group.sort_unstable();
                // Some that are all new are a group of their own, and rightly.
                let knows = |member: &Replica| {
                    let device = &world.devices[usize::from(member.0[0]) - 1];
                    device.flash.len() > 1 && !device.ledger.state().voters.is_empty()
                };
                if group.iter().any(knows) {
                    world.new_list(group);
                }
            }
            if world.dice.roll(6) == 0 {
                // The owner would like another one to be first.
                let (i, who) = (world.dice.roll(count as u64), world.dice.roll(count as u64));
                let i = i as usize;
                if world.is_in(i) {
                    wishes += usize::from(world.devices[i].ledger.prefer(name(who as usize)));
                }
            }
            let i = world.dice.roll(count as u64) as usize;
            if world.dice.roll(3) > 0 && world.devices[i].group.0 != world.list {
                world.hear_of_it(i);
            }
            let millis = world.dice.roll(400);
            world.run(millis);
            let on = (0..count).filter(|i| world.is_in(*i)).count();
            alone += usize::from(on == 1 && world.devices.iter().any(|d| d.ledger.decides()));
        }
        let mut keys = BTreeSet::new();
        for (key, _) in &world.made {
            assert!(keys.insert(key.clone()), "run {seed}: made twice");
        }
        claims += world.made.len();
    }
    println!("{claims} made, {alone} times by one alone, {wishes} wishes");
    assert!(wishes > runs() as usize / 10);
    assert!(claims > 1000 * runs() as usize / 300);
}

#[test]
fn new_members_join_and_do_not_make_a_group_of_their_own() {
    for seed in 0..runs() / 10 {
        let mut world = World::new(seed, 5, 2);
        world.run(5_000);
        world.claim(0);
        world.claim(1);
        world.run(1_000);
        // Three new ones that cannot hear the first two are more than half of five.
        let all: Vec<_> = (0..5).map(name).collect();
        for i in 0..2 {
            for j in 2..5 {
                world.cut.insert((i, j));
            }
        }
        world.regroup(all);
        world.claim(2);
        world.run(10_000);
        assert!((2..5).all(|i| !world.devices[i].ledger.decides()));
        world.claim(0);
        world.run(1_000);
        world.heal(seed);
        // Two leave again.
        world.regroup((0..3).map(name).collect());
        world.run(10_000);
        let mut voters = world.devices[1].ledger.voters().to_vec();
        voters.sort_unstable();
        assert_eq!(voters, world.group);
        // And one more: of two, one is enough again, and of three it is not.
        world.regroup((0..2).map(name).collect());
        world.run(10_000);
        first_of_two(&world);
        world.regroup((0..3).map(name).collect());
        world.run(10_000);
        assert_eq!(world.devices[0].ledger.voters().len(), 3);
        assert_eq!(world.devices[0].ledger.casting(), None);
    }
}
