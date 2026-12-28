//! Whole devices whose machines agree on who does what, each thing once: with devices
//! off, cut off and restarted, and an admin telling what is left to go on.
#![cfg(feature = "records")]

mod asking;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::rc::Rc;

use asking::{Ask, Status, ask, join, said, told};
use hs_card::{CarryOn, FleetKey};
use hs_crypto::identity::Fingerprint;
use hs_device::proto::app::StandingState;
use hs_device::{
    Action, Device, Flash, Instant, Machine, Network, Outcome, Proposal, Room, Standing, State,
    Version,
};
use hs_provision::{Hostname, Ssid, WifiSecret};

const UNIX: u64 = 1_765_000_000;

thread_local! {
    static DRAWN: Cell<u64> = const { Cell::new(1) };
}

fn random() -> u32 {
    DRAWN.with(|drawn| {
        let n = drawn
            .get()
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        drawn.set(n);
        (n >> 33) as u32
    })
}

fn entropy(dest: &mut [u8]) {
    for byte in dest {
        *byte = random() as u8;
    }
}

/// A printer that takes copies of parts to print, and prints what it is told is its.
#[derive(Default)]
struct Works {
    propose: VecDeque<Proposal>,
    decided: Vec<(Vec<u8>, Outcome)>,
    printed: Vec<Vec<u8>>,
    known: BTreeMap<Vec<u8>, (Vec<u8>, Version)>,
    standing: Option<Standing>,
    /// Both sides of what it was asked to merge.
    merged: Vec<Vec<u8>>,
}

#[derive(Clone, Default)]
struct Printer(Rc<RefCell<Works>>);

impl Machine for Printer {
    fn request(&mut self, _owner: bool, _request: &[u8]) -> Vec<u8> {
        Vec::new()
    }
    fn propose(&mut self) -> Option<Proposal> {
        self.0.borrow_mut().propose.pop_front()
    }
    fn decided(&mut self, proposal: &Proposal, outcome: Outcome) {
        let mut works = self.0.borrow_mut();
        if outcome == Outcome::Done && proposal.was.is_none() {
            works.printed.push(proposal.key.clone());
        }
        works.decided.push((proposal.key.clone(), outcome));
    }
    fn record(&mut self, key: &[u8], now: Option<(&[u8], Version)>) {
        let known = &mut self.0.borrow_mut().known;
        match now {
            Some((value, version)) => known.insert(key.to_vec(), (value.to_vec(), version)),
            None => known.remove(key),
        };
    }
    fn merge(&mut self, key: &[u8], ours: Option<&[u8]>, theirs: Option<&[u8]>) -> Option<Vec<u8>> {
        self.0.borrow_mut().merged.push(key.to_vec());
        // Two were made of it. That is said, and not hidden.
        let (ours, theirs) = (ours?, theirs?);
        if ours.windows(theirs.len()).any(|part| part == theirs) {
            return Some(ours.to_vec());
        }
        Some([ours, b"+", theirs].concat())
    }
    fn standing(&mut self, standing: Option<&Standing>) {
        self.0.borrow_mut().standing = standing.cloned();
    }
}

/// The part of a chip's flash for its own data.
struct Own(Vec<u8>);

impl Flash for Own {
    fn len(&self) -> u32 {
        self.0.len() as u32
    }
    fn read(&mut self, at: u32, out: &mut [u8]) -> bool {
        out.copy_from_slice(&self.0[at as usize..][..out.len()]);
        true
    }
    fn erase(&mut self, at: u32) -> bool {
        self.0[at as usize..][..4096].fill(0xff);
        true
    }
    fn write(&mut self, at: u32, bytes: &[u8]) -> bool {
        let place = &mut self.0[at as usize..][..bytes.len()];
        assert!(place.iter().all(|byte| *byte == 0xff), "not erased");
        place.copy_from_slice(bytes);
        true
    }
}

struct Packet {
    at: u64,
    from: SocketAddr,
    bytes: Vec<u8>,
}

struct Kept {
    state: Vec<u8>,
    fleet: Vec<u8>,
    own: Own,
}

struct Rig {
    now: u64,
    keys: u8,
    key: FleetKey,
    devices: Vec<Option<Device<SocketAddr>>>,
    printers: Vec<Printer>,
    kept: Vec<Kept>,
    air: Vec<VecDeque<Packet>>,
    /// Pairs that cannot hear each other.
    cut: Vec<(usize, usize)>,
    loses_one_in: u32,
}

fn addr(i: usize) -> SocketAddr {
    SocketAddr::from(([192, 168, 1, 20 + i as u8], 443))
}

impl Rig {
    fn new(count: usize) -> Self {
        Self::with_keys(count, 1)
    }

    /// `keys`: which leads first follows from them.
    fn with_keys(count: usize, keys: u8) -> Self {
        let mut rig = Self::switched_on(count, keys);
        rig.join(&(0..count).collect::<Vec<_>>(), 1);
        rig.run(60_000, |rig| {
            (0..count).all(|i| {
                let settled =
                    |s: Standing| s.voters.len() == count && s.casting.is_some() == (count == 2);
                rig.decides(i) && rig.standing(i).is_some_and(settled)
            })
        });
        assert!((0..count).all(|i| rig.decides(i)));
        rig
    }

    /// Devices that are not in a cell yet.
    fn apart(count: usize) -> Self {
        Self::switched_on(count, 1)
    }

    fn switched_on(count: usize, keys: u8) -> Self {
        let state = State {
            network: Some(Network {
                ssid: Ssid::new(b"Attic").unwrap(),
                secret: WifiSecret::new(b"correct horse").unwrap(),
                hostname: Hostname::new("printer").unwrap(),
            }),
            users: vec![Fingerprint([5; 32])],
            ..State::default()
        };
        let kept = || Kept {
            state: state.to_bytes(),
            fleet: Vec::new(),
            own: Own(vec![0xff; 128 * 1024]),
        };
        let mut rig = Self {
            now: 5_000_000,
            keys,
            key: FleetKey::from_seed(&[42; 32]),
            devices: (0..count).map(|_| None).collect(),
            printers: vec![Printer::default(); count],
            kept: (0..count).map(|_| kept()).collect(),
            air: (0..count).map(|_| VecDeque::new()).collect(),
            cut: Vec::new(),
            loses_one_in: 0,
        };
        for i in 0..count {
            rig.start(i);
        }
        rig
    }

    fn start(&mut self, i: usize) {
        let at = Instant::from_micros(self.now);
        let kept = &mut self.kept[i];
        let mut device = Device::new(
            &[i as u8 + self.keys; 32],
            Some(&kept.state),
            b"",
            entropy,
            1,
        );
        device.set_room(Room {
            memory: 16 * 1024,
            copies: 48,
            largest: 12 * 1024,
            own: 12 * 1024,
        });
        device.restore_data(&mut kept.own);
        self.printers[i] = Printer::default();
        device.set_machine(Box::new(self.printers[i].clone()));
        if !kept.fleet.is_empty() {
            device.restore_fleet(&kept.fleet);
        }
        device.set_unix_time(at, UNIX);
        let SocketAddr::V4(v4) = addr(i) else {
            unreachable!()
        };
        device.network_joined(at, v4.ip().octets(), v4.port());
        self.devices[i] = Some(device);
    }

    fn stop(&mut self, i: usize) {
        self.devices[i] = None;
        self.air[i].clear();
    }

    fn device(&mut self, i: usize) -> &mut Device<SocketAddr> {
        self.devices[i].as_mut().expect("it is on")
    }

    /// Makes some of them a cell.
    fn join(&mut self, members: &[usize], serial: u64) {
        self.tell(members, serial, members);
    }

    /// The same, but only `told` hear of it from the admin.
    fn tell(&mut self, members: &[usize], serial: u64, told: &[usize]) {
        let codes: Vec<_> = members
            .iter()
            .map(|i| {
                let device = self.devices[*i].as_ref().expect("on");
                let code = device.pairing_code();
                (code.identity, code.transport.0, device.signer())
            })
            .collect();
        let roster = self.key.sign_roster(&hs_card::Roster {
            cell: 1,
            serial,
            members: codes.iter().map(|code| code.0).collect(),
            helpers: Vec::new(),
        });
        for (n, i) in members.iter().enumerate().filter(|(_, i)| told.contains(i)) {
            let card = self.key.sign_card(&hs_card::Card {
                identity: codes[n].0,
                transport: codes[n].1,
                signer: codes[n].2,
                cell: 1,
                issued: UNIX * 1000,
            });
            // One that is alone starts from itself, which does no harm.
            let other = usize::from(n == 0 && members.len() > 1);
            let mut from = codes[other].0.0.to_vec();
            from.extend_from_slice(&codes[other].1);
            from.extend_from_slice(&[192, 168, 1, 20 + members[other] as u8]);
            from.extend_from_slice(&443u16.to_be_bytes());
            let request = join(&self.key, &card, Some(&from));
            assert_eq!(self.device(*i).request(&request), said(Status::OK));
            let request = ask(Ask::Roster(&roster));
            assert_eq!(self.device(*i).request(&request), said(Status::OK));
        }
    }

    fn run(&mut self, millis: u64, done: impl Fn(&Self) -> bool) -> bool {
        for _ in 0..millis {
            if done(self) {
                return true;
            }
            self.step();
            self.now += 1000;
        }
        false
    }

    fn step(&mut self) {
        let now = Instant::from_micros(self.now);
        for i in 0..self.devices.len() {
            let Some(device) = &mut self.devices[i] else {
                continue;
            };
            let mut room = 5;
            while self.air[i].front().is_some_and(|p| p.at <= self.now) {
                let mut packet = self.air[i].pop_front().unwrap();
                if room > 0 {
                    room -= 1;
                    device.handle_udp(now, packet.from, &mut packet.bytes);
                }
            }
            if device.poll_timeout().is_some_and(|due| due <= now) {
                device.handle_timeout(now);
            }
            while let Some(action) = device.poll_action() {
                match action {
                    Action::Persist => self.kept[i].state = device.state().to_bytes(),
                    Action::PersistFleet => self.kept[i].fleet = device.fleet_bytes(),
                    Action::SaveData => {
                        assert!(device.save_data(now, &mut self.kept[i].own));
                    }
                    _ => {}
                }
            }
            let mut buf = [0; 1500];
            while let Some((n, to)) = device.poll_udp(now, &mut buf) {
                let lost = self.loses_one_in > 0 && random().is_multiple_of(self.loses_one_in);
                let target = (0..self.air.len()).find(|t| addr(*t) == to);
                if let Some(target) = target
                    && !lost
                    && !self.cut.contains(&(i.min(target), i.max(target)))
                {
                    let at = self.now + 2000 + u64::from(random() % 2000);
                    let at = self.air[target].back().map_or(at, |p| p.at.max(at));
                    self.air[target].push_back(Packet {
                        at,
                        from: addr(i),
                        bytes: buf[..n].to_vec(),
                    });
                }
            }
        }
    }

    fn standing(&self, i: usize) -> Option<Standing> {
        self.printers[i].0.borrow().standing.clone()
    }

    /// Which of two has two votes, and which has one.
    fn first_of_two(&self) -> (usize, usize) {
        let casting = self.standing(0).unwrap().casting.unwrap();
        assert_eq!(self.standing(1).unwrap().casting, Some(casting));
        let device = self.devices[0].as_ref().unwrap();
        let first = usize::from(device.pairing_code().identity.0[..8] != casting);
        (first, 1 - first)
    }

    fn decides(&self, i: usize) -> bool {
        self.devices[i].is_some() && self.standing(i).is_some_and(|standing| standing.decides)
    }

    /// Printer `i` would like to print this copy.
    fn claim(&mut self, i: usize, key: &str) {
        let proposal = Proposal {
            key: key.into(),
            was: None,
            value: Some(format!("printer {i}").into_bytes()),
        };
        self.printers[i].0.borrow_mut().propose.push_back(proposal);
    }

    fn printed(&self, i: usize, key: &str) -> bool {
        let works = self.printers[i].0.borrow();
        works
            .printed
            .iter()
            .any(|printed| printed == key.as_bytes())
    }

    fn known(&self, i: usize, key: &str) -> Option<String> {
        let works = self.printers[i].0.borrow();
        let (value, _) = works.known.get(key.as_bytes())?;
        Some(String::from_utf8(value.clone()).unwrap())
    }

    /// What the admin's browser sees and does.
    fn carry_on(&mut self, i: usize) -> Vec<u8> {
        let standing = self.device(i).request(&ask(Ask::Standing));
        let standing = told!(Standing, &standing);
        assert_eq!(standing.state, StandingState::UNDECIDED, "nobody decides");
        let device = self.device(i).pairing_code().identity;
        let request = ask(Ask::CarryOn(&self.key.sign_carry_on(&CarryOn {
            cell: 1,
            count: standing.count + 1,
            after: standing.name.try_into().unwrap(),
            device,
        })));
        assert_eq!(self.device(i).request(&request), said(Status::OK));
        request
    }
}

#[test]
fn a_copy_is_printed_once_whoever_wants_to() {
    let mut rig = Rig::new(3);
    rig.loses_one_in = 10;
    for n in 0..20 {
        for i in 0..3 {
            rig.claim(i, &format!("bracket, copy {n}"));
        }
    }
    let all = |rig: &Rig| (0..3).all(|i| rig.printers[i].0.borrow().decided.len() == 20);
    assert!(rig.run(60_000, all));
    for n in 0..20 {
        let key = format!("bracket, copy {n}");
        let who: Vec<_> = (0..3).filter(|i| rig.printed(*i, &key)).collect();
        assert_eq!(who.len(), 1, "{key}: {who:?}");
        rig.run(5_000, |rig| (0..3).all(|i| rig.known(i, &key).is_some()));
        for i in 0..3 {
            assert_eq!(rig.known(i, &key), Some(format!("printer {}", who[0])));
        }
    }

    // One is cut off. It starts nothing; the others go on, and it hears of it.
    rig.cut = vec![(0, 2), (1, 2)];
    rig.claim(2, "lid, copy 1");
    assert!(!rig.run(20_000, |rig| rig.printed(2, "lid, copy 1")));
    assert!(!rig.decides(2));
    rig.claim(0, "lid, copy 1");
    assert!(rig.run(20_000, |rig| rig.printed(0, "lid, copy 1")));
    rig.cut.clear();
    assert!(rig.run(60_000, |rig| rig.known(2, "lid, copy 1").is_some()));
    rig.run(2_000, |_| false);
    assert!(!rig.printed(2, "lid, copy 1"));

    // The power goes, for all of them. What was agreed on is there, at once.
    for i in 0..3 {
        rig.stop(i);
    }
    for i in 0..3 {
        rig.start(i);
    }
    rig.run(100, |_| false);
    for i in 0..3 {
        assert_eq!(rig.known(i, "lid, copy 1"), Some("printer 0".into()));
    }
    rig.claim(1, "lid, copy 1");
    rig.claim(1, "lid, copy 2");
    assert!(rig.run(60_000, |rig| rig.printed(1, "lid, copy 2")));
    assert!(!rig.printed(1, "lid, copy 1"));
}

#[test]
fn of_two_printers_one_goes_on_by_itself_and_the_other_when_the_admin_says_so() {
    // Whichever it is: one of them dials, and the other answers.
    let mut tried = [false; 2];
    for keys in 1..20 {
        let rig = Rig::with_keys(2, keys);
        let (first, other) = rig.first_of_two();
        if !std::mem::replace(&mut tried[first], true) {
            left_of_two(rig, other, first);
            let rig = Rig::with_keys(2, keys);
            let (first, other) = rig.first_of_two();
            first_of_two(rig, first, other);
        }
    }
    assert_eq!(tried, [true; 2]);
}

fn first_of_two(mut rig: Rig, first: usize, other: usize) {
    // They lose touch. Both would like to print the same.
    rig.cut = vec![(0, 1)];
    rig.claim(first, "tyre, copy 1");
    rig.claim(other, "tyre, copy 1");
    rig.claim(other, "tyre, copy 2");
    assert!(rig.run(20_000, |rig| rig.printed(first, "tyre, copy 1")));
    assert!(!rig.run(100_000, |rig| rig.printed(other, "tyre, copy 1")));
    assert!(rig.decides(first) && !rig.decides(other));
    // A power cut changes nothing about that, on either side.
    for i in 0..2 {
        rig.stop(i);
        rig.start(i);
    }
    rig.claim(first, "tyre, copy 3");
    assert!(rig.run(20_000, |rig| rig.printed(first, "tyre, copy 3")));
    assert!(!rig.decides(other));
    // Together again, by themselves.
    rig.cut.clear();
    assert!(rig.run(60_000, |rig| rig.known(other, "tyre, copy 3").is_some()));
    rig.claim(other, "tyre, copy 1");
    rig.claim(other, "tyre, copy 4");
    assert!(rig.run(20_000, |rig| rig.printed(other, "tyre, copy 4")));
    assert!(!rig.printed(other, "tyre, copy 1"));
    assert_eq!(rig.standing(other).unwrap().alone, 0);
}

/// `left`: the one without the second vote.
fn left_of_two(mut rig: Rig, left: usize, gone: usize) {
    rig.claim(gone, "wheel, copy 1");
    assert!(rig.run(10_000, |rig| rig.printed(gone, "wheel, copy 1")));

    // The one with two votes is switched off. The other cannot know whether it goes on.
    rig.stop(gone);
    rig.claim(left, "wheel, copy 2");
    assert!(!rig.run(30_000, |rig| rig.printed(left, "wheel, copy 2")));
    let request = rig.carry_on(left);
    assert!(rig.run(20_000, |rig| rig.printed(left, "wheel, copy 2")));
    assert_eq!(rig.standing(left).unwrap().alone, 1);
    // The same again is of no use, nor is one for the other device.
    assert_eq!(rig.device(left).request(&request), said(Status::NOT_NEWER));

    // That lasts, power cut or not.
    rig.stop(left);
    rig.start(left);
    rig.claim(left, "wheel, copy 3");
    assert!(rig.run(20_000, |rig| rig.printed(left, "wheel, copy 3")));

    // It is back, long after its link was given up on: it hears what there is, and
    // decides with it again.
    rig.run(100_000, |_| false);
    rig.start(gone);
    assert!(rig.run(60_000, |rig| {
        rig.known(gone, "wheel, copy 3").is_some() && rig.standing(gone).unwrap().voters.len() == 2
    }));
    rig.claim(gone, "wheel, copy 3");
    rig.claim(gone, "wheel, copy 4");
    assert!(rig.run(20_000, |rig| rig.printed(gone, "wheel, copy 4")));
    assert!(!rig.printed(gone, "wheel, copy 3"));
    assert_eq!(rig.device(gone).request(&request), said(Status::NOT_NEWER));
    // The second vote stays where the owner has put it.
    assert_eq!(rig.first_of_two(), (left, gone));
}

#[test]
fn the_owner_picks_which_of_two_goes_on() {
    let mut rig = Rig::new(2);
    let (first, other) = rig.first_of_two();
    let id = rig.device(other).pairing_code().identity;
    let request = ask(Ask::GoesFirst(&id.0[..8]));
    // Said to the one that is not to be it any more.
    assert_eq!(rig.device(first).request(&request), said(Status::OK));
    assert!(rig.run(20_000, |rig| {
        let casting = |i: usize| rig.standing(i).unwrap().casting;
        casting(0) == casting(1) && casting(0).is_some_and(|c| c == id.0[..8])
    }));
    assert_eq!(
        rig.device(first).request(&ask(Ask::GoesFirst(&[1]))),
        said(Status::BAD_REQUEST)
    );

    rig.cut = vec![(0, 1)];
    rig.claim(first, "cog, copy 1");
    rig.claim(other, "cog, copy 1");
    assert!(rig.run(20_000, |rig| rig.printed(other, "cog, copy 1")));
    assert!(!rig.run(100_000, |rig| rig.printed(first, "cog, copy 1")));
    // Neither side can change it while they are apart.
    for i in 0..2 {
        let id = rig.device(first).pairing_code().identity;
        let request = ask(Ask::GoesFirst(&id.0[..8]));
        assert_eq!(rig.device(i).request(&request), said(Status::NOT_YET));
    }
}

#[test]
fn told_on_both_sides_they_print_twice_and_lose_nothing() {
    let mut rig = Rig::new(2);
    let (first, other) = rig.first_of_two();
    rig.claim(0, "hinge, copy 1");
    assert!(rig.run(10_000, |rig| rig.known(1, "hinge, copy 1").is_some()));
    rig.cut = vec![(0, 1)];
    rig.run(20_000, |_| false);
    // One of them goes on without being told.
    assert!(rig.decides(first));
    rig.carry_on(other);
    for i in 0..2 {
        rig.claim(i, "hinge, copy 2");
        rig.claim(i, &format!("only of {i}"));
    }
    assert!(rig.run(30_000, |rig| {
        (0..2).all(|i| rig.printed(i, "hinge, copy 2") && rig.printed(i, &format!("only of {i}")))
    }));

    // They hear each other again: all of it is there on both, and the one that both
    // made is put to a machine, once.
    rig.cut.clear();
    let both = |key: &str, rig: &Rig| {
        rig.known(0, key)
            .filter(|_| rig.known(0, key) == rig.known(1, key))
    };
    assert!(rig.run(120_000, |rig| {
        both("only of 0", rig).is_some()
            && both("only of 1", rig).is_some()
            && both("hinge, copy 2", rig).is_some_and(|value| value.contains('+'))
            && (0..2).all(|i| rig.decides(i) && rig.standing(i).unwrap().voters.len() == 2)
    }));
    let merged: Vec<_> = rig
        .printers
        .iter()
        .flat_map(|printer| printer.0.borrow().merged.clone())
        .collect();
    assert_eq!(merged, [b"hinge, copy 2".to_vec()]);
    assert_eq!(both("hinge, copy 1", &rig), Some("printer 0".into()));
    rig.claim(1, "hinge, copy 3");
    assert!(rig.run(20_000, |rig| rig.printed(1, "hinge, copy 3")));
}

#[test]
fn only_the_admin_can_say_so() {
    let mut rig = Rig::new(2);
    let (first, i) = rig.first_of_two();
    rig.stop(first);
    rig.run(20_000, |_| false);
    let standing = rig.device(i).request(&ask(Ask::Standing));
    let device = rig.device(i).pairing_code().identity;
    let carry_on = CarryOn {
        cell: 1,
        count: 1,
        after: told!(Standing, &standing).name.try_into().unwrap(),
        device,
    };
    let ask = move |rig: &mut Rig, key: &FleetKey, carry_on: &CarryOn| {
        let request = ask(Ask::CarryOn(&key.sign_carry_on(carry_on)));
        rig.device(i).request(&request)
    };
    let other = FleetKey::from_seed(&[43; 32]);
    let right = FleetKey::from_seed(&[42; 32]);
    let wrong = [
        CarryOn {
            cell: 2,
            ..carry_on
        },
        CarryOn {
            count: 2,
            ..carry_on
        },
        CarryOn {
            after: [1; 32],
            ..carry_on
        },
        CarryOn {
            device: Fingerprint([9; 32]),
            ..carry_on
        },
    ];
    assert_ne!(ask(&mut rig, &other, &carry_on), said(Status::OK));
    for wrong in &wrong {
        assert_eq!(ask(&mut rig, &right, wrong), said(Status::NOT_NEWER));
    }
    assert!(!rig.run(10_000, |rig| rig.decides(i)));
    assert_eq!(ask(&mut rig, &right, &carry_on), said(Status::OK));
    assert!(rig.run(20_000, |rig| rig.decides(i)));
}

#[test]
fn one_that_was_off_for_a_moment_joins_in_again_though_nobody_has_anything_to_say() {
    let mut rig = Rig::new(3);
    for i in [2, 0, 1, 0, 2, 1] {
        rig.run(4_000, |_| false);
        rig.stop(i);
        rig.run(8_000, |_| false);
        rig.start(i);
        assert!(rig.run(45_000, |rig| rig.decides(i)), "{i}");
    }
}

/// With more devices than one cell takes the next one begins a cell of its own.
#[test]
fn one_alone_in_its_cell_decides_and_others_join_it() {
    let mut rig = Rig::apart(3);
    let decides = |rig: &Rig, i: usize, count: usize| {
        let standing = rig.standing(i);
        standing.is_some_and(|s| s.decides && s.voters.len() == count)
    };
    rig.join(&[0], 1);
    rig.claim(0, "mine");
    assert!(
        rig.run(30_000, |rig| decides(rig, 0, 1) && rig.printed(0, "mine")),
        "it decides alone: {:?}",
        rig.standing(0)
    );
    for (serial, members) in [(2, &[0, 1][..]), (3, &[0, 1, 2])] {
        rig.run(20_000, |_| false);
        // The others hear of it from the new one.
        rig.tell(members, serial, &members[members.len() - 1..]);
        let count = members.len();
        let all = |rig: &Rig| members.iter().all(|i| decides(rig, *i, count));
        assert!(
            rig.run(60_000, all),
            "{:?} {:?}",
            rig.standing(0),
            rig.standing(count - 1)
        );
        let known = |rig: &Rig| rig.known(count - 1, "mine").is_some();
        assert!(rig.run(10_000, known), "and tells what it had");
    }
}
