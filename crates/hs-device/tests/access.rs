//! Who may do what, on whole devices over a network with delays and losses.

mod asking;

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::rc::Rc;

use asking::{Ask, Letters, Recovery, Status, ask, join, status, told};
use hs_access::make::{self, Somebody, Told};
use hs_crypto::identity::Fingerprint;
use hs_device::proto::access::{Deed, For, Pass, Place, Rule, Sort};
use hs_device::proto::app::{Allowed, How, Invite, Letter, WhichLetter, WhichPaper, WhichPaperIs};
use hs_device::proto::{Message, Repeated};
use hs_device::{
    Action, Asker, Device, Instant, Machine, Network, Offer, People, Permission, State, Who, app,
};
use hs_provision::{Hostname, Ssid, WifiSecret};

const UNIX: u64 = 1_765_000_000;
const ANN: Somebody = somebody(5, "Ann");
const BOB: Somebody = somebody(6, "Bob");
const CAT: Somebody = somebody(7, "Cat");
const MEMBER: u32 = 1;
const HELPER: u32 = 2;

const fn somebody(n: u8, name: &'static str) -> Somebody {
    Somebody {
        seed: [n; 32],
        identity: [n; 32],
        name,
    }
}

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

/// A machine that says who asked, and answers only those who may.
#[derive(Clone, Default)]
struct Kiln {
    people: Rc<RefCell<Option<People>>>,
    /// What has happened to it.
    done: Rc<RefCell<VecDeque<&'static str>>>,
    /// How often its bell rang, and how.
    rang: Rc<RefCell<Vec<Vec<u8>>>>,
    /// It has no bell at the moment.
    mute: Rc<Cell<bool>>,
}

const FIRE: &str = "kiln.fire";
const DONE: &str = "kiln.done";
const RING: &str = "kiln.ring";

impl Machine for Kiln {
    fn request(&mut self, _owner: bool, _request: &[u8]) -> Vec<u8> {
        unreachable!("it has another one")
    }
    fn request_from(&mut self, asker: &Asker<'_>, _request: &[u8]) -> Vec<u8> {
        let mut out = vec![if asker.may(FIRE) { 0 } else { 20 }];
        out.extend_from_slice(asker.name().as_bytes());
        out
    }
    fn permissions(&self) -> &'static [Permission] {
        &[Permission {
            what: FIRE,
            title: "Fire it",
            usual: true,
        }]
    }
    fn events(&self) -> Vec<Offer> {
        vec![Offer {
            what: DONE,
            title: "It has cooled down",
            needs: "",
            choices: Vec::new(),
        }]
    }
    fn happened(&mut self) -> Option<&'static str> {
        self.done.borrow_mut().pop_front()
    }
    fn actions(&self) -> Vec<Offer> {
        vec![Offer {
            what: RING,
            title: "Ring its bell",
            needs: FIRE,
            choices: vec![("Once".into(), b"1".into()), ("Twice".into(), b"2".into())],
        }]
    }
    fn act(&mut self, what: &str, with: &[u8]) -> bool {
        assert_eq!(what, RING);
        if !self.mute.get() {
            self.rang.borrow_mut().push(with.into());
        }
        !self.mute.get()
    }
    fn people(&mut self, people: Option<&People>) {
        *self.people.borrow_mut() = people.cloned();
    }
}

struct Packet {
    at: u64,
    from: SocketAddr,
    bytes: Vec<u8>,
}

struct Rig {
    now: u64,
    devices: Vec<Device<SocketAddr>>,
    kilns: Vec<Kiln>,
    cells: Vec<u16>,
    kept: Vec<Vec<u8>>,
    on: Vec<bool>,
    air: Vec<VecDeque<Packet>>,
    loses_one_in: u32,
}

fn addr(i: usize) -> SocketAddr {
    SocketAddr::from(([192, 168, 1, 20 + i as u8], 443))
}

fn device(i: usize, at: Instant, unix: u64, kiln: &Kiln) -> Device<SocketAddr> {
    let state = State {
        network: Some(Network {
            ssid: Ssid::new(b"Attic").unwrap(),
            secret: WifiSecret::new(b"correct horse").unwrap(),
            hostname: Hostname::new("kiln").unwrap(),
        }),
        users: vec![Fingerprint(ANN.identity)],
        ..State::default()
    };
    let mut device = Device::new(&[i as u8 + 1; 32], Some(&state.to_bytes()), b"", entropy, 1);
    device.set_unix_time(at, unix);
    let SocketAddr::V4(v4) = addr(i) else {
        unreachable!()
    };
    device.network_joined(at, v4.ip().octets(), v4.port());
    device.set_machine(Box::new(kiln.clone()));
    device
}

fn fleet_key() -> hs_card::FleetKey {
    hs_card::FleetKey::from_seed(&ANN.seed)
}

fn fleet() -> [u8; 8] {
    fleet_key().public().id().0
}

impl Rig {
    /// A device for each, in that cell.
    fn new(cells: &[u16]) -> Self {
        let now = 5_000_000;
        let at = Instant::from_micros(now);
        let kilns: Vec<_> = cells.iter().map(|_| Kiln::default()).collect();
        let devices = kilns.iter().enumerate();
        let devices: Vec<_> = devices.map(|(i, k)| device(i, at, UNIX, k)).collect();
        let mut rig = Self {
            now,
            on: vec![true; cells.len()],
            air: cells.iter().map(|_| VecDeque::new()).collect(),
            kept: vec![Vec::new(); cells.len()],
            cells: cells.to_vec(),
            devices,
            kilns,
            loses_one_in: 0,
        };
        for i in 0..cells.len() {
            rig.admit(i, 1);
        }
        rig
    }

    fn admit(&mut self, i: usize, serial: u64) {
        let key = fleet_key();
        let codes: Vec<_> = self
            .devices
            .iter()
            .map(|d| (d.pairing_code().identity, d.pairing_code().transport.0))
            .collect();
        let cell = self.cells[i];
        let members = codes.iter().zip(&self.cells);
        let roster = key.sign_roster(&hs_card::Roster {
            cell,
            serial,
            members: members
                .filter(|(_, c)| **c == cell)
                .map(|(m, _)| m.0)
                .collect(),
            helpers: Vec::new(),
        });
        let card = key.sign_card(&hs_card::Card {
            identity: codes[i].0,
            transport: codes[i].1,
            signer: [0; 32],
            cell,
            issued: UNIX * 1000,
        });
        let other = usize::from(i == 0 && codes.len() > 1);
        let mut from = codes[other].0.0.to_vec();
        from.extend_from_slice(&codes[other].1);
        from.extend_from_slice(&[192, 168, 1, 20 + other as u8]);
        from.extend_from_slice(&443u16.to_be_bytes());
        let from = (other != i).then_some(&from[..]);
        let device = &mut self.devices[i];
        assert_eq!(
            status(&device.request(&join(&key, &card, from))),
            Status::OK
        );
        let told = device.request(&ask(Ask::Roster(&roster)));
        assert_eq!(status(&told), Status::OK);
    }

    fn run(&mut self, seconds: u64) {
        for _ in 0..seconds * 200 {
            self.step();
            self.now += 5000;
        }
    }

    fn step(&mut self) {
        let now = Instant::from_micros(self.now);
        for i in 0..self.devices.len() {
            while self.air[i].front().is_some_and(|p| p.at <= self.now) {
                let mut packet = self.air[i].pop_front().unwrap();
                if self.on[i] {
                    self.devices[i].handle_udp(now, packet.from, &mut packet.bytes);
                }
            }
            if self.devices[i].poll_timeout().is_some_and(|due| due <= now) {
                self.devices[i].handle_timeout(now);
            }
            while let Some(action) = self.devices[i].poll_action() {
                if action == Action::PersistAccess {
                    self.kept[i] = self.devices[i].access_bytes();
                }
            }
            let mut buf = [0; 1500];
            while let Some((n, to)) = self.devices[i].poll_udp(now, &mut buf) {
                let lost = self.loses_one_in > 0 && random().is_multiple_of(self.loses_one_in);
                if let Some(target) = (0..self.devices.len()).find(|t| addr(*t) == to)
                    && self.on[i]
                    && !lost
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

    fn ask(&mut self, i: usize, who: &Somebody, what: Ask<'_>) -> Vec<u8> {
        let who = Fingerprint(who.identity);
        self.devices[i].request_from(Some(&who), &ask(what))
    }

    fn paper(&mut self, i: usize, who: &Somebody, paper: &[u8]) -> Status {
        status(&self.ask(i, who, Ask::Paper(paper)))
    }

    /// Whether somebody can fire this kiln. `None`: they are not let in.
    fn fires(&mut self, i: usize, who: &Somebody) -> Option<bool> {
        let who = Fingerprint(who.identity);
        let told = self.devices[i].request_from(Some(&who), &[app::OP_MACHINE, 1]);
        match told[0] {
            0 => Some(true),
            20 => Some(false),
            _ => None,
        }
    }
}

fn say(serial: u64, people: &[(Somebody, u32, &[Place<'_>])], may: &[&str]) -> Vec<u8> {
    say_by(serial, people, may, &ANN)
}

fn say_by(
    serial: u64,
    people: &[(Somebody, u32, &[Place<'_>])],
    may: &[&str],
    by: &Somebody,
) -> Vec<u8> {
    let roles = [
        (MEMBER, For::PEOPLE, may),
        (HELPER, For::AGENTS, &[FIRE][..]),
    ];
    let told = Told {
        fleet: fleet(),
        serial,
        roles: &roles,
        people,
        ..Told::default()
    };
    make::access(&told, by)
}

#[test]
fn what_an_admin_says_reaches_every_device() {
    for loses_one_in in [0, 10] {
        let mut rig = Rig::new(&[1, 1, 1, 2, 2, 3]);
        rig.loses_one_in = loses_one_in;
        rig.run(20);
        assert_eq!(rig.fires(3, &BOB), None);
        assert_eq!(rig.fires(3, &ANN), Some(true), "she has set it up");
        let everybody: &[_] = &[(ANN, 0, &[][..]), (BOB, MEMBER, &[]), (CAT, MEMBER, &[])];
        assert_eq!(rig.paper(0, &ANN, &say(1, everybody, &[FIRE])), Status::OK);
        rig.run(if loses_one_in == 0 { 10 } else { 60 });
        for i in 0..6 {
            assert_eq!(rig.fires(i, &BOB), Some(true), "device {i}");
        }
        // One is off while Bob loses that, and Cat everything.
        rig.on[5] = false;
        rig.run(100);
        let fewer: &[_] = &[(ANN, 0, &[][..]), (BOB, MEMBER, &[])];
        assert_eq!(rig.paper(4, &ANN, &say(2, fewer, &[])), Status::OK);
        rig.run(if loses_one_in == 0 { 10 } else { 60 });
        for i in 0..5 {
            assert_eq!(rig.fires(i, &BOB), Some(false), "device {i}");
            assert_eq!(rig.fires(i, &CAT), None, "device {i}");
        }
        assert_eq!(rig.fires(5, &CAT), Some(true));
        rig.on[5] = true;
        rig.run(120);
        assert_eq!(rig.fires(5, &CAT), None, "it has heard of it since");
    }
}

#[test]
fn it_costs_nothing_where_nobody_has_said_anything() {
    let mut rig = Rig::new(&[1, 1]);
    rig.run(20);
    assert!(rig.kept.iter().all(Vec::is_empty));
}

#[test]
fn it_is_known_again_after_a_restart() {
    let mut rig = Rig::new(&[1, 1]);
    rig.run(20);
    let one = make::admins(fleet(), 1, None, &[&ANN, &BOB], &[&ANN]);
    let everybody: &[_] = &[(ANN, 0, &[][..]), (BOB, 0, &[]), (CAT, MEMBER, &[])];
    assert_eq!(rig.paper(0, &ANN, &one), Status::OK);
    let said = say_by(1, everybody, &[FIRE], &BOB);
    // Whoever hands it over does not matter, only who has signed it.
    assert_eq!(rig.paper(0, &ANN, &said), Status::OK);
    rig.run(10);
    let at = Instant::from_micros(rig.now);
    let mut again = device(1, at, UNIX + 100, &Kiln::default());
    assert!(!again.restore_access(&rig.kept[1]), "it is in no fleet yet");
    assert!(again.restore_fleet(&rig.devices[1].fleet_bytes()));
    assert!(again.restore_access(&rig.kept[1]));
    rig.devices[1] = again;
    assert_eq!(rig.fires(1, &CAT), Some(true));
    let told = rig.ask(1, &BOB, Ask::Allowed);
    let allowed = <Allowed<'_> as Message>::decode(told!(Allowed, &told)).unwrap();
    assert!(allowed.ruled && allowed.admin && allowed.person);
    assert_eq!(
        (allowed.name, allowed.admins, allowed.access),
        ("Bob", 1, 1)
    );
}

#[test]
fn only_admins_change_how_the_device_is_set_up() {
    let mut rig = Rig::new(&[1]);
    let everybody: &[_] = &[(ANN, 0, &[][..]), (BOB, MEMBER, &[])];
    assert_eq!(rig.paper(0, &ANN, &say(1, everybody, &[FIRE])), Status::OK);
    // Whatever there is that changes the device, one of the people is refused.
    let which = WhichPaper {
        is: Some(WhichPaperIs::Access),
    };
    for (what, may) in [
        (Ask::Info, true),
        (Ask::App, true),
        (Ask::WhichPaper(&which.to_bytes()), true),
        (Ask::Switch(How::REPORT), true),
        (Ask::Switch(How::ON), false),
        (Ask::LeaveFleet, false),
        (Ask::Revoke(&[]), false),
        (Ask::Roster(&[]), false),
        (Ask::UpdatePolicy(&[]), false),
        (Ask::SetRoots(&[]), false),
        (Ask::SetOwnWifi(true), false),
        (Ask::Get(b"x"), false),
        (Ask::Invite(&[]), false),
        (Ask::Letter(&[]), false),
        (Ask::TailscaleOff, false),
    ] {
        let told = rig.ask(0, &BOB, what);
        let refused = matches!(status(&told), Status::MAY_NOT | Status::NOT_OWNER);
        assert_eq!(!refused, may, "{what:?}");
        // And whoever is not known gets nothing at all.
        let told = rig.ask(0, &CAT, what);
        assert_eq!(status(&told), Status::MAY_NOT);
    }
    // He cannot sign himself in either.
    let his = say_by(2, &[(ANN, 0, &[]), (BOB, 0, &[])], &[FIRE], &BOB);
    assert_eq!(rig.paper(0, &BOB, &his), Status::NOT_ALLOWED);
    let his = make::admins(fleet(), 1, None, &[&ANN, &BOB], &[&BOB]);
    assert_eq!(rig.paper(0, &BOB, &his), Status::NOT_ALLOWED);
    let told = rig.ask(0, &BOB, Ask::Allowed);
    let allowed = <Allowed<'_> as Message>::decode(told!(Allowed, &told)).unwrap();
    let permissions: Vec<_> = allowed.permission.iter().map(|p| (p.what, p.may)).collect();
    assert_eq!(permissions, [("device.share", false), (FIRE, true)]);
}

#[test]
fn a_pass_goes_where_it_is_for_and_ends_everywhere() {
    let mut rig = Rig::new(&[1, 1, 2]);
    rig.run(20);
    let everybody: &[_] = &[(ANN, 0, &[][..]), (BOB, MEMBER, &[])];
    let said = say(1, everybody, &[FIRE, "device.share"]);
    assert_eq!(rig.paper(0, &ANN, &said), Status::OK);
    rig.run(10);
    let guest = somebody(9, "Vase");
    let here = [Place {
        cell: 1,
        device: &[],
    }];
    let pass = Pass {
        id: &[1; 16],
        serial: 1,
        by: &BOB.identity,
        name: "Vase",
        sort: Sort::AGENT,
        holder: &guest.identity,
        role: HELPER,
        place: Repeated::Of(&here),
        ..Pass::default()
    };
    let paper = make::pass(fleet(), pass, &BOB);
    assert_eq!(rig.paper(0, &BOB, &paper), Status::OK);
    assert_eq!(rig.paper(2, &BOB, &paper), Status::NOT_FOR_THIS);
    rig.run(35);
    assert_eq!(rig.fires(0, &guest), Some(true));
    assert_eq!(rig.fires(1, &guest), Some(true));
    assert_eq!(rig.fires(2, &guest), None);
    // It opens nothing else, and what the device says of itself is short.
    for what in [Ask::Peers, Ask::Lookup, Ask::OwnWifi, Ask::Get(b"x")] {
        assert_eq!(status(&rig.ask(0, &guest, what)), Status::MAY_NOT);
    }
    let told = rig.ask(0, &guest, Ask::Allowed);
    let allowed = <Allowed<'_> as Message>::decode(told!(Allowed, &told)).unwrap();
    assert_eq!((allowed.name, allowed.from), ("Vase", "Bob"));

    // One was off when it ended.
    rig.on[1] = false;
    rig.run(100);
    let over = Pass {
        serial: 2,
        ended: true,
        ..pass
    };
    let over = make::pass(fleet(), over, &BOB);
    assert_eq!(rig.paper(0, &BOB, &over), Status::OK);
    assert_eq!(rig.fires(0, &guest), None);
    assert_eq!(rig.fires(1, &guest), Some(true));
    rig.on[1] = true;
    rig.run(120);
    assert_eq!(rig.fires(1, &guest), None);
    assert_eq!(
        rig.fires(0, &guest),
        None,
        "it has not come back from there"
    );
}

#[test]
fn a_device_cut_off_from_its_group_stops_letting_people_in() {
    let mut rig = Rig::new(&[1, 1, 1]);
    rig.run(20);
    let everybody: &[_] = &[(ANN, 0, &[][..]), (BOB, MEMBER, &[])];
    assert_eq!(rig.paper(0, &ANN, &say(1, everybody, &[FIRE])), Status::OK);
    rig.run(20);
    rig.on[0] = false;
    rig.run(120);
    assert_eq!(rig.fires(0, &BOB), Some(true));
    // Thirty-two days on, by its clock.
    let at = Instant::from_micros(rig.now);
    for device in &mut rig.devices {
        device.set_unix_time(at, UNIX + 33 * 86_400);
    }
    rig.run(12);
    assert_eq!(rig.fires(0, &BOB), None);
    assert_eq!(rig.fires(0, &ANN), Some(true));
    assert_eq!(rig.fires(1, &BOB), Some(true), "these two have each other");
    rig.on[0] = true;
    rig.run(120);
    assert_eq!(rig.fires(0, &BOB), Some(true));
}

#[test]
fn somebody_new_leaves_a_letter_and_nothing_else() {
    let mut rig = Rig::new(&[1]);
    let code = somebody(0x77, "");
    let letter = |piece, pieces, from_them| {
        let letter = Letter {
            identity: &code.identity,
            from_them,
            piece,
            pieces,
            content: b"sealed",
        };
        letter.to_bytes()
    };
    let which = WhichLetter {
        identity: &code.identity,
        from_them: false,
        piece: 1,
    };
    let theirs = WhichLetter {
        from_them: true,
        piece: 0,
        ..which
    };
    let there = |rig: &Rig| rig.devices[0].lets_in(&Fingerprint(code.identity));
    assert!(!there(&rig));
    let invite = |seconds| {
        let invite = Invite {
            identity: &code.identity,
            seconds,
        };
        invite.to_bytes()
    };
    assert_eq!(
        status(&rig.ask(0, &ANN, Ask::Invite(&invite(60)))),
        Status::OK
    );
    assert!(there(&rig));
    // They read what is for them, and leave one of their own.
    fn ask_new(rig: &mut Rig, who: &Somebody, what: Ask<'_>) -> Status {
        status(&rig.ask(0, who, what))
    }
    assert_eq!(
        ask_new(&mut rig, &code, Ask::WhichLetter(&which.to_bytes())),
        Status::NOT_YET
    );
    assert_eq!(
        ask_new(&mut rig, &code, Ask::Letter(&letter(0, 1, true))),
        Status::OK
    );
    for what in [
        Ask::Info,
        Ask::App,
        Ask::Allowed,
        Ask::Paper(&[]),
        Ask::Letter(&letter(0, 1, false)),
        Ask::WhichLetter(&theirs.to_bytes()),
        Ask::Invite(&invite(9000)),
    ] {
        assert_eq!(ask_new(&mut rig, &code, what), Status::MAY_NOT, "{what:?}");
    }
    let told = rig.ask(0, &ANN, Ask::WhichLetter(&theirs.to_bytes()));
    let read = Letter::decode(told!(Letter, &told)).unwrap();
    assert_eq!(read.content, b"sealed");
    assert_eq!(
        status(&rig.ask(0, &ANN, Ask::Letter(&letter(1, 2, false)))),
        Status::OK
    );
    assert_eq!(
        ask_new(&mut rig, &code, Ask::WhichLetter(&which.to_bytes())),
        Status::NOT_YET
    );
    rig.ask(0, &ANN, Ask::Letter(&letter(0, 2, false)));
    assert_eq!(
        ask_new(&mut rig, &code, Ask::WhichLetter(&which.to_bytes())),
        Status::OK
    );
    rig.run(61);
    assert!(!there(&rig));
}

#[test]
fn a_machine_finds_out_who_another_device_asks_for() {
    let mut rig = Rig::new(&[1, 1]);
    rig.run(20);
    let everybody: &[_] = &[(ANN, 0, &[][..]), (BOB, MEMBER, &[])];
    assert_eq!(rig.paper(0, &ANN, &say(1, everybody, &[FIRE])), Status::OK);
    rig.run(20);
    let who = Who::Person(BOB.identity).to_bytes();
    let people = rig.kilns[1].people.borrow().clone().unwrap();
    let asker = people.asker(Who::from_bytes(&who).unwrap(), None).unwrap();
    assert!(asker.may(FIRE) && !asker.is_admin());
    assert!(people.asker(Who::Owner, None).is_none());
    assert!(people.asker(Who::Person(CAT.identity), None).is_none());
}

fn name(rig: &Rig, i: usize) -> [u8; 8] {
    rig.devices[i].pairing_code().identity.0[..8]
        .try_into()
        .unwrap()
}

/// When one of them is done, another rings its bell twice.
fn when_done<'a>(id: u32, on: &'a [u8; 8], then: &'a [u8; 8], cell: u32) -> Rule<'a> {
    let place = |device, cell| Some(Place { device, cell });
    Rule {
        id,
        when: place(on, 1),
        event: DONE,
        then: place(then, cell),
        action: RING,
        with: b"2",
        an_hour: 3,
        ..Rule::default()
    }
}

#[test]
fn one_thing_follows_from_another_on_a_device_of_another_group() {
    for loses_one_in in [0, 4] {
        let mut rig = Rig::new(&[1, 1, 2, 2]);
        rig.loses_one_in = loses_one_in;
        rig.run(30);
        let names: Vec<_> = (0..4).map(|i| name(&rig, i)).collect();
        let rules = [
            when_done(1, &names[0], &names[3], 2),
            when_done(2, &names[1], &names[1], 1),
        ];
        let told = |serial, rules| {
            let told = Told {
                fleet: fleet(),
                serial,
                people: &[(ANN, 0, &[])],
                rules,
                ..Told::default()
            };
            make::access(&told, &ANN)
        };
        assert_eq!(rig.paper(0, &ANN, &told(1, &rules)), Status::OK);
        rig.run(60);
        let rang = |rig: &Rig| -> Vec<usize> {
            let all = rig.kilns.iter();
            all.map(|kiln| kiln.rang.borrow().len()).collect()
        };
        let done = |rig: &mut Rig, i: usize| {
            rig.kilns[i].done.borrow_mut().push_back(DONE);
            rig.run(12);
        };
        done(&mut rig, 0);
        // Once, however often it had to be told.
        assert_eq!(rang(&rig), [0, 0, 0, 1]);
        assert_eq!(*rig.kilns[3].rang.borrow(), [b"2"]);
        // On the same device.
        done(&mut rig, 1);
        assert_eq!(rang(&rig), [0, 1, 0, 1]);
        // Nothing follows from what no rule is about.
        done(&mut rig, 2);
        done(&mut rig, 3);
        assert_eq!(rang(&rig), [0, 1, 0, 1]);
        // As often as it says in an hour, and no more.
        for _ in 0..4 {
            done(&mut rig, 0);
        }
        assert_eq!(rang(&rig), [0, 1, 0, 3]);
        // One that is off is not told later.
        rig.on[1] = false;
        done(&mut rig, 1);
        rig.on[1] = true;
        // It is gone as soon as an admin says so.
        assert_eq!(rig.paper(3, &ANN, &told(2, &[])), Status::OK);
        rig.run(60);
        let before = rang(&rig);
        done(&mut rig, 1);
        assert_eq!(rang(&rig), before);
    }
}

#[test]
fn a_code_rings_the_bell_as_often_as_it_says() {
    let mut rig = Rig::new(&[1, 1]);
    rig.run(20);
    let bob_may = |serial, may: &[&str]| say(serial, &[(ANN, 0, &[]), (BOB, MEMBER, &[])], may);
    let may = [FIRE, "device.share"];
    assert_eq!(rig.paper(0, &ANN, &bob_may(1, &may)), Status::OK);
    let (code, any) = (somebody(9, "Bell"), somebody(10, "Any"));
    let device = name(&rig, 0);
    let here = [Place {
        device: &device,
        cell: 1,
    }];
    let give = |id: u8, holder: &Somebody, times| {
        let pass = Pass {
            id: &[id; 16],
            serial: 1,
            by: &BOB.identity,
            name: "Ring the bell",
            sort: Sort::CODE,
            holder: &holder.identity,
            place: Repeated::Of(&here),
            deed: Some(Deed {
                action: RING,
                with: b"1",
            }),
            times,
            ..Pass::default()
        };
        make::pass(fleet(), pass, &BOB)
    };
    assert_eq!(rig.paper(0, &BOB, &give(1, &code, 2)), Status::OK);
    assert_eq!(
        rig.paper(0, &any, &give(2, &any, 0)),
        Status::MAY_NOT,
        "not let in yet"
    );
    assert_eq!(rig.paper(0, &BOB, &give(2, &any, 0)), Status::OK);
    let use_it = |rig: &mut Rig, who: &Somebody, once: u8| {
        status(&rig.ask(0, who, Ask::UseCode(&[once; 16])))
    };
    let rang = |rig: &Rig| rig.kilns[0].rang.borrow().len();
    let left = |rig: &mut Rig| {
        let told = rig.ask(0, &code, Ask::Allowed);
        let allowed = <Allowed<'_> as Message>::decode(told!(Allowed, &told)).unwrap();
        assert!(!allowed.person && allowed.from == "Bob" && allowed.name == "Ring the bell");
        assert!(allowed.permission.iter().all(|one| !one.may));
        allowed.left
    };
    assert_eq!(left(&mut rig), Some(2));
    // A code does what it is for, and that is all.
    assert_eq!(rig.fires(0, &code), Some(false));
    for what in [
        Ask::Peers,
        Ask::Passes,
        Ask::Switch(How::ON),
        Ask::Get(b"x"),
    ] {
        assert_eq!(status(&rig.ask(0, &code, what)), Status::MAY_NOT);
    }
    // While it cannot be done, that does not count.
    rig.kilns[0].mute.set(true);
    assert_eq!(use_it(&mut rig, &code, 1), Status::NOT_FOUND);
    rig.kilns[0].mute.set(false);
    assert_eq!(use_it(&mut rig, &code, 1), Status::OK);
    // Asked for again, as the answer got lost.
    assert_eq!(use_it(&mut rig, &code, 1), Status::OK);
    assert_eq!((rang(&rig), left(&mut rig)), (1, Some(1)));
    assert_eq!(use_it(&mut rig, &code, 2), Status::OK);
    assert_eq!(use_it(&mut rig, &code, 3), Status::TAKEN);
    assert_eq!((rang(&rig), left(&mut rig)), (2, Some(0)));
    for once in 1..=20 {
        assert_eq!(use_it(&mut rig, &any, once), Status::OK);
    }
    assert_eq!(rang(&rig), 22);
    // He sees what he has given, and how often it was used.
    let told = rig.ask(0, &BOB, Ask::Passes);
    assert_eq!(
        told!(Passes, &told)[..20],
        [&[1; 16][..], &[0, 0, 0, 2]].concat()
    );

    // Bob may not ring it himself any more, so neither may whoever has his code.
    assert_eq!(
        rig.paper(0, &ANN, &bob_may(2, &["device.share"])),
        Status::OK
    );
    assert_eq!(use_it(&mut rig, &any, 30), Status::NOT_ALLOWED);
    assert_eq!(rig.paper(0, &ANN, &bob_may(3, &[FIRE])), Status::OK);
    assert_eq!(
        use_it(&mut rig, &any, 31),
        Status::MAY_NOT,
        "nor give anything"
    );
    assert_eq!(rang(&rig), 22);

    // After a restart it is known how often it was used.
    let at = Instant::from_micros(rig.now);
    rig.step();
    let mut again = device_with(0, at, &rig);
    assert!(again.restore_fleet(&rig.devices[0].fleet_bytes()));
    assert!(again.restore_access(&rig.kept[0]));
    rig.devices[0] = again;
    assert_eq!(rig.paper(0, &ANN, &bob_may(4, &may)), Status::OK);
    assert_eq!(use_it(&mut rig, &code, 4), Status::TAKEN);
}

fn device_with(i: usize, at: Instant, rig: &Rig) -> Device<SocketAddr> {
    device(i, at, UNIX + 100, &rig.kilns[i])
}

#[test]
fn a_device_sees_and_changes_what_its_role_says() {
    for loses_one_in in [0, 8] {
        let mut rig = Rig::new(&[1, 1, 1, 2]);
        rig.loses_one_in = loses_one_in;
        rig.run(20);
        let wait = if loses_one_in == 0 { 25 } else { 90 };
        fn set(rig: &mut Rig, i: usize, key: &[u8], value: &[u8]) -> Status {
            let item = hs_device::proto::app::Item { key, value };
            status(&rig.ask(i, &ANN, Ask::Set(item)))
        }
        let has = |rig: &mut Rig, key: &[u8]| -> Vec<bool> {
            (0..4)
                .map(|i| status(&rig.ask(i, &ANN, Ask::Get(key))) == Status::OK)
                .collect()
        };
        assert_eq!(set(&mut rig, 0, b"door/code", b"1234"), Status::OK);
        assert_eq!(set(&mut rig, 0, b"light/hall", b"on"), Status::OK);
        rig.run(wait);
        assert_eq!(has(&mut rig, b"door/code"), [true; 4]);

        // The third sees the lights, and changes nothing.
        let third = name(&rig, 2);
        let grants = [hs_device::proto::access::Grant {
            what: "data.read",
            under: b"light/",
        }];
        let role = |id, may| hs_device::proto::access::Role {
            id,
            name: "",
            to: For::DEVICES,
            may: Repeated::Of(may),
            some: Repeated::default(),
        };
        let given = [hs_device::proto::access::Given {
            role: 7,
            place: Repeated::default(),
        }];
        let signer = hs_access::key_hash(&ANN.seed);
        let paper = hs_device::proto::access::Access {
            fleet: &fleet(),
            serial: 1,
            role: Repeated::Of(&[role(7, &grants)]),
            person: Repeated::Of(&[hs_device::proto::access::Person {
                identity: &ANN.identity,
                key: &signer,
                name: "Ann",
                given: Repeated::default(),
            }]),
            device: Repeated::Of(&[hs_device::proto::access::DeviceRole {
                device: &third,
                given: Repeated::Of(&given),
            }]),
            ..Default::default()
        };
        let kind = hs_device::proto::access::Kind::ACCESS;
        let paper = hs_access::sign(kind, &paper.to_bytes(), &[ANN.seed]);
        assert_eq!(rig.paper(0, &ANN, &paper), Status::OK);
        rig.run(wait);
        assert_eq!(has(&mut rig, b"door/code"), [true, true, false, true]);
        assert_eq!(has(&mut rig, b"light/hall"), [true; 4]);

        // What is new reaches it if it may see that, and nothing else does.
        assert_eq!(set(&mut rig, 3, b"door/bell", b"x"), Status::OK);
        assert_eq!(set(&mut rig, 3, b"light/attic", b"on"), Status::OK);
        rig.run(wait);
        assert_eq!(has(&mut rig, b"door/bell"), [true, true, false, true]);
        assert_eq!(has(&mut rig, b"light/attic"), [true; 4]);
        assert_eq!(set(&mut rig, 2, b"light/hall", b"off"), Status::MAY_NOT);
        // What is its own it writes, and the group sees it.
        let own = [b"cell/dev/", &third[..], b"/heat"].concat();
        assert_eq!(set(&mut rig, 2, &own, b"21"), Status::OK);
        rig.run(wait);
        assert_eq!(has(&mut rig, &own), [true, true, true, false]);
    }
}

/// One that does not go by its role: it holds what it was told not to change, changed.
#[test]
fn what_a_device_may_not_change_the_others_do_not_take_from_it() {
    let mut rig = Rig::new(&[1, 1, 1]);
    rig.run(20);
    let item = |value| hs_device::proto::app::Item {
        key: b"door/code",
        value,
    };
    assert_eq!(
        status(&rig.ask(0, &ANN, Ask::Set(item(b"1234")))),
        Status::OK
    );
    rig.run(25);
    // It writes while nobody hears it, and has not been told of its role.
    rig.on[2] = false;
    assert_eq!(
        status(&rig.ask(2, &ANN, Ask::Set(item(b"0000")))),
        Status::OK
    );
    let told = Told {
        fleet: fleet(),
        serial: 1,
        roles: &[(7, For::DEVICES, &["data.read"])],
        people: &[(ANN, 0, &[])],
        devices: &[(name(&rig, 2), 7)],
        ..Told::default()
    };
    let paper = make::access(&told, &ANN);
    assert_eq!(rig.paper(0, &ANN, &paper), Status::OK);
    rig.run(10);
    rig.on[2] = true;
    rig.run(100);
    for i in 0..2 {
        let told = rig.ask(i, &ANN, Ask::Get(b"door/code"));
        assert_eq!(told!(Value, &told), b"1234", "device {i}");
    }
}

// ---- Coming back with the backup code ----

/// The identity that follows from somebody's backup code.
const WAY: Fingerprint = Fingerprint([77; 32]);

/// What she leaves, with a mark and a time that go with the first byte of it.
fn leave<'a>(way: &'a Fingerprint, sealed: &'a [u8]) -> Ask<'a> {
    static MARKS: [[u8; 16]; 10] = {
        let mut all = [[0; 16]; 10];
        let mut n = 0;
        while n < 10 {
            all[n] = [n as u8; 16];
            n += 1;
        }
        all
    };
    Ask::SetRecovery(Recovery {
        way: &way.0,
        mark: &MARKS[usize::from(sealed.first().copied().unwrap_or(0))],
        sealed,
        code: 1,
        at: UNIX + u64::from(sealed.first().copied().unwrap_or(0)),
        key: &[9; 32],
        tags: &[],
    })
}

#[test]
fn whoever_has_the_backup_code_gets_what_was_left_and_nothing_else() {
    let mut rig = Rig::new(&[1]);
    assert!(!rig.devices[0].lets_in(&WAY));
    let none = rig.ask(0, &ANN, Ask::Recovery);
    assert_eq!(told!(Recovery, &none), Recovery::default());

    assert_eq!(
        status(&rig.ask(0, &ANN, leave(&WAY, &[1; 1700]))),
        Status::OK
    );
    rig.run(1);
    assert!(rig.devices[0].lets_in(&WAY));
    // She is told whether it is what she would leave now, and not given it.
    let hers = rig.ask(0, &ANN, Ask::Recovery);
    let hers = told!(Recovery, &hers);
    assert_eq!(
        (hers.way, hers.mark, hers.sealed),
        (&WAY.0[..], &[1; 16][..], &[][..])
    );

    let device = &mut rig.devices[0];
    let given = device.request_from(Some(&WAY), &ask(Ask::Recovery));
    assert_eq!(told!(Recovery, &given).sealed, [1; 1700]);
    for what in [
        Ask::Info,
        Ask::App,
        Ask::Addresses,
        Ask::Allowed,
        Ask::Switch(How::ON),
        Ask::VaultLog(&[0; 32]),
        Ask::LeaveFleet,
        leave(&WAY, &[9; 10]),
    ] {
        let told = device.request_from(Some(&WAY), &ask(what));
        assert_eq!(status(&told), Status::MAY_NOT, "{what:?}");
    }
    assert_ne!(device.request_from(Some(&WAY), &[app::OP_MACHINE, 1])[0], 0);

    // A new backup code: the old one is good for nothing.
    let other = Fingerprint([78; 32]);
    assert_eq!(
        status(&rig.ask(0, &ANN, leave(&other, &[2; 900]))),
        Status::OK
    );
    assert!(!rig.devices[0].lets_in(&WAY) && rig.devices[0].lets_in(&other));
    // Nor does a phone that has not heard of it bring it back, whatever its clock says.
    for (code, at) in [(0, UNIX * 2), (1, UNIX + 1), (1, UNIX + 2)] {
        let Ask::SetRecovery(old) = leave(&WAY, &[1; 1700]) else {
            unreachable!()
        };
        let old = Ask::SetRecovery(Recovery { code, at, ..old });
        assert_eq!(status(&rig.ask(0, &ANN, old)), Status::NOT_NEWER);
    }
    let told = rig.ask(0, &ANN, leave(&other, &[]));
    assert_eq!(status(&told), Status::BAD_REQUEST);
    assert!(!rig.devices[0].lets_in(&WAY) && rig.devices[0].lets_in(&other));
}

#[test]
fn it_outlasts_a_restart() {
    let mut rig = Rig::new(&[1]);
    rig.run(1);
    assert_eq!(
        status(&rig.ask(0, &ANN, leave(&WAY, &[3; 4000]))),
        Status::OK
    );
    let mut asked = std::iter::from_fn(|| rig.devices[0].poll_action());
    assert!(asked.any(|a| a == Action::PersistRecovery));
    let bytes = rig.devices[0].recovery_bytes();
    let mut again = device(
        0,
        Instant::from_micros(rig.now),
        UNIX + 100,
        &Kiln::default(),
    );
    assert!(again.restore_recovery(&bytes));
    let given = again.request_from(Some(&WAY), &ask(Ask::Recovery));
    assert_eq!(told!(Recovery, &given).sealed, [3; 4000]);
    // Nothing else is taken for it.
    for cut in 0..bytes.len() {
        assert_eq!(
            again.restore_recovery(&bytes[..cut]),
            cut == 1,
            "cut at {cut}"
        );
    }
}

#[test]
fn it_counts_as_long_as_they_may_use_the_device() {
    let mut rig = Rig::new(&[1]);
    let both: &[_] = &[(ANN, 0, &[][..]), (BOB, MEMBER, &[])];
    assert_eq!(rig.paper(0, &ANN, &say(1, both, &[])), Status::OK);
    assert_eq!(status(&rig.ask(0, &BOB, leave(&WAY, &[4; 99]))), Status::OK);
    assert!(rig.devices[0].lets_in(&WAY));
    // Nobody takes another's place, or that of somebody who is let in.
    for way in [WAY, Fingerprint(BOB.identity), Fingerprint(ANN.identity)] {
        let told = rig.ask(0, &ANN, leave(&way, &[5; 99]));
        assert_eq!(status(&told), Status::NOT_ALLOWED);
    }
    // Somebody who is not let in leaves nothing.
    let told = rig.ask(0, &CAT, leave(&Fingerprint([80; 32]), &[5; 99]));
    assert_eq!(status(&told), Status::MAY_NOT);
    // And nobody leaves too much, or nonsense.
    assert_eq!(
        status(&rig.ask(0, &ANN, leave(&Fingerprint([80; 32]), &[5; 4001]))),
        Status::TOO_LARGE
    );
    let odd = Recovery {
        way: &[1; 31],
        mark: &[0; 16],
        sealed: &[1],
        key: &[9; 32],
        ..Recovery::default()
    };
    assert_eq!(
        status(&rig.ask(0, &ANN, Ask::SetRecovery(odd))),
        Status::BAD_REQUEST
    );

    // Bob is sent away, and with him whoever has his code.
    assert_eq!(
        rig.paper(0, &ANN, &say(2, &[(ANN, 0, &[])], &[])),
        Status::OK
    );
    assert!(!rig.devices[0].lets_in(&WAY));
    let told = rig.devices[0].request_from(Some(&WAY), &ask(Ask::Recovery));
    assert_eq!(status(&told), Status::MAY_NOT);
}

/// The key that she and a device share.
fn shared_key(device: &Fingerprint) -> [u8; 32] {
    hs_crypto::kdf::sha256(&[b"hers", &device.0])
}

/// She opens device `i` and leaves something there, with tags for the devices `tagged`.
fn leaves(rig: &mut Rig, i: usize, way: u8, code: u32, at: u64, tagged: &[usize]) -> Status {
    let id = |i: usize| rig.devices[i].pairing_code().identity;
    let (way, mark, sealed) = ([100 + way; 32], [way; 16], [way; 2600]);
    let mut says = [&way[..], &mark].concat();
    says.extend_from_slice(&code.to_be_bytes());
    says.extend_from_slice(&at.to_be_bytes());
    let mut tags = Vec::new();
    for device in tagged.iter().map(|i| id(*i)) {
        let label = b"home-secure/recovery/passed-on/v1";
        let parts: [&[u8]; 4] = [label, &ANN.identity, &says, &sealed];
        let tag = hs_crypto::kdf::hmac_sha256(&shared_key(&device), &parts);
        tags.extend_from_slice(&device.0[..8]);
        tags.extend_from_slice(&tag[..16]);
    }
    let what = Ask::SetRecovery(Recovery {
        way: &way,
        mark: &mark,
        sealed: &sealed,
        code,
        at,
        key: &shared_key(&id(i)),
        tags: &tags,
    });
    status(&rig.ask(i, &ANN, what))
}

/// Which backup code each of the devices takes.
fn taken(rig: &Rig) -> Vec<u8> {
    let way = |device: &Device<SocketAddr>| {
        let mut ways = (1..=9).filter(|way| device.lets_in(&Fingerprint([100 + *way; 32])));
        let way = ways.next().unwrap_or(0);
        assert_eq!(ways.next(), None);
        way
    };
    rig.devices.iter().map(way).collect()
}

/// Waits for that, as links take long to come about where packets are lost.
fn until(rig: &mut Rig, want: [u8; 5], what: &str) {
    for _ in 0..100 {
        if taken(rig) == want {
            return;
        }
        rig.run(10);
    }
    assert_eq!(taken(rig), want, "{what}");
}

#[test]
fn a_new_backup_code_reaches_the_whole_cell_by_one_device() {
    for loses_one_in in [0, 5] {
        let mut rig = Rig::new(&[1, 1, 1, 1, 2]);
        rig.loses_one_in = loses_one_in;
        // Until all have met: they only know each other by the first.
        rig.run(if loses_one_in == 0 { 20 } else { 300 });
        // All but the fourth have been opened once.
        for i in [0, 1, 2, 4] {
            assert_eq!(leaves(&mut rig, i, 1, 1, UNIX + i as u64, &[]), Status::OK);
        }
        rig.run(10);
        assert_eq!(taken(&rig), [1, 1, 1, 0, 1]);
        rig.on[2] = false;
        let all = [0, 1, 2, 3];
        assert_eq!(leaves(&mut rig, 0, 2, 2, UNIX + 50, &all), Status::OK);
        until(&mut rig, [2, 2, 1, 0, 1], "not one that is off");
        // It hears of it from the second, also if the first is gone by then.
        rig.on[0] = false;
        rig.on[2] = true;
        until(&mut rig, [2, 2, 2, 0, 1], "all that were opened before");
        let way = Fingerprint([102; 32]);
        let given = rig.devices[2].request_from(Some(&way), &ask(Ask::Recovery));
        assert_eq!(told!(Recovery, &given).sealed, [2; 2600], "all of it");
    }
}

#[test]
fn a_device_that_lies_changes_no_backup_code() {
    let mut rig = Rig::new(&[1, 1, 1]);
    rig.run(20);
    for i in 0..3 {
        assert_eq!(leaves(&mut rig, i, 1, 1, UNIX, &[]), Status::OK);
    }
    // The last one says that it has something newer, which is not from her: with no tag for the
    // others, and with one that is for itself.
    assert_eq!(leaves(&mut rig, 2, 3, 9, UNIX, &[2]), Status::OK);
    rig.run(60);
    assert_eq!(taken(&rig), [1, 1, 3]);
    // That does not keep the others from hearing of what is hers.
    assert_eq!(leaves(&mut rig, 0, 2, 2, UNIX, &[0, 1, 2]), Status::OK);
    rig.run(30);
    assert_eq!(taken(&rig), [2, 2, 3]);
}

// ---- Letting another phone in ----

/// Who the QR code between two phones says that the new one is.
const GUEST: Fingerprint = Fingerprint([88; 32]);

fn letter(number: u32, letter: &[u8], read: u32) -> Ask<'_> {
    Ask::Letters(Letters {
        letter,
        number,
        read,
        stay: false,
    })
}

/// The new one leaves a letter, or none, and reads the next.
fn guest(rig: &mut Rig, number: u32, text: &[u8], read: u32) -> Vec<u8> {
    rig.devices[0].request_from(Some(&GUEST), &ask(letter(number, text, read)))
}

#[test]
fn two_phones_leave_each_other_letters() {
    let mut rig = Rig::new(&[1]);
    let hers = |rig: &mut Rig, number, text: &[u8], read| {
        let told = rig.ask(0, &ANN, letter(number, text, read));
        assert_eq!(status(&told), Status::OK);
        let told = told!(Letters, &told);
        (told.number, told.letter.to_vec(), told.read)
    };
    assert!(!rig.devices[0].lets_in(&GUEST));
    let nowhere = rig.ask(0, &ANN, letter(0, b"", 0));
    assert_eq!(status(&nowhere), Status::NOT_FOUND);
    for _ in 0..2 {
        assert_eq!(status(&rig.ask(0, &ANN, Ask::Meet(&GUEST.0))), Status::OK);
    }
    assert!(rig.devices[0].lets_in(&GUEST));
    // Nothing else is theirs.
    for what in [
        Ask::Info,
        Ask::App,
        Ask::Recovery,
        Ask::Allowed,
        Ask::Get(b"door/code"),
        Ask::Meet(&[1; 32]),
    ] {
        let told = rig.devices[0].request_from(Some(&GUEST), &ask(what));
        assert_eq!(status(&told), Status::MAY_NOT, "{what:?}");
    }

    let told = guest(&mut rig, 1, b"let me in", 0);
    assert_eq!(
        told!(Letters, &told),
        Letters {
            stay: false,
            ..Letters::default()
        }
    );
    // Once more, as if the answer was lost. But nobody else can leave another one instead.
    assert_eq!(status(&guest(&mut rig, 1, b"let me in", 0)), Status::OK);
    assert_eq!(status(&guest(&mut rig, 1, b"no, me", 0)), Status::TAKEN);
    assert_eq!(
        status(&guest(&mut rig, 3, b"and me", 0)),
        Status::BAD_REQUEST
    );
    assert_eq!(hers(&mut rig, 0, b"", 0), (1, b"let me in".to_vec(), 0));
    // It is there until she says that she has it.
    assert_eq!(hers(&mut rig, 0, b"", 0), (1, b"let me in".to_vec(), 0));
    assert_eq!(hers(&mut rig, 1, b"who are you?", 1), (0, Vec::new(), 0));
    assert_eq!(status(&guest(&mut rig, 1, b"no, me", 0)), Status::TAKEN);
    let told = guest(&mut rig, 0, b"", 0);
    let told = told!(Letters, &told);
    assert_eq!(
        (told.number, told.letter, told.read),
        (1, &b"who are you?"[..], 1)
    );
    assert_eq!(hers(&mut rig, 0, b"", 1).2, 0);
    guest(&mut rig, 0, b"", 1);
    assert_eq!(hers(&mut rig, 0, b"", 1).2, 1);

    // More than there is room for waits until the other one has read some.
    let long = |number: u32| vec![number as u8; 3500];
    let mut number = 2;
    while status(&rig.ask(0, &ANN, letter(number, &long(number), 1))) == Status::OK {
        number += 1;
        assert!(number < 20);
    }
    let told = rig.ask(0, &ANN, letter(number, &long(number), 1));
    assert_eq!(status(&told), Status::NOT_YET);
    for read in 2..number {
        let told = guest(&mut rig, 0, b"", read - 1);
        let told = told!(Letters, &told);
        assert_eq!((told.number, told.letter), (read, &long(read)[..]));
    }
    guest(&mut rig, 0, b"", number - 1);
    assert_eq!(hers(&mut rig, number, &long(number), 1).2, number - 1);
    let told = rig.ask(0, &ANN, letter(number + 1, &[1; 3501], 1));
    assert_eq!(status(&told), Status::TOO_LARGE);

    // Another code takes the place of this one.
    assert_eq!(status(&rig.ask(0, &ANN, Ask::Meet(&[89; 32]))), Status::OK);
    assert!(!rig.devices[0].lets_in(&GUEST));
    assert_eq!(status(&rig.ask(0, &ANN, Ask::Meet(b""))), Status::OK);
    assert!(!rig.devices[0].lets_in(&Fingerprint([89; 32])));
    // Nobody who is known already, or what makes no sense.
    let told = rig.ask(0, &ANN, Ask::Meet(&ANN.identity));
    assert_eq!(status(&told), Status::NOT_ALLOWED);
    assert_eq!(
        status(&rig.ask(0, &ANN, Ask::Meet(&[1; 31]))),
        Status::BAD_REQUEST
    );
}

#[test]
fn a_place_to_meet_is_gone_after_ten_minutes() {
    let mut rig = Rig::new(&[1]);
    assert_eq!(status(&rig.ask(0, &ANN, Ask::Meet(&GUEST.0))), Status::OK);
    guest(&mut rig, 1, b"let me in", 0);
    rig.run(590);
    assert!(rig.devices[0].lets_in(&GUEST));
    rig.run(20);
    assert!(!rig.devices[0].lets_in(&GUEST));
    let told = rig.ask(0, &ANN, letter(0, b"", 0));
    assert_eq!(status(&told), Status::NOT_FOUND);
}
