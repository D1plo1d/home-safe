//! Who may do what, on whole devices over a network with delays and losses.

mod asking;

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::rc::Rc;

use asking::{Ask, Status, ask, join, status, told};
use hs_access::make::{self, Somebody, Told};
use hs_crypto::identity::Fingerprint;
use hs_device::proto::access::{For, Pass, Place, Sort};
use hs_device::proto::app::{Allowed, How, Invite, Letter, WhichLetter, WhichPaper, WhichPaperIs};
use hs_device::proto::{Message, Repeated};
use hs_device::{
    Action, Asker, Device, Instant, Machine, Network, People, Permission, State, Who, app,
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
}

const FIRE: &str = "kiln.fire";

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
