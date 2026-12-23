//! Devices keeping each other's data: written on one, which keeps it in its
//! flash; held by the others in memory or on SD cards; read back through any
//! of them on a network that loses packets, and still there after
//! everybody's power went. All of it by the requests an app makes.
//!
//! Most is written for the group they all are of, so it is encrypted.
//!
//! The cards are the real store (`hs-shelf`) on a pretend disk.

use std::cell::Cell;
use std::net::SocketAddr;

use hs_crypto::identity::Fingerprint;
use hs_device::app::{
    ADDRESS_IPV4, OP_BRANCHES, OP_FLEET, OP_ITEMS, OP_READ, OP_REVOKE, OP_ROSTER, OP_SIGNER,
    OP_WRITE, STATUS_BAD_CARD, STATUS_NOT_FOR_THIS, STATUS_NOT_FOUND, STATUS_NOT_OWNER,
    STATUS_NOT_YET, STATUS_OK, STATUS_TOO_LARGE, STATUS_TOO_MANY, STATUS_UNREACHABLE,
};
use hs_device::{
    Action, Audience, Device, Flash, Instant, Network, NotWritten, Room, Shelved, State, Write,
};
use hs_provision::{Hostname, Ssid, WifiSecret};
use hs_shelf::{Disk, SECTOR, SEGMENT, Shelf};

const START: u64 = 5_000_000;
const SECOND: u64 = 1_000_000;
const UNIX: u64 = 1_765_000_000;

/// As on a chip.
const ROOM: Room = Room {
    memory: 12 * 1024,
    copies: 64,
    largest: 12 * 1024,
    own: 512 * 1024,
};
const CARD_SECTORS: u32 = 16 * SEGMENT;

thread_local! {
    static DRAWN: Cell<u64> = const { Cell::new(1) };
}

fn draw() -> u64 {
    DRAWN.with(|drawn| {
        let n = drawn
            .get()
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        drawn.set(n);
        n >> 33
    })
}

fn entropy(dest: &mut [u8]) {
    for byte in dest {
        *byte = draw() as u8;
    }
}

/// An SD card, as bytes.
#[derive(Default)]
struct Card(Vec<u8>);

#[derive(Debug)]
struct NoCard;

impl Disk for Card {
    type Error = NoCard;
    fn sectors(&self) -> u32 {
        (self.0.len() / SECTOR) as u32
    }
    fn read(&mut self, sector: u32, out: &mut [u8]) -> Result<(), NoCard> {
        let at = sector as usize * SECTOR;
        out.copy_from_slice(&self.0[at..at + out.len()]);
        Ok(())
    }
    fn write(&mut self, sector: u32, bytes: &[u8]) -> Result<(), NoCard> {
        let at = sector as usize * SECTOR;
        if self.0.len() < at + bytes.len() {
            self.0.resize(at + bytes.len(), 0);
        }
        self.0[at..at + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), NoCard> {
        Ok(())
    }
}

/// The part of a chip's flash for its own data, which insists on being
/// erased before it is written.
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
        assert!(at.is_multiple_of(16) && bytes.len().is_multiple_of(16));
        let place = &mut self.0[at as usize..][..bytes.len()];
        assert!(place.iter().all(|byte| *byte == 0xff), "not erased");
        place.copy_from_slice(bytes);
        true
    }
}

struct Platform {
    root: u8,
    at: SocketAddr,
    state: Vec<u8>,
    fleet: Vec<u8>,
    own: Own,
    /// The flash for its own data fails.
    broken: bool,
    card: Option<Card>,
    shelf: Option<Shelf>,
    /// Things read from the card.
    reads: usize,
    on: bool,
}

impl Platform {
    fn boot(&mut self, now: Instant) -> Device<SocketAddr> {
        let state = Some(&self.state[..]);
        let mut device = Device::new(&[self.root; 32], state, b"<p>app</p>", entropy, 1);
        device.set_room(ROOM);
        device.restore_data(&mut self.own);
        if !self.fleet.is_empty() {
            assert!(device.restore_fleet(&self.fleet));
        }
        device.set_unix_time(now, UNIX + now.as_micros() / SECOND);
        let SocketAddr::V4(v4) = self.at else {
            unreachable!()
        };
        device.network_joined(now, v4.ip().octets(), v4.port());
        device
    }
}

struct Rig {
    now: Instant,
    platforms: Vec<Platform>,
    devices: Vec<Device<SocketAddr>>,
    /// One packet in this many is lost.
    loses_one_in: u64,
    /// The most packets for one device in one go.
    burst: usize,
    /// What was put on cards, as the platform gets to see it.
    carded: Vec<u8>,
}

impl Rig {
    /// Devices of one fleet and cell, each told where the first is.
    /// `cards`: which have one.
    fn new(count: u8, cards: impl Fn(u8) -> bool) -> Self {
        Self::grouped(count, count.into(), cards)
    }

    /// The same, but only the first `members` are in the cell.
    fn grouped(count: u8, members: usize, cards: impl Fn(u8) -> bool) -> Self {
        let now = Instant::from_micros(START);
        let mut platforms = Vec::new();
        for i in 0..count {
            let state = State {
                network: Some(Network {
                    ssid: Ssid::new(b"Attic Network").unwrap(),
                    secret: WifiSecret::new(b"correct horse battery").unwrap(),
                    hostname: Hostname::new(&format!("printer-{i}")).unwrap(),
                }),
                users: vec![Fingerprint([5; 32])],
                ..State::default()
            };
            platforms.push(Platform {
                root: 1 + i,
                at: SocketAddr::from(([192, 168, 1, 21 + i], 443)),
                state: state.to_bytes(),
                fleet: Vec::new(),
                own: Own(vec![0xa5; 512 * 1024]),
                broken: false,
                card: cards(i).then(Card::default),
                shelf: None,
                reads: 0,
                on: true,
            });
        }
        let devices: Vec<_> = platforms.iter_mut().map(|p| p.boot(now)).collect();
        let mut rig = Self {
            now,
            platforms,
            devices,
            loses_one_in: u64::MAX,
            burst: 0,
            carded: Vec::new(),
        };
        let key = hs_card::FleetKey::from_seed(&[42; 32]);
        let identities: Vec<_> = rig
            .devices
            .iter()
            .map(|d| d.pairing_code().identity)
            .collect();
        for i in 0..rig.devices.len() {
            let signer = rig.devices[i].request(&[OP_SIGNER]);
            assert_eq!(signer[1..], rig.devices[i].signer());
            let code = rig.devices[i].pairing_code();
            let card = key.sign_card(&hs_card::Card {
                identity: code.identity,
                transport: code.transport.0,
                signer: signer[1..].try_into().unwrap(),
                cell: 0,
                issued: UNIX * 1000,
            });
            let mut request = vec![OP_FLEET];
            request.extend_from_slice(key.public().as_bytes());
            request.extend_from_slice(&card);
            if i > 0 {
                let first = rig.devices[0].pairing_code();
                request.extend_from_slice(&first.identity.0);
                request.extend_from_slice(&first.transport.0);
                request.extend_from_slice(&[ADDRESS_IPV4]);
                request.extend_from_slice(&443u16.to_be_bytes());
                request.extend_from_slice(&[4, 192, 168, 1, 21]);
            }
            assert_eq!(rig.devices[i].request(&request), [STATUS_OK]);
            if i < members {
                let answer = rig.devices[i].request(&roster(1, &identities[..members]));
                assert_eq!(answer, [STATUS_OK]);
            }
        }
        rig.run(120);
        rig
    }

    fn run(&mut self, seconds: u64) {
        let until = self.now.as_micros() + seconds * SECOND;
        while self.now.as_micros() < until {
            self.step();
            self.now = Instant::from_micros(self.now.as_micros() + 10_000);
        }
    }

    fn step(&mut self) {
        let now = self.now;
        for (device, platform) in self.devices.iter_mut().zip(&self.platforms) {
            if platform.on
                && device
                    .poll_timeout()
                    .is_some_and(|due| due.as_micros() <= now.as_micros())
            {
                device.handle_timeout(now);
            }
        }
        loop {
            let mut moved = false;
            for index in 0..self.devices.len() {
                if !self.platforms[index].on {
                    continue;
                }
                moved |= self.act(index);
                let mut buf = [0u8; 1500];
                let mut sent = vec![0; self.devices.len()];
                while let Some((n, to)) = self.devices[index].poll_udp(now, &mut buf) {
                    moved = true;
                    let from = self.platforms[index].at;
                    if let Some(target) = self.platforms.iter().position(|p| p.at == to)
                        && self.platforms[target].on
                    {
                        // Only what travels between linked devices is lost:
                        // the handshakes have their own tests.
                        if buf[0] == 0 {
                            sent[target] += 1;
                            self.burst = self.burst.max(sent[target]);
                            if draw().is_multiple_of(self.loses_one_in) {
                                continue;
                            }
                        }
                        let mut packet = buf[..n].to_vec();
                        self.devices[target].handle_udp(now, from, &mut packet);
                    }
                }
            }
            if !moved {
                break;
            }
        }
    }

    fn act(&mut self, index: usize) -> bool {
        let now = self.now;
        let device = &mut self.devices[index];
        let platform = &mut self.platforms[index];
        let mut moved = false;
        while let Some(action) = device.poll_action() {
            moved = true;
            match action {
                Action::Persist => platform.state = device.state().to_bytes(),
                Action::PersistFleet => platform.fleet = device.fleet_bytes(),
                Action::SaveData if platform.broken => {
                    assert!(!device.save_data(now, &mut Own(Vec::new())));
                }
                Action::SaveData => assert!(device.save_data(now, &mut platform.own)),
                Action::OpenCard => {
                    let Some(card) = &mut platform.card else {
                        continue;
                    };
                    let mut salt = [0; 16];
                    entropy(&mut salt);
                    let key = device.card_key().expect("it is in a fleet");
                    let (shelf, found) =
                        Shelf::open(card, CARD_SECTORS, key, salt, ROOM.copies).unwrap();
                    let found = found
                        .into_iter()
                        .map(|f| Shelved {
                            name: f.name,
                            note: f.note,
                            len: f.len,
                        })
                        .collect();
                    device.card_opened(now, shelf.room(), found);
                    platform.shelf = Some(shelf);
                }
                Action::CardKeep {
                    name,
                    note,
                    contents,
                } => {
                    let (shelf, card) = (&mut platform.shelf, &mut platform.card);
                    let (shelf, card) = (shelf.as_mut().unwrap(), card.as_mut().unwrap());
                    shelf.put(card, &name, &note, &contents).unwrap();
                    self.carded.extend_from_slice(&contents);
                }
                Action::CardForget(name) => {
                    let (shelf, card) = (&mut platform.shelf, &mut platform.card);
                    let (shelf, card) = (shelf.as_mut().unwrap(), card.as_mut().unwrap());
                    shelf.remove(card, &name).unwrap();
                }
                Action::CardRead(name) => {
                    let (shelf, card) = (&mut platform.shelf, &mut platform.card);
                    let (shelf, card) = (shelf.as_mut().unwrap(), card.as_mut().unwrap());
                    let contents = shelf.get(card, &name).unwrap();
                    platform.reads += 1;
                    device.card_read(now, &name, contents);
                }
                Action::CloseCard => platform.shelf = None,
                _ => {}
            }
        }
        moved
    }

    /// The power goes and comes back.
    fn restart(&mut self, index: usize) {
        self.platforms[index].shelf = None;
        self.devices[index] = self.platforms[index].boot(self.now);
    }

    fn write(&mut self, index: usize, items: impl Iterator<Item = (usize, usize)>) {
        let changes: Vec<_> = items
            .map(|(i, round)| (name(i), Some(value(i, round))))
            .collect();
        // As many as a request takes.
        for changes in changes.chunks(20) {
            let answer = self.devices[index].request(&write(b"jobs", changes));
            assert_eq!(answer, [STATUS_OK]);
            self.step();
        }
    }

    fn id(&self, index: usize) -> [u8; 32] {
        self.devices[index].pairing_code().identity.0
    }

    /// The answer of `reader`'s to a read, asked again until there is one.
    fn ask(&mut self, reader: usize, writer: usize, branch: &[u8], item: &[u8]) -> Vec<u8> {
        self.ask_for(Audience::Group, reader, writer, branch, item)
    }

    fn ask_for(
        &mut self,
        audience: Audience,
        reader: usize,
        writer: usize,
        branch: &[u8],
        item: &[u8],
    ) -> Vec<u8> {
        let mut request = vec![OP_READ];
        request.extend_from_slice(&self.id(writer));
        request.extend_from_slice(&[audience as u8, branch.len() as u8]);
        request.extend_from_slice(branch);
        request.extend_from_slice(item);
        for _ in 0..400 {
            let answer = self.devices[reader].request(&request);
            if answer != [STATUS_NOT_YET] {
                return answer;
            }
            self.run(1);
        }
        panic!("the read never ended");
    }

    fn read(&mut self, reader: usize, writer: usize, item: usize) -> Option<Vec<u8>> {
        let answer = self.ask(reader, writer, b"jobs", &name(item));
        match answer[0] {
            STATUS_OK => Some(answer[18..].to_vec()),
            STATUS_UNREACHABLE => None,
            other => panic!("status {other}"),
        }
    }

    fn held(&mut self, index: usize) -> usize {
        self.devices[index].shards().unwrap().shards_held()
    }
}

/// Who is in the cell.
fn roster(serial: u64, members: &[Fingerprint]) -> Vec<u8> {
    let key = hs_card::FleetKey::from_seed(&[42; 32]);
    let mut request = vec![OP_ROSTER];
    request.extend_from_slice(&key.sign_roster(&hs_card::Roster {
        cell: 0,
        serial,
        members: members.to_vec(),
    }));
    request
}

/// A request to write for the group.
fn write(branch: &[u8], changes: &[(Vec<u8>, Option<Vec<u8>>)]) -> Vec<u8> {
    write_for(Audience::Group, branch, changes)
}

fn write_for(audience: Audience, branch: &[u8], changes: &[(Vec<u8>, Option<Vec<u8>>)]) -> Vec<u8> {
    let mut request = vec![OP_WRITE, audience as u8, branch.len() as u8];
    request.extend_from_slice(branch);
    for (name, value) in changes {
        request.push(u8::from(value.is_some()));
        request.push(name.len() as u8);
        request.extend_from_slice(name);
        if let Some(value) = value {
            request.extend_from_slice(&(value.len() as u16).to_be_bytes());
            request.extend_from_slice(value);
        }
    }
    request
}

fn name(i: usize) -> Vec<u8> {
    format!("job {i}").into_bytes()
}

fn value(i: usize, round: usize) -> Vec<u8> {
    format!(
        "print job {i}: 3 h 12 min, PLA, round {round}, {:?}",
        [i; 20]
    )
    .into_bytes()
}

#[test]
fn what_one_device_writes_the_others_keep_on_cards_through_a_power_cut() {
    let mut rig = Rig::new(6, |_| true);
    rig.loses_one_in = 20;
    // Joining a fleet has bursts of its own.
    rig.burst = 0;
    let jobs = 600;
    rig.write(0, (0..jobs).map(|i| (i, 0)));
    rig.run(60);
    rig.write(0, (0..jobs).step_by(50).map(|i| (i, 1)));
    rig.run(60);
    let held: Vec<usize> = (0..6).map(|i| rig.held(i)).collect();
    // Thirty-two shards, three copies each, and not one got lost.
    assert_eq!(held[1..].iter().sum::<usize>(), 96, "{held:?}");
    println!(
        "shards held: {held:?}; at most {} packets at once",
        rig.burst
    );
    assert!(rig.burst <= 8, "a chip's buffers would not hold more");

    // The writer is gone for good, and the power fails everywhere.
    let round = |i: usize| usize::from(i.is_multiple_of(50));
    rig.platforms[0].on = false;
    for index in 1..6 {
        rig.restart(index);
    }
    rig.run(180);
    assert!(rig.held(1) >= held[1], "all found on the card again");
    for i in (0..jobs).step_by(25) {
        let reader = 1 + i / 25 % 5;
        let read = rig.read(reader, 0, i);
        assert_eq!(read, Some(value(i, round(i))), "job {i}");
    }
    assert!(rig.platforms.iter().map(|p| p.reads).sum::<usize>() > 0);
}

#[test]
fn without_a_card_a_device_keeps_a_little_in_memory() {
    let mut rig = Rig::new(4, |i| i == 1);
    rig.write(0, (0..600).map(|i| (i, 0)));
    rig.run(60);
    let (with, without) = (rig.held(1), rig.held(2));
    assert!(with >= 14 && without < with / 2, "{with}, {without}");
    assert!(rig.devices[2].shards().unwrap().held_bytes() <= ROOM.memory);

    // The card is taken out of the one that has one: it goes on as the
    // others do.
    rig.platforms[1].card = None;
    rig.platforms[1].shelf = None;
    let now = rig.now;
    rig.devices[1].card_lost(now);
    assert!(rig.held(1) < with);
    rig.write(0, (0..600).map(|i| (i, 1)));
    rig.run(60);
    assert!(rig.devices[1].shards().unwrap().held_bytes() <= ROOM.memory);
    // The writer has everything itself.
    let read = rig.read(3, 0, 77).unwrap();
    assert_eq!(read, value(77, 1));
}

/// What a device kept in one fleet is out of its reach in the next.
#[test]
fn a_card_does_not_follow_a_device_into_another_fleet() {
    let mut rig = Rig::new(4, |i| i == 1);
    rig.write(0, (0..600).map(|i| (i, 0)));
    rig.run(60);
    assert!(rig.held(1) > 0);
    let before = rig.devices[1].card_key().unwrap();

    let key = hs_card::FleetKey::from_seed(&[43; 32]);
    let code = rig.devices[1].pairing_code();
    let card = key.sign_card(&hs_card::Card {
        identity: code.identity,
        transport: code.transport.0,
        signer: [0; 32],
        cell: 0,
        issued: UNIX * 1000,
    });
    let mut request = vec![OP_FLEET];
    request.extend_from_slice(key.public().as_bytes());
    request.extend_from_slice(&card);
    assert_eq!(rig.devices[1].request(&request), [STATUS_OK]);
    rig.run(5);
    assert_ne!(rig.devices[1].card_key().unwrap().expose(), before.expose());
    assert_eq!(rig.held(1), 0);
    assert!(rig.platforms[1].shelf.as_ref().unwrap().is_empty());
}

/// Nor does what it wrote itself, in memory or in its flash; and what it
/// writes from then on is newer than all of that.
#[test]
fn nor_does_its_own_data() {
    let mut rig = Rig::new(2, |_| false);
    rig.write(1, (0..50).map(|i| (i, 0)));
    rig.write(1, [(0, 1), (0, 2)].into_iter());
    rig.run(10);
    let there = |rig: &Rig| {
        let flash = &rig.platforms[1].own.0;
        flash.windows(5).any(|bytes| bytes == b"\x04jobs")
    };
    assert!(there(&rig));

    // Out of the fleet, it is still the same device.
    assert_eq!(rig.devices[1].request(&[OP_FLEET]), [STATUS_OK]);
    rig.run(5);
    rig.restart(1);
    assert_eq!(rig.read(1, 1, 3), Some(value(3, 0)));

    let key = hs_card::FleetKey::from_seed(&[43; 32]);
    let (code, signer) = (rig.devices[1].pairing_code(), rig.devices[1].signer());
    let card = key.sign_card(&hs_card::Card {
        identity: code.identity,
        transport: code.transport.0,
        signer,
        cell: 0,
        issued: UNIX * 1000,
    });
    let mut request = vec![OP_FLEET];
    request.extend_from_slice(key.public().as_bytes());
    request.extend_from_slice(&card);
    assert_eq!(rig.devices[1].request(&request), [STATUS_OK]);
    rig.run(5);
    assert_eq!(rig.devices[1].request(&[OP_BRANCHES]), [STATUS_OK]);
    assert!(!there(&rig));
    rig.write(1, [(0, 3)].into_iter());
    rig.run(1);
    rig.restart(1);
    let answer = rig.ask(1, 1, b"jobs", &name(0));
    let version = u64::from_be_bytes(answer[2..10].try_into().unwrap());
    assert!(version > 4, "{version}");
}

/// What a device writes is its own to give back at once, and is there after
/// a power cut, in a fleet or not.
#[test]
fn a_device_alone_keeps_what_it_writes() {
    let mut rig = Rig::new(1, |_| false);
    let set = |name: &[u8], value: &[u8]| (name.to_vec(), Some(value.to_vec()));
    let device = &mut rig.devices[0];
    let request = write(b"settings", &[set(b"heat", b"38"), set(b"light", b"blue")]);
    assert_eq!(device.request(&request), [STATUS_OK]);
    // The answer goes out once it is kept.
    assert_eq!(device.poll_action(), Some(Action::SaveData));
    let now = rig.now;
    assert!(device.save_data(now, &mut rig.platforms[0].own));
    let request = write(
        b"settings",
        &[(b"light".to_vec(), None), set(b"heat", b"39")],
    );
    assert_eq!(device.request(&request), [STATUS_OK]);
    rig.run(3);
    rig.restart(0);

    let answer = rig.ask(0, 0, b"settings", b"heat");
    assert_eq!(answer[..2], [STATUS_OK, 1]);
    assert_eq!(answer[2..10], 2u64.to_be_bytes());
    assert_eq!(answer[18..], *b"39");
    assert_eq!(rig.ask(0, 0, b"settings", b"light")[0], STATUS_NOT_FOUND);
    assert_eq!(rig.ask(0, 0, b"nothing", b"light")[0], STATUS_NOT_FOUND);
    let mut list = vec![STATUS_OK, Audience::Group as u8, 8];
    list.extend_from_slice(b"settings");
    list.extend_from_slice(&2u64.to_be_bytes());
    list.extend_from_slice(&1u32.to_be_bytes());
    assert_eq!(rig.devices[0].request(&[OP_BRANCHES]), list);

    // All of a branch, page by page.
    rig.write(0, (0..100).map(|i| (i, 0)));
    let (mut after, mut found, mut pages) = (Vec::new(), Vec::new(), 0);
    loop {
        let mut request = vec![OP_ITEMS, 1, 4];
        request.extend_from_slice(b"jobs");
        request.extend_from_slice(&after);
        let answer = rig.devices[0].request(&request);
        assert_eq!(answer[0], STATUS_OK);
        let mut rest = &answer[1..];
        if rest.is_empty() {
            break;
        }
        pages += 1;
        while !rest.is_empty() {
            let (name, tail) = rest[1..].split_at(rest[0].into());
            let len = usize::from(u16::from_be_bytes([tail[0], tail[1]]));
            found.push((name.to_vec(), tail[2..2 + len].to_vec()));
            after = name.to_vec();
            rest = &tail[2 + len..];
        }
    }
    let mut all: Vec<_> = (0..100).map(|i| (name(i), value(i, 0))).collect();
    all.sort();
    found.sort();
    assert!(found == all && pages > 3, "{} in {pages}", found.len());
}

#[test]
fn what_cannot_be_kept_is_refused() {
    let mut rig = Rig::new(1, |_| false);
    let item = |name: usize, value: usize| vec![(vec![b'n'; name], Some(vec![1; value]))];
    let mut ask = |branch: &[u8], changes: &[_]| rig.devices[0].request(&write(branch, changes))[0];
    assert_eq!(ask(b"a", &item(64, 2048)), STATUS_OK);
    assert_eq!(ask(b"a", &item(65, 1)), STATUS_TOO_LARGE);
    assert_eq!(ask(b"a", &item(0, 1)), STATUS_TOO_LARGE);
    assert_eq!(ask(b"a", &item(1, 2049)), STATUS_TOO_LARGE);
    assert_eq!(ask(b"", &item(1, 1)), STATUS_TOO_LARGE);
    for branch in 1..8 {
        assert_eq!(ask(&[branch], &item(1, 1)), STATUS_OK);
    }
    assert_eq!(ask(&[9], &item(1, 1)), STATUS_TOO_MANY);
    rig.run(1);
    // Until there is no more room; then only what makes some.
    let full = (0..1000usize)
        .find(|i| {
            let item = [(name(*i), Some(vec![1; 2000]))];
            let answer = rig.devices[0].request(&write(b"a", &item));
            rig.act(0);
            answer != [STATUS_OK]
        })
        .unwrap();
    assert!((85..100).contains(&full), "{full}");
    let less = [(name(0), None), (name(1), Some(vec![2; 1000]))];
    assert_eq!(rig.devices[0].request(&write(b"a", &less)), [STATUS_OK]);

    // A device not given anywhere to keep it.
    let mut other = Device::<SocketAddr>::new(&[9; 32], None, b"", entropy, 1);
    let write = Write {
        audience: Audience::Device,
        branch: b"a".to_vec(),
        changes: item(1, 1),
    };
    assert_eq!(other.write(write), Err(NotWritten::NotKept));
    // Nobody is let in to it, so nobody may ask.
    assert_eq!(other.request(&[OP_BRANCHES]), [STATUS_NOT_OWNER]);
}

/// Nothing is signed that a power cut could still undo: a version others
/// have seen is never used again for something else.
#[test]
fn nothing_leaves_the_device_before_it_is_kept() {
    let mut rig = Rig::new(3, |_| false);
    rig.write(0, [(1, 0)].into_iter());
    rig.run(30);
    assert_eq!(rig.read(1, 0, 1), Some(value(1, 0)));
    rig.platforms[0].broken = true;
    rig.write(0, [(1, 1)].into_iter());
    rig.run(30);
    assert_eq!(rig.read(1, 0, 1), Some(value(1, 0)), "not kept yet");
    // The power goes: that write was never made, and the next takes its
    // place.
    rig.platforms[0].broken = false;
    rig.restart(0);
    rig.write(0, [(1, 2)].into_iter());
    rig.run(60);
    assert_eq!(rig.read(1, 0, 1), Some(value(1, 2)));

    // Without a restart, it is tried again.
    rig.platforms[0].broken = true;
    rig.write(0, [(1, 3)].into_iter());
    rig.run(5);
    rig.platforms[0].broken = false;
    rig.run(60);
    assert_eq!(rig.read(2, 0, 1), Some(value(1, 3)));
}

/// With too little memory free to sign, a device waits until there is more.
#[test]
fn signing_waits_for_memory() {
    thread_local! {
        static FREE: Cell<usize> = const { Cell::new(20_000) };
    }
    let mut rig = Rig::new(3, |_| false);
    rig.devices[0].set_spare(|| FREE.get());
    rig.write(0, [(1, 0)].into_iter());
    rig.run(30);
    let nobody = |rig: &mut Rig| (1..3).all(|i| rig.held(i) == 0);
    assert!(nobody(&mut rig));
    FREE.set(60_000);
    rig.run(30);
    assert!(!nobody(&mut rig));
    assert_eq!(rig.read(1, 0, 1), Some(value(1, 0)));
}

/// Once a device is revoked, what it wrote no longer counts, whoever has
/// it; and one whose card names another key than its own is not taken in.
#[test]
fn only_the_key_the_owner_vouched_for_counts() {
    let mut rig = Rig::new(4, |_| false);
    rig.write(0, [(1, 0)].into_iter());
    rig.run(60);
    rig.platforms[0].on = false;
    assert_eq!(rig.read(1, 0, 1), Some(value(1, 0)));

    let key = hs_card::FleetKey::from_seed(&[42; 32]);
    let list = key.sign_revocations(&hs_card::Revocations {
        serial: 1,
        not_before: 0,
        revoked: vec![Fingerprint(rig.id(0))],
    });
    let mut request = vec![OP_REVOKE];
    request.extend_from_slice(&list);
    for device in &mut rig.devices[1..] {
        assert_eq!(device.request(&request), [STATUS_OK]);
    }
    rig.run(30);
    for i in 1..4 {
        assert_eq!(rig.read(i, 0, 1), None);
    }

    let code = rig.devices[1].pairing_code();
    let card = key.sign_card(&hs_card::Card {
        identity: code.identity,
        transport: code.transport.0,
        signer: [7; 32],
        cell: 0,
        issued: UNIX * 1000,
    });
    let mut request = vec![OP_FLEET];
    request.extend_from_slice(key.public().as_bytes());
    request.extend_from_slice(&card);
    assert_eq!(rig.devices[1].request(&request), [STATUS_BAD_CARD]);
}

/// What is written for the group is held by devices that are not in it, who can
/// read neither it nor what it is called. A device that joins can read it even
/// with the writer off; one that leaves cannot read what is written after.
#[test]
fn only_the_group_reads_what_is_for_it() {
    let mut rig = Rig::grouped(5, 3, |_| true);
    rig.loses_one_in = 20;
    let one = |text: &str| [(b"next".to_vec(), Some(text.as_bytes().to_vec()))];
    let requests = [
        write_for(Audience::Fleet, b"status", &one("anybody may know")),
        write_for(Audience::Group, b"queue", &one("a gift for Sam")),
        write_for(Audience::Device, b"notes", &one("nobody else")),
    ];
    for request in requests {
        assert_eq!(rig.devices[0].request(&request), [STATUS_OK]);
        rig.step();
    }
    rig.run(90);
    // Three copies of each among four: some are outside the group.
    assert!(rig.held(3) + rig.held(4) > 0);

    let see = |rig: &mut Rig, audience, reader| {
        let branch: &[u8] = match audience {
            Audience::Fleet => b"status",
            Audience::Group => b"queue",
            Audience::Device => b"notes",
        };
        let answer = rig.ask_for(audience, reader, 0, branch, b"next");
        let text = answer
            .get(18..)
            .map(|t| String::from_utf8(t.to_vec()).unwrap());
        (answer[0], text.unwrap_or_default())
    };
    let ok = |text: &str| (STATUS_OK, text.to_string());
    let not_for_this = (STATUS_NOT_FOR_THIS, String::new());
    for reader in 0..5 {
        assert_eq!(
            see(&mut rig, Audience::Fleet, reader),
            ok("anybody may know")
        );
        let queue = see(&mut rig, Audience::Group, reader);
        let notes = see(&mut rig, Audience::Device, reader);
        if reader < 3 {
            assert_eq!(queue, ok("a gift for Sam"), "{reader}");
        } else {
            assert_eq!(queue, not_for_this);
        }
        assert_eq!(notes == ok("nobody else"), reader == 0);
        assert_eq!(notes == not_for_this, reader != 0);
    }
    // In what the devices keep for each other, there is only the first.
    let shows = |rig: &Rig, text: &[u8]| rig.carded.windows(text.len()).any(|w| w == text);
    assert!(shows(&rig, b"anybody may know"));
    let branch = hs_proof::checkpoint::branch_of;
    assert!(shows(&rig, &branch(b"status")));
    for hidden in [
        &b"for Sam"[..],
        b"nobody",
        &branch(b"queue"),
        &branch(b"notes"),
    ] {
        assert!(!shows(&rig, hidden));
    }

    // The fourth joins while the writer is off.
    let ids: Vec<_> = (0..5).map(|i| Fingerprint(rig.id(i))).collect();
    rig.platforms[0].on = false;
    let request = roster(2, &ids[..4]);
    for device in &mut rig.devices[1..4] {
        assert_eq!(device.request(&request), [STATUS_OK]);
    }
    rig.run(60);
    assert_eq!(see(&mut rig, Audience::Group, 3), ok("a gift for Sam"));

    // The writer is back, and the second one leaves the group.
    rig.platforms[0].on = true;
    rig.restart(0);
    let request = roster(3, &[ids[0], ids[2], ids[3]]);
    for device in &mut rig.devices[..4] {
        assert_eq!(device.request(&request), [STATUS_OK]);
    }
    let request = write_for(Audience::Group, b"queue", &one("a surprise"));
    assert_eq!(rig.devices[0].request(&request), [STATUS_OK]);
    rig.run(90);
    assert_eq!(see(&mut rig, Audience::Group, 2), ok("a surprise"));
    assert_eq!(see(&mut rig, Audience::Group, 3), ok("a surprise"));
    assert_eq!(see(&mut rig, Audience::Group, 1), not_for_this);
    assert_eq!(see(&mut rig, Audience::Group, 4), not_for_this);

    // It is all the same after everybody's power went, the writer's for good.
    for i in 1..5 {
        rig.restart(i);
    }
    rig.platforms[0].on = false;
    rig.run(90);
    assert_eq!(see(&mut rig, Audience::Group, 2), ok("a surprise"));
    assert_eq!(see(&mut rig, Audience::Group, 1), not_for_this);
}

/// Writing what is there already changes nothing, though it would be encrypted
/// differently.
#[test]
fn the_same_again_is_no_news() {
    let mut rig = Rig::new(2, |_| false);
    for audience in [Audience::Device, Audience::Group, Audience::Fleet] {
        let request = write_for(audience, b"a", &[(name(1), Some(value(1, 0)))]);
        for _ in 0..2 {
            assert_eq!(rig.devices[0].request(&request), [STATUS_OK]);
        }
    }
    let answer = rig.devices[0].request(&[OP_BRANCHES]);
    let mut audiences: Vec<_> = answer[1..]
        .chunks(15)
        .map(|branch| {
            assert_eq!(branch[1..3], [1, b'a']);
            assert_eq!(branch[3..], [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1]);
            branch[0]
        })
        .collect();
    audiences.sort();
    assert_eq!(audiences, [0, 1, 2]);
}
