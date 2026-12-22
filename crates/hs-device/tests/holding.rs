//! Devices keeping each other's data: written on one, held by the others
//! in memory or on SD cards, read back through the fleet on a network that
//! loses packets, and still there after everybody's power went.
//!
//! The cards are the real store (`hs-shelf`) on a pretend disk.

use std::cell::Cell;
use std::net::SocketAddr;

use hs_crypto::identity::Fingerprint;
use hs_device::app::{ADDRESS_IPV4, OP_FLEET, OP_ROSTER, STATUS_OK};
use hs_device::shards::{BranchRef, Event, Read};
use hs_device::{Action, Device, Instant, Network, Room, Shelved, State};
use hs_proof::checkpoint::branch_of;
use hs_proof::{Change, key_of};
use hs_provision::{Hostname, Ssid, WifiSecret};
use hs_shelf::{Disk, SECTOR, SEGMENT, Shelf};

const START: u64 = 5_000_000;
const SECOND: u64 = 1_000_000;
const UNIX: u64 = 1_765_000_000;

/// As on a chip.
const ROOM: Room = Room {
    memory: 12 * 1024,
    copies: 64,
    largest: 24 * 1024,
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

struct Platform {
    root: u8,
    at: SocketAddr,
    state: Vec<u8>,
    fleet: Vec<u8>,
    card: Option<Card>,
    shelf: Option<Shelf>,
    /// Things read from the card.
    reads: usize,
    on: bool,
}

impl Platform {
    fn boot(&self, now: Instant) -> Device<SocketAddr> {
        let state = Some(&self.state[..]);
        let mut device = Device::new(&[self.root; 32], state, b"<p>app</p>", entropy, 1);
        device.set_room(ROOM);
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
}

impl Rig {
    /// Devices of one fleet and cell, each told where the first is.
    /// `cards`: which have one.
    fn new(count: u8, cards: impl Fn(u8) -> bool) -> Self {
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
                card: cards(i).then(Card::default),
                shelf: None,
                reads: 0,
                on: true,
            });
        }
        let devices: Vec<_> = platforms.iter().map(|p| p.boot(now)).collect();
        let mut rig = Self {
            now,
            platforms,
            devices,
            loses_one_in: u64::MAX,
            burst: 0,
        };
        let key = hs_card::FleetKey::from_seed(&[42; 32]);
        let identities: Vec<_> = rig
            .devices
            .iter()
            .map(|d| d.pairing_code().identity)
            .collect();
        for i in 0..rig.devices.len() {
            let code = rig.devices[i].pairing_code();
            let card = key.sign_card(&hs_card::Card {
                identity: code.identity,
                transport: code.transport.0,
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
            let mut roster = vec![OP_ROSTER];
            roster.extend_from_slice(&key.sign_roster(&hs_card::Roster {
                cell: 0,
                serial: 1,
                members: identities.clone(),
            }));
            assert_eq!(rig.devices[i].request(&roster), [STATUS_OK]);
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
            .map(|(i, round)| Change::Set(key_of(&name(i)), value(i, round)))
            .collect();
        let shards = self.devices[index].shards().unwrap();
        shards.write(branch_of(b"jobs"), changes);
        self.devices[index].handle_timeout(self.now);
    }

    fn read(&mut self, reader: usize, writer: usize, item: usize) -> Option<Read> {
        let public = self.devices[writer].signer_public();
        let branch = BranchRef {
            writer: self.devices[writer].pairing_code().identity.0,
            branch: branch_of(b"jobs"),
        };
        let ms = self.now.as_micros() / 1000;
        let shards = self.devices[reader].shards().unwrap();
        shards.add_signer(branch.writer, public);
        let id = shards.read(ms, branch, key_of(&name(item)));
        self.devices[reader].handle_timeout(self.now);
        for _ in 0..200 {
            self.run(1);
            if let Some(Event::Read { id: read, result }) =
                self.devices[reader].shards().unwrap().poll_event()
            {
                assert_eq!(read, id);
                return result;
            }
        }
        panic!("the read never ended");
    }

    fn held(&mut self, index: usize) -> usize {
        self.devices[index].shards().unwrap().shards_held()
    }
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
    // Sixteen shards, three copies each, among the five others and what the
    // writer itself is nearest to.
    assert!(held[1..].iter().sum::<usize>() >= 32, "{held:?}");
    println!(
        "shards held: {held:?}; at most {} packets at once",
        rig.burst
    );
    assert!(rig.burst <= 12, "a chip's buffers would not hold more");

    // The writer is gone for good, and the power fails everywhere.
    let round = |i: usize| usize::from(i.is_multiple_of(50));
    rig.platforms[0].on = false;
    for index in 1..6 {
        rig.restart(index);
    }
    rig.run(180);
    assert_eq!(rig.held(1), held[1], "all found on the card again");
    let mut there = 0;
    for i in (0..jobs).step_by(25) {
        if let Some(read) = rig.read(5, 0, i) {
            assert_eq!(read.value, Some(value(i, round(i))), "job {i}");
            there += 1;
        }
    }
    assert_eq!(there, 24);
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
    assert_eq!(read.value, Some(value(77, 1)));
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
