//! Logs of people's vaults, kept by devices that have a card and passed on by those that
//! have none, over a network with delays and losses.

mod asking;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::rc::Rc;

use asking::{Answer, AnswerResult, Ask, Status, answer, ask, join, said, status};
use hs_card::vault::{Entry, EntryId, LogId, log_from_seed, sign};
use hs_crypto::identity::Fingerprint;
use hs_device::proto::app::VaultEntry;
use hs_device::{Device, FileProblem, Files, Instant, Network, State, VaultRoom};
use hs_provision::{Hostname, Ssid, WifiSecret};

const UNIX: u64 = 1_765_000_000;
const DAY: u64 = 86_400;
const ROOM: VaultRoom = VaultRoom {
    logs: 4,
    entries: 100,
};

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

#[derive(Default)]
struct OnCard {
    files: BTreeMap<u32, (u32, Vec<u8>)>,
    /// It was taken out.
    out: bool,
}

/// A card, which outlives a restart.
#[derive(Clone, Default)]
struct Card(Rc<RefCell<OnCard>>);

impl Card {
    fn files<T>(&self, use_it: impl FnOnce(&mut OnCard) -> T) -> Result<T, FileProblem> {
        let mut card = self.0.borrow_mut();
        if card.out {
            return Err(FileProblem::Lost);
        }
        Ok(use_it(&mut card))
    }
}

impl Files for Card {
    fn list(&self) -> Vec<(u32, u32)> {
        let card = self.0.borrow();
        let whole = card
            .files
            .iter()
            .filter(|(_, (len, b))| *len as usize == b.len());
        whole.map(|(id, (len, _))| (*id, *len)).collect()
    }
    fn is_lost(&self) -> bool {
        self.0.borrow().out
    }
    fn create(&mut self, id: u32, len: u32) -> Result<bool, FileProblem> {
        self.files(|card| card.files.insert(id, (len, Vec::new())))?;
        Ok(true)
    }
    fn write(&mut self, id: u32, at: u32, bytes: &[u8]) -> Result<bool, FileProblem> {
        self.files(|card| {
            let (_, there) = card.files.get_mut(&id).unwrap();
            assert_eq!(there.len(), at as usize);
            there.extend_from_slice(bytes);
            true
        })
    }
    fn read(&mut self, id: u32, at: u32, out: &mut [u8]) -> Result<usize, FileProblem> {
        self.files(|card| {
            let Some((_, bytes)) = card.files.get(&id) else {
                return 0;
            };
            let rest = bytes.get(at as usize..).unwrap_or_default();
            let count = rest.len().min(out.len());
            out[..count].copy_from_slice(&rest[..count]);
            count
        })
    }
    fn remove(&mut self, id: u32) -> Result<(), FileProblem> {
        self.files(|card| card.files.remove(&id)).map(|_| ())
    }
}

/// An entry of the log that `seed` makes, by the browser called `writer`, `sealed` being
/// what is in it. With `covers`, one of so many parts that put a log together.
fn entry(
    seed: u8,
    writer: u8,
    number: u32,
    sealed: &[u8],
    covers: &[(u8, u32)],
    parts: u8,
) -> Vec<u8> {
    let mut body = vec![1];
    body.extend_from_slice(&[writer; 8]);
    body.extend_from_slice(&number.to_be_bytes());
    body.extend_from_slice(&[parts, covers.len() as u8]);
    for (writer, number) in covers {
        body.extend_from_slice(&[*writer; 8]);
        body.extend_from_slice(&number.to_be_bytes());
    }
    body.extend_from_slice(sealed);
    sign(&[seed; 32], &body).unwrap()
}

fn change(seed: u8, writer: u8, number: u32) -> Vec<u8> {
    // Of all lengths there are.
    let sealed = vec![writer ^ number as u8; 100 + (number as usize * 977) % 4000];
    entry(seed, writer, number, &sealed, &[], 0)
}

fn id(entry: &[u8]) -> EntryId {
    Entry::read(entry).unwrap().id
}

struct Packet {
    at: u64,
    from: SocketAddr,
    bytes: Vec<u8>,
}

struct Rig {
    now: u64,
    devices: Vec<Device<SocketAddr>>,
    cards: Vec<Option<Card>>,
    on: Vec<bool>,
    air: Vec<VecDeque<Packet>>,
    loses_one_in: u32,
}

fn addr(i: usize) -> SocketAddr {
    SocketAddr::from(([192, 168, 1, 20 + i as u8], 443))
}

fn device(i: usize, at: Instant, unix: u64) -> Device<SocketAddr> {
    let state = State {
        network: Some(Network {
            ssid: Ssid::new(b"Attic").unwrap(),
            secret: WifiSecret::new(b"correct horse").unwrap(),
            hostname: Hostname::new("lamp").unwrap(),
        }),
        users: vec![Fingerprint([5; 32])],
        ..State::default()
    };
    let mut device = Device::new(&[i as u8 + 1; 32], Some(&state.to_bytes()), b"", entropy, 1);
    device.set_unix_time(at, unix);
    let SocketAddr::V4(v4) = addr(i) else {
        unreachable!()
    };
    device.network_joined(at, v4.ip().octets(), v4.port());
    device
}

impl Rig {
    /// `count` devices of one cell, some of them with cards.
    fn new(count: usize, with_card: &[usize]) -> Self {
        let now = 5_000_000;
        let at = Instant::from_micros(now);
        let mut devices: Vec<_> = (0..count).map(|i| device(i, at, UNIX)).collect();
        let key = hs_card::FleetKey::from_seed(&[42; 32]);
        let codes: Vec<_> = devices
            .iter()
            .map(|device| {
                (
                    device.pairing_code().identity,
                    device.pairing_code().transport.0,
                )
            })
            .collect();
        let roster = key.sign_roster(&hs_card::Roster {
            cell: 1,
            serial: 1,
            members: codes.iter().map(|code| code.0).collect(),
            helpers: Vec::new(),
        });
        for i in 0..count {
            let card = key.sign_card(&hs_card::Card {
                identity: codes[i].0,
                transport: codes[i].1,
                signer: [0; 32],
                cell: 1,
                issued: UNIX * 1000,
            });
            let other = usize::from(i == 0);
            let mut from = codes[other].0.0.to_vec();
            from.extend_from_slice(&codes[other].1);
            from.extend_from_slice(&[192, 168, 1, 20 + other as u8]);
            from.extend_from_slice(&443u16.to_be_bytes());
            assert_eq!(
                devices[i].request(&join(&key, &card, Some(&from))),
                said(Status::OK)
            );
            assert_eq!(
                devices[i].request(&ask(Ask::Roster(&roster))),
                said(Status::OK)
            );
        }
        let cards: Vec<_> = (0..count)
            .map(|i| with_card.contains(&i).then(Card::default))
            .collect();
        for (device, card) in devices.iter_mut().zip(&cards) {
            if let Some(card) = card {
                device.set_vaults(Box::new(card.clone()), ROOM);
            }
        }
        let mut rig = Self {
            now,
            on: vec![true; count],
            air: (0..count).map(|_| VecDeque::new()).collect(),
            devices,
            cards,
            loses_one_in: 0,
        };
        rig.run(40_000);
        rig
    }

    fn run(&mut self, millis: u64) {
        for _ in 0..millis {
            self.step();
            self.now += 1000;
        }
    }

    /// Time passes in larger steps, as nothing much happens.
    fn pass(&mut self, minutes: u64) {
        for _ in 0..minutes * 60 * 50 {
            self.step();
            self.now += 20_000;
        }
    }

    fn step(&mut self) {
        let now = Instant::from_micros(self.now);
        for i in 0..self.devices.len() {
            let mut room = 5;
            while self.air[i].front().is_some_and(|p| p.at <= self.now) {
                let mut packet = self.air[i].pop_front().unwrap();
                if room > 0 && self.on[i] {
                    room -= 1;
                    self.devices[i].handle_udp(now, packet.from, &mut packet.bytes);
                }
            }
            if self.devices[i].poll_timeout().is_some_and(|due| due <= now) {
                self.devices[i].handle_timeout(now);
            }
            while self.devices[i].poll_action().is_some() {}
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

    /// Asks as a browser does, again every quarter of a second while it is told to.
    fn asked(&mut self, i: usize, what: &Ask<'_>) -> Vec<u8> {
        for _ in 0..160 {
            let told = self.devices[i].request(&ask(*what));
            if status(&told) != Status::NOT_YET {
                return told;
            }
            self.run(250);
        }
        panic!("no answer in 40 seconds");
    }

    /// How many devices there are for a log, and the entries of it.
    fn log(&mut self, i: usize, log: &LogId) -> (u32, Vec<EntryId>) {
        let told = self.asked(i, &Ask::VaultLog(log));
        let Answer {
            status: Status::OK,
            result: Some(AnswerResult::VaultLog(told)),
        } = answer(&told)
        else {
            panic!("{told:?}")
        };
        let mut ids = told.entries.as_chunks::<16>().0.to_vec();
        ids.sort_unstable();
        (told.keepers, ids)
    }

    fn add(&mut self, i: usize, entry: &[u8]) -> Status {
        status(&self.asked(i, &Ask::VaultAdd(entry)))
    }

    fn get(&mut self, i: usize, log: &LogId, id: &EntryId) -> Option<Vec<u8>> {
        let told = self.asked(i, &Ask::VaultEntry(VaultEntry { log, entry: id }));
        match answer(&told) {
            Answer {
                status: Status::OK,
                result: Some(AnswerResult::VaultEntry(entry)),
            } => Some(entry.to_vec()),
            Answer {
                status: Status::NOT_FOUND,
                ..
            } => None,
            other => panic!("{other:?}"),
        }
    }

    /// How many entries each device has on its card.
    fn on_cards(&self) -> Vec<usize> {
        self.devices.iter().map(|d| d.vaults().1).collect()
    }

    fn restart(&mut self, i: usize) {
        let at = Instant::from_micros(self.now);
        let fleet = self.devices[i].fleet_bytes();
        let mut new = device(i, at, UNIX + self.now / 1_000_000);
        new.restore_fleet(&fleet);
        if let Some(card) = &self.cards[i] {
            new.set_vaults(Box::new(card.clone()), ROOM);
        }
        self.devices[i] = new;
    }
}

fn sorted(entries: &[&Vec<u8>]) -> Vec<EntryId> {
    let mut ids: Vec<_> = entries.iter().map(|entry| id(entry)).collect();
    ids.sort_unstable();
    ids
}

#[test]
fn without_a_card_anywhere_there_is_nowhere_to_keep_a_log() {
    let mut rig = Rig::new(3, &[]);
    assert_eq!(rig.log(0, &log_from_seed(&[1; 32])), (0, vec![]));
}

#[test]
fn a_device_by_itself_keeps_one_if_it_has_a_card() {
    let at = Instant::from_micros(1_000_000);
    let log = log_from_seed(&[1; 32]);
    let mut bare = device(0, at, UNIX);
    let none = bare.request(&ask(Ask::VaultLog(&log)));
    assert!(matches!(
        answer(&none).result,
        Some(AnswerResult::VaultLog(told)) if told.keepers == 0
    ));
    let one = change(1, 1, 1);
    assert_eq!(
        bare.request(&ask(Ask::VaultAdd(&one))),
        said(Status::NOT_KEPT)
    );

    let card = Card::default();
    let mut device = device(1, at, UNIX);
    device.set_vaults(Box::new(card.clone()), ROOM);
    assert_eq!(device.request(&ask(Ask::VaultAdd(&one))), said(Status::OK));
    assert_eq!(device.request(&ask(Ask::VaultAdd(&one))), said(Status::OK));
    let wanted = Ask::VaultEntry(VaultEntry {
        log: &log,
        entry: &id(&one),
    });
    assert!(matches!(
        answer(&device.request(&ask(wanted))).result,
        Some(AnswerResult::VaultEntry(entry)) if entry == one
    ));
    // Taken out, there is nowhere any more, and it says so.
    card.0.borrow_mut().out = true;
    let none = device.request(&ask(Ask::VaultLog(&log)));
    assert!(matches!(
        answer(&none).result,
        Some(AnswerResult::VaultLog(told)) if told.keepers == 0
    ));
}

/// One browser leaves its entries with a device that has no card, and another gets them
/// from another that has none, with any two of those that have one switched off.
#[test]
fn what_one_browser_leaves_another_finds_with_two_devices_unplugged() {
    for loses_one_in in [0, 20] {
        let mut rig = Rig::new(6, &[2, 3, 4, 5]);
        rig.loses_one_in = loses_one_in;
        let log = log_from_seed(&[1; 32]);
        let (keepers, none) = rig.log(0, &log);
        assert_eq!((keepers, none.len()), (4, 0));
        let entries: Vec<_> = (1..=5).map(|n| change(1, 7, n)).collect();
        let from = rig.now;
        for entry in &entries {
            assert_eq!(rig.add(0, entry), Status::OK);
        }
        println!("five entries in {} ms", (rig.now - from) / 1000);
        rig.run(15_000);
        let on_cards = rig.on_cards();
        let whole = on_cards.iter().filter(|n| **n == 5).count();
        assert_eq!(whole, 3, "{on_cards:?}");
        let holders: Vec<usize> = (0..6).filter(|i| on_cards[*i] == 5).collect();
        (rig.on[holders[0]], rig.on[holders[1]]) = (false, false);
        rig.run(1000);
        let (_, ids) = rig.log(1, &log);
        assert_eq!(ids, sorted(&entries.iter().collect::<Vec<_>>()));
        for entry in &entries {
            assert_eq!(rig.get(1, &log, &id(entry)).as_ref(), Some(entry));
        }
        // With those two off for good, others take their place.
        rig.pass(25);
        let there = (0..6).filter(|i| rig.on[*i] && rig.on_cards()[*i] == 5);
        assert_eq!(there.count(), 2);
    }
}

/// Two devices that each got something the other did not are the same again once they meet,
/// and what puts a log together takes what it replaces away on all of them.
/// The device with the card was starting when a browser wanted an entry from it. The next
/// browser is told of that entry all the same: it takes what it is told for all there is.
#[test]
fn an_entry_that_could_not_be_had_for_a_moment_is_still_told_of() {
    let mut rig = Rig::new(2, &[1]);
    let entries = [change(1, 1, 1), change(1, 1, 2)];
    let log = Entry::read(&entries[0]).unwrap().log;
    for entry in &entries {
        assert_eq!(rig.add(0, entry), Status::OK);
    }
    let all = sorted(&[&entries[0], &entries[1]]);
    rig.run(60_000);
    assert_eq!(rig.log(0, &log), (1, all.clone()));
    rig.on[1] = false;
    assert_eq!(rig.get(0, &log, &id(&entries[0])), None);
    rig.on[1] = true;
    rig.run(12_000);
    assert_eq!(rig.log(0, &log), (1, all));
    assert_eq!(rig.get(0, &log, &id(&entries[0])), Some(entries[0].clone()));
}

#[test]
fn copies_that_went_apart_come_together() {
    let mut rig = Rig::new(3, &[0, 1]);
    let log = log_from_seed(&[1; 32]);
    let first = change(1, 7, 1);
    assert_eq!(rig.add(0, &first), Status::OK);
    rig.run(12_000);
    assert_eq!(rig.on_cards(), [1, 1, 0]);
    rig.on[1] = false;
    let here = change(1, 7, 2);
    assert_eq!(rig.add(0, &here), Status::OK);
    rig.run(1000);
    (rig.on[0], rig.on[1]) = (false, true);
    let there = change(1, 8, 1);
    assert_eq!(rig.add(1, &there), Status::OK);
    rig.on[0] = true;
    rig.pass(25);
    assert_eq!(rig.on_cards(), [3, 3, 0]);
    assert_eq!(rig.log(2, &log).1, sorted(&[&first, &here, &there]));

    // The first of two parts replaces nothing yet.
    let covers = [(7, 2), (8, 1)];
    let one = entry(1, 7, 3, b"all of it, one", &covers, 2);
    let two = entry(1, 7, 4, b"all of it, two", &covers, 2);
    assert_eq!(rig.add(2, &one), Status::OK);
    rig.run(12_000);
    assert_eq!(rig.on_cards(), [4, 4, 0]);
    // One of them is off meanwhile, and has what was replaced when it comes back.
    rig.on[1] = false;
    assert_eq!(rig.add(2, &two), Status::OK);
    rig.run(1000);
    assert_eq!(rig.on_cards(), [2, 4, 0]);
    rig.on[1] = true;
    rig.pass(25);
    assert_eq!(rig.on_cards(), [2, 2, 0]);
    // What comes late from a browser that did not know is taken and not kept.
    assert_eq!(rig.add(0, &first), Status::OK);
    assert_eq!(rig.log(2, &log).1, sorted(&[&one, &two]));
}

#[test]
fn a_log_outlasts_a_restart() {
    let mut rig = Rig::new(2, &[0]);
    let log = log_from_seed(&[1; 32]);
    let entries = [change(1, 7, 1), change(1, 7, 2)];
    for entry in &entries {
        assert_eq!(rig.add(1, entry), Status::OK);
    }
    rig.restart(0);
    // Half of a third, as if the power had gone.
    let half = (5, (8000, vec![0; 4000]));
    rig.cards[0]
        .as_ref()
        .unwrap()
        .0
        .borrow_mut()
        .files
        .extend([half]);
    rig.run(120_000);
    assert_eq!(rig.log(1, &log).1, sorted(&[&entries[0], &entries[1]]));
    assert_eq!(
        rig.get(1, &log, &id(&entries[1])).as_ref(),
        Some(&entries[1])
    );
}

#[test]
fn nobody_adds_to_a_log_without_its_key() {
    let mut rig = Rig::new(2, &[0]);
    let mut bent = change(1, 7, 1);
    *bent.last_mut().unwrap() ^= 1;
    for i in [0, 1] {
        assert_eq!(rig.add(i, &bent), Status::BAD_CARD);
        assert_eq!(rig.add(i, &bent[..4000]), Status::BAD_CARD);
        assert_eq!(rig.add(i, b"nonsense"), Status::BAD_CARD);
    }
    assert_eq!(rig.on_cards(), [0, 0]);
}

/// A new person's log does not push out one that is in use, but one that nobody has asked
/// for in half a year.
#[test]
fn a_full_card_makes_room_only_from_what_nobody_uses() {
    let at = |days: u64| Instant::from_micros(days * DAY * 1_000_000 + 1);
    let mut device = device(0, at(0), UNIX);
    let card = Card::default();
    device.set_vaults(Box::new(card.clone()), ROOM);
    let mut add = |days: u64, seed: u8, number: u32| {
        // Its clock goes on as time does.
        device.handle_timeout(at(days));
        status(&device.request(&ask(Ask::VaultAdd(&change(seed, 1, number)))))
    };
    for seed in 1..=4 {
        assert_eq!(add(0, seed, 1), Status::OK);
    }
    assert_eq!(add(100, 5, 1), Status::TOO_MANY);
    // Those in use can go on.
    assert_eq!(add(100, 1, 2), Status::OK);
    let mut used = |days: u64, seed: u8| {
        device.handle_timeout(at(days));
        let told = device.request(&ask(Ask::VaultLog(&log_from_seed(&[seed; 32]))));
        match answer(&told).result {
            Some(AnswerResult::VaultLog(log)) => (log.keepers, log.entries.len() / 16),
            other => panic!("{other:?}"),
        }
    };
    for seed in 2..=4 {
        assert_eq!(used(150, seed), (1, 1));
    }
    // The first one was last asked for when it was begun.
    assert_eq!(used(200, 5), (1, 0));
    let told = device.request(&ask(Ask::VaultAdd(&change(5, 1, 1))));
    assert_eq!(status(&told), Status::OK);
    let mut left = |seed: u8| device.request(&ask(Ask::VaultLog(&log_from_seed(&[seed; 32]))));
    let count = |told: &[u8]| match answer(told).result {
        Some(AnswerResult::VaultLog(log)) => log.entries.len() / 16,
        other => panic!("{other:?}"),
    };
    assert_eq!(count(&left(1)), 0);
    assert_eq!([2, 3, 4, 5].map(|seed| count(&left(seed))), [1; 4]);
}

/// A log that nobody puts together is refused more at some point, but never what puts it
/// together.
#[test]
fn a_full_log_can_still_be_put_together() {
    let mut device = device(0, Instant::from_micros(1), UNIX);
    device.set_vaults(Box::new(Card::default()), ROOM);
    let mut add = |entry: &[u8]| status(&device.request(&ask(Ask::VaultAdd(entry))));
    for number in 1..=64 {
        assert_eq!(add(&entry(1, 7, number, b"x", &[], 0)), Status::OK);
    }
    assert_eq!(add(&entry(1, 7, 65, b"x", &[], 0)), Status::TOO_MANY);
    for part in 1..=3 {
        let part = entry(1, 7, 64 + part, b"all", &[(7, 64)], 3);
        assert_eq!(add(&part), Status::OK);
    }
    assert_eq!(device.vaults(), (1, 3));
}
