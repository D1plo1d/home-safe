//! Devices of one cluster finding and keeping in touch with one another,
//! over a simulated network.

mod asking;

use std::cell::Cell;
use std::net::SocketAddr;

use asking::{AnswerResult, Ask, Item, Post, Status, ask, join, said, status, told};
use hs_crypto::identity::Fingerprint;
use hs_device::{Action, Device, Instant, Network, State};
use hs_proto::app::Where;
use hs_provision::{Hostname, Ssid, WifiSecret};

const START: u64 = 5_000_000;
const SECOND: u64 = 1_000_000;
/// The time of day the devices believe it is at the start.
const UNIX: u64 = 1_765_000_000;

thread_local! {
    static DRAWN: Cell<u64> = const { Cell::new(1) };
}

/// Different every time it is called, the same in every run.
fn entropy(dest: &mut [u8]) {
    for byte in dest {
        let n = DRAWN.with(|drawn| {
            let n = drawn
                .get()
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            drawn.set(n);
            n
        });
        *byte = (n >> 33) as u8;
    }
}

fn owner() -> Fingerprint {
    Fingerprint([5; 32])
}

/// A device that was set up by the owner and is on the network at `at`.
fn device(root: u8, name: &str, at: SocketAddr, now: Instant) -> Device<SocketAddr> {
    let stored = State {
        network: Some(Network {
            ssid: Ssid::new(b"Attic Network").unwrap(),
            secret: WifiSecret::new(b"correct horse battery").unwrap(),
            hostname: Hostname::new(name).unwrap(),
        }),
        users: vec![owner()],
        ..State::default()
    }
    .to_bytes();
    restart(root, &stored, at, now, 1)
}

fn restart(
    root: u8,
    stored: &[u8],
    at: SocketAddr,
    now: Instant,
    connections: usize,
) -> Device<SocketAddr> {
    let mut device = Device::new(
        &[root; 32],
        Some(stored),
        b"<p>app</p>",
        entropy,
        connections,
    );
    device.set_unix_time(now, UNIX + now.as_micros() / SECOND);
    let SocketAddr::V4(v4) = at else {
        unreachable!()
    };
    device.network_joined(now, v4.ip().octets(), v4.port());
    device
}

/// How the app names a device of the fleet to start from.
fn start(other: &Device<SocketAddr>, at: SocketAddr) -> Vec<u8> {
    let code = other.pairing_code();
    let SocketAddr::V4(v4) = at else {
        unreachable!()
    };
    let mut request = Vec::new();
    request.extend_from_slice(&code.identity.0);
    request.extend_from_slice(&code.transport.0);
    request.extend_from_slice(&v4.ip().octets());
    request.extend_from_slice(&v4.port().to_be_bytes());
    request
}

/// Decides, for each packet (sender, bytes), whether it is lost.
type Loss = Box<dyn FnMut(usize, &[u8]) -> bool>;

/// Devices on one network. Packets arrive the instant they are sent,
/// unless a device is unplugged.
struct Network2 {
    now: Instant,
    devices: Vec<(SocketAddr, Device<SocketAddr>)>,
    unplugged: Vec<SocketAddr>,
    /// Packets each device has sent so far.
    sent: Vec<usize>,
    /// Decides, for each packet (sender, bytes), whether it is lost.
    lose: Loss,
}

impl Network2 {
    fn new(devices: Vec<(SocketAddr, Device<SocketAddr>)>) -> Self {
        Self {
            now: Instant::from_micros(START),
            sent: vec![0; devices.len()],
            devices,
            unplugged: Vec::new(),
            lose: Box::new(|_, _| false),
        }
    }

    fn device(&mut self, index: usize) -> &mut Device<SocketAddr> {
        &mut self.devices[index].1
    }

    /// Runs the network for `seconds`, in steps of ten milliseconds.
    fn run(&mut self, seconds: u64) {
        self.run_millis(seconds * 1000);
    }

    fn run_millis(&mut self, millis: u64) {
        let until = self.now.as_micros() + millis * 1000;
        while self.now.as_micros() < until {
            self.step();
            self.now = Instant::from_micros(self.now.as_micros() + 10_000);
        }
    }

    fn step(&mut self) {
        let now = self.now;
        for index in 0..self.devices.len() {
            let device = &mut self.devices[index].1;
            if device
                .poll_timeout()
                .is_some_and(|due| due.as_micros() <= now.as_micros())
            {
                device.handle_timeout(now);
            }
        }
        // Deliver until nobody has anything more to say.
        loop {
            let mut moved = false;
            for index in 0..self.devices.len() {
                let mut buf = [0u8; 1500];
                while let Some((n, to)) = self.devices[index].1.poll_udp(now, &mut buf) {
                    moved = true;
                    self.sent[index] += 1;
                    let from = self.devices[index].0;
                    if self.unplugged.contains(&from)
                        || self.unplugged.contains(&to)
                        || (self.lose)(index, &buf[..n])
                    {
                        continue;
                    }
                    if let Some((_, target)) =
                        self.devices.iter_mut().find(|(address, _)| *address == to)
                    {
                        let mut packet = buf[..n].to_vec();
                        target.handle_udp(now, from, &mut packet);
                    }
                }
            }
            if !moved {
                break;
            }
        }
    }

    fn up(&self, index: usize) -> Vec<bool> {
        self.devices[index]
            .1
            .peers(self.now)
            .iter()
            .map(|peer| peer.up)
            .collect()
    }
}

fn addr(last: u8) -> SocketAddr {
    SocketAddr::from(([192, 168, 1, last], 443))
}

/// Two devices, one cell.
fn pair() -> Network2 {
    mesh(2)
}

fn fleet_key() -> hs_card::FleetKey {
    hs_card::FleetKey::from_seed(&[42; 32])
}

fn card_for(device: &Device<SocketAddr>, key: &hs_card::FleetKey, cell: u16) -> Vec<u8> {
    let code = device.pairing_code();
    key.sign_card(&hs_card::Card {
        identity: code.identity,
        transport: code.transport.0,
        signer: [0; 32],
        cell,
        issued: UNIX * 1000,
    })
}

fn roster_request(
    key: &hs_card::FleetKey,
    cell: u16,
    serial: u64,
    members: &[Fingerprint],
) -> Vec<u8> {
    ask(Ask::Roster(&key.sign_roster(&hs_card::Roster {
        cell,
        serial,
        members: members.to_vec(),
        helpers: Vec::new(),
    })))
}

/// Devices in cells of the given sizes, numbered on from 0, all of one
/// fleet. `told`: each device is told where every other member of its cell
/// is, as the app does when it sets a cell up; otherwise each is told only
/// of the device set up before it, and finds the rest through the DHT.
fn cells(sizes: &[u8], told: bool) -> Network2 {
    let now = Instant::from_micros(START);
    let key = fleet_key();
    let total: u8 = sizes.iter().sum();
    let mut devices: Vec<(SocketAddr, Device<SocketAddr>)> = (0..total)
        .map(|i| {
            let at = addr(21 + i);
            (at, device(1 + i, &format!("greenhouse-{i}"), at, now))
        })
        .collect();
    let mut first = 0usize;
    for (cell, &size) in sizes.iter().enumerate() {
        let range = first..first + usize::from(size);
        let members: Vec<Fingerprint> = range
            .clone()
            .map(|i| devices[i].1.pairing_code().identity)
            .collect();
        for i in range.clone() {
            let card = card_for(&devices[i].1, &key, cell as u16);
            let starts: Vec<usize> = if told {
                range.clone().filter(|&j| j != i).collect()
            } else if i != 0 {
                vec![i - 1]
            } else {
                vec![]
            };
            assert_eq!(
                devices[i].1.request(&join(&key, &card, None)),
                said(Status::OK)
            );
            for j in starts {
                let from = start(&devices[j].1, devices[j].0);
                let request = join(&key, &card, Some(&from));
                assert_eq!(devices[i].1.request(&request), said(Status::OK));
            }
            let roster = roster_request(&key, cell as u16, 1, &members);
            assert_eq!(devices[i].1.request(&roster), said(Status::OK));
        }
        first += usize::from(size);
    }
    Network2::new(devices)
}

#[test]
fn cell_members_link_up_and_stay_up() {
    let mut network = pair();
    assert_eq!(network.up(0), [false]);
    network.run(3);
    assert_eq!(network.up(0), [true], "a hears b within seconds");
    assert_eq!(network.up(1), [true], "and b hears a");
    // The handshake's connection was closed: the slot is free for a browser.
    assert_eq!(network.device(0).connections(), 0);
    assert_eq!(network.device(1).connections(), 0);

    // Ten minutes on, they are still up. Staying in touch costs a hello
    // each way every thirty seconds and the election's heartbeat, one
    // packet each way every second, with no new handshake.
    let before = network.sent.clone();
    network.run(600);
    assert_eq!((network.up(0), network.up(1)), (vec![true], vec![true]));
    for (index, sent) in network.sent.iter().enumerate() {
        let packets = sent - before[index];
        assert!(
            (600..=640).contains(&packets),
            "device {index} sent {packets}"
        );
    }
}

#[test]
fn the_owner_can_see_who_is_up() {
    let mut network = pair();
    network.run(3);
    let peers = network.device(0).request(&ask(Ask::Peers));
    let peers: Vec<_> = told!(Peers, &peers).peer.iter().collect();
    let b = network.devices[1].1.pairing_code().identity;
    assert_eq!(peers.len(), 1);
    assert_eq!((peers[0].identity, peers[0].up), (&b.0[..], true));
    assert_eq!(
        (peers[0].ipv4, peers[0].port),
        (&[192, 168, 1, 22][..], 443)
    );
}

#[test]
fn a_device_of_another_fleet_is_refused() {
    // B holds a card of another owner's fleet, and is told where A is.
    let mut network = pair();
    let now = network.now;
    let mut b = device(3, "intruder", addr(30), now);
    let other = hs_card::FleetKey::from_seed(&[43; 32]);
    let card = card_for(&b, &other, 0);
    let from = start(&network.devices[0].1, addr(21));
    assert_eq!(
        b.request(&join(&other, &card, Some(&from))),
        said(Status::OK)
    );
    network.devices.push((addr(30), b));
    network.sent.push(0);
    network.run(120);
    let a_peers = network.devices[0].1.peers(network.now);
    let intruder = network.devices[2].1.pairing_code().identity;
    assert!(a_peers.iter().all(|p| p.identity != intruder));
    // It keeps trying, but less and less often.
    assert!(network.sent[2] < 200, "it sent {}", network.sent[2]);
}

#[test]
fn only_the_owner_makes_a_device_part_of_a_fleet() {
    // `Device::request` acts for the owner. A device that nobody owns has
    // no owner to act for.
    let now = Instant::from_micros(START);
    let unowned = State::default().to_bytes();
    let mut nobody = Device::<SocketAddr>::new(&[9; 32], Some(&unowned), b"", entropy, 1);
    let key = fleet_key();
    let card = card_for(&nobody, &key, 0);
    assert_eq!(
        nobody.request(&join(&key, &card, None)),
        said(Status::NOT_OWNER)
    );
    assert_eq!(
        nobody.request(&roster_request(&key, 0, 1, &[])),
        said(Status::NOT_OWNER)
    );
    let _ = now;
    assert_eq!(nobody.fleet(), None);
}

#[test]
fn a_peer_that_restarts_is_back_within_seconds() {
    let mut network = pair();
    network.run(3);
    let stored = network.device(1).state().to_bytes();
    let fleet = network.device(1).fleet_bytes();
    // B loses power, and comes back a minute later knowing nothing of the
    // keys it had.
    network.unplugged.push(addr(22));
    network.run(60);
    let now = network.now;
    network.devices[1].1 = restart(2, &stored, addr(22), now, 1);
    assert!(network.devices[1].1.restore_fleet(&fleet));
    network.unplugged.clear();
    network.run(5);
    assert_eq!((network.up(0), network.up(1)), (vec![true], vec![true]));
}

#[test]
fn a_peer_that_was_away_is_found_again() {
    let mut network = pair();
    network.run(3);
    // B is out of reach for ten minutes: A sees it go down.
    network.unplugged.push(addr(22));
    network.run(600);
    assert_eq!(network.up(0), [false]);
    // Back: within the time A's retries have grown to, both are up again.
    network.unplugged.clear();
    network.run(120);
    assert_eq!((network.up(0), network.up(1)), (vec![true], vec![true]));
}

#[test]
fn a_peer_that_moves_is_followed_and_remembered() {
    let mut network = pair();
    network.run(3);
    // B's router gives it a new address. Its next hello comes from there.
    network.devices[1].0 = addr(99);
    let now = network.now;
    network.devices[1]
        .1
        .network_joined(now, [192, 168, 1, 99], 443);
    network.run(40);
    assert_eq!(network.up(0), [true]);
    let kept = &network.device(0).state().peers[0];
    assert_eq!(kept.address, Some(([192, 168, 1, 99], 443)));
    assert!(
        std::iter::from_fn(|| network.device(0).poll_action())
            .any(|a| matches!(a, Action::Persist)),
        "the new address is stored"
    );
}

/// Asks one device where another is, until it knows: the address, and after how many
/// milliseconds.
fn find(
    network: &mut Network2,
    asked: usize,
    who: &Fingerprint,
    cell: u32,
) -> (Option<[u8; 4]>, u64) {
    let request = ask(Ask::Where(Where {
        identity: &who.0,
        cell,
    }));
    for waited in 0..150 {
        let answer = network.device(asked).request(&request);
        if answer == said(Status::NOT_FOUND) {
            return (None, waited * 100);
        }
        if answer != said(Status::NOT_YET) {
            let found = told!(Where, &answer);
            assert_eq!((found.identity, found.port), (&who.0[..], 443));
            return (Some(found.ipv4.try_into().unwrap()), waited * 100);
        }
        network.run_millis(100);
    }
    panic!("no answer within fifteen seconds");
}

#[test]
fn any_device_says_where_one_that_has_moved_is() {
    let mut network = cells(&[2, 3, 1], false);
    network.run(120);
    let who: Vec<_> = (0..6)
        .map(|i| network.devices[i].1.pairing_code().identity)
        .collect();
    let cell = [0, 0, 1, 1, 1, 2];
    for asked in 0..6 {
        for about in (0..6).filter(|about| *about != asked) {
            let (found, took) = find(&mut network, asked, &who[about], cell[about]);
            assert_eq!(found, Some([192, 168, 1, 21 + about as u8]));
            assert!(took <= 200, "{asked} about {about}: {took} ms");
        }
    }

    // One of every cell moves: the one that is alone in its, too.
    for (about, to) in [(1, 91), (3, 93), (5, 95)] {
        network.devices[about].0 = addr(to);
        let now = network.now;
        let device = network.device(about);
        device.network_joined(now, [192, 168, 1, to], 443);
    }
    // Those that kept the old address notice within a minute that nobody answers there.
    network.run(60);
    for asked in 0..6 {
        for (about, to) in [(1, 91), (3, 93), (5, 95)] {
            if asked == about {
                continue;
            }
            let (found, took) = find(&mut network, asked, &who[about], cell[about]);
            assert_eq!(found, Some([192, 168, 1, to]), "{asked} about {about}");
            assert!(took <= 3_000, "{asked} about {about}: {took} ms");
        }
    }

    // Nobody knows of this one, and asking again finds no more.
    let nobody = Fingerprint([9; 32]);
    for _ in 0..2 {
        assert_eq!(find(&mut network, 0, &nobody, 1).0, None);
    }
    // A device in no fleet has nobody to ask.
    let now = network.now;
    let mut alone = device(77, "alone", addr(77), now);
    let request = ask(Ask::Where(Where {
        identity: &who[0].0,
        cell: 0,
    }));
    assert_eq!(alone.request(&request), said(Status::NOT_FOUND));
}

/// A device that goes from one fleet to another has nothing more to do with the devices of the
/// first, and takes nothing that they share along to those of the next.
#[test]
fn a_device_that_changes_fleets_takes_nothing_along() {
    let mut network = cells(&[1, 1, 1], false);
    network.run(60);
    let set = |key: &'static [u8], value: &'static [u8]| ask(Ask::Set(Item { key, value }));
    let get = |key: &'static [u8]| ask(Ask::Get(key));
    let has = |network: &mut Network2, at: usize, key| {
        network.device(at).request(&get(key)) != said(Status::NOT_FOUND)
    };
    assert_eq!(
        network.device(0).request(&set(b"home", b"ours")),
        said(Status::OK)
    );
    network.run(60);
    assert!((0..3).all(|at| has(&mut network, at, b"home")));

    // The last one goes, and the one before it follows.
    let next = hs_card::FleetKey::from_seed(&[43; 32]);
    let card = card_for(&network.devices[2].1, &next, 9);
    assert_eq!(
        network.device(2).request(&join(&next, &card, None)),
        said(Status::OK)
    );
    assert!(!has(&mut network, 2, b"home"));
    let from = start(&network.devices[2].1, network.devices[2].0);
    let card = card_for(&network.devices[1].1, &next, 10);
    assert_eq!(
        network.device(1).request(&join(&next, &card, Some(&from))),
        said(Status::OK)
    );
    network.device(0).request(&set(b"home", b"still ours"));
    network.device(1).request(&set(b"shed", b"theirs"));
    network.run(150);
    assert!(!has(&mut network, 1, b"home") && !has(&mut network, 2, b"home"));
    assert!(!has(&mut network, 0, b"shed") && has(&mut network, 2, b"shed"));
    let up = |at: usize| {
        let (device, now) = (&network.devices[at].1, network.now);
        device.peers(now).iter().filter(|peer| peer.up).count()
    };
    // The last one was told of nobody, and is in touch with whoever came after it.
    assert_eq!((up(0), up(1)), (0, 1));
}

#[test]
fn a_device_left_out_of_a_new_roster_leaves_the_cell() {
    let mut network = pair();
    network.run(20);
    let key = fleet_key();
    let a = network.devices[0].1.pairing_code().identity;
    let b = network.devices[1].1.pairing_code().identity;
    // The owner makes a cell of A alone; B keeps the old roster.
    assert_eq!(
        network.device(0).request(&roster_request(&key, 0, 2, &[a])),
        said(Status::OK)
    );
    // An older roster is not taken.
    assert_eq!(
        network
            .device(0)
            .request(&roster_request(&key, 0, 1, &[a, b])),
        said(Status::BAD_CARD)
    );
    network.run(10);
    assert_eq!(network.device(0).leader(), Some(a), "A leads itself");
    // The cell's data no longer passes between them; the fleet's does.
    network.device(1).request(&set(b"cell/b", b"1"));
    network.device(1).request(&set(b"fleet-b", b"2"));
    network.run(40);
    assert_eq!(get(&mut network, 0, b"cell/b"), None);
    assert_eq!(get(&mut network, 0, b"fleet-b"), Some(b"2".to_vec()));
}

fn set(key: &[u8], value: &[u8]) -> Vec<u8> {
    ask(Ask::Set(Item { key, value }))
}

fn get(network: &mut Network2, index: usize, key: &[u8]) -> Option<Vec<u8>> {
    let response = network.device(index).request(&ask(Ask::Get(key)));
    match status(&response) {
        Status::NOT_FOUND => None,
        _ => Some(told!(Value, &response).to_vec()),
    }
}

#[test]
fn a_value_set_on_one_device_is_on_the_other_within_a_moment() {
    let mut network = pair();
    network.run(3);
    assert_eq!(
        network
            .device(0)
            .request(&set(b"porch/light", b"on at dusk")),
        said(Status::OK)
    );
    assert!(
        std::iter::from_fn(|| network.device(0).poll_action())
            .any(|a| matches!(a, Action::PersistStore)),
        "the store is kept"
    );
    network.run(1);
    assert_eq!(
        get(&mut network, 1, b"porch/light"),
        Some(b"on at dusk".to_vec())
    );
    // And back the other way, and a deletion too.
    let delete = ask(Ask::Delete(b"porch/light"));
    assert_eq!(network.device(1).request(&delete), said(Status::OK));
    network.run(1);
    assert_eq!(get(&mut network, 0, b"porch/light"), None);
}

#[test]
fn changes_made_apart_agree_once_together() {
    let mut network = pair();
    network.run(3);
    network.unplugged.push(addr(22));
    // Both change the same key while apart, the second one later; and each
    // sets a key of its own.
    network.device(0).request(&set(b"mode", b"eco"));
    network.device(0).request(&set(b"only-a", b"1"));
    network.run(5);
    network.device(1).request(&set(b"mode", b"boost"));
    network.device(1).request(&set(b"only-b", b"2"));
    network.run(60);
    network.unplugged.clear();
    network.run(120);
    for index in 0..2 {
        assert_eq!(
            get(&mut network, index, b"mode"),
            Some(b"boost".to_vec()),
            "device {index}"
        );
        assert_eq!(get(&mut network, index, b"only-a"), Some(b"1".to_vec()));
        assert_eq!(get(&mut network, index, b"only-b"), Some(b"2".to_vec()));
    }
}

#[test]
fn changes_missed_while_away_arrive_even_when_a_packet_is_lost() {
    let mut network = pair();
    network.run(3);
    // B is away while A gathers more than one packet's worth; A's pushes
    // never reach it.
    network.unplugged.push(addr(22));
    for i in 0..6u8 {
        assert_eq!(
            network
                .device(0)
                .request(&set(&[b'k', b'0' + i], &[i; 400])),
            said(Status::OK)
        );
    }
    network.run(5);
    // When the two next compare, the first packet of entries A sends is
    // lost.
    let lost = std::rc::Rc::new(Cell::new(false));
    let losing = lost.clone();
    network.lose = Box::new(move |sender, packet| {
        // A sealed packet from A this large carries a 400-byte value.
        let entries = sender == 0 && packet[0] == 0 && packet.len() > 400;
        entries && !losing.replace(true)
    });
    network.unplugged.clear();
    // The next hello (within thirty seconds) shows the roots differ and
    // the rest arrives; the hello after finds the difference left by the
    // lost packet, and that arrives too.
    network.run(35);
    assert!(lost.get(), "a packet was lost");
    network.run(35);
    for i in 0..6u8 {
        assert_eq!(
            get(&mut network, 1, &[b'k', b'0' + i]),
            Some(vec![i; 400]),
            "key {i}"
        );
    }
}

#[test]
fn a_device_keeps_the_store_across_a_restart_and_catches_up() {
    let mut network = pair();
    network.run(3);
    network.device(0).request(&set(b"kept", b"yes"));
    network.run(1);
    let stored = network.device(1).state().to_bytes();
    let store = network.device(1).store_bytes();
    let fleet = network.device(1).fleet_bytes();
    // B goes away; meanwhile A changes something else.
    network.unplugged.push(addr(22));
    network.device(0).request(&set(b"missed", b"while away"));
    network.run(30);
    let now = network.now;
    let mut b = restart(2, &stored, addr(22), now, 1);
    assert!(b.restore_store(&store));
    assert!(b.restore_fleet(&fleet));
    network.devices[1].1 = b;
    assert_eq!(get(&mut network, 1, b"kept"), Some(b"yes".to_vec()));
    network.unplugged.clear();
    network.run(10);
    assert_eq!(
        get(&mut network, 1, b"missed"),
        Some(b"while away".to_vec())
    );
}

#[test]
fn the_store_lists_by_prefix_and_refuses_what_does_not_fit() {
    let mut network = pair();
    network.device(0).request(&set(b"lights/porch", b"on"));
    network.device(0).request(&set(b"lights/path", b"off"));
    network.device(0).request(&set(b"heating", b"19"));
    let list = ask(Ask::List(b"lights/"));
    let response = network.device(0).request(&list);
    let items: Vec<_> = told!(Items, &response).item.iter().collect();
    let item = |key, value| Item { key, value };
    let expected = [item(b"lights/path", b"off"), item(b"lights/porch", b"on")];
    assert_eq!(items, expected);

    // A key or value over the limits, or more than fits in a sector.
    assert_eq!(
        network.device(0).request(&set(&[b'k'; 65], b"v")),
        said(Status::TOO_LARGE)
    );
    assert_eq!(
        network.device(0).request(&set(b"k", &[0; 513])),
        said(Status::TOO_LARGE)
    );
    let mut refused = false;
    for i in 0..20u8 {
        match status(&network.device(0).request(&set(&[b'f', i], &[0; 500]))) {
            Status::OK => {}
            Status::TOO_LARGE => {
                refused = true;
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(refused);
    assert!(network.device(0).store_bytes().len() <= hs_device::MAX_STORE_BYTES);
}

/// One cell of `n`, each told where the others are.
fn mesh(n: u8) -> Network2 {
    cells(&[n], true)
}

/// Who each device thinks leads: its index, or `None`.
fn leaders(network: &mut Network2) -> Vec<Option<usize>> {
    let identities: Vec<Fingerprint> = network
        .devices
        .iter()
        .map(|(_, device)| device.pairing_code().identity)
        .collect();
    (0..network.devices.len())
        .map(|i| {
            let response = network.device(i).request(&ask(Ask::Leader));
            let leader = told!(Leader, &response);
            assert_eq!(leader.here, leader.identity == identities[i].0);
            identities.iter().position(|id| id.0 == leader.identity)
        })
        .collect()
}

#[test]
fn a_cluster_agrees_on_one_leader_and_replaces_it_when_it_goes() {
    let mut network = mesh(3);
    network.run(20);
    let agreed = leaders(&mut network);
    let leader = agreed[0].expect("a leader");
    assert_eq!(agreed, [Some(leader); 3], "everyone agrees");

    // The leader drops off. The other two choose one of themselves within
    // a few heartbeats; the old leader, cut off, stops leading.
    network.unplugged.push(network.devices[leader].0);
    network.run(20);
    let after = leaders(&mut network);
    let rest: Vec<usize> = (0..3).filter(|&i| i != leader).collect();
    let new_leader = after[rest[0]].expect("a new leader");
    assert_ne!(new_leader, leader);
    assert_eq!(after[rest[1]], Some(new_leader));
    assert_ne!(after[leader], Some(leader), "the old leader stood down");

    // It comes back and follows.
    network.unplugged.clear();
    network.run(10);
    assert_eq!(leaders(&mut network), [Some(new_leader); 3]);
}

#[test]
fn a_device_cut_off_does_not_keep_writing_to_flash() {
    let mut network = mesh(3);
    network.run(20);
    for i in 0..3 {
        while network.device(i).poll_action().is_some() {}
    }
    // One device is cut off for an hour. It keeps asking whether it could
    // win, which changes nothing it stores.
    network.unplugged.push(addr(23));
    network.run(3600);
    let writes = std::iter::from_fn(|| network.device(2).poll_action())
        .filter(|action| matches!(action, Action::Persist))
        .count();
    assert_eq!(writes, 0);
}

#[test]
fn a_device_alone_leads_itself() {
    let now = Instant::from_micros(START);
    let mut network = Network2::new(vec![(addr(21), device(1, "greenhouse-1", addr(21), now))]);
    network.run(10);
    assert_eq!(leaders(&mut network), [Some(0)]);
}

// Fleets: devices link on their membership cards.

#[test]
fn only_the_owner_gives_a_card_and_only_this_devices_card_is_taken() {
    let now = Instant::from_micros(START);
    let mut a = device(1, "barn-1", addr(21), now);
    let b = device(2, "barn-2", addr(22), now);
    let key = fleet_key();
    let theirs = card_for(&b, &key, 0);
    assert_eq!(
        a.request(&join(&key, &theirs, None)),
        said(Status::BAD_CARD)
    );
    let other = hs_card::FleetKey::from_seed(&[43; 32]);
    let mine_other_fleet = card_for(&a, &other, 0);
    assert_eq!(
        a.request(&join(&key, &mine_other_fleet, None)),
        said(Status::BAD_CARD)
    );
    let mine = card_for(&a, &key, 0);
    assert_eq!(
        a.request_from(Some(&Fingerprint([9; 32])), &join(&key, &mine, None)),
        said(Status::NOT_OWNER)
    );
    assert_eq!(a.request(&join(&key, &mine, None)), said(Status::OK));
    assert_eq!(a.fleet(), Some((key.public().id(), 0)));
    // A roster of another cell, or another fleet's, is refused.
    let me = a.pairing_code().identity;
    assert_eq!(
        a.request(&roster_request(&key, 1, 1, &[me])),
        said(Status::BAD_CARD)
    );
    assert_eq!(
        a.request(&roster_request(&other, 0, 1, &[me])),
        said(Status::BAD_CARD)
    );
    assert_eq!(
        a.request(&roster_request(&key, 0, 1, &[me])),
        said(Status::OK)
    );

    // Kept across a restart.
    let kept = a.fleet_bytes();
    assert!(kept.len() <= hs_device::FLEET_BYTES);
    let mut back = restart(1, &a.state().to_bytes(), addr(21), now, 1);
    assert_eq!(back.fleet(), None);
    assert!(back.restore_fleet(&kept));
    assert_eq!(back.fleet(), a.fleet());
    // Not on another device.
    let mut other_device = restart(2, &a.state().to_bytes(), addr(22), now, 1);
    assert!(!other_device.restore_fleet(&kept));
}

#[test]
fn a_revoked_device_is_cut_off() {
    let mut network = pair();
    network.run(20);
    network.device(0).request(&set(b"before", b"1"));
    network.run(5);
    assert_eq!(get(&mut network, 1, b"before"), Some(b"1".to_vec()));

    // The owner revokes A's card on B.
    let key = fleet_key();
    let a = network.device(0).pairing_code().identity;
    let list = key.sign_revocations(&hs_card::Revocations {
        serial: 1,
        not_before: 0,
        revoked: vec![a],
    });
    let request = ask(Ask::Revoke(&list));
    assert_eq!(network.device(1).request(&request), said(Status::OK));
    // An older or equal list is not taken.
    assert_eq!(network.device(1).request(&request), said(Status::BAD_CARD));
    network.run(1);
    network.device(0).request(&set(b"after", b"2"));
    network.run(120);
    assert_eq!(get(&mut network, 1, b"after"), None);
}

/// A device with room for one connection, dialling one that is switched
/// off, still answers one that is there: the dial gives way.
#[test]
fn a_dial_nobody_answers_does_not_keep_others_out() {
    let mut network = cells(&[4], true);
    let off = network.devices[3].0;
    network.unplugged.push(off);
    // Dials to the missing one are given up on after ten seconds each. The
    // other three are all linked well before the first of them is.
    network.run(8);
    let missing = network.device(3).pairing_code().identity;
    for i in 0..3 {
        let now = network.now;
        for peer in network.device(i).peers(now) {
            assert_eq!(peer.up, peer.identity != missing, "device {i}");
        }
    }
}

/// Three cells of four, each device told only of the one set up before it:
/// they find
/// their cells' members through the DHT, and the rest of the fleet through
/// membership.
#[test]
fn a_fleet_of_twelve_finds_itself_from_one_device_each() {
    // Which device happens to learn of which, and when, differs with what
    // is drawn: one run says little.
    for seed in 1..=8 {
        DRAWN.with(|drawn| drawn.set(seed));
        let mut network = cells(&[4, 4, 4], false);
        network.run(120);
        for i in 0..12 {
            let links = network.device(i).fleet_links();
            assert!(
                (1..=5).contains(&links),
                "seed {seed}: device {i} keeps {links} links"
            );
            let cell = i / 4;
            let known: Vec<Fingerprint> = network
                .device(i)
                .state()
                .peers
                .iter()
                .map(|p| p.identity)
                .collect();
            for (j, (_, other)) in network.devices.iter().enumerate().skip(cell * 4).take(4) {
                if j != i {
                    let member = other.pairing_code().identity;
                    assert!(
                        known.contains(&member),
                        "seed {seed}: device {i} knows where {j} is"
                    );
                }
            }
        }
        let agreed = leaders(&mut network);
        for cell in 0..3 {
            let range = cell * 4..cell * 4 + 4;
            let leader = agreed[range.start].expect("a leader");
            assert!(
                range.contains(&leader) && range.clone().all(|i| agreed[i] == Some(leader)),
                "seed {seed}: {agreed:?}"
            );
        }
        for i in 0..12u8 {
            network
                .device(usize::from(i))
                .request(&set(&[b'p', i], &[i]));
        }
        network.run(10);
        for i in 0..12 {
            for j in 0..12u8 {
                assert_eq!(
                    get(&mut network, i, &[b'p', j]),
                    Some(vec![j]),
                    "seed {seed}: device {i} has device {j}'s value"
                );
            }
        }
    }
}

#[test]
fn cells_lead_themselves_and_share_through_the_fleet() {
    let mut network = cells(&[3, 3], true);
    // One device of the second cell is told of one in the first; the fleet
    // links the rest.
    let key = fleet_key();
    let card = card_for(&network.devices[3].1, &key, 1);
    let from = start(&network.devices[0].1, addr(21));
    assert_eq!(
        network.device(3).request(&join(&key, &card, Some(&from))),
        said(Status::OK)
    );
    let kept = network.device(3).fleet_bytes();
    assert!(kept.len() <= hs_device::FLEET_BYTES);
    network.run(120);

    let agreed = leaders(&mut network);
    for cell in [0..3, 3..6] {
        let leader = agreed[cell.start].expect("a leader");
        assert!(cell.contains(&leader), "{agreed:?}");
        assert!(
            cell.clone().all(|i| agreed[i] == Some(leader)),
            "{agreed:?}"
        );
    }
    network.device(1).request(&set(b"from-cell-a", b"1"));
    network.device(5).request(&set(b"from-cell-b", b"2"));
    network.run(10);
    for i in 0..6 {
        assert_eq!(
            get(&mut network, i, b"from-cell-a"),
            Some(b"1".to_vec()),
            "{i}"
        );
        assert_eq!(
            get(&mut network, i, b"from-cell-b"),
            Some(b"2".to_vec()),
            "{i}"
        );
    }
    // A cell's own data stays in the cell, and reaches a member that was
    // away when it was written.
    network.unplugged.push(addr(23));
    network
        .device(0)
        .request(&set(b"cell/status/0", b"printing"));
    network.device(4).request(&set(b"cell/status/4", b"idle"));
    network.run(10);
    network.unplugged.clear();
    network.run(40);
    for i in 0..3 {
        assert_eq!(
            get(&mut network, i, b"cell/status/0"),
            Some(b"printing".to_vec()),
            "{i}"
        );
        assert_eq!(get(&mut network, i, b"cell/status/4"), None, "{i}");
    }
    for i in 3..6 {
        assert_eq!(
            get(&mut network, i, b"cell/status/4"),
            Some(b"idle".to_vec()),
            "{i}"
        );
        assert_eq!(get(&mut network, i, b"cell/status/0"), None, "{i}");
    }
}

// Jobs: the cell's leader hands each out once, confirmed by a majority.

fn printer(n: u8) -> Fingerprint {
    Fingerprint([100 + n; 32])
}

/// Posts a job with nothing in it.
fn post(id: &[u8]) -> Ask<'_> {
    Ask::Post(Post { id, data: &[] })
}

/// Asks until the answer is not "not yet", for at most five seconds.
fn settle(network: &mut Network2, device: usize, who: Fingerprint, request: &[u8]) -> Vec<u8> {
    for _ in 0..50 {
        let answer = network.device(device).request_from(Some(&who), request);
        if status(&answer) != Status::NOT_YET {
            return answer;
        }
        network.run_millis(100);
    }
    panic!("still not confirmed after five seconds");
}

fn leader_of(network: &mut Network2) -> usize {
    let agreed = leaders(network);
    let leader = agreed[0].expect("a leader");
    assert!(agreed.iter().all(|l| *l == Some(leader)), "{agreed:?}");
    leader
}

#[test]
fn a_job_goes_to_exactly_one_printer() {
    let mut network = mesh(3);
    network.run(20);
    let leader = leader_of(&mut network);
    let other = (leader + 1) % 3;

    // Another device sends the asker to the leader.
    let answer = network
        .device(other)
        .request_from(Some(&printer(1)), &ask(post(b"benchy")));
    let leads = network.devices[leader].1.pairing_code().identity;
    let sent = asking::answer(&answer);
    assert_eq!(sent.status, Status::NOT_LEADER);
    let Some(AnswerResult::Leader(sent)) = sent.result else {
        panic!("{sent:?}");
    };
    assert_eq!(sent.identity, leads.0);

    assert_eq!(
        settle(&mut network, leader, printer(1), &ask(post(b"benchy"))),
        said(Status::OK)
    );
    // Two printers ask at once: one gets it, the other is told it is taken.
    let first = network
        .device(leader)
        .request_from(Some(&printer(1)), &ask(Ask::Claim(b"benchy")));
    let second = network
        .device(leader)
        .request_from(Some(&printer(2)), &ask(Ask::Claim(b"benchy")));
    assert_eq!(first, said(Status::NOT_YET));
    assert_eq!(status(&second), Status::TAKEN);
    let Some(AnswerResult::Job(taken)) = asking::answer(&second).result else {
        panic!("{second:?}");
    };
    assert_eq!(taken.holder, printer(1).0);
    assert!(taken.lease_until > UNIX * 1000);
    let mine = settle(
        &mut network,
        leader,
        printer(1),
        &ask(Ask::Claim(b"benchy")),
    );
    assert_eq!(status(&mine), Status::OK);
    assert_eq!(
        status(&settle(
            &mut network,
            leader,
            printer(2),
            &ask(Ask::Claim(b"benchy"))
        )),
        Status::TAKEN
    );
    // Every device of the cell can read who has it.
    network.run(1);
    for i in 0..3 {
        let held = get(&mut network, i, b"job/benchy").expect("every device holds it");
        assert_eq!(held[0], 1, "claimed");
        assert_eq!(held[1..33], printer(1).0);
    }
    // Only the holder may finish it.
    assert_eq!(
        status(&settle(
            &mut network,
            leader,
            printer(2),
            &ask(Ask::Done(b"benchy"))
        )),
        Status::TAKEN
    );
    assert_eq!(
        settle(&mut network, leader, printer(1), &ask(Ask::Done(b"benchy"))),
        said(Status::OK)
    );
    // Jobs are not written as ordinary data.
    assert_eq!(
        status(&network.device(leader).request(&set(b"job/benchy", b"x"))),
        Status::BAD_REQUEST
    );
}

#[test]
fn a_claim_outlives_its_leader_and_a_lapsed_one_opens_again() {
    let mut network = mesh(3);
    network.run(20);
    let leader = leader_of(&mut network);
    assert_eq!(
        settle(&mut network, leader, printer(1), &ask(post(b"gear"))),
        said(Status::OK)
    );
    assert_eq!(
        status(&settle(
            &mut network,
            leader,
            printer(1),
            &ask(Ask::Claim(b"gear"))
        )),
        Status::OK
    );

    // The leader drops off; the other two choose another, which knows.
    network.unplugged.push(network.devices[leader].0);
    network.run(15);
    let rest: Vec<usize> = (0..3).filter(|&i| i != leader).collect();
    let agreed = leaders(&mut network);
    let next = agreed[rest[0]].expect("a new leader");
    assert!(
        rest.contains(&next) && agreed[rest[1]] == Some(next),
        "{agreed:?}"
    );
    assert_eq!(
        status(&settle(
            &mut network,
            next,
            printer(2),
            &ask(Ask::Claim(b"gear"))
        )),
        Status::TAKEN
    );
    // The holder renews with the new leader.
    assert_eq!(
        status(&settle(
            &mut network,
            next,
            printer(1),
            &ask(Ask::Renew(b"gear"))
        )),
        Status::OK
    );

    // The holder goes quiet: after thirty seconds the job is open again.
    network.run(35);
    assert_eq!(
        status(&settle(
            &mut network,
            next,
            printer(2),
            &ask(Ask::Claim(b"gear"))
        )),
        Status::OK
    );
}

#[test]
fn a_leader_cut_off_from_its_cell_hands_out_nothing() {
    let mut network = mesh(3);
    network.run(20);
    let leader = leader_of(&mut network);
    assert_eq!(
        settle(&mut network, leader, printer(1), &ask(post(b"bracket"))),
        said(Status::OK)
    );
    let others: Vec<SocketAddr> = (0..3)
        .filter(|&i| i != leader)
        .map(|i| network.devices[i].0)
        .collect();
    network.unplugged.extend(others);
    network.run(1);
    // No majority hears it: no claim is confirmed, until it stops leading.
    for _ in 0..30 {
        let answer = network
            .device(leader)
            .request_from(Some(&printer(1)), &ask(Ask::Claim(b"bracket")));
        assert_ne!(status(&answer), Status::OK);
        network.run_millis(200);
    }
}

#[test]
fn a_device_alone_hands_out_jobs_at_once() {
    let mut network = mesh(1);
    network.run(10);
    assert_eq!(
        settle(&mut network, 0, printer(1), &ask(post(b"solo"))),
        said(Status::OK)
    );
    let claimed = network
        .device(0)
        .request_from(Some(&printer(1)), &ask(Ask::Claim(b"solo")));
    assert_eq!(status(&claimed), Status::OK);
}

// Hardening: a device cannot win every write by stamping the future, nor
// write keys that belong to another device.

#[test]
fn a_change_stamped_far_ahead_is_not_taken() {
    let mut network = mesh(3);
    network.run(20);
    // B's clock runs an hour fast (wrong, or lying).
    let now = network.now;
    network.device(1).set_unix_time(now, UNIX + 3600);
    network
        .device(1)
        .request(&set(b"setting", b"from the future"));
    network.run(40);
    assert_eq!(get(&mut network, 0, b"setting"), None);
    assert_eq!(get(&mut network, 2, b"setting"), None);
    // A change made with a sane clock spreads as usual.
    network.device(0).request(&set(b"setting", b"now"));
    network.run(5);
    assert_eq!(get(&mut network, 2, b"setting"), Some(b"now".to_vec()));
}

fn device_key(network: &mut Network2, owner: usize, name: &[u8]) -> Vec<u8> {
    let mut key = b"cell/dev/".to_vec();
    key.extend_from_slice(&network.device(owner).pairing_code().identity.0[..8]);
    key.push(b'/');
    key.extend_from_slice(name);
    key
}

#[test]
fn a_devices_own_keys_are_written_only_by_it() {
    let mut network = mesh(3);
    network.run(20);
    let temperature = device_key(&mut network, 0, b"temperature");
    assert_eq!(
        network.device(0).request(&set(&temperature, b"38")),
        said(Status::OK)
    );
    network.run(2);
    for i in 1..3 {
        assert_eq!(
            get(&mut network, i, &temperature),
            Some(b"38".to_vec()),
            "{i}"
        );
    }
    // Another device will not write it, for anyone.
    assert_eq!(
        status(&network.device(1).request(&set(&temperature, b"99"))),
        Status::BAD_REQUEST
    );
    network.run(5);
    for i in 0..3 {
        assert_eq!(
            get(&mut network, i, &temperature),
            Some(b"38".to_vec()),
            "{i}"
        );
    }
}

/// Says what it is told to, and keeps what it hears and the cell it is told of.
#[derive(Clone, Default)]
struct Talker(std::rc::Rc<std::cell::RefCell<Talked>>);

#[derive(Default)]
struct Talked {
    to_say: Vec<(hs_device::Member, Vec<u8>)>,
    heard: Vec<(hs_device::Member, Vec<u8>)>,
    say_far: Vec<(hs_device::Far, Vec<u8>)>,
    heard_far: Vec<(hs_device::Member, Vec<u8>)>,
    cell: hs_device::Cell,
}

impl hs_device::Machine for Talker {
    fn request(&mut self, _: bool, _: &[u8]) -> Vec<u8> {
        vec![hs_device::app::STATUS_OK]
    }
    fn cell(&mut self, cell: &hs_device::Cell, _: u64) {
        self.0.borrow_mut().cell = cell.clone();
    }
    fn say(&mut self) -> Option<(hs_device::Member, Vec<u8>)> {
        self.0.borrow_mut().to_say.pop()
    }
    fn hear(&mut self, from: hs_device::Member, message: &[u8]) {
        self.0.borrow_mut().heard.push((from, message.to_vec()));
    }
    fn say_far(&mut self) -> Option<(hs_device::Far, Vec<u8>)> {
        self.0.borrow_mut().say_far.pop()
    }
    fn hear_far(&mut self, from: hs_device::Member, message: &[u8]) {
        self.0.borrow_mut().heard_far.push((from, message.to_vec()));
    }
}

#[test]
fn machines_of_different_cells_can_find_each_other() {
    use hs_device::Far;
    // Twelve devices, each told only of the one before it.
    let mut network = cells(&[4, 4, 3, 1], false);
    let talkers: Vec<Talker> = (0..12).map(|_| Talker::default()).collect();
    for (i, talker) in talkers.iter().enumerate() {
        network.device(i).set_machine(Box::new(talker.clone()));
    }
    let name = |network: &Network2, i: usize| -> hs_device::Member {
        let code = network.devices[i].1.pairing_code();
        code.identity.0[..8].try_into().unwrap()
    };
    network.run(120);
    let number = |i: usize| talkers[i].0.borrow().cell.number;
    assert_eq!([0, 4, 8, 11].map(number), [0, 1, 2, 3].map(Some));
    let heard = |i: usize, what: &[u8]| {
        let talked = talkers[i].0.borrow();
        talked.heard_far.iter().filter(|(_, m)| m == what).count()
    };
    let say = |i: usize, to: Far, what: &[u8]| {
        talkers[i].0.borrow_mut().say_far.push((to, what.to_vec()));
    };

    // To another cell, which has to be found first; and to one that is all of its own.
    say(1, Far::Cell(2), b"two");
    say(1, Far::Cell(3), b"three");
    say(1, Far::Cell(9), b"nobody");
    network.run(20);
    assert_eq!((8..11).map(|i| heard(i, b"two")).sum::<usize>(), 1);
    assert_eq!(heard(11, b"three"), 1);
    assert_eq!((0..12).map(|i| heard(i, b"nobody")).sum::<usize>(), 0);
    // Whoever heard it can answer.
    let from = talkers[11].0.borrow().heard_far[0].0;
    assert_eq!(from, name(&network, 1));
    say(11, Far::Device(from), b"yes");
    network.run(2);
    assert_eq!(heard(1, b"yes"), 1);
    // It is different ones each time.
    for _ in 0..12 {
        say(1, Far::Cell(2), b"again");
        network.run(3);
    }
    assert_eq!((8..11).map(|i| heard(i, b"again")).sum::<usize>(), 12);
    assert!((8..11).filter(|i| heard(*i, b"again") > 0).count() > 1);

    // Anyone is never one of the own cell, and not always the same.
    for _ in 0..30 {
        say(5, Far::Anyone, b"anyone");
        network.run(3);
    }
    let got: Vec<usize> = (0..12).map(|i| heard(i, b"anyone")).collect();
    assert_eq!(got[4..8], [0; 4]);
    assert_eq!(got.iter().sum::<usize>(), 30, "{got:?}");
    assert!(
        got.iter().filter(|count| **count > 0).count() > 3,
        "{got:?}"
    );
    say(5, Far::Near, b"near");
    network.run(3);
    let near: usize = (0..12).map(|i| heard(i, b"near")).sum();
    assert!(near > 0 && (4..8).all(|i| heard(i, b"near") == 0));
}

#[test]
fn machines_of_a_cell_talk_and_nobody_else_does() {
    // Two cells of one fleet: devices 0 and 1, and device 2.
    let mut network = cells(&[2, 1], true);
    let talkers: Vec<Talker> = (0..3).map(|_| Talker::default()).collect();
    for (i, talker) in talkers.iter().enumerate() {
        network.device(i).set_machine(Box::new(talker.clone()));
    }
    let names: Vec<hs_device::Member> = (0..3)
        .map(|i| {
            network.devices[i].1.pairing_code().identity.0[..8]
                .try_into()
                .unwrap()
        })
        .collect();
    network.run(20);
    assert_eq!(talkers[0].0.borrow().cell.me, names[0]);
    assert_eq!(talkers[0].0.borrow().cell.others, [(names[1], true)]);
    assert_eq!(talkers[2].0.borrow().cell.others, []);

    let long = vec![7; hs_device::MAX_MACHINE_MESSAGE];
    talkers[0].0.borrow_mut().to_say = vec![(names[1], long.clone()), (names[2], vec![1])];
    talkers[2].0.borrow_mut().to_say = vec![(names[0], vec![2])];
    network.run(2);
    assert_eq!(talkers[1].0.borrow().heard, [(names[0], long)]);
    assert!(
        talkers[0].0.borrow().heard.is_empty(),
        "not from another cell"
    );
    assert!(talkers[2].0.borrow().heard.is_empty(), "nor to one");

    // One that is switched off is told of as such.
    network.unplugged = vec![addr(22)];
    network.run(120);
    assert_eq!(talkers[0].0.borrow().cell.others, [(names[1], false)]);
}

#[test]
fn one_that_only_helps_decides_nothing_and_is_not_missed() {
    // Two printers, and a camera that looks at one of them.
    let mut network = cells(&[3], true);
    let talkers: Vec<Talker> = (0..3).map(|_| Talker::default()).collect();
    for (i, talker) in talkers.iter().enumerate() {
        network.device(i).set_machine(Box::new(talker.clone()));
    }
    let who: Vec<Fingerprint> = (0..3)
        .map(|i| network.devices[i].1.pairing_code().identity)
        .collect();
    let names: Vec<hs_device::Member> = who.iter().map(|w| w.0[..8].try_into().unwrap()).collect();
    let roster = hs_card::Roster {
        cell: 0,
        serial: 2,
        members: who.clone(),
        helpers: vec![who[2]],
    };
    let roster = ask(Ask::Roster(&fleet_key().sign_roster(&roster)));
    assert_eq!(network.device(0).request(&roster), said(Status::OK));
    network.run(30);
    let cell = |i: usize| talkers[i].0.borrow().cell.clone();
    assert_eq!(cell(0).others, [(names[1], true)]);
    assert_eq!(cell(0).helpers, [(names[2], true)]);
    let mut both = vec![(names[0], true), (names[1], true)];
    both.sort_unstable();
    assert_eq!(cell(2).others, both);
    assert_eq!(cell(2).helpers, []);
    talkers[0].0.borrow_mut().to_say = vec![(names[2], vec![1])];
    talkers[2].0.borrow_mut().to_say = vec![(names[1], vec![2])];
    network.run(2);
    assert_eq!(talkers[2].0.borrow().heard, [(names[0], vec![1])]);
    assert_eq!(talkers[1].0.borrow().heard, [(names[2], vec![2])]);

    // It leads nobody and hands out nothing, and the two agree with it off.
    let leads = leaders(&mut network);
    assert!(leads[0] == leads[1] && leads[0] < Some(2), "{leads:?}");
    for _ in 0..5 {
        let asked = ask(post(b"by itself"));
        let answer = network.device(2).request_from(Some(&printer(1)), &asked);
        assert_ne!(answer, said(Status::OK));
        network.run(1);
    }
    network.unplugged = vec![addr(23)];
    network.run(120);
    assert_eq!(cell(0).helpers, [(names[2], false)]);
    let leader = leaders(&mut network)[0].expect("a leader");
    assert_eq!(
        settle(&mut network, leader, printer(1), &ask(post(b"benchy"))),
        said(Status::OK)
    );

    // All of them know it again after a restart.
    let kept = network.device(0).fleet_bytes();
    assert!(kept.len() <= hs_device::FLEET_BYTES);
}

#[test]
fn a_new_roster_goes_from_one_device_to_the_rest() {
    let mut network = cells(&[3], true);
    let talkers: Vec<Talker> = (0..3).map(|_| Talker::default()).collect();
    for (i, talker) in talkers.iter().enumerate() {
        network.device(i).set_machine(Box::new(talker.clone()));
    }
    network.run(30);
    let others = |i: usize| talkers[i].0.borrow().cell.others.len();
    assert_eq!([others(0), others(1), others(2)], [2, 2, 2]);

    // The owner reaches one device only, takes the third out, and one packet
    // in three is lost.
    let key = fleet_key();
    let two: Vec<Fingerprint> = (0..2)
        .map(|i| network.devices[i].1.pairing_code().identity)
        .collect();
    let mut count = 0;
    network.lose = Box::new(move |_, _| {
        count += 1;
        count % 3 == 0
    });
    let roster = roster_request(&key, 0, 2, &two);
    assert_eq!(network.device(0).request(&roster), said(Status::OK));
    network.run(180);
    assert_eq!([others(0), others(1), others(2)], [1, 1, 0]);
    // It does not take it again, nor an older one.
    assert_eq!(network.device(1).request(&roster), said(Status::BAD_CARD));
}

/// The next device goes into another cell, and only it is told: the one that is there already
/// hears of it from the newcomer, which has to find it first.
#[test]
fn a_cell_grows_when_only_the_new_one_is_told() {
    let mut network = cells(&[2, 1, 1], false);
    let talkers: Vec<Talker> = (0..4).map(|_| Talker::default()).collect();
    for (i, talker) in talkers.iter().enumerate() {
        network.device(i).set_machine(Box::new(talker.clone()));
    }
    network.run(60);
    let key = fleet_key();
    let members = [2, 3].map(|i: usize| network.devices[i].1.pairing_code().identity);
    let card = card_for(&network.devices[3].1, &key, 1);
    let from = start(&network.devices[0].1, addr(21));
    let request = join(&key, &card, Some(&from));
    assert_eq!(network.device(3).request(&request), said(Status::OK));
    let roster = roster_request(&key, 1, 2, &members);
    assert_eq!(network.device(3).request(&roster), said(Status::OK));
    network.run(60);
    for (i, other) in [(2, 1), (3, 0)] {
        let other = members[other].0[..8].try_into().unwrap();
        assert_eq!(talkers[i].0.borrow().cell.others, [(other, true)], "{i}");
    }
}
