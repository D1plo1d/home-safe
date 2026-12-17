//! Devices of one cluster finding and keeping in touch with one another,
//! over a simulated network.

use std::cell::Cell;
use std::net::SocketAddr;

use hs_crypto::identity::Fingerprint;
use hs_device::app::{
    ADDRESS_IPV4, OP_CONTACT, OP_DELETE, OP_FLEET, OP_FORGET, OP_GET, OP_INTRODUCE, OP_LEADER,
    OP_LIST, OP_PEERS, OP_REVOKE, OP_SET, STATUS_BAD_CARD, STATUS_NOT_FOUND, STATUS_NOT_OWNER,
    STATUS_OK, STATUS_TOO_LARGE,
};
use hs_device::app::{
    OP_CLAIM, OP_DONE, OP_POST, OP_RENEW, STATUS_NOT_LEADER, STATUS_NOT_YET, STATUS_TAKEN,
};
use hs_device::{Action, Device, Instant, Network, State};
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

/// The request the owner's browser sends to introduce `other`, at `at`.
fn introduction(other: &Device<SocketAddr>, at: SocketAddr) -> Vec<u8> {
    let code = other.pairing_code();
    let SocketAddr::V4(v4) = at else {
        unreachable!()
    };
    let mut request = vec![OP_INTRODUCE];
    request.extend_from_slice(&code.identity.0);
    request.extend_from_slice(&code.transport.0);
    request.extend_from_slice(&[ADDRESS_IPV4]);
    request.extend_from_slice(&v4.port().to_be_bytes());
    request.push(4);
    request.extend_from_slice(&v4.ip().octets());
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

/// Two devices, each introduced to the other by the owner.
fn pair() -> Network2 {
    let now = Instant::from_micros(START);
    let mut a = device(1, "greenhouse-1", addr(21), now);
    let mut b = device(2, "greenhouse-2", addr(22), now);
    assert_eq!(a.request(&introduction(&b, addr(22))), [STATUS_OK]);
    assert_eq!(b.request(&introduction(&a, addr(21))), [STATUS_OK]);
    Network2::new(vec![(addr(21), a), (addr(22), b)])
}

#[test]
fn introduced_devices_link_up_and_stay_up() {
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
    let peers = network.device(0).request(&[OP_PEERS]);
    assert_eq!(peers[0], STATUS_OK);
    assert_eq!(peers.len(), 1 + 40);
    let b = network.devices[1].1.pairing_code().identity;
    assert_eq!(&peers[1..33], &b.0);
    assert_eq!(&peers[33..], &[1, 1, 192, 168, 1, 22, 1, 187]);
}

#[test]
fn a_device_talks_only_to_peers_it_was_introduced_to() {
    // B has been introduced to A; A knows nothing of B.
    let now = Instant::from_micros(START);
    let a = device(1, "greenhouse-1", addr(21), now);
    let mut b = device(2, "greenhouse-2", addr(22), now);
    assert_eq!(b.request(&introduction(&a, addr(21))), [STATUS_OK]);
    let mut network = Network2::new(vec![(addr(21), a), (addr(22), b)]);
    network.run(120);
    assert_eq!(network.up(1), [false], "a refuses b's handshake");
    assert!(network.devices[0].1.peers(network.now).is_empty());
    // B keeps trying, but less and less often: five, ten, twenty, forty
    // seconds apart. Each try is a short QUIC handshake of a dozen or so
    // packets.
    assert!(network.sent[1] < 120, "b sent {}", network.sent[1]);
}

#[test]
fn only_the_owner_introduces() {
    // `Device::request` acts for the owner. A device that nobody owns has
    // no owner to act for, and introduces nobody.
    let now = Instant::from_micros(START);
    let b = device(2, "greenhouse-2", addr(22), now);
    let unowned = State::default().to_bytes();
    let mut nobody = Device::<SocketAddr>::new(&[9; 32], Some(&unowned), b"", entropy, 1);
    assert_eq!(
        nobody.request(&introduction(&b, addr(22))),
        [STATUS_NOT_OWNER]
    );
    assert!(nobody.state().peers.is_empty());
}

#[test]
fn a_peer_that_restarts_is_back_within_seconds() {
    let mut network = pair();
    network.run(3);
    let stored = network.device(1).state().to_bytes();
    // B loses power, and comes back a minute later knowing nothing of the
    // keys it had.
    network.unplugged.push(addr(22));
    network.run(60);
    let now = network.now;
    network.devices[1].1 = restart(2, &stored, addr(22), now, 1);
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

#[test]
fn a_forgotten_peer_is_not_spoken_to() {
    let mut network = pair();
    network.run(3);
    let b = network.devices[1].1.pairing_code().identity;
    let mut forget = vec![OP_FORGET];
    forget.extend_from_slice(&b.0);
    assert_eq!(network.device(0).request(&forget), [STATUS_OK]);
    assert!(network.device(0).state().peers.is_empty());
    network.run(200);
    assert_eq!(network.up(1), [false], "b no longer hears from a");
}

fn set(key: &[u8], value: &[u8]) -> Vec<u8> {
    let mut request = vec![OP_SET, key.len() as u8];
    request.extend_from_slice(key);
    request.extend_from_slice(value);
    request
}

fn get(network: &mut Network2, index: usize, key: &[u8]) -> Option<Vec<u8>> {
    let mut request = vec![OP_GET];
    request.extend_from_slice(key);
    let response = network.device(index).request(&request);
    match response[0] {
        STATUS_OK => Some(response[1..].to_vec()),
        STATUS_NOT_FOUND => None,
        other => panic!("status {other}"),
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
        [STATUS_OK]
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
    let mut delete = vec![OP_DELETE];
    delete.extend_from_slice(b"porch/light");
    assert_eq!(network.device(1).request(&delete), [STATUS_OK]);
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
            [STATUS_OK]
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
    // B goes away; meanwhile A changes something else.
    network.unplugged.push(addr(22));
    network.device(0).request(&set(b"missed", b"while away"));
    network.run(30);
    let now = network.now;
    let mut b = restart(2, &stored, addr(22), now, 1);
    assert!(b.restore_store(&store));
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
    let mut list = vec![OP_LIST];
    list.extend_from_slice(b"lights/");
    let response = network.device(0).request(&list);
    let mut expected = vec![STATUS_OK];
    for (key, value) in [(&b"lights/path"[..], &b"off"[..]), (b"lights/porch", b"on")] {
        expected.push(key.len() as u8);
        expected.extend_from_slice(key);
        expected.extend_from_slice(&(value.len() as u16).to_be_bytes());
        expected.extend_from_slice(value);
    }
    assert_eq!(response, expected);

    // A key or value over the limits, or more than fits in a sector.
    assert_eq!(
        network.device(0).request(&set(&[b'k'; 65], b"v")),
        [STATUS_TOO_LARGE]
    );
    assert_eq!(
        network.device(0).request(&set(b"k", &[0; 513])),
        [STATUS_TOO_LARGE]
    );
    let mut refused = false;
    for i in 0..20u8 {
        match network.device(0).request(&set(&[b'f', i], &[0; 500]))[..] {
            [STATUS_OK] => {}
            [STATUS_TOO_LARGE] => {
                refused = true;
                break;
            }
            ref other => panic!("{other:?}"),
        }
    }
    assert!(refused);
    assert!(network.device(0).store_bytes().len() <= hs_device::MAX_STORE_BYTES);
}

#[test]
fn data_passes_through_a_device_between_two_that_were_not_introduced() {
    // A knows B, B knows C, A and C know nothing of each other.
    let now = Instant::from_micros(START);
    let mut a = device(1, "greenhouse-1", addr(21), now);
    let mut b = device(2, "greenhouse-2", addr(22), now);
    let mut c = device(3, "greenhouse-3", addr(23), now);
    assert_eq!(a.request(&introduction(&b, addr(22))), [STATUS_OK]);
    assert_eq!(b.request(&introduction(&a, addr(21))), [STATUS_OK]);
    assert_eq!(b.request(&introduction(&c, addr(23))), [STATUS_OK]);
    assert_eq!(c.request(&introduction(&b, addr(22))), [STATUS_OK]);
    let mut network = Network2::new(vec![(addr(21), a), (addr(22), b), (addr(23), c)]);
    network.run(3);
    network.device(0).request(&set(b"from-a", b"hello c"));
    network.device(2).request(&set(b"from-c", b"hello a"));
    network.run(3);
    assert_eq!(get(&mut network, 2, b"from-a"), Some(b"hello c".to_vec()));
    assert_eq!(get(&mut network, 0, b"from-c"), Some(b"hello a".to_vec()));
}

/// `n` devices, each introduced to every other: a cluster as the app makes
/// one.
fn mesh(n: u8) -> Network2 {
    let now = Instant::from_micros(START);
    let mut devices: Vec<(SocketAddr, Device<SocketAddr>)> = (0..n)
        .map(|i| {
            let at = addr(21 + i);
            (at, device(1 + i, &format!("greenhouse-{i}"), at, now))
        })
        .collect();
    for i in 0..devices.len() {
        for j in 0..devices.len() {
            if i != j {
                let request = introduction(&devices[j].1, devices[j].0);
                assert_eq!(devices[i].1.request(&request), [STATUS_OK]);
            }
        }
    }
    Network2::new(devices)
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
            let response = network.device(i).request(&[OP_LEADER]);
            assert_eq!(response[0], STATUS_OK);
            match response[9] {
                0 => None,
                1 => Some(i),
                _ => identities
                    .iter()
                    .position(|id| id.0[..] == response[10..42]),
            }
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

// Fleets: devices the owner never introduced to each other link on their
// membership cards.

fn fleet_key() -> hs_card::FleetKey {
    hs_card::FleetKey::from_seed(&[42; 32])
}

fn card_for(device: &Device<SocketAddr>, key: &hs_card::FleetKey) -> Vec<u8> {
    let code = device.pairing_code();
    key.sign_card(&hs_card::Card {
        identity: code.identity,
        transport: code.transport.0,
        cell: 0,
        issued: UNIX * 1000,
    })
}

fn fleet_request(key: &hs_card::FleetKey, card: &[u8]) -> Vec<u8> {
    let mut request = vec![OP_FLEET];
    request.extend_from_slice(key.public().as_bytes());
    request.extend_from_slice(card);
    request
}

fn join_fleet(device: &mut Device<SocketAddr>, key: &hs_card::FleetKey) {
    let card = card_for(device, key);
    assert_eq!(device.request(&fleet_request(key, &card)), [STATUS_OK]);
}

/// Two devices; only the first knows the second. `cards`: both are in a
/// fleet.
fn one_way(first: u8, second: u8, cards: bool) -> Network2 {
    let now = Instant::from_micros(START);
    let mut a = device(first, "barn-1", addr(21), now);
    let mut b = device(second, "barn-2", addr(22), now);
    if cards {
        join_fleet(&mut a, &fleet_key());
        join_fleet(&mut b, &fleet_key());
    }
    assert_eq!(a.request(&introduction(&b, addr(22))), [STATUS_OK]);
    Network2::new(vec![(addr(21), a), (addr(22), b)])
}

#[test]
fn only_the_owner_gives_a_card_and_only_this_devices_card_is_taken() {
    let now = Instant::from_micros(START);
    let mut a = device(1, "barn-1", addr(21), now);
    let b = device(2, "barn-2", addr(22), now);
    let key = fleet_key();
    let theirs = card_for(&b, &key);
    assert_eq!(a.request(&fleet_request(&key, &theirs)), [STATUS_BAD_CARD]);
    let other = hs_card::FleetKey::from_seed(&[43; 32]);
    let mine_other_fleet = card_for(&a, &other);
    assert_eq!(
        a.request(&fleet_request(&key, &mine_other_fleet)),
        [STATUS_BAD_CARD]
    );
    let mine = card_for(&a, &key);
    assert_eq!(
        a.request_from(Some(&Fingerprint([9; 32])), &fleet_request(&key, &mine)),
        [STATUS_NOT_OWNER]
    );
    assert_eq!(a.request(&fleet_request(&key, &mine)), [STATUS_OK]);
    assert_eq!(a.fleet(), Some((key.public().id(), 0)));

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
fn fleet_devices_link_though_introduced_only_one_way() {
    // Whichever of the two would dial.
    for (first, second) in [(1, 2), (2, 1)] {
        let mut network = one_way(first, second, true);
        network.run(3);
        network.device(0).request(&set(b"from-a", b"1"));
        network.device(1).request(&set(b"from-b", b"2"));
        network.run(60);
        assert_eq!(
            get(&mut network, 1, b"from-a"),
            Some(b"1".to_vec()),
            "{first}"
        );
        assert_eq!(
            get(&mut network, 0, b"from-b"),
            Some(b"2".to_vec()),
            "{first}"
        );
    }
}

#[test]
fn without_cards_a_one_way_introduction_links_nothing() {
    for (first, second) in [(1, 2), (2, 1)] {
        let mut network = one_way(first, second, false);
        network.device(0).request(&set(b"from-a", b"1"));
        network.run(60);
        assert_eq!(get(&mut network, 1, b"from-a"), None);
    }
}

#[test]
fn a_revoked_device_is_cut_off() {
    let mut network = one_way(1, 2, true);
    // If B is the one that dials, A's nudges go unheeded twice before A
    // dials anyway.
    network.run(30);
    network.device(0).request(&set(b"before", b"1"));
    network.run(5);
    assert_eq!(get(&mut network, 1, b"before"), Some(b"1".to_vec()));

    // B let A in on its card; the owner revokes A's card on B.
    let key = fleet_key();
    let a = network.device(0).pairing_code().identity;
    let list = key.sign_revocations(&hs_card::Revocations {
        serial: 1,
        not_before: 0,
        revoked: vec![a],
    });
    let mut request = vec![OP_REVOKE];
    request.extend_from_slice(&list);
    assert_eq!(network.device(1).request(&request), [STATUS_OK]);
    // An older or equal list is not taken.
    assert_eq!(network.device(1).request(&request), [STATUS_BAD_CARD]);
    network.run(1);
    network.device(0).request(&set(b"after", b"2"));
    network.run(120);
    assert_eq!(get(&mut network, 1, b"after"), None);
}

/// A fleet larger than a device can be introduced to: each new device is
/// introduced only to the first, and they find the rest themselves.
#[test]
fn a_fleet_of_twelve_finds_itself_from_one_introduction_each() {
    let now = Instant::from_micros(START);
    let key = fleet_key();
    let mut devices: Vec<(SocketAddr, Device<SocketAddr>)> = (0..12u8)
        .map(|i| {
            let at = addr(21 + i);
            let mut device = device(1 + i, &format!("printer-{i}"), at, now);
            join_fleet(&mut device, &key);
            (at, device)
        })
        .collect();
    let first = introduction(&devices[0].1, devices[0].0);
    for (_, device) in devices.iter_mut().skip(1) {
        assert_eq!(device.request(&first), [STATUS_OK]);
    }
    let mut network = Network2::new(devices);
    network.run(180);
    for i in 0..12 {
        let links = network.device(i).fleet_links();
        assert!((1..=5).contains(&links), "device {i} keeps {links} links");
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
                "device {i} has device {j}'s value"
            );
        }
    }
}

/// Two cells of three: within each, the owner introduced every device to
/// every other, and each cell has its own leader. Between them, one device
/// was given a contact in the other cell; the fleet links the rest.
#[test]
fn cells_lead_themselves_and_share_through_the_fleet() {
    let now = Instant::from_micros(START);
    let key = fleet_key();
    let mut devices: Vec<(SocketAddr, Device<SocketAddr>)> = (0..6u8)
        .map(|i| {
            let at = addr(21 + i);
            let mut device = device(1 + i, &format!("shelf-{i}"), at, now);
            join_fleet(&mut device, &key);
            (at, device)
        })
        .collect();
    for cell in [0..3, 3..6] {
        for i in cell.clone() {
            for j in cell.clone() {
                if i != j {
                    let request = introduction(&devices[j].1, devices[j].0);
                    assert_eq!(devices[i].1.request(&request), [STATUS_OK]);
                }
            }
        }
    }
    let mut contact = introduction(&devices[0].1, devices[0].0);
    contact[0] = OP_CONTACT;
    assert_eq!(devices[3].1.request(&contact), [STATUS_OK]);
    // The contact is kept with the fleet.
    let kept = devices[3].1.fleet_bytes();
    assert!(kept.len() <= hs_device::FLEET_BYTES);
    let mut network = Network2::new(devices);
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

fn job(op: u8, id: &[u8]) -> Vec<u8> {
    let mut request = vec![op];
    if op == OP_POST {
        request.push(id.len() as u8);
    }
    request.extend_from_slice(id);
    request
}

/// Asks until the answer is not "not yet", for at most five seconds.
fn settle(network: &mut Network2, device: usize, who: Fingerprint, request: &[u8]) -> Vec<u8> {
    for _ in 0..50 {
        let answer = network.device(device).request_from(Some(&who), request);
        if answer[0] != STATUS_NOT_YET {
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
        .request_from(Some(&printer(1)), &job(OP_POST, b"benchy"));
    assert_eq!(answer[0], STATUS_NOT_LEADER);
    assert_eq!(
        answer[2..34],
        network.devices[leader].1.pairing_code().identity.0
    );

    assert_eq!(
        settle(&mut network, leader, printer(1), &job(OP_POST, b"benchy")),
        [STATUS_OK]
    );
    // Two printers ask at once: one gets it, the other is told it is taken.
    let first = network
        .device(leader)
        .request_from(Some(&printer(1)), &job(OP_CLAIM, b"benchy"));
    let second = network
        .device(leader)
        .request_from(Some(&printer(2)), &job(OP_CLAIM, b"benchy"));
    assert_eq!(first, [STATUS_NOT_YET]);
    assert_eq!(second[0], STATUS_TAKEN);
    let mine = settle(&mut network, leader, printer(1), &job(OP_CLAIM, b"benchy"));
    assert_eq!(mine[0], STATUS_OK);
    assert_eq!(
        settle(&mut network, leader, printer(2), &job(OP_CLAIM, b"benchy"))[0],
        STATUS_TAKEN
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
        settle(&mut network, leader, printer(2), &job(OP_DONE, b"benchy"))[0],
        STATUS_TAKEN
    );
    assert_eq!(
        settle(&mut network, leader, printer(1), &job(OP_DONE, b"benchy")),
        [STATUS_OK]
    );
    // Jobs are not written as ordinary data.
    assert_eq!(
        network.device(leader).request(&set(b"job/benchy", b"x"))[0],
        hs_device::app::STATUS_BAD_REQUEST
    );
}

#[test]
fn a_claim_outlives_its_leader_and_a_lapsed_one_opens_again() {
    let mut network = mesh(3);
    network.run(20);
    let leader = leader_of(&mut network);
    assert_eq!(
        settle(&mut network, leader, printer(1), &job(OP_POST, b"gear")),
        [STATUS_OK]
    );
    assert_eq!(
        settle(&mut network, leader, printer(1), &job(OP_CLAIM, b"gear"))[0],
        STATUS_OK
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
        settle(&mut network, next, printer(2), &job(OP_CLAIM, b"gear"))[0],
        STATUS_TAKEN
    );
    // The holder renews with the new leader.
    assert_eq!(
        settle(&mut network, next, printer(1), &job(OP_RENEW, b"gear"))[0],
        STATUS_OK
    );

    // The holder goes quiet: after thirty seconds the job is open again.
    network.run(35);
    assert_eq!(
        settle(&mut network, next, printer(2), &job(OP_CLAIM, b"gear"))[0],
        STATUS_OK
    );
}

#[test]
fn a_leader_cut_off_from_its_cell_hands_out_nothing() {
    let mut network = mesh(3);
    network.run(20);
    let leader = leader_of(&mut network);
    assert_eq!(
        settle(&mut network, leader, printer(1), &job(OP_POST, b"bracket")),
        [STATUS_OK]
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
            .request_from(Some(&printer(1)), &job(OP_CLAIM, b"bracket"));
        assert_ne!(answer[0], STATUS_OK);
        network.run_millis(200);
    }
}

#[test]
fn a_device_alone_hands_out_jobs_at_once() {
    let mut network = mesh(1);
    network.run(10);
    assert_eq!(
        settle(&mut network, 0, printer(1), &job(OP_POST, b"solo")),
        [STATUS_OK]
    );
    let claimed = network
        .device(0)
        .request_from(Some(&printer(1)), &job(OP_CLAIM, b"solo"));
    assert_eq!(claimed[0], STATUS_OK);
}
