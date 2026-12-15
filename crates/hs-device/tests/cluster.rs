//! Devices of one cluster finding and keeping in touch with one another,
//! over a simulated network.

use std::cell::Cell;
use std::net::SocketAddr;

use hs_crypto::identity::Fingerprint;
use hs_device::app::{
    ADDRESS_IPV4, OP_FORGET, OP_INTRODUCE, OP_PEERS, STATUS_NOT_OWNER, STATUS_OK,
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

/// Devices on one network. Packets arrive the instant they are sent,
/// unless a device is unplugged.
struct Network2 {
    now: Instant,
    devices: Vec<(SocketAddr, Device<SocketAddr>)>,
    unplugged: Vec<SocketAddr>,
    /// Packets each device has sent so far.
    sent: Vec<usize>,
}

impl Network2 {
    fn new(devices: Vec<(SocketAddr, Device<SocketAddr>)>) -> Self {
        Self {
            now: Instant::from_micros(START),
            sent: vec![0; devices.len()],
            devices,
            unplugged: Vec::new(),
        }
    }

    fn device(&mut self, index: usize) -> &mut Device<SocketAddr> {
        &mut self.devices[index].1
    }

    /// Runs the network for `seconds`, in steps of ten milliseconds.
    fn run(&mut self, seconds: u64) {
        let until = self.now.as_micros() + seconds * SECOND;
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
                    if self.unplugged.contains(&from) || self.unplugged.contains(&to) {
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

    // Ten minutes on, they are still up, and saying hello costs a packet
    // each way every thirty seconds, with no new handshake.
    let before = network.sent.clone();
    network.run(600);
    assert_eq!((network.up(0), network.up(1)), (vec![true], vec![true]));
    for (index, sent) in network.sent.iter().enumerate() {
        let packets = sent - before[index];
        assert!(
            (18..=22).contains(&packets),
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
