//! Devices of one cell reaching each other by radio when there is no network
//! between them, over simulated air: a packet arrives if the other radio is on
//! the same channel at that moment.

mod asking;

use std::cell::Cell;
use std::net::SocketAddr;

use asking::{Ask, Item, Status, ask, join, said, told};
use hs_crypto::identity::Fingerprint;
use hs_device::near::{EVERYONE, MAX_PACKET};
use hs_device::{Address, Device, Instant, Network, State};
use hs_provision::{Hostname, Ssid, WifiSecret};

const SECOND: u64 = 1_000_000;
const START: u64 = 5 * SECOND;
const UNIX: u64 = 1_765_000_000;

thread_local! {
    static DRAWN: Cell<u64> = const { Cell::new(1) };
}

/// Different every time it is called, the same in every run.
fn draw() -> u32 {
    DRAWN.with(|drawn| {
        let n = drawn
            .get()
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        drawn.set(n);
        (n >> 33) as u32
    })
}

fn entropy(dest: &mut [u8]) {
    for byte in dest {
        *byte = draw() as u8;
    }
}

fn fleet_key(seed: u8) -> hs_card::FleetKey {
    hs_card::FleetKey::from_seed(&[seed; 32])
}

struct Unit {
    device: Device<SocketAddr>,
    ip: SocketAddr,
    mac: [u8; 6],
    /// The access point is there for it.
    online: bool,
    channel: u8,
    /// Its radio reaches the others'.
    in_range: bool,
    /// It has power.
    on: bool,
}

/// A packet by radio, on its way.
struct Flying {
    /// When it has arrived.
    at: Instant,
    from: usize,
    mac: [u8; 6],
    to: [u8; 6],
    channel: u8,
    packet: Vec<u8>,
}

struct World {
    now: Instant,
    units: Vec<Unit>,
    air: Vec<Flying>,
    /// Until when each channel is taken by what is being sent on it.
    taken: [u64; 14],
    /// The access point's channel.
    channel: u8,
    /// Of a hundred packets by radio, how many are lost.
    lost: u32,
    /// Packets sent by radio, and over the network.
    by_radio: usize,
    by_network: usize,
}

fn fresh(root: u8, stored: Option<&[u8]>, now: Instant) -> Device<SocketAddr> {
    let new = State {
        network: Some(Network {
            ssid: Ssid::new(b"Attic Network").unwrap(),
            secret: WifiSecret::new(b"correct horse battery").unwrap(),
            hostname: Hostname::new(&format!("greenhouse-{root}")).unwrap(),
        }),
        users: vec![Fingerprint([5; 32])],
        ..State::default()
    }
    .to_bytes();
    let stored = Some(stored.unwrap_or(&new));
    let mut device = Device::new(&[root; 32], stored, b"<p>app</p>", entropy, 1);
    device.set_radio(true);
    device.set_unix_time(now, UNIX + now.as_micros() / SECOND);
    device
}

impl World {
    /// A cell of `n` devices, all on the network.
    fn new(n: u8) -> Self {
        let now = Instant::from_micros(START);
        let key = fleet_key(42);
        let mut units: Vec<Unit> = (0..n)
            .map(|i| Unit {
                device: fresh(1 + i, None, now),
                ip: SocketAddr::from(([192, 168, 1, 21 + i], 443)),
                mac: [2, 0, 0, 0, 0, 1 + i],
                online: true,
                channel: 3,
                in_range: true,
                on: true,
            })
            .collect();
        let codes: Vec<_> = units
            .iter()
            .map(|unit| (unit.device.pairing_code().clone(), unit.ip))
            .collect();
        let roster = key.sign_roster(&hs_card::Roster {
            cell: 7,
            serial: 1,
            members: codes.iter().map(|(code, _)| code.identity).collect(),
            helpers: Vec::new(),
        });
        for (i, unit) in units.iter_mut().enumerate() {
            let card = key.sign_card(&hs_card::Card {
                identity: codes[i].0.identity,
                transport: codes[i].0.transport.0,
                signer: [0; 32],
                cell: 7,
                issued: UNIX * 1000,
            });
            for (code, at) in codes
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|x| x.1)
            {
                let SocketAddr::V4(v4) = at else {
                    unreachable!()
                };
                let mut start = code.identity.0.to_vec();
                start.extend_from_slice(&code.transport.0);
                start.extend_from_slice(&v4.ip().octets());
                start.extend_from_slice(&v4.port().to_be_bytes());
                let request = join(&key, &card, Some(&start));
                assert_eq!(unit.device.request(&request), said(Status::OK));
            }
            assert_eq!(
                unit.device.request(&ask(Ask::Roster(&roster))),
                said(Status::OK)
            );
        }
        let mut world = Self {
            now,
            units,
            air: Vec::new(),
            taken: [0; 14],
            channel: 3,
            lost: 0,
            by_radio: 0,
            by_network: 0,
        };
        for i in 0..world.units.len() {
            world.join(i);
        }
        world
    }

    fn join(&mut self, i: usize) {
        let (channel, now) = (self.channel, self.now);
        let unit = &mut self.units[i];
        unit.online = true;
        unit.channel = channel;
        let SocketAddr::V4(v4) = unit.ip else {
            unreachable!()
        };
        unit.device.on_channel(channel);
        unit.device.network_joined(now, v4.ip().octets(), v4.port());
    }

    fn lose_network(&mut self, i: usize) {
        self.units[i].online = false;
        self.units[i].device.network_lost(self.now);
    }

    /// Off and on again, with what it had in flash.
    fn restart(&mut self, i: usize, online: bool) {
        let now = self.now;
        let old = &self.units[i].device;
        let (state, store, fleet) = (old.state().to_bytes(), old.store_bytes(), old.fleet_bytes());
        let mut device = fresh(1 + i as u8, Some(&state), now);
        assert!(device.restore_store(&store));
        assert!(device.restore_fleet(&fleet));
        self.units[i].device = device;
        self.units[i].online = online;
        if online {
            self.join(i);
        }
    }

    fn run(&mut self, seconds: u64) {
        self.until(seconds, |_| false);
    }

    /// Runs until `done`, for at most `seconds`; how many milliseconds it took.
    fn until(&mut self, seconds: u64, done: impl Fn(&Self) -> bool) -> Option<u64> {
        let start = self.now.as_micros();
        while self.now.as_micros() < start + seconds * SECOND {
            self.step();
            self.now = self.now.add_us(10_000);
            if done(self) {
                return Some((self.now.as_micros() - start) / 1000);
            }
        }
        None
    }

    fn step(&mut self) {
        let now = self.now;
        self.land();
        for unit in self.units.iter_mut().filter(|unit| unit.on) {
            unit.device.hosting(now);
            if !unit.online
                && let Some(channel) = unit.device.tune(now)
            {
                unit.channel = channel;
            }
            if unit
                .device
                .poll_timeout()
                .is_some_and(|due| due.as_micros() <= now.as_micros())
            {
                unit.device.handle_timeout(now);
            }
        }
        for _ in 0..10_000 {
            let mut moved = false;
            for i in 0..self.units.len() {
                let mut buf = [0u8; 1500];
                while self.units[i].on
                    && let Some((n, to)) = self.units[i].device.poll_udp(now, &mut buf)
                {
                    moved = true;
                    self.carry(i, to, &buf[..n]);
                }
            }
            if !moved {
                return;
            }
        }
        panic!("they never stop talking");
    }

    fn carry(&mut self, from: usize, to: SocketAddr, packet: &[u8]) {
        let now = self.now;
        let sender = &self.units[from];
        let (ip, mac, channel) = (sender.ip, sender.mac, sender.channel);
        let (online, in_range) = (sender.online, sender.in_range);
        let Some(target) = to.radio() else {
            self.by_network += 1;
            if online
                && let Some(unit) = self.units.iter_mut().find(|unit| unit.ip == to)
                && unit.online
                && unit.on
            {
                unit.device.handle_udp(now, ip, &mut packet.to_vec());
            }
            return;
        };
        self.by_radio += 1;
        assert!(packet.len() <= MAX_PACKET, "{} bytes", packet.len());
        if !in_range {
            return;
        }
        // A megabit a second, one packet at a time, and what is around it.
        let airtime = (packet.len() as u64 + 60) * 8 + 500;
        let taken = &mut self.taken[usize::from(channel)];
        *taken = now.as_micros().max(*taken) + airtime;
        // A handshake takes a chip a quarter of a second in all.
        let thought = if packet[0] & 0x40 != 0 { 30_000 } else { 0 };
        self.air.push(Flying {
            at: Instant::from_micros(*taken + thought),
            from,
            mac,
            to: target,
            channel,
            packet: packet.to_vec(),
        });
    }

    /// What has arrived by radio goes to those that are there now.
    fn land(&mut self) {
        let now = self.now;
        let (landed, flying) = std::mem::take(&mut self.air)
            .into_iter()
            .partition(|flying| flying.at.as_micros() <= now.as_micros());
        self.air = flying;
        let mut landed: Vec<Flying> = landed;
        landed.sort_by_key(|flying| flying.at.as_micros());
        for flying in landed {
            for (i, unit) in self.units.iter_mut().enumerate() {
                let heard = i != flying.from
                    && unit.on
                    && unit.in_range
                    && unit.channel == flying.channel
                    && (flying.to == EVERYONE || flying.to == unit.mac)
                    && draw() % 100 >= self.lost;
                if heard {
                    let from = SocketAddr::from_radio(flying.mac).unwrap();
                    unit.device
                        .handle_udp(now, from, &mut flying.packet.clone());
                }
            }
        }
    }

    /// Whether each device has every other up.
    fn all_up(&self) -> bool {
        self.units
            .iter()
            .filter(|unit| unit.on)
            .all(|unit| unit.device.peers(self.now).iter().all(|peer| peer.up))
    }

    fn near(&self) -> Vec<usize> {
        let near = |unit: &Unit| unit.device.near(self.now);
        self.units.iter().map(near).collect()
    }

    fn set(&mut self, i: usize, value: &[u8]) {
        let key = b"cell/note";
        let request = ask(Ask::Set(Item { key, value }));
        assert_eq!(self.units[i].device.request(&request), said(Status::OK));
    }

    fn get(&mut self, i: usize) -> Vec<u8> {
        let answer = self.units[i].device.request(&ask(Ask::Get(b"cell/note")));
        if answer == said(Status::NOT_FOUND) {
            return Vec::new();
        }
        told!(Value, &answer).to_vec()
    }

    fn leader(&mut self, i: usize) -> Option<Vec<u8>> {
        let answer = self.units[i].device.request(&ask(Ask::Leader));
        let leader = told!(Leader, &answer).identity.to_vec();
        (!leader.is_empty()).then_some(leader)
    }

    fn agree(&mut self) -> bool {
        let first = self.leader(0);
        first.is_some() && (1..self.units.len()).all(|i| self.leader(i) == first)
    }
}

#[test]
fn a_radio_address_is_an_address_like_any_other() {
    let mac = [0x7c, 0xdf, 0xa1, 0xff, 0xfe, 0x09];
    let at = SocketAddr::from_radio(mac).unwrap();
    assert_eq!((at.radio(), at.ipv4()), (Some(mac), None));
    let everyone = SocketAddr::from_radio(EVERYONE).unwrap();
    assert_eq!(everyone.radio(), Some(EVERYONE));
    let other = SocketAddr::from(([192, 168, 1, 2], 443));
    assert_eq!(
        (other.radio(), other.ipv4()),
        (None, Some(([192, 168, 1, 2], 443)))
    );
}

#[test]
fn while_the_network_is_there_the_radio_is_silent() {
    let mut world = World::new(3);
    world.run(600);
    assert!(world.all_up());
    assert_eq!((world.by_radio, world.near()), (0, vec![0, 0, 0]));
}

#[test]
fn when_the_access_point_goes_the_cell_goes_on_by_radio() {
    let mut world = World::new(3);
    world.run(10);
    assert!(world.agree());
    let leader = world.leader(0);
    for i in 0..3 {
        world.lose_network(i);
    }
    let took = world.until(10, |world| world.near() == [2, 2, 2]);
    assert!(took.is_some_and(|ms| ms < 1000), "{took:?} ms");
    // So soon that nobody missed the leader.
    world.run(5);
    assert!(world.agree());
    assert_eq!(world.leader(0), leader);
    // What one writes, the others have.
    world.set(1, b"by radio");
    world.run(2);
    assert_eq!(
        (world.get(0), world.get(2)),
        (b"by radio".to_vec(), b"by radio".to_vec())
    );
    // For hours, keys renewed and all.
    world.run(2 * 3600);
    assert_eq!(world.near(), [2, 2, 2]);
    assert!(world.agree() && world.all_up());

    // Back on the network, wherever each is on it.
    for i in 0..3 {
        world.join(i);
    }
    let took = world.until(10, |world| world.near() == [0, 0, 0]);
    assert!(took.is_some_and(|ms| ms < 1000), "{took:?} ms");
    world.by_radio = 0;
    world.set(2, b"over the network");
    world.run(300);
    assert_eq!(world.get(0), b"over the network");
    assert!(world.all_up() && world.agree());
    assert_eq!(world.by_radio, 0);
}

#[test]
fn one_out_of_the_access_points_reach_stays_with_the_others() {
    let mut world = World::new(4);
    world.run(10);
    world.lose_network(2);
    let took = world.until(30, |world| world.near() == [1, 1, 3, 1]);
    assert!(
        took.is_some_and(|ms| ms < 5000),
        "{took:?} ms: {:?}",
        world.near()
    );
    world.set(2, b"still here");
    world.run(3);
    for i in [0, 1, 3] {
        assert_eq!(world.get(i), b"still here");
    }
    world.run(3600);
    assert!(world.all_up() && world.agree());
    // The others still use the network among themselves.
    assert_eq!(world.near(), [1, 1, 3, 1]);
    world.join(2);
    world.run(5);
    assert_eq!(world.near(), [0, 0, 0, 0]);
}

#[test]
fn after_a_power_cut_that_took_the_access_point_too_they_find_each_other() {
    // No keys, no network, and no idea what channel it was on.
    let mut world = World::new(3);
    world.run(10);
    world.set(0, b"before");
    world.run(2);
    for i in 0..3 {
        world.restart(i, false);
    }
    let took = world.until(60, |world| world.near() == [2, 2, 2]);
    assert!(took.is_some(), "{:?}", world.near());
    world.run(10);
    assert!(world.agree());
    assert_eq!(world.get(2), b"before");
}

#[test]
fn one_that_restarts_out_of_reach_finds_the_channel_the_others_are_on() {
    let mut world = World::new(2);
    world.run(10);
    world.restart(1, false);
    let took = world.until(300, |world| world.near() == [1, 1]);
    assert!(took.is_some(), "{:?}", world.near());
}

#[test]
fn a_device_that_does_not_know_the_date_is_let_in_by_radio() {
    let mut world = World::new(2);
    world.run(5);
    for i in 0..2 {
        world.restart(i, false);
        let old = &world.units[i].device;
        let (state, fleet) = (old.state().to_bytes(), old.fleet_bytes());
        let mut device = Device::new(&[1 + i as u8; 32], Some(&state), b"", entropy, 1);
        device.set_radio(true);
        assert!(device.restore_fleet(&fleet));
        world.units[i].device = device;
    }
    let took = world.until(60, |world| world.near() == [1, 1]);
    assert!(took.is_some(), "{:?}", world.near());
}

#[test]
fn a_fifth_of_the_packets_lost_is_no_obstacle() {
    let mut world = World::new(3);
    world.run(10);
    world.lost = 20;
    for i in 0..3 {
        world.lose_network(i);
    }
    let took = world.until(60, |world| world.near() == [2, 2, 2]);
    assert!(took.is_some(), "{:?}", world.near());
    world.set(0, b"through the noise");
    world.run(60);
    assert_eq!(world.get(1), b"through the noise");
    assert_eq!(world.get(2), b"through the noise");
    world.run(3600);
    assert!(world.all_up() && world.agree(), "{:?}", world.near());
}

#[test]
fn one_that_the_access_point_keeps_from_the_others_is_reached_by_radio() {
    // On the network as far as it can tell, and nothing gets through: a
    // guest network, say.
    let mut world = World::new(2);
    world.run(10);
    world.units[1].online = false;
    world.run(120);
    assert_eq!(world.near(), [1, 1]);
    assert!(world.all_up());
    // It is tried over the network again now and then.
    world.units[1].online = true;
    world.run(130);
    assert_eq!(world.near(), [0, 0]);
}

#[test]
fn a_device_switched_off_is_called_for_less_and_less() {
    let mut world = World::new(2);
    world.run(10);
    world.units[1].on = false;
    world.run(600);
    world.by_radio = 0;
    world.run(3600);
    // About once a minute, a hello and a nudge.
    assert!((60..=130).contains(&world.by_radio), "{}", world.by_radio);
    world.units[1].on = true;
    world.run(120);
    assert!(world.all_up());
}

#[test]
fn a_stranger_gets_no_connection_by_radio() {
    // Somebody near opens connections, while all is well. (Its first packet is
    // made by a device that dials this one over a network.)
    let mut world = World::new(2);
    world.run(10);
    let mut dialler = World::new(2);
    let to = world.units[0].ip;
    let mut packet = [0u8; 1500];
    let mut first = None;
    while first.is_none() {
        let now = dialler.now;
        for unit in &mut dialler.units {
            unit.device.handle_timeout(now);
            while let Some((n, _)) = unit.device.poll_udp(now, &mut packet) {
                first = (n >= 1200).then(|| packet[..n].to_vec()).or(first);
            }
        }
        dialler.now = now.add_us(10_000);
    }
    let (first, now) = (first.unwrap(), world.now);
    let from = SocketAddr::from_radio([6; 6]).unwrap();
    let device = &mut world.units[0].device;
    device.handle_udp(now, from, &mut first.clone());
    assert_eq!(device.connections(), 0);
    // The same from the network, as it was meant, opens one.
    let elsewhere = SocketAddr::from(([192, 168, 1, 99], 443));
    assert_ne!(elsewhere, to);
    device.handle_udp(now, elsewhere, &mut first.clone());
    assert_eq!(device.connections(), 1);
    world.run(15);
    assert_eq!(world.units[0].device.connections(), 0);

    // And a stranger's nudge is nobody's.
    let mut nudge = vec![0u8; 9];
    nudge[8] = 7;
    world.units[0]
        .device
        .handle_udp(world.now, from, &mut nudge);
    world.run(5);
    assert_eq!(world.by_radio, 0);
}

#[test]
fn the_owner_can_turn_it_off_and_see_who_is_reached_that_way() {
    let mut world = World::new(2);
    world.run(5);
    let by_radio = |world: &mut World| {
        let answer = world.units[0].device.request(&ask(Ask::Peers));
        let peers = told!(Peers, &answer);
        peers
            .peer
            .iter()
            .map(|peer| (peer.up, peer.by_radio))
            .collect::<Vec<_>>()
    };
    assert_eq!(by_radio(&mut world), [(true, false)]);
    world.lose_network(1);
    world.run(5);
    assert_eq!(by_radio(&mut world), [(true, true)]);

    // Off, on either: neither sends or takes anything by radio.
    let device = &mut world.units[0].device;
    let off = ask(Ask::SetNearby(false));
    assert_eq!(
        device.request_from(Some(&Fingerprint([6; 32])), &off),
        said(Status::NOT_OWNER)
    );
    assert_eq!(device.request(&off), said(Status::OK));
    let nearby = |device: &mut Device<SocketAddr>| {
        let answer = device.request(&ask(Ask::Nearby));
        let nearby = told!(Nearby, &answer);
        (nearby.can, nearby.on)
    };
    assert_eq!(nearby(device), (true, false));
    world.run(120);
    assert_eq!(by_radio(&mut world), [(false, false)]);
    assert_eq!(world.units[1].device.request(&off), said(Status::OK));
    world.run(1);
    world.by_radio = 0;
    world.run(300);
    assert_eq!(
        (world.by_radio, by_radio(&mut world)),
        (0, vec![(false, false)])
    );
    // It is kept over a restart.
    world.restart(0, true);
    assert_eq!(nearby(&mut world.units[0].device), (true, false));

    for unit in &mut world.units {
        let on = ask(Ask::SetNearby(true));
        assert_eq!(unit.device.request(&on), said(Status::OK));
    }
    assert!(world.until(60, |world| world.near() == [1, 1]).is_some());
}

/// How long finding each other takes, by luck: `cargo test --release -p
/// hs-device --test nearby -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement"]
fn how_long_it_takes() {
    for (what, n, power_cut) in [
        ("the access point goes, 3 devices", 3, false),
        ("the access point goes, 8 devices", 8, false),
        ("a power cut, 2 devices", 2, true),
        ("a power cut, 3 devices", 3, true),
        ("a power cut, 8 devices", 8, true),
    ] {
        let mut took: Vec<u64> = (0..40)
            .map(|round| {
                let mut world = World::new(n);
                world.run(20 + round);
                world.lost = 5;
                for i in 0..usize::from(n) {
                    // Not all at the same moment.
                    if power_cut {
                        world.restart(i, false);
                    } else {
                        world.lose_network(i);
                    }
                    world.until(1, |world| world.now.as_micros() % 170_000 == 0);
                }
                let all = usize::from(n) - 1;
                let near = |world: &World| world.near().iter().all(|&near| near == all);
                world.until(900, near).unwrap_or(u64::MAX)
            })
            .collect();
        took.sort_unstable();
        println!("{what}: {} ms, at worst {} ms", took[20], took[39]);
    }
}

/// Two that make their own Wi-Fi cannot go looking: they stay on the channel the
/// network was on, and the others come to them there.
#[test]
fn those_that_make_their_own_wifi_stay_where_they_are() {
    let mut world = World::new(4);
    world.until(60, World::all_up).unwrap();
    for unit in &mut world.units[2..] {
        unit.device.set_hosting(true);
        let on = ask(Ask::SetOwnWifi(true));
        assert_eq!(asking::status(&unit.device.request(&on)), Status::OK);
    }
    for i in 0..4 {
        world.lose_network(i);
    }
    world.until(30, World::all_up).unwrap();
    world.run(120);
    let hosting = |world: &mut World, i: usize| {
        let now = world.now;
        world.units[i].device.hosting(now)
    };
    assert_eq!(hosting(&mut world, 1), None);
    assert_eq!(hosting(&mut world, 2), Some(3));
    assert!(world.all_up());
    // Power cuts: those that come back know no channel, and neither did the ones that
    // make their own Wi-Fi, which are then on the usual one.
    for i in 0..4 {
        world.restart(i, false);
        world.units[i].device.set_hosting(i >= 2);
    }
    world.run(61);
    world
        .until(400, |world| {
            let there = world.all_up();
            there && world.units.iter().all(|unit| unit.channel == 6)
        })
        .expect("all come to the usual channel");
    assert_eq!(hosting(&mut world, 3), Some(6));
    let before = world.now;
    world.until(120, |world| {
        assert!(world.units[2..].iter().all(|unit| unit.channel == 6));
        world.now.since(before) > 100 * SECOND
    });
}
