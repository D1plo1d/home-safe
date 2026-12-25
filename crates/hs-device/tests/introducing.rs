//! Setting up a new device through one that is near it, over simulated air. The
//! devices that are set up are on the owner's network, whose channel is theirs;
//! the new one has its own Wi-Fi on another, and only visits.

mod asking;

use std::cell::Cell;
use std::net::SocketAddr;

use asking::{Ask, Status, ask, join, said, told};
use hs_crypto::identity::Fingerprint;
use hs_device::near::MAX_PACKET;
use hs_device::proto::app::{Introduce, Introduction};
use hs_device::{Action, Address, Device, Instant, Showing, State, VISIT_MS};
use hs_provision::{
    Hostname, MAX_REQUEST_FRAME_LEN, ProvisionRequest, ProvisionStatus, ReplyOpener, Ssid,
    WifiSecret, seal_request,
};

const SECOND: u64 = 1_000_000;
const UNIX: u64 = 1_765_000_000;
const NETWORK: u8 = 9;
const OWN: u8 = 1;
const CHANNELS: [u8; 13] = [1, 6, 11, 2, 3, 4, 5, 7, 8, 9, 10, 12, 13];
const OWNER: Fingerprint = Fingerprint([5; 32]);

thread_local! {
    static DRAWN: Cell<u64> = const { Cell::new(1) };
}

fn entropy(dest: &mut [u8]) {
    for byte in dest {
        *byte = draw() as u8;
    }
}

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

struct Unit {
    device: Device<SocketAddr>,
    ip: [u8; 4],
    online: bool,
    /// Where it is while it is not visiting.
    channel: u8,
    visiting: Option<(u8, u64)>,
    /// When it has joined the network it was told to.
    joining: Option<u64>,
}

impl Unit {
    fn on(&self, now: Instant) -> u8 {
        match self.visiting {
            Some((channel, until)) if now.as_micros() < until => channel,
            _ => self.channel,
        }
    }
}

struct World {
    now: Instant,
    units: Vec<Unit>,
    /// Which units hear each other's radio.
    reach: fn(usize, usize) -> bool,
    /// Of a hundred packets by radio, how many are lost.
    lost: u32,
    /// The password is right.
    joins: bool,
    by_radio: usize,
}

/// A cell of `cell` devices on the network, and a new device, the last.
fn world(cell: u8, reach: fn(usize, usize) -> bool) -> World {
    let now = Instant::from_micros(5 * SECOND);
    let key = hs_card::FleetKey::from_seed(&[42; 32]);
    let stored = State {
        users: vec![OWNER],
        ..State::default()
    }
    .to_bytes();
    let mut units: Vec<Unit> = (0..=cell)
        .map(|i| {
            let new = i == cell;
            let stored = (!new).then_some(&stored[..]);
            let mut device = Device::new(&[1 + i; 32], stored, b"<p>app</p>", entropy, 1);
            device.set_radio(true);
            Unit {
                device,
                ip: [192, 168, 1, 21 + i],
                online: !new,
                channel: if new { OWN } else { NETWORK },
                visiting: None,
                joining: None,
            }
        })
        .collect();
    let codes: Vec<_> = units
        .iter()
        .take(usize::from(cell))
        .map(|unit| (unit.device.pairing_code().clone(), unit.ip))
        .collect();
    let roster = key.sign_roster(&hs_card::Roster {
        cell: 7,
        serial: 1,
        members: codes.iter().map(|(code, _)| code.identity).collect(),
        helpers: Vec::new(),
    });
    for (i, unit) in units.iter_mut().take(usize::from(cell)).enumerate() {
        unit.device.set_unix_time(now, UNIX);
        let card = key.sign_card(&hs_card::Card {
            identity: codes[i].0.identity,
            transport: codes[i].0.transport.0,
            signer: [0; 32],
            cell: 7,
            issued: UNIX * 1000,
        });
        for (_, (code, ip)) in codes.iter().enumerate().filter(|(j, _)| *j != i) {
            let mut start = code.identity.0.to_vec();
            start.extend_from_slice(&code.transport.0);
            start.extend_from_slice(ip);
            start.extend_from_slice(&443u16.to_be_bytes());
            let request = join(&key, &card, Some(&start));
            assert_eq!(unit.device.request(&request), said(Status::OK));
        }
        // One alone is of no fleet.
        if cell > 1 {
            let given = unit.device.request(&ask(Ask::Roster(&roster)));
            assert_eq!(given, said(Status::OK));
        }
        unit.device.on_channel(NETWORK);
        unit.device.network_joined(now, unit.ip, 443);
    }
    let mut world = World {
        now,
        units,
        reach,
        lost: 0,
        joins: true,
        by_radio: 0,
    };
    // Time to link up.
    world.run(20_000);
    world.by_radio = 0;
    world
}

impl World {
    fn run(&mut self, ms: u64) {
        for _ in 0..ms / 20 {
            self.step();
            self.now = self.now.add_us(20_000);
        }
    }

    fn step(&mut self) {
        let now = self.now;
        for i in 0..self.units.len() {
            let unit = &mut self.units[i];
            while let Some(action) = unit.device.poll_action() {
                if let Action::JoinNetwork(network) = action {
                    assert_eq!(network.ssid.as_bytes(), b"Attic Network");
                    unit.joining = Some(now.as_micros() + 3 * SECOND);
                }
            }
            // While it is joining, its radio is everywhere.
            if let Some(joined) = unit.joining {
                if now.as_micros() < joined {
                    unit.visiting = Some((0, joined));
                    continue;
                }
                unit.joining = None;
                unit.visiting = None;
                if self.joins {
                    unit.online = true;
                    unit.channel = NETWORK;
                    unit.device.network_joined(now, unit.ip, 443);
                } else {
                    let status = ProvisionStatus::AuthenticationFailed;
                    unit.device.network_failed(status);
                }
            }
            if let Some(channel) = unit.device.visit(now, &CHANNELS) {
                assert!(!unit.online);
                unit.visiting = Some((channel, now.as_micros() + VISIT_MS * 1000));
            }
            if unit.device.poll_timeout().is_some_and(|due| due <= now) {
                unit.device.handle_timeout(now);
            }
        }
        for _ in 0..1000 {
            let mut moved = false;
            for i in 0..self.units.len() {
                let mut buf = [0u8; 1500];
                while let Some((n, to)) = self.units[i].device.poll_udp(now, &mut buf) {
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
        let ip = self.units[from].ip;
        if to.radio().is_none() {
            let address = SocketAddr::from((ip, 443));
            if self.units[from].online
                && let Some(unit) = self
                    .units
                    .iter_mut()
                    .find(|unit| SocketAddr::from((unit.ip, 443)) == to)
                && unit.online
            {
                unit.device.handle_udp(now, address, &mut packet.to_vec());
            }
            return;
        }
        self.by_radio += 1;
        assert!(packet.len() <= MAX_PACKET);
        let channel = self.units[from].on(now);
        let mac = SocketAddr::from_radio([2, 0, 0, 0, 0, from as u8]).unwrap();
        for i in 0..self.units.len() {
            let unit = &mut self.units[i];
            if i != from
                && (self.reach)(from, i)
                && unit.on(now) == channel
                && draw() % 100 >= self.lost
            {
                unit.device.handle_udp(now, mac, &mut packet.to_vec());
            }
        }
    }

    /// What a page makes for the new device, which is the last.
    fn seal(&self, owner: Fingerprint) -> (Vec<u8>, ReplyOpener) {
        let request = ProvisionRequest {
            unix_time: UNIX,
            owner,
            ssid: Ssid::new(b"Attic Network").unwrap(),
            wifi_secret: WifiSecret::new(b"correct horse battery").unwrap(),
            hostname: Hostname::new("shed").unwrap(),
            lookup: None,
        };
        let code = self.units.last().unwrap().device.pairing_code().clone();
        let mut frame = [0u8; MAX_REQUEST_FRAME_LEN];
        let (len, opener) = seal_request(&code, &request, &mut entropy, &mut frame).unwrap();
        (frame[..len].to_vec(), opener)
    }

    /// The page asks the first device, every 300 ms, until there is an answer or it
    /// has had `ms`. When the new device had it, and what it answered.
    fn introduce(
        &mut self,
        request: &[u8],
        opener: &mut ReplyOpener,
        ms: u64,
    ) -> (Option<u64>, Option<ProvisionStatus>) {
        let new = self.units.last().unwrap().device.pairing_code().identity;
        let asked = ask(Ask::Introduce(Introduce {
            device: &new.0,
            request,
        }));
        let start = self.now.as_micros();
        let mut had = None;
        while self.now.as_micros() < start + ms * 1000 {
            let answer = self.units[0].device.request_from(Some(&OWNER), &asked);
            let Introduction { heard, answer } = told!(Introduction, &answer);
            let since = (self.now.as_micros() - start) / 1000;
            had = had.or(heard.then_some(since));
            if !answer.is_empty() {
                return (had, Some(opener.open(answer).unwrap()));
            }
            self.run(300);
        }
        (had, None)
    }

    fn new_device(&mut self) -> &mut Device<SocketAddr> {
        &mut self.units.last_mut().unwrap().device
    }
}

const JOINED: ProvisionStatus = ProvisionStatus::Joined {
    ipv4: [192, 168, 1, 0],
    port: 443,
};

fn joined_at(last: u8) -> Option<ProvisionStatus> {
    let ProvisionStatus::Joined { mut ipv4, port } = JOINED else {
        unreachable!()
    };
    ipv4[3] = last;
    Some(ProvisionStatus::Joined { ipv4, port })
}

#[test]
fn a_new_device_is_set_up_through_one_near_it() {
    for (seed, lost) in [(1, 0), (2, 20), (3, 40)] {
        DRAWN.set(seed);
        let mut world = world(1, |_, _| true);
        world.lost = lost;
        let (request, mut opener) = world.seal(OWNER);
        let (had, status) = world.introduce(&request, &mut opener, 30_000);
        assert!(had.unwrap() < 10_000, "{had:?} with {lost}% lost");
        assert_eq!(status, joined_at(22));
        assert_eq!(world.new_device().state().users, [OWNER]);
        assert!(!world.new_device().is_listening());
        // It is quiet again.
        world.run(10_000);
        world.by_radio = 0;
        world.run(10_000);
        assert_eq!(world.by_radio, 0);
    }
}

#[test]
fn it_only_has_to_be_near_one_device_of_the_cell() {
    // The page is connected to the first; the third is near the new one.
    let mut world = world(3, |a, b| (a.min(b), a.max(b)) == (2, 3));
    let (request, mut opener) = world.seal(OWNER);
    let (had, status) = world.introduce(&request, &mut opener, 30_000);
    assert!(had.unwrap() < 10_000, "{had:?}");
    assert_eq!(status, joined_at(24));
}

#[test]
fn a_wrong_password_is_reported_and_another_try_works() {
    let mut world = world(1, |_, _| true);
    world.joins = false;
    let (request, mut opener) = world.seal(OWNER);
    let (_, status) = world.introduce(&request, &mut opener, 30_000);
    assert_eq!(status, Some(ProvisionStatus::AuthenticationFailed));
    assert!(world.new_device().is_listening());
    // The page lets the first go: it is a few seconds until another is taken up, or
    // none if it has been answered.
    world.run(3_100);
    world.joins = true;
    let (request, mut opener) = world.seal(OWNER);
    let (had, status) = world.introduce(&request, &mut opener, 30_000);
    assert!(had.is_some());
    assert_eq!(status, joined_at(22));
}

#[test]
fn a_device_out_of_reach_is_not_heard_from_and_the_calls_end() {
    let mut world = world(2, |a, b| a < 2 && b < 2);
    let (request, mut opener) = world.seal(OWNER);
    assert_eq!(world.introduce(&request, &mut opener, 12_000), (None, None));
    world.run(7_000);
    world.by_radio = 0;
    world.run(20_000);
    assert_eq!(world.by_radio, 0);
}

#[test]
fn requests_for_others_are_left_alone() {
    let mut world = world(1, |_, _| true);
    // Sealed for a device that is not there.
    let elsewhere = Device::<SocketAddr>::new(&[77; 32], None, b"", entropy, 1);
    let code = elsewhere.pairing_code().clone();
    let request = ProvisionRequest {
        unix_time: UNIX,
        owner: OWNER,
        ssid: Ssid::new(b"Attic Network").unwrap(),
        wifi_secret: WifiSecret::new(b"").unwrap(),
        hostname: Hostname::new("shed").unwrap(),
        lookup: None,
    };
    let mut frame = [0u8; MAX_REQUEST_FRAME_LEN];
    let (len, _) = seal_request(&code, &request, &mut entropy, &mut frame).unwrap();
    let asked = ask(Ask::Introduce(Introduce {
        device: &code.identity.0,
        request: &frame[..len],
    }));
    for _ in 0..30 {
        let answer = world.units[0].device.request(&asked);
        assert!(!told!(Introduction, &answer).heard);
        world.run(300);
    }
    // Not even with its light.
    let now = world.now;
    let light = world.new_device().light(now);
    assert_ne!(light.showing, Showing::NotForThisDevice);
    assert_eq!(world.new_device().heard().not_for_this_device, 0);
}

#[test]
fn a_device_with_an_owner_is_not_taken_over() {
    let mut world = world(1, |_, _| true);
    let (request, mut opener) = world.seal(OWNER);
    world.introduce(&request, &mut opener, 30_000);
    // Its button is held, and somebody else tries.
    world.run(9_000);
    world.new_device().set_listening(true);
    let (request, mut opener) = world.seal(Fingerprint([6; 32]));
    let (_, status) = world.introduce(&request, &mut opener, 12_000);
    assert_eq!(status, Some(ProvisionStatus::AlreadyOwned));
    assert_eq!(world.new_device().state().users, [OWNER]);
}

#[test]
fn the_radio_switched_off_calls_nothing_out() {
    let mut world = world(2, |_, _| true);
    for unit in &mut world.units[..2] {
        let off = ask(Ask::SetNearby(false));
        let answer = unit.device.request_from(Some(&OWNER), &off);
        assert_eq!(answer, said(Status::OK));
    }
    let (request, mut opener) = world.seal(OWNER);
    assert_eq!(world.introduce(&request, &mut opener, 9_000), (None, None));
    assert_eq!(world.by_radio, 0);
}

#[test]
fn two_requests_at_once_wait_for_each_other() {
    let mut world = world(1, |_, _| false);
    let (first, mut opener) = world.seal(OWNER);
    let (second, _) = world.seal(OWNER);
    world.introduce(&first, &mut opener, 600);
    let new = [9; 32];
    let asked = ask(Ask::Introduce(Introduce {
        device: &new,
        request: &second,
    }));
    assert_eq!(world.units[0].device.request(&asked), said(Status::NOT_YET));
    world.run(3_100);
    assert_ne!(world.units[0].device.request(&asked), said(Status::NOT_YET));
    // Nothing at all, or too much, is refused.
    for request in [&[][..], &[1; 400]] {
        let asked = ask(Ask::Introduce(Introduce {
            device: &new,
            request,
        }));
        let answer = world.units[0].device.request(&asked);
        assert_eq!(answer, said(Status::BAD_REQUEST));
    }
}
