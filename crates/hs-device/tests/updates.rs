//! Firmware updates over the air: a release handed to one device by the
//! app, found and fetched by the rest of its cell through the DHT, and
//! installed one device at a time; a new image that never comes up going
//! back; the fleet's policy deciding which channels are taken.
//!
//! Each device runs on a pretend platform with two app slots, flash for
//! what the core asks to keep, and restarts that build the core afresh from
//! that flash. An image's first four bytes are its version.

mod asking;

use std::cell::Cell;
use std::net::SocketAddr;

use asking::{AnswerResult, Ask, Status, UpdatePiece, ask, join, said, status, told};
use hs_crypto::identity::Fingerprint;
use hs_device::proto::app::UpdatesState;
use hs_device::{Action, Boot, Device, Firmware, ImageSlot, Instant, Network, State};
use hs_provision::{Hostname, Ssid, WifiSecret};
use hs_release::{
    BLOCK_CHUNKS, CHUNK, Channel, Chip, DEVELOPMENT_SEED, Product, Release, ReleaseKey,
    block_hashes, blocks_hash, chunk_hashes,
};

const START: u64 = 5_000_000;
const SECOND: u64 = 1_000_000;
const UNIX: u64 = 1_765_000_000;
const PRODUCT: Product = Product::new("kettle");
const OTHER: Product = Product::new("toaster");

thread_local! {
    static DRAWN: Cell<u64> = const { Cell::new(1) };
}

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

fn release_key() -> ReleaseKey {
    ReleaseKey::from_seed(&DEVELOPMENT_SEED)
}

fn release_public() -> &'static [u8] {
    Box::leak(
        release_key()
            .public()
            .as_bytes()
            .to_vec()
            .into_boxed_slice(),
    )
}

/// An image of `version`, `len` bytes long.
fn image(version: u32, len: usize) -> Vec<u8> {
    let mut out = version.to_be_bytes().to_vec();
    out.extend(
        (4..len).map(|i| (i as u32).wrapping_mul(2654435761).to_be_bytes()[0] ^ version as u8),
    );
    out
}

fn record(image: &[u8], channel: Channel) -> Vec<u8> {
    record_of(PRODUCT, image, channel)
}

fn record_of(product: Product, image: &[u8], channel: Channel) -> Vec<u8> {
    release_key().sign(&Release {
        chip: Chip::Simulator,
        product,
        channel,
        version: u32::from_be_bytes(image[..4].try_into().unwrap()),
        size: image.len() as u32,
        blocks: blocks_hash(image.len() as u32, &block_hashes(image)),
        lowest: 4,
        highest: 4,
        time: UNIX * 1000,
    })
}

/// The piece `what`, `index` of a release, as the app hands it over.
fn piece(image: &[u8], what: u8, index: u32) -> Vec<u8> {
    let index = index as usize;
    match what {
        1 => {
            let blocks = block_hashes(image);
            blocks[index * CHUNK..blocks.len().min((index + 1) * CHUNK)].to_vec()
        }
        2 => chunk_hashes(image, index as u32),
        3 => image[index * CHUNK..image.len().min((index + 1) * CHUNK)].to_vec(),
        _ => panic!("no such piece"),
    }
}

/// A device's hardware, as far as the core sees it.
struct Platform {
    root: u8,
    product: Product,
    at: SocketAddr,
    slots: [Vec<u8>; 2],
    running: usize,
    confirmed: bool,
    state: Vec<u8>,
    store: Option<Vec<u8>>,
    fleet: Option<Vec<u8>>,
    revocations: Option<Vec<u8>>,
    updates: Option<Vec<u8>>,
    /// Joins its network after a restart.
    joins: bool,
    /// Restarts: when, and the version it came up with.
    restarts: Vec<(u64, u32)>,
    confirmations: Vec<(u64, u32)>,
}

impl Platform {
    fn version(&self) -> u32 {
        u32::from_be_bytes(self.slots[self.running][..4].try_into().unwrap())
    }

    /// The core, started on this platform.
    fn boot(&self, now: Instant) -> Device<SocketAddr> {
        let mut device = Device::new(
            &[self.root; 32],
            Some(&self.state),
            b"<p>app</p>",
            entropy,
            1,
        );
        device.set_firmware(Firmware {
            chip: Chip::Simulator,
            product: self.product,
            version: self.version(),
            release_key: release_public(),
        });
        if let Some(store) = &self.store {
            device.restore_store(store);
        }
        if let Some(fleet) = &self.fleet {
            device.restore_fleet(fleet);
        }
        if let Some(revocations) = &self.revocations {
            device.restore_revocations(revocations);
        }
        if let Some(updates) = &self.updates {
            assert!(device.restore_updates(updates));
        }
        device.set_unix_time(now, UNIX + now.as_micros() / SECOND);
        device.booted(
            now,
            if self.confirmed {
                Boot::Confirmed
            } else {
                Boot::OnTrial
            },
        );
        if self.joins {
            let SocketAddr::V4(v4) = self.at else {
                unreachable!()
            };
            device.network_joined(now, v4.ip().octets(), v4.port());
        }
        device
    }
}

struct Rig {
    now: Instant,
    platforms: Vec<Platform>,
    devices: Vec<Device<SocketAddr>>,
}

impl Rig {
    fn new(count: u8, version: u32, len: usize) -> Self {
        let now = Instant::from_micros(START);
        let mut platforms = Vec::new();
        for i in 0..count {
            let state = State {
                network: Some(Network {
                    ssid: Ssid::new(b"Attic Network").unwrap(),
                    secret: WifiSecret::new(b"correct horse battery").unwrap(),
                    hostname: Hostname::new(&format!("printer-{i}")).unwrap(),
                }),
                users: vec![owner()],
                ..State::default()
            }
            .to_bytes();
            platforms.push(Platform {
                root: 1 + i,
                product: PRODUCT,
                at: SocketAddr::from(([192, 168, 1, 21 + i], 443)),
                slots: [image(version, len), Vec::new()],
                running: 0,
                confirmed: true,
                state,
                store: None,
                fleet: None,
                revocations: None,
                updates: None,
                joins: true,
                restarts: Vec::new(),
                confirmations: Vec::new(),
            });
        }
        let devices = platforms.iter().map(|p| p.boot(now)).collect();
        Self {
            now,
            platforms,
            devices,
        }
    }

    /// All in one fleet and one cell, each told where the others are.
    fn one_cell(count: u8, version: u32, len: usize) -> Self {
        Self::new(count, version, len).into_cell()
    }

    /// The same, of the devices there are.
    fn into_cell(self) -> Self {
        let mut rig = self;
        let key = hs_card::FleetKey::from_seed(&[42; 32]);
        let members: Vec<Fingerprint> = rig
            .devices
            .iter()
            .map(|d| d.pairing_code().identity)
            .collect();
        for i in 0..rig.devices.len() {
            let code = rig.devices[i].pairing_code();
            let card = key.sign_card(&hs_card::Card {
                identity: code.identity,
                transport: code.transport.0,
                signer: [0; 32],
                cell: 0,
                issued: UNIX * 1000,
            });
            let alone = join(&key, &card, None);
            assert_eq!(rig.devices[i].request(&alone), said(Status::OK));
            for j in (0..rig.devices.len()).filter(|&j| j != i) {
                let other = rig.devices[j].pairing_code();
                let SocketAddr::V4(v4) = rig.platforms[j].at else {
                    unreachable!()
                };
                let mut from = other.identity.0.to_vec();
                from.extend_from_slice(&other.transport.0);
                from.extend_from_slice(&v4.ip().octets());
                from.extend_from_slice(&v4.port().to_be_bytes());
                let request = join(&key, &card, Some(&from));
                assert_eq!(rig.devices[i].request(&request), said(Status::OK));
            }
            let roster = ask(Ask::Roster(&key.sign_roster(&hs_card::Roster {
                cell: 0,
                serial: 1,
                members: members.clone(),
                helpers: Vec::new(),
            })));
            assert_eq!(rig.devices[i].request(&roster), said(Status::OK));
        }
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
        for device in &mut self.devices {
            if device
                .poll_timeout()
                .is_some_and(|due| due.as_micros() <= now.as_micros())
            {
                device.handle_timeout(now);
            }
        }
        loop {
            let mut moved = false;
            for index in 0..self.devices.len() {
                moved |= self.act(index);
                let mut buf = [0u8; 1500];
                while let Some((n, to)) = self.devices[index].poll_udp(now, &mut buf) {
                    moved = true;
                    let from = self.platforms[index].at;
                    if let Some(target) = self.platforms.iter().position(|p| p.at == to) {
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

    /// Does what device `index` asks of its platform.
    fn act(&mut self, index: usize) -> bool {
        let now = self.now;
        let mut moved = false;
        let mut reads = Vec::new();
        let mut restart = None;
        while let Some(action) = self.devices[index].poll_action() {
            moved = true;
            let device = &self.devices[index];
            let platform = &mut self.platforms[index];
            match action {
                Action::Persist => platform.state = device.state().to_bytes(),
                Action::PersistStore => platform.store = Some(device.store_bytes()),
                Action::PersistFleet => platform.fleet = Some(device.fleet_bytes()),
                Action::PersistRevocations => {
                    platform.revocations = Some(device.revocations_bytes())
                }
                Action::PersistUpdates => platform.updates = Some(device.updates_bytes()),
                Action::WriteImage { offset, bytes } => {
                    let idle = &mut platform.slots[1 - platform.running];
                    let offset = offset as usize;
                    if offset == 0 {
                        idle.clear();
                    }
                    assert_eq!(idle.len(), offset, "written in order");
                    idle.extend_from_slice(&bytes);
                }
                Action::ReadImage {
                    slot,
                    offset,
                    len,
                    tag,
                } => {
                    let at = match slot {
                        ImageSlot::Running => platform.running,
                        ImageSlot::Idle => 1 - platform.running,
                    };
                    let bytes = platform.slots[at][offset as usize..][..len as usize].to_vec();
                    reads.push((tag, bytes));
                }
                Action::InstallImage => {
                    platform.running = 1 - platform.running;
                    platform.confirmed = false;
                    restart = Some(());
                }
                Action::ConfirmImage => {
                    platform.confirmed = true;
                    let version = platform.version();
                    platform
                        .confirmations
                        .push((now.as_micros() / SECOND, version));
                }
                Action::RollBack => {
                    platform.running = 1 - platform.running;
                    platform.confirmed = true;
                    restart = Some(());
                }
                _ => {}
            }
        }
        for (tag, bytes) in reads {
            self.devices[index].image_read(now, tag, &bytes);
        }
        if restart.is_some() {
            let platform = &mut self.platforms[index];
            let version = platform.version();
            platform.restarts.push((now.as_micros() / SECOND, version));
            self.devices[index] = platform.boot(now);
        }
        moved
    }

    /// Hands a release to device `index` as the app does, piece by piece.
    fn hand_over(&mut self, index: usize, image: &[u8], record: &[u8]) -> Vec<u8> {
        let request = ask(Ask::UpdateRecord(record));
        let mut reply = self.devices[index].request(&request);
        while let Some(AnswerResult::Wanted(wanted)) = asking::answer(&reply).result {
            let (what, index_of) = (wanted.what, wanted.index);
            let request = ask(Ask::UpdatePiece(UpdatePiece {
                what,
                index: index_of,
                content: &piece(image, what as u8, index_of),
            }));
            reply = self.devices[index].request(&request);
            self.act(index);
        }
        reply
    }

    fn state(&mut self, index: usize) -> UpdatesState {
        let answer = self.devices[index].request(&ask(Ask::Updates));
        told!(Updates, &answer).state
    }
}

#[test]
fn a_device_alone_takes_a_release_from_the_app_and_keeps_it() {
    let mut rig = Rig::new(1, 1, 100_000);
    let new = image(2, 70_000);
    assert_eq!(
        rig.hand_over(0, &new, &record(&new, Channel::Stable)),
        said(Status::OK)
    );
    rig.run(1);
    // Alone, it installs at once and comes up on trial.
    assert_eq!(rig.platforms[0].restarts.len(), 1);
    assert_eq!(rig.platforms[0].slots[rig.platforms[0].running], new);
    assert_eq!(rig.devices[0].firmware_version(), 2);
    assert_eq!(rig.state(0), UpdatesState::ON_TRIAL);
    // A minute up on its network, it confirms itself.
    rig.run(65);
    assert_eq!(rig.platforms[0].confirmations.len(), 1);
    assert!(rig.platforms[0].confirmed);
    assert_eq!(rig.state(0), UpdatesState::IDLE);
    // And keeps being version 2 across a restart.
    let now = rig.now;
    rig.devices[0] = rig.platforms[0].boot(now);
    assert_eq!(rig.devices[0].firmware_version(), 2);
}

#[test]
fn a_busy_machine_is_not_restarted() {
    use hs_device::Machine;
    use std::{cell::Cell, rc::Rc};

    struct Printing(Rc<Cell<bool>>);
    impl Machine for Printing {
        fn request(&mut self, _: bool, _: &[u8]) -> Vec<u8> {
            Vec::new()
        }
        fn busy(&self) -> bool {
            self.0.get()
        }
    }

    let printing = Rc::new(Cell::new(true));
    let mut rig = Rig::new(1, 1, 50_000);
    rig.devices[0].set_machine(Box::new(Printing(printing.clone())));
    let new = image(2, 40_000);
    rig.hand_over(0, &new, &record(&new, Channel::Stable));
    rig.run(60);
    assert_eq!(rig.platforms[0].restarts.len(), 0);
    // It looks again soon by itself, whatever else goes on.
    let again = rig.devices[0].poll_timeout().expect("a time to look again");
    assert!(again.as_micros() <= rig.now.as_micros() + SECOND);
    printing.set(false);
    rig.run(1);
    assert_eq!(rig.platforms[0].restarts.len(), 1);
    assert_eq!(rig.devices[0].firmware_version(), 2);
}

#[test]
fn a_bent_piece_or_an_unsigned_record_is_refused() {
    let mut rig = Rig::new(1, 1, 50_000);
    let new = image(2, 40_000);
    let mut bent = record(&new, Channel::Stable);
    bent[30] ^= 1;
    let request = ask(Ask::UpdateRecord(&bent));
    assert_ne!(status(&rig.devices[0].request(&request)), Status::OK);

    let request = ask(Ask::UpdateRecord(&record(&new, Channel::Stable)));
    let reply = rig.devices[0].request(&request);
    assert_eq!(told!(Wanted, &reply).what, 1, "the block hashes first");
    let mut blocks = piece(&new, 1, 0);
    blocks[5] ^= 1;
    let piece_request = ask(Ask::UpdatePiece(UpdatePiece {
        what: 1,
        index: 0,
        content: &blocks,
    }));
    assert_eq!(
        rig.devices[0].request(&piece_request),
        said(Status::BAD_REQUEST)
    );
    // The real pieces still go in, and nothing bent was written.
    assert_eq!(
        rig.hand_over(0, &new, &record(&new, Channel::Stable)),
        said(Status::OK)
    );
    rig.run(1);
    assert_eq!(rig.platforms[0].slots[rig.platforms[0].running], new);
}

#[test]
fn another_products_release_is_refused() {
    // Signed by the same key, for the same chip, and newer: a toaster's.
    let mut rig = Rig::new(1, 1, 50_000);
    let new = image(2, 40_000);
    let request = ask(Ask::UpdateRecord(&record_of(OTHER, &new, Channel::Stable)));
    assert_eq!(
        rig.devices[0].request(&request),
        said(Status::BAD_CARD),
        "a kettle does not become a toaster"
    );
    rig.run(5);
    assert_eq!(rig.platforms[0].restarts.len(), 0);
    assert_eq!(rig.devices[0].firmware_version(), 1);
}

#[test]
fn beta_releases_need_the_fleets_word() {
    let mut rig = Rig::one_cell(1, 1, 30_000);
    let new = image(3, 20_000);
    let request = ask(Ask::UpdateRecord(&record(&new, Channel::Beta)));
    assert_eq!(rig.devices[0].request(&request), said(Status::NOT_ALLOWED));
    let key = hs_card::FleetKey::from_seed(&[42; 32]);
    let policy = ask(Ask::UpdatePolicy(&key.sign_policy(
        &hs_card::UpdatePolicy {
            serial: 1,
            stable: true,
            beta: true,
            hold_at: 0,
        },
    )));
    assert_eq!(rig.devices[0].request(&policy), said(Status::OK));
    assert_eq!(status(&rig.devices[0].request(&request)), Status::OK);
    // Held at version 2, it is refused again.
    let hold = ask(Ask::UpdatePolicy(&key.sign_policy(
        &hs_card::UpdatePolicy {
            serial: 2,
            stable: true,
            beta: true,
            hold_at: 2,
        },
    )));
    assert_eq!(rig.devices[0].request(&hold), said(Status::OK));
    assert_eq!(rig.devices[0].request(&request), said(Status::NOT_ALLOWED));
}

#[test]
fn an_image_that_never_comes_up_goes_back() {
    let mut rig = Rig::new(1, 1, 40_000);
    let new = image(2, 30_000);
    // The new image will never join its network.
    rig.platforms[0].joins = false;
    assert_eq!(
        rig.hand_over(0, &new, &record(&new, Channel::Stable)),
        said(Status::OK)
    );
    rig.run(1);
    assert_eq!(rig.devices[0].firmware_version(), 2);
    rig.run(11 * 60);
    assert_eq!(rig.platforms[0].restarts.len(), 2, "installed, then back");
    assert_eq!(rig.platforms[0].version(), 1);
    assert!(rig.platforms[0].confirmed);
    assert_eq!(rig.devices[0].firmware_version(), 1);
    // And that release is not taken again.
    let request = ask(Ask::UpdateRecord(&record(&new, Channel::Stable)));
    assert_ne!(status(&rig.devices[0].request(&request)), Status::OK);
}

#[test]
fn a_cell_takes_a_release_from_one_member_and_restarts_one_at_a_time() {
    let len = 3 * BLOCK_CHUNKS * CHUNK + 500;
    let mut rig = Rig::one_cell(4, 1, len);
    rig.run(20);
    let new = image(2, len - 100);
    let leader = rig.devices[0].leader().expect("a leader");
    let leader = rig
        .devices
        .iter()
        .position(|d| d.pairing_code().identity == leader)
        .unwrap();
    let handed = rig.now.as_micros() / SECOND;
    assert_eq!(
        rig.hand_over(0, &new, &record(&new, Channel::Stable)),
        said(Status::OK)
    );
    // Within a quarter of an hour, every member has it and runs it.
    rig.run(15 * 60);
    for (i, platform) in rig.platforms.iter().enumerate() {
        assert_eq!(platform.version(), 2, "device {i}");
        assert!(platform.confirmed, "device {i}");
        assert_eq!(platform.slots[platform.running], new, "device {i}");
        assert_eq!(
            platform.restarts.len(),
            1,
            "device {i}: {:?}",
            platform.restarts
        );
    }
    // One at a time: each restart after the one before confirmed.
    let mut events: Vec<(u64, usize, bool)> = Vec::new();
    for (i, platform) in rig.platforms.iter().enumerate() {
        events.extend(platform.restarts.iter().map(|(at, _)| (*at, i, true)));
        events.extend(platform.confirmations.iter().map(|(at, _)| (*at, i, false)));
    }
    events.sort();
    eprintln!("handed over at {handed} s; leader {leader}; restarts and confirmations: {events:?}");
    // The leader last.
    let last = events
        .iter()
        .rev()
        .find(|(_, _, restart)| *restart)
        .unwrap();
    assert_eq!(last.1, leader);
    let mut on_trial = 0;
    for (at, i, restart) in &events {
        if *restart {
            on_trial += 1;
        } else {
            on_trial -= 1;
        }
        assert!(
            on_trial <= 1,
            "two on trial at once, at {at} s (device {i}): {events:?}"
        );
    }
}

#[test]
fn products_of_one_cell_update_beside_one_another() {
    let len = 2 * BLOCK_CHUNKS * CHUNK;
    let mut rig = Rig::new(4, 1, len);
    let now = rig.now;
    for i in [1, 3] {
        rig.platforms[i].product = OTHER;
        rig.devices[i] = rig.platforms[i].boot(now);
    }
    let mut rig = rig.into_cell();
    rig.run(20);
    let hand = |rig: &mut Rig, to: usize, image: &[u8]| {
        let record = record_of(rig.platforms[to].product, image, Channel::Stable);
        assert_eq!(rig.hand_over(to, image, &record), said(Status::OK));
    };
    let (kettle, toaster) = (image(2, len - 100), image(3, len - 200));
    hand(&mut rig, 0, &kettle);
    hand(&mut rig, 1, &toaster);
    rig.run(10 * 60);
    for (i, platform) in rig.platforms.iter().enumerate() {
        let new = if i % 2 == 0 { &kettle } else { &toaster };
        assert_eq!(&platform.slots[platform.running], new, "device {i}");
        assert!(platform.confirmed, "device {i}");
    }
    // Then something new for the leader's kind only: it does not wait for the
    // others, who never get to that version.
    let leader = rig.devices[0].leader().expect("a leader");
    let leader = (0..4)
        .find(|&i| rig.devices[i].pairing_code().identity == leader)
        .unwrap();
    let new = image(9, len - 300);
    hand(&mut rig, leader, &new);
    rig.run(10 * 60);
    for (i, platform) in rig.platforms.iter().enumerate() {
        let newest = if i % 2 == leader % 2 {
            9
        } else {
            2 + i as u32 % 2
        };
        assert_eq!(platform.version(), newest, "device {i}");
        assert!(platform.confirmed, "device {i}");
    }
}

#[test]
fn one_that_is_busy_after_all_does_not_hold_the_others_up() {
    use hs_device::Machine;
    use std::{cell::Cell, rc::Rc};

    struct Printing(Rc<Cell<bool>>);
    impl Machine for Printing {
        fn request(&mut self, _: bool, _: &[u8]) -> Vec<u8> {
            Vec::new()
        }
        fn busy(&self) -> bool {
            self.0.get()
        }
    }

    let len = 40_000;
    let mut rig = Rig::one_cell(3, 1, len);
    rig.run(20);
    // The lowest by name that does not lead would go first.
    let leader = rig.devices[0].leader().expect("a leader");
    let first = (0..3)
        .filter(|&i| rig.devices[i].pairing_code().identity != leader)
        .min_by_key(|&i| rig.devices[i].pairing_code().identity.0)
        .unwrap();
    let printing = Rc::new(Cell::new(false));
    rig.devices[first].set_machine(Box::new(Printing(printing.clone())));
    let new = image(2, len - 100);
    let taken = rig.hand_over(first, &new, &record(&new, Channel::Stable));
    assert_eq!(taken, said(Status::OK));
    // It says that it is ready, and then somebody prints something.
    rig.run(5);
    printing.set(true);
    rig.run(15 * 60);
    assert_eq!(rig.platforms[first].restarts.len(), 0);
    let other = (0..3)
        .find(|&i| i != first && rig.devices[i].pairing_code().identity != leader)
        .unwrap();
    assert_eq!(rig.platforms[other].version(), 2);
    assert!(rig.platforms[other].confirmed);
    // And when that is done it takes its turn.
    printing.set(false);
    rig.run(5 * 60);
    assert_eq!(rig.platforms[first].version(), 2);
}

#[test]
fn nothing_is_fetched_while_a_machine_has_to_be_on_time() {
    use hs_device::Machine;
    use std::{cell::Cell, rc::Rc};

    struct Playing(Rc<Cell<bool>>);
    impl Machine for Playing {
        fn request(&mut self, _: bool, _: &[u8]) -> Vec<u8> {
            Vec::new()
        }
        fn keeps_time(&self) -> bool {
            self.0.get()
        }
    }

    let len = 3 * BLOCK_CHUNKS * CHUNK;
    let mut rig = Rig::one_cell(2, 1, len);
    rig.run(20);
    let playing = Rc::new(Cell::new(true));
    rig.devices[1].set_machine(Box::new(Playing(playing.clone())));
    let new = image(2, len - 100);
    let taken = rig.hand_over(0, &new, &record(&new, Channel::Stable));
    assert_eq!(taken, said(Status::OK));
    rig.run(10 * 60);
    // It knows of the release by now, and has not touched its flash for it.
    assert_eq!(rig.state(1), UpdatesState::FETCHING);
    assert!(rig.platforms[1].slots[1].is_empty());
    playing.set(false);
    rig.run(5 * 60);
    assert_eq!(rig.platforms[1].version(), 2);
}
