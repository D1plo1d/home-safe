//! How much stack a device needs.
//!
//! ```sh
//! cargo run --release --target i686-unknown-linux-gnu          # what the firmware promises
//! cargo run --release --target i686-unknown-linux-gnu -- 48    # another size, in kB
//! ```
//!
//! A small chip gives the device 60 to 70 kB of stack, and the
//! post-quantum arithmetic takes about 30 kB of it in single functions. So
//! here each device lives on a thread with no more stack than the firmware
//! promises it, and is taken through what goes deepest: starting up,
//! joining a fleet, both ends of a handshake, writing and signing data of
//! its own, checking another's, keeping and fetching a file, keeping what a browser leaves, agreeing on something, and checking
//! revocations, a policy and a release. What the owner's browser signs is signed outside. A device that needs more aborts the program with "has
//! overflowed its stack"; the last line before says during what.
//!
//! Built as the firmware is, and for a 32-bit computer, whose frames are
//! close to the chips' (`firmware/check-frames.py`).

#[path = "../../../crates/hs-device/tests/asking/mod.rs"]
mod asking;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;

use asking::{Ask, For, Item, Read, Status, ask, join, said, status, told};
use hs_access::make::{self, Somebody, Told};
use hs_card::{Card, CarryOn, FleetKey, Revocations, Roster, UpdatePolicy};
use hs_crypto::identity::Fingerprint;
use hs_device::proto::Repeated;
use hs_device::proto::access::{For as Whose, Grant, Pass};
use hs_device::proto::app::{StandingState, VaultEntry};
use hs_device::{
    Action, DepotRoom, Device, Fetch, FetchProblem, FileId, FileKey, FileNaming, FileProblem,
    FileRef, Files, Firmware, Flash, Instant, Machine, Network, Outcome, Proposal, Room, State,
    VaultRoom,
};
use hs_provision::{Hostname, Ssid, WifiSecret};
use hs_release::{
    Channel, Chip, DEVELOPMENT_SEED, Product, Release, ReleaseKey, block_hashes, blocks_hash,
};

/// What a device may use here: about 50 kB for the core, and 7 kB for this
/// program's own thread. The firmware's main task needs 8 kB below the core
/// and an interrupt 1 kB above it, so every build has to leave 60 kB
/// (`firmware/check-size.py`, in CI).
const STACK_KB: usize = 57;

const PRODUCT: Product = Product::new("home-secure");
const UNIX: u64 = 1_765_000_000;

fn entropy(dest: &mut [u8]) {
    static DRAWN: AtomicU64 = AtomicU64::new(1);
    for byte in dest {
        let n = DRAWN.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
        *byte = (n.wrapping_mul(0xbf58_476d_1ce4_e5b9) >> 56) as u8;
    }
}

/// Flash for a device's own data.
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
        self.0[at as usize..][..bytes.len()].copy_from_slice(bytes);
        true
    }
}

thread_local! {
    /// Each device's, on its own thread.
    static OWN: RefCell<Own> = RefCell::new(Own(vec![0xff; 128 * 1024]));
}

type Core = Device<SocketAddr>;
type Call = Box<dyn FnOnce(&mut Core) + Send>;

/// A device on a stack of its own, as on a chip.
struct OnAChip {
    calls: mpsc::Sender<Call>,
    at: SocketAddr,
}

impl OnAChip {
    /// Starts one, from what an earlier one kept.
    fn start(number: u8, kept: Kept) -> Self {
        let at = SocketAddr::from(([192, 168, 1, 20 + number], 443));
        let kb = std::env::args().nth(1);
        let kb = kb.map_or(STACK_KB, |kb| kb.parse().expect("a size in kB"));
        let (calls, received) = mpsc::channel::<Call>();
        thread::Builder::new()
            .name(format!("device {number} with {kb} kB of stack"))
            .stack_size(kb * 1024)
            .spawn(move || {
                eprintln!("device {number}: starting up");
                let mut device = boot(number, &kept);
                while let Ok(call) = received.recv() {
                    call(&mut device);
                }
            })
            .unwrap();
        let device = Self { calls, at };
        device.call("joining its network", move |device| {
            device.set_unix_time(Instant::from_micros(0), UNIX);
            let SocketAddr::V4(v4) = at else {
                unreachable!()
            };
            device.network_joined(Instant::from_micros(0), v4.ip().octets(), v4.port());
        });
        device
    }

    fn call<R: Send + 'static>(
        &self,
        what: &str,
        f: impl FnOnce(&mut Core) -> R + Send + 'static,
    ) -> R {
        if !what.is_empty() {
            eprintln!("{}: {what}", self.at);
        }
        let (answer, answered) = mpsc::channel();
        let call = Box::new(move |device: &mut Core| answer.send(f(device)).unwrap());
        self.calls.send(call).unwrap();
        answered.recv().expect("the device is still running")
    }

    fn request(&self, what: &str, request: Vec<u8>) {
        let answer = self.call(what, move |device| device.request(&request));
        assert_eq!(status(&answer), Status::OK, "{what}");
    }

    /// What it would keep in flash.
    fn kept(&self) -> Kept {
        self.call("saving", |device| Kept {
            state: Some(device.state().to_bytes()),
            store: Some(device.store_bytes()),
            fleet: Some(device.fleet_bytes()),
            revocations: Some(device.revocations_bytes()),
            access: Some(device.access_bytes()),
            updates: Some(device.updates_bytes()),
        })
    }

    /// Who it is: identity, transport key and the key it signs with.
    fn names(&self) -> (Fingerprint, [u8; 64], [u8; 32]) {
        self.call("", |device| {
            let code = device.pairing_code();
            (code.identity, code.transport.0, device.signer())
        })
    }
}

#[derive(Default)]
struct Kept {
    state: Option<Vec<u8>>,
    store: Option<Vec<u8>>,
    fleet: Option<Vec<u8>>,
    revocations: Option<Vec<u8>>,
    updates: Option<Vec<u8>>,
    access: Option<Vec<u8>>,
}

/// As the firmware does it (`firmware/src/main.rs`): on the heap, in a
/// function of its own.
#[inline(never)]
fn new_device(number: u8, state: Option<&[u8]>) -> Box<Core> {
    Box::new(Device::new(&[number; 32], state, b"<p>app</p>", entropy, 1))
}

fn boot(number: u8, kept: &Kept) -> Box<Core> {
    let mut device = new_device(number, kept.state.as_deref());
    // As on the smallest chip (`firmware/src/board.rs`).
    device.set_room(Room {
        memory: 16 * 1024,
        copies: 48,
        largest: 12 * 1024,
        own: 12 * 1024,
    });
    OWN.with_borrow_mut(|own| device.restore_data(own));
    if let Some(store) = &kept.store {
        assert!(device.restore_store(store));
    }
    if let Some(fleet) = &kept.fleet {
        assert!(device.restore_fleet(fleet));
    }
    if let Some(revocations) = &kept.revocations {
        assert!(device.restore_revocations(revocations));
    }
    if let Some(access) = &kept.access {
        assert!(device.restore_access(access));
    }
    device.set_firmware(Firmware {
        chip: Chip::Simulator,
        product: PRODUCT,
        version: 1,
        release_key: release_public(),
    });
    if let Some(updates) = &kept.updates {
        device.restore_updates(updates);
    }
    device
}

/// Set up by its owner.
fn owned(number: u8) -> Kept {
    let state = State {
        network: Some(Network {
            ssid: Ssid::new(b"Attic Network").unwrap(),
            secret: WifiSecret::new(b"correct horse battery").unwrap(),
            hostname: Hostname::new(&format!("greenhouse-{number}")).unwrap(),
        }),
        users: vec![Fingerprint([5; 32])],
        ..State::default()
    };
    Kept {
        state: Some(state.to_bytes()),
        ..Kept::default()
    }
}

/// Worked out on the main thread, before any device starts: it takes the
/// stack that signing does.
fn release_public() -> &'static [u8] {
    static PUBLIC: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    PUBLIC.get_or_init(|| {
        ReleaseKey::from_seed(&DEVELOPMENT_SEED)
            .public()
            .as_bytes()
            .to_vec()
    })
}

/// Lets two devices talk for `seconds`.
fn run(devices: &[&OnAChip; 2], from: u64, seconds: u64) -> u64 {
    let mut now = from;
    while now < from + seconds * 1_000_000 {
        let at = Instant::from_micros(now);
        for device in devices {
            device.call("", move |device| {
                if device.poll_timeout().is_some_and(|due| due <= at) {
                    device.handle_timeout(at);
                }
                while let Some(action) = device.poll_action() {
                    if action == Action::SaveData {
                        assert!(OWN.with_borrow_mut(|own| device.save_data(at, own)));
                    }
                }
            });
        }
        loop {
            let mut quiet = true;
            for (sender, receiver) in [(devices[0], devices[1]), (devices[1], devices[0])] {
                while let Some(mut packet) = sender.call("", move |device| {
                    let mut buf = [0u8; 1500];
                    let (n, _) = device.poll_udp(at, &mut buf)?;
                    Some(buf[..n].to_vec())
                }) {
                    quiet = false;
                    let from = sender.at;
                    receiver.call("", move |device| device.handle_udp(at, from, &mut packet));
                }
            }
            if quiet {
                break;
            }
        }
        now += 20_000;
    }
    now
}

/// A machine with a file, or that wants it.
struct Works {
    file: FileRef,
    has: Option<Vec<u8>>,
    got: Vec<u8>,
    asked: bool,
}

static FETCHED: AtomicBool = AtomicBool::new(false);
/// How many were told that they made the record that all of them want to make.
static AGREED: AtomicU8 = AtomicU8::new(0);

impl Machine for Works {
    fn request(&mut self, _owner: bool, _request: &[u8]) -> Vec<u8> {
        Vec::new()
    }
    fn fetch(&mut self) -> Option<Fetch> {
        let file = self.file.clone();
        self.has.is_none().then_some(Fetch {
            cell: None,
            file,
            from: Vec::new(),
        })
    }
    fn fetched(&mut self, _id: &FileId, _at: u32, bytes: &[u8]) -> bool {
        self.got.extend_from_slice(bytes);
        true
    }
    fn fetch_over(&mut self, _id: &FileId, how: Result<(), FetchProblem>) {
        assert_eq!(how, Ok(()));
        self.has = Some(std::mem::take(&mut self.got));
        FETCHED.store(true, Ordering::Relaxed);
    }
    fn give(&mut self, id: &FileId, at: u32, out: &mut [u8]) -> Option<(FileKey, usize)> {
        let bytes = self.has.as_ref().filter(|_| *id == self.file.id)?;
        let left = &bytes[bytes.len().min(at as usize)..];
        let count = left.len().min(out.len());
        out[..count].copy_from_slice(&left[..count]);
        Some((self.file.key, count))
    }
    fn propose(&mut self) -> Option<Proposal> {
        let proposal = Proposal {
            key: b"copy 1".to_vec(),
            was: None,
            value: Some(vec![u8::from(self.has.is_some()); 200]),
        };
        (!core::mem::replace(&mut self.asked, true)).then_some(proposal)
    }
    fn decided(&mut self, _proposal: &Proposal, outcome: Outcome) {
        if outcome == Outcome::Done {
            AGREED.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn kept_file(&mut self, index: usize) -> Option<FileRef> {
        (index == 0).then(|| self.file.clone())
    }
}

/// Files, as on a card: how long each is to be, and what there is of it.
#[derive(Default)]
struct Pieces(BTreeMap<u32, (u32, Vec<u8>)>);

impl Files for Pieces {
    fn list(&self) -> Vec<(u32, u32)> {
        let whole = self
            .0
            .iter()
            .filter(|(_, (len, b))| b.len() == *len as usize);
        whole.map(|(id, (len, _))| (*id, *len)).collect()
    }
    fn is_lost(&self) -> bool {
        false
    }
    fn create(&mut self, id: u32, len: u32) -> Result<bool, FileProblem> {
        self.0.insert(id, (len, Vec::new()));
        Ok(true)
    }
    fn write(&mut self, id: u32, at: u32, bytes: &[u8]) -> Result<bool, FileProblem> {
        let Some((_, there)) = self.0.get_mut(&id).filter(|(_, b)| b.len() == at as usize) else {
            return Ok(false);
        };
        there.extend_from_slice(bytes);
        Ok(true)
    }
    fn read(&mut self, id: u32, at: u32, out: &mut [u8]) -> Result<usize, FileProblem> {
        let Some((_, there)) = self.0.get(&id) else {
            return Ok(0);
        };
        let left = &there[there.len().min(at as usize)..];
        let count = left.len().min(out.len());
        out[..count].copy_from_slice(&left[..count]);
        Ok(count)
    }
    fn remove(&mut self, id: u32) -> Result<(), FileProblem> {
        self.0.remove(&id);
        Ok(())
    }
}

fn main() {
    release_public();
    let key = FleetKey::from_seed(&[42; 32]);
    // New, never set up.
    drop(OnAChip::start(9, Kept::default()));

    // Two devices of one fleet and one cell.
    let devices = [OnAChip::start(1, owned(1)), OnAChip::start(2, owned(2))];
    let names = devices.each_ref().map(OnAChip::names);
    for (i, device) in devices.iter().enumerate() {
        let (identity, transport, signer) = names[i];
        let card = key.sign_card(&Card {
            identity,
            transport,
            signer,
            cell: 0,
            issued: UNIX * 1000,
        });
        device.request("joining a fleet", join(&key, &card, None));
        // Where the other is.
        let (other, transport, _) = names[1 - i];
        let SocketAddr::V4(at) = devices[1 - i].at else {
            unreachable!()
        };
        let mut from = other.0.to_vec();
        from.extend_from_slice(&transport);
        from.extend_from_slice(&at.ip().octets());
        from.extend_from_slice(&at.port().to_be_bytes());
        let request = join(&key, &card, Some(&from));
        device.request("being told of another device", request);
        let request = ask(Ask::Roster(&key.sign_roster(&Roster {
            cell: 0,
            serial: 1,
            members: vec![names[0].0, names[1].0],
            helpers: Vec::new(),
        })));
        device.request("taking its cell's roster", request);
    }

    // One dials, the other answers: both ends of the QUIC handshake, and
    // of the session inside it.
    eprintln!("the two link up");
    let both = [&devices[0], &devices[1]];
    let now = run(&both, 5_000_000, 20);
    for device in &devices {
        let up = device.call("", |device| device.fleet_links());
        assert_eq!(up, 1, "linked");
    }
    let (key_of, value) = (&b"light"[..], &[1][..]);
    let request = ask(Ask::Set(Item { key: key_of, value }));
    devices[0].call("writing shared data", move |device| {
        device.request(&request);
    });
    let now = run(&both, now, 5);

    // The first writes and signs data of its own; the second holds a copy,
    // checks whose it is, and reads it.
    // For the cell, so that it is encrypted, and the other needs the key.
    let heat = [(b"heat".to_vec(), Some(b"39".to_vec()))];
    let request = asking::write(For::CELL, b"status", &heat);
    devices[0].request("writing data of its own", request);
    let request = ask(Ask::Read(Read {
        writer: &names[0].0.0,
        audience: For::CELL,
        branch: b"status",
        name: b"heat",
    }));
    eprintln!("signing it, and handing it to the other");
    let mut now = run(&both, now, 20);
    let held = devices[1].call("", |device| device.shards().unwrap().shards_held());
    assert_eq!(held, 1, "a copy");
    loop {
        let request = request.clone();
        let answer = devices[1].call("reading it", move |device| device.request(&request));
        if answer != said(Status::NOT_YET) {
            assert_eq!(told!(Read, &answer).value, b"39");
            break;
        }
        now = run(&both, now, 1);
    }

    // The first has a file and wants it kept; the second keeps a copy, on what is a
    // card on a real one, and its machine fetches it as well.
    let bytes: Vec<u8> = (0..1_500_000u32).map(|i| (i % 251) as u8).collect();
    let mut naming = FileNaming::new([5; 32], bytes.len() as u32);
    naming.feed(&bytes);
    let file = naming.finish();
    let has = Some(bytes.clone());
    let (one, two) = (file.clone(), file.clone());
    devices[0].call("taking a file", move |device| {
        let file = one;
        device.set_machine(Box::new(Works {
            file,
            has,
            got: Vec::new(),
            asked: false,
        }));
    });
    devices[1].call("getting room for files", move |device| {
        let (bytes, files) = (64 << 20, 64);
        device.set_depot(Box::new(Pieces::default()), DepotRoom { bytes, files });
        let (file, has) = (two, None);
        device.set_machine(Box::new(Works {
            file,
            has,
            got: Vec::new(),
            asked: false,
        }));
    });
    eprintln!("keeping and fetching a file");
    for left in (0..60).rev() {
        now = run(&both, now, 5);
        let kept = devices[1].call("", |device| device.depot());
        let fetched = FETCHED.load(Ordering::Relaxed);
        if kept.0 > bytes.len() as u64 && fetched {
            break;
        }
        assert!(left > 0, "kept {kept:?}, fetched {fetched}");
    }

    // The first has a browser's entry and no card, and the second has one: the first checks
    // it, the second fetches and checks it, and the first fetches it back.
    let mut body = vec![1];
    body.extend_from_slice(&[7; 8]);
    body.extend_from_slice(&[0, 0, 0, 1, 0, 0]);
    body.extend_from_slice(&[9; 4000]);
    let entry = hs_card::vault::sign(&[6; 32], &body).expect("an entry");
    let of = hs_card::vault::Entry::read(&entry).expect("an entry");
    devices[1].call("getting room for people's logs", |device| {
        let (logs, entries) = (8, 96);
        device.set_vaults(Box::new(Pieces::default()), VaultRoom { logs, entries });
    });
    for request in [
        ask(Ask::VaultLog(&of.log)),
        ask(Ask::VaultAdd(&entry)),
        ask(Ask::VaultEntry(VaultEntry {
            log: &of.log,
            entry: &of.id,
        })),
    ] {
        for left in (0..60).rev() {
            let again = request.clone();
            let said = devices[0].call("asking for a vault's log", move |d| d.request(&again));
            if status(&said) != Status::NOT_YET {
                assert_eq!(status(&said), Status::OK);
                break;
            }
            assert!(left > 0, "it takes too long");
            now = run(&both, now, 1);
        }
    }

    // They agree on something, and the owner tells one of them to go on by itself: the
    // other checks that, hands over what it has and joins in again.
    eprintln!("agreeing on who does what");
    let agree = |now: &mut u64, what: u8, count: u8| {
        for left in (0..120).rev() {
            *now = run(&both, *now, 1);
            let done = devices.iter().all(|device| {
                let at = device.call("", |device| device.request(&ask(Ask::Standing)));
                let at = told!(Standing, &at);
                let votes = at.member.iter().filter(|member| member.votes).count();
                at.state == StandingState::DECIDES && at.count == count.into() && votes == 2
            });
            if done && AGREED.load(Ordering::Relaxed) == what {
                return;
            }
            assert!(left > 0, "agreed {}", AGREED.load(Ordering::Relaxed));
        }
    };
    agree(&mut now, 1, 0);
    let request = ask(Ask::CarryOn(&key.sign_carry_on(&CarryOn {
        cell: 0,
        count: 1,
        after: [0; 32],
        device: names[1].0,
    })));
    devices[1].request("going on by itself", request);
    agree(&mut now, 1, 1);

    // What the owner's app hands over.
    let request = ask(Ask::Revoke(&key.sign_revocations(&Revocations {
        serial: 1,
        not_before: 0,
        revoked: vec![Fingerprint([7; 32]); 32],
    })));
    devices[0].request("taking revocations", request);
    let request = ask(Ask::UpdatePolicy(&key.sign_policy(&UpdatePolicy {
        serial: 1,
        stable: true,
        beta: true,
        hold_at: 0,
    })));
    devices[0].request("taking a policy on updates", request);
    let image = vec![3u8; 40_000];
    let request = ask(Ask::UpdateRecord(
        &ReleaseKey::from_seed(&DEVELOPMENT_SEED).sign(&Release {
            chip: Chip::Simulator,
            product: PRODUCT,
            channel: Channel::Stable,
            version: 2,
            size: image.len() as u32,
            blocks: blocks_hash(image.len() as u32, &block_hashes(&image)),
            lowest: 4,
            highest: 4,
            time: UNIX * 1000,
        }),
    ));
    devices[0].request("checking a release", request);

    // The owner says who else may do what, and the other device hears of it: a paper as
    // long as they come, and passes that hang on each other.
    let somebody = |n: u8| Somebody {
        seed: [n; 32],
        identity: [n; 32],
        name: "somebody with rather a long name",
    };
    let owner = Somebody {
        seed: [42; 32],
        ..somebody(5)
    };
    let people: Vec<_> = (100..180).map(somebody).map(|who| (who, 1, &[][..])).collect();
    let people = [&[(owner, 0, &[][..])][..], &people].concat();
    let fleet = key.public().id().0;
    let paper = make::access(
        &Told {
            fleet,
            serial: 1,
            roles: &[(1, Whose::PEOPLE, &["device.share", "device.data"])],
            people: &people,
            ..Told::default()
        },
        &owner,
    );
    let admins = make::admins(fleet, 1, None, &[&owner, &somebody(100)], &[&owner]);
    let keys = [1, 2, 3].map(|n| hs_access::key_hash(&[n; 32]));
    let mut papers = vec![admins, paper];
    for n in 0..3usize {
        let above = [n as u8; 16];
        let by = if n == 0 { &owner.identity[..] } else { &above[..] };
        let pass = Pass {
            id: &[n as u8 + 1; 16],
            serial: 1,
            by,
            holder: &[n as u8 + 200; 32],
            key: &keys[n],
            may: Repeated::Of(&[Grant {
                what: "device.share",
                under: &[],
            }]),
            ..Pass::default()
        };
        let by = if n == 0 { owner } else { somebody(n as u8) };
        papers.push(make::pass(fleet, pass, &by));
    }
    for paper in papers {
        devices[0].request("taking a paper on who may do what", ask(Ask::Paper(&paper)));
    }
    for left in (0..90).rev() {
        now = run(&both, now, 1);
        let last = Fingerprint([202; 32]);
        if devices[1].call("looking who gets in", move |d| d.lets_in(&last)) {
            break;
        }
        assert!(left > 0, "the other one does not hear of it");
    }

    // Everything at once, after a restart.
    let kept = devices[0].kept();
    drop(devices);
    OnAChip::start(1, kept).call("", |_| ());
    println!("it fits");
}
