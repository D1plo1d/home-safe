//! A Home Secure device running on a host.
//!
//! The device core is the real one. What a chip would provide is stood in
//! for here: a UDP socket for the network, the system clock, the operating
//! system's randomness, and a simulated room in place of a microphone and
//! speaker. "Joining the Wi-Fi" always succeeds.
//!
//! On start it prints one line of JSON:
//!
//! ```text
//! {"udp_port":…,"control_port":…,"address":"<IPv4>","pairing":"<the QR code's text>"}
//! ```
//!
//! and then serves, on `control_port`, a few plain-HTTP endpoints that play
//! the part of the physical world in tests:
//!
//! - `POST /audio?rate=<Hz>`: the body is sound for the device to hear
//!   (16-bit little-endian samples). The response is what its speaker then
//!   played, at the same rate, after passing through the room.
//! - `POST /button`: someone presses the device's button, toggling its
//!   output.
//! - `POST /listen`: someone holds the button down, putting the device
//!   back into listening for a provisioning request.
//! - `GET /state`: what the device would store, summarised as JSON.
//! - `GET /light?ms=<milliseconds>`: what the light will do from now for
//!   that long if nothing happens to the device, as JSON: `on` has a `1`
//!   or a `0` for every 10 ms. While the light is telling a camera the
//!   device's address, `turn_ms` is how long that pattern takes to come
//!   round. A test films this for the page's camera.
//! - `GET /lamp`: a page that shows the light, big, for a phone's camera.
//! - `POST /bluetooth`: the body is one value written to the device's
//!   Bluetooth request characteristic. 400 if the device refuses it, 404
//!   if it is not offering Bluetooth. `GET /bluetooth` gives its next
//!   notification, or 204 if it has none.
//! - `POST /address?ipv4=<loopback address>`: the network gives the device
//!   a further address. It listens there as well and reports that one as
//!   its own from then on. `POST /address?drop=<IPv4>` takes an address
//!   away: the device stops answering there. Loopback addresses only, so
//!   that this cannot put the device on the network.
//! - `POST /network?gone=<seconds>`: the network the device is on is gone, and has
//!   been for that long. `POST /network` brings it back.
//!
//! # Trying it by hand
//!
//! ```text
//! device-sim --site <dir> [--state <file>] [--http-port <port>]
//!            [--lan] [--address <IPv4>] [--app <https address>] [--sound]
//! ```
//!
//! `--site` also serves the single-page app from that directory on the
//! control port and prints the address to open, so one program is all it
//! takes to try the whole flow in a browser. `--state` keeps the device
//! between runs, as flash does on a chip; without it every run is a new
//! device. While it runs, typing `b` and Enter presses the device's button
//! and `l` holds it down (listen for a new network).
//!
//! # Ways to be set up
//!
//! `--onboarding sound,wifi,bluetooth` says which the device has; its
//! pairing code carries them. Sound alone unless given. There is no radio
//! here, so the device's own Wi-Fi network is a loopback address, given with
//! `--setup-address` (127.0.0.1 unless given), at the ports that stand for
//! last week, this one and the next; and Bluetooth is the two requests
//! above. Both are there only while a real device would offer them.
//! `neighbour` is through another simulated device: `--air <port>`, given to both,
//! puts them in reach of each other's radio (up to eight, at that port and the
//! next ones of this computer's loopback).
//!
//! # From another device
//!
//! By default the device is only reachable from this computer. `--lan` puts
//! it on the network this computer is on, at this computer's address (or
//! the one given with `--address`, for a computer with several). `--app`
//! names where the single-page app is hosted for other devices (they need
//! it over HTTPS, which this program does not serve) and prints the QR code
//! a phone scans to set the device up from there. `--sound` makes the device
//! listen through this computer's microphone and answer through its
//! speakers, which is how a phone reaches a device that is not on the
//! network yet; it needs the `audio` feature. While it listens it keeps a
//! line at the bottom of the terminal showing how loud the microphone is
//! and what the device makes of what it hears.
//!
//! `--pretend-sound` is the same with a microphone and speakers that are
//! not there, for tests: 16-bit mono sound at 48 kHz sent with
//! `POST /microphone` is heard as it would be through a microphone, at the
//! pace it would arrive.

mod air;
pub mod camera;
pub mod card;
mod meter;
mod qr;
mod sound;
mod tcp;

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, ErrorKind, IsTerminal, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant as StdInstant, SystemTime, UNIX_EPOCH};

use hs_device::{
    AUDIO_RATE, Action, Address, AddressCode, DepotRoom, Device, Files, Instant, Machine,
    Onboarding, ProvisionStatus, Showing, VaultRoom, nearby,
};
use hs_programs::Channel as ProgramChannel;
use hs_sim::channel::Channel;
use hs_sim::rng::SimRng;

/// Whether the live line is on screen. It has no line ending, so that it
/// can be redrawn in place; anything else printed has to clear it first.
static LIVE_LINE_SHOWN: AtomicBool = AtomicBool::new(false);

/// Prints a line to the terminal, clearing the live line first if it is
/// there.
macro_rules! say {
    ($($arg:tt)*) => {{
        if LIVE_LINE_SHOWN.swap(false, Ordering::Relaxed) {
            eprint!("\r\x1b[K");
        }
        eprintln!($($arg)*);
    }};
}

static WEB_APP: &[u8] = include_bytes!("../../../web/device-app/index.html");

fn random(buf: &mut [u8]) {
    getrandom::fill(buf).expect("OS randomness");
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    text.len()
        .is_multiple_of(2)
        .then(|| {
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
                .collect()
        })
        .flatten()
}

/// What the command line asked for.
#[derive(Default)]
struct Options {
    site: Option<PathBuf>,
    state: Option<PathBuf>,
    http_port: u16,
    /// Be reachable from the network, not just from this computer.
    lan: bool,
    /// The address to tell the app the device is at.
    address: Option<Ipv4Addr>,
    /// Where the app is hosted for other devices.
    app: Option<String>,
    /// Use this computer's microphone and speakers.
    sound: bool,
    /// Use a microphone and speakers that are not there.
    pretend_sound: bool,
    /// The device has no speaker: it answers with its light alone.
    no_speaker: bool,
    /// The link for a phone does not say where the device is.
    no_hint: bool,
    /// Roots for a test Tailscale relay's certificate (a bundle, in hex).
    tailnet_roots: Option<Vec<u8>>,
    /// The ways the device can be set up.
    onboarding: Option<Onboarding>,
    /// Where the radio is that it shares with others.
    air: Option<u16>,
    /// Where the device is on its own Wi-Fi.
    setup_address: Option<Ipv4Addr>,
}

/// Looks a name up for the device: its first IPv4 address.
fn resolve(name: &str) -> Option<[u8; 4]> {
    use std::net::ToSocketAddrs;
    (name, 0)
        .to_socket_addrs()
        .ok()?
        .find_map(|address| match address {
            SocketAddr::V4(v4) => Some(v4.ip().octets()),
            SocketAddr::V6(_) => None,
        })
}

fn options() -> Options {
    let mut options = Options::default();
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let mut value = || {
            args.next()
                .unwrap_or_else(|| usage(&format!("{flag} needs a value")))
        };
        match flag.as_str() {
            "--site" => options.site = Some(value().into()),
            "--state" => options.state = Some(value().into()),
            "--http-port" => {
                options.http_port = value()
                    .parse()
                    .unwrap_or_else(|_| usage("not a port number"))
            }
            "--lan" => options.lan = true,
            "--sound" => options.sound = true,
            "--pretend-sound" => options.pretend_sound = true,
            "--no-speaker" => options.no_speaker = true,
            "--no-hint" => options.no_hint = true,
            "--onboarding" => {
                let ways = value()
                    .split(',')
                    .map(|way| match way {
                        "sound" => Onboarding::SOUND,
                        "wifi" => Onboarding::WIFI,
                        "bluetooth" => Onboarding::BLUETOOTH,
                        "neighbour" => Onboarding::NEIGHBOUR,
                        "cable" => Onboarding::CABLE,
                        _ => usage(
                            "--onboarding takes sound, wifi, bluetooth, neighbour and cable, with commas",
                        ),
                    })
                    .reduce(Onboarding::and);
                options.onboarding = ways;
            }
            "--air" => {
                options.air = Some(
                    value()
                        .parse()
                        .ok()
                        .filter(|port| (1024..65000).contains(port))
                        .unwrap_or_else(|| usage("--air needs a port number")),
                )
            }
            "--setup-address" => {
                options.setup_address = Some(
                    value()
                        .parse()
                        .ok()
                        .filter(Ipv4Addr::is_loopback)
                        .unwrap_or_else(|| usage("--setup-address needs a loopback address")),
                )
            }
            "--tailnet-roots" => {
                options.tailnet_roots =
                    Some(from_hex(&value()).unwrap_or_else(|| usage("--tailnet-roots needs hex")))
            }
            "--address" => {
                options.address = Some(
                    value()
                        .parse()
                        .unwrap_or_else(|_| usage("not an IPv4 address")),
                )
            }
            "--app" => {
                let app = value();
                if !app.starts_with("https://") {
                    usage(
                        "--app needs an https:// address: browsers only let a page from one talk to devices",
                    );
                }
                options.app = Some(app);
            }
            _ => usage(&format!("unknown option {flag}")),
        }
    }
    options
}

fn usage(problem: &str) -> ! {
    say!("device-sim: {problem}");
    say!("usage: device-sim [--site <dir>] [--state <file>] [--http-port <port>]");
    say!("                  [--lan] [--address <IPv4>] [--app <https address>] [--sound]");
    say!("                  [--no-speaker] [--no-hint]");
    say!("                  [--pretend-sound] [--onboarding sound,wifi,bluetooth,neighbour,cable]");
    say!("                  [--setup-address <loopback IPv4>] [--air <port>]");
    std::process::exit(2)
}

/// What a device keeps in flash, kept in a file instead.
#[derive(Default)]
struct Stored {
    root: Option<[u8; 32]>,
    udp_port: u16,
    state: Option<Vec<u8>>,
    /// The cluster's shared data, as the device last asked to keep it.
    store: Option<Vec<u8>>,
    /// The fleet key and card, and the newest revocations.
    fleet: Option<Vec<u8>>,
    revocations: Option<Vec<u8>>,
    /// Who may do what.
    access: Option<Vec<u8>>,
    /// What brings back people who have lost all their phones.
    recovery: Option<Vec<u8>>,
    programs: Vec<(ProgramChannel, Vec<u8>)>,
    /// Data of the device's own.
    own: Option<Vec<u8>>,
}

/// The part of a chip's flash for data of the device's own.
struct OwnData(Vec<u8>);

impl OwnData {
    const BYTES: usize = 256 * 1024;

    fn new(stored: Option<Vec<u8>>) -> Self {
        let mut bytes = stored.unwrap_or_default();
        bytes.resize(Self::BYTES, 0xff);
        Self(bytes)
    }

    /// Without the erased flash at its end.
    fn used(&self) -> &[u8] {
        let used = self.0.iter().rposition(|byte| *byte != 0xff);
        &self.0[..used.map_or(0, |last| last + 1)]
    }
}

impl hs_device::Flash for OwnData {
    fn len(&self) -> u32 {
        self.0.len() as u32
    }
    fn read(&mut self, at: u32, out: &mut [u8]) -> bool {
        out.copy_from_slice(&self.0[at as usize..][..out.len()]);
        true
    }
    fn erase(&mut self, at: u32) -> bool {
        self.0[at as usize..][..hs_device::journal::SECTOR as usize].fill(0xff);
        true
    }
    fn write(&mut self, at: u32, bytes: &[u8]) -> bool {
        self.0[at as usize..][..bytes.len()].copy_from_slice(bytes);
        true
    }
}

impl Stored {
    fn load(path: &PathBuf) -> Self {
        let mut stored = Self::default();
        let Ok(text) = std::fs::read_to_string(path) else {
            return stored;
        };
        for line in text.lines() {
            match line.split(' ').collect::<Vec<_>>()[..] {
                ["root", hex] => stored.root = from_hex(hex).and_then(|b| b.try_into().ok()),
                ["port", port] => stored.udp_port = port.parse().unwrap_or(0),
                ["state", hex] => stored.state = from_hex(hex),
                ["store", hex] => stored.store = from_hex(hex),
                ["fleet", hex] => stored.fleet = from_hex(hex),
                ["revocations", hex] => stored.revocations = from_hex(hex),
                ["access", hex] => stored.access = from_hex(hex),
                ["recovery", hex] => stored.recovery = from_hex(hex),
                ["own", hex] => stored.own = from_hex(hex),
                ["program", channel, hex] => {
                    let channel = match channel {
                        "beta" => ProgramChannel::Beta,
                        _ => ProgramChannel::Stable,
                    };
                    stored
                        .programs
                        .extend(from_hex(hex).map(|wasm| (channel, wasm)));
                }
                _ => {}
            }
        }
        stored
    }
}

struct Sim {
    device: Device<SocketAddr>,
    own: OwnData,
    root: [u8; 32],
    site: Option<PathBuf>,
    state_file: Option<PathBuf>,
    /// Whether it has Bluetooth.
    bluetooth: bool,
    udp_port: u16,
    /// Whether the device is on its network. Until it is, nothing sent to
    /// it arrives: a device that has not joined cannot be reached.
    online: bool,
    /// Where the device says it can be reached.
    address: Ipv4Addr,
    /// The device's port on each address it listens at.
    sockets: Vec<(Ipv4Addr, UdpSocket)>,
    /// Which of those each browser spoke to, to answer from the same one.
    via: HashMap<SocketAddr, Ipv4Addr>,
    /// Its ports on the Wi-Fi network it makes itself.
    setup_sockets: Vec<(u16, UdpSocket)>,
    /// Which of those each browser spoke to.
    setup_via: HashMap<SocketAddr, u16>,
    /// Who the device spoke to first (its lookup server): sent to from
    /// whatever address the device has at the time, as by a real network
    /// stack.
    outbound: std::collections::HashSet<SocketAddr>,
    /// The QR code a phone scans to set the device up, while it is new.
    qr: Option<qr::Code>,
    /// Where sound for the pretend microphone goes.
    microphone: Option<Arc<Mutex<VecDeque<f32>>>>,
    started: StdInstant,
    room: Channel,
    rng: SimRng,
    /// Names looked up for the device, as they are: from another thread,
    /// which does the waiting.
    resolved: Option<mpsc::Receiver<(String, Option<[u8; 4]>)>>,
    /// The Tailscale node's TCP connections.
    links: tcp::Links,
    /// Pages about the machine.
    page: Option<Page>,
    /// The radio it shares with others.
    radio: Option<air::Air>,
}

impl Sim {
    fn now(&self) -> Instant {
        Instant::from_micros(self.started.elapsed().as_micros() as u64)
    }

    /// Carries out what the device asks of its platform.
    fn act(&mut self) {
        while let Some(action) = self.device.poll_action() {
            match action {
                Action::JoinNetwork(network) => {
                    say!(
                        "device-sim: joining {:?} as {}.local",
                        String::from_utf8_lossy(network.ssid.as_bytes()),
                        network.hostname.as_str()
                    );
                    // Two things a real network can say, to try by hand.
                    if network.secret.expose() == b"wrong-password" {
                        say!("device-sim: (pretending the network refused that password)");
                        self.device
                            .network_failed(ProvisionStatus::AuthenticationFailed);
                    } else if network.ssid.as_bytes() == b"nowhere" {
                        say!("device-sim: (pretending there is no such network)");
                        self.device.network_failed(ProvisionStatus::NetworkNotFound);
                    } else {
                        self.online = true;
                        let now = self.now();
                        self.device
                            .network_joined(now, self.address.octets(), self.udp_port);
                    }
                }
                Action::Persist => {
                    self.save();
                    say!("device-sim: state saved")
                }
                Action::PersistStore => {
                    self.save();
                    say!("device-sim: shared data saved")
                }
                Action::PersistFleet | Action::PersistRevocations => {
                    self.save();
                    say!("device-sim: fleet saved")
                }
                Action::PersistAccess => {
                    self.save();
                    say!("device-sim: who may do what saved")
                }
                Action::PersistRecovery => {
                    self.save();
                    say!("device-sim: what brings somebody back saved")
                }
                Action::SaveData => {
                    let now = self.now();
                    self.device.save_data(now, &mut self.own);
                    self.save();
                    say!("device-sim: own data saved")
                }
                Action::SetOutput(on) => {
                    say!("device-sim: output {}", if on { "on" } else { "off" })
                }
                Action::StoreProgram(channel) => {
                    self.save();
                    say!("device-sim: program stored ({channel:?})")
                }
                Action::Connect {
                    conn,
                    host,
                    ipv4,
                    port,
                } => {
                    say!("device-sim: Tailscale: connecting to {host}:{port} ({conn:?})");
                    self.links.connect(conn, host, ipv4, port);
                }
                Action::Close(conn) => self.links.close(conn),
                // Updates over the air are not simulated: the simulator does
                // not call `set_firmware`, so the device never asks.
                Action::PersistUpdates
                | Action::WriteImage { .. }
                | Action::ReadImage { .. }
                | Action::InstallImage
                | Action::ConfirmImage
                | Action::RollBack => {}
                // It has no SD card: it holds what it does for others of its
                // fleet in memory.
                Action::OpenCard
                | Action::CloseCard
                | Action::CardKeep { .. }
                | Action::CardForget(_)
                | Action::CardRead(_) => {}
                Action::Resolve(name) => {
                    say!("device-sim: looking up {name} for the device");
                    let (done, outcome) = mpsc::channel();
                    self.resolved = Some(outcome);
                    std::thread::spawn(move || {
                        let ipv4 = resolve(&name);
                        let _ = done.send((name, ipv4));
                    });
                }
            }
        }
        // A name has been looked up, or could not be.
        if let Some((name, ipv4)) = self
            .resolved
            .as_ref()
            .and_then(|outcome| outcome.try_recv().ok())
        {
            self.resolved = None;
            let now = self.now();
            self.device.resolved(now, &name, ipv4);
        }
    }

    /// Gives the device a further address, or takes one away, as a network
    /// might. Returns what is wrong with the request, if anything.
    fn readdress(&mut self, query: &str) -> Result<(), String> {
        let address = |name: &str| {
            query
                .split('&')
                .find_map(|pair| pair.strip_prefix(name))
                .map(|value| value.parse::<Ipv4Addr>().map_err(|_| "not an IPv4 address"))
                .transpose()
        };
        let (further, gone) = (address("ipv4=")?, address("drop=")?);
        if let Some(further) = further {
            if !further.is_loopback() {
                return Err("only loopback addresses".into());
            }
            if !self.sockets.iter().any(|(local, _)| *local == further) {
                let socket = UdpSocket::bind((further, self.udp_port))
                    .and_then(|socket| socket.set_nonblocking(true).map(|()| socket))
                    .map_err(|e| format!("cannot listen at {further}: {e}"))?;
                self.sockets.push((further, socket));
            }
            self.address = further;
            let now = self.now();
            self.device
                .network_joined(now, further.octets(), self.udp_port);
            say!("device-sim: now at {further} as well");
        }
        if let Some(gone) = gone {
            self.sockets.retain(|(local, _)| *local != gone);
            say!("device-sim: no longer at {gone}");
        }
        Ok(())
    }

    /// The network goes, and has been gone for so many seconds (`gone=`); or, without
    /// that, it is back.
    fn network(&mut self, query: &str) {
        let now = self.now();
        let gone = query
            .strip_prefix("gone=")
            .and_then(|gone| gone.parse::<u64>().ok());
        self.online = gone.is_none();
        self.device
            .network_joined(now, self.address.octets(), self.udp_port);
        self.device.hosting(now);
        match gone {
            Some(seconds) => {
                say!("device-sim: the network has been gone for {seconds} s");
                self.device.network_lost(now);
                let then = now.as_micros().saturating_sub(seconds * 1_000_000);
                self.device.hosting(Instant::from_micros(then));
            }
            None => say!("device-sim: the network is back"),
        }
    }

    /// Writes what the device keeps to the state file, if there is one.
    fn save(&self) {
        let Some(path) = &self.state_file else {
            return;
        };
        let mut text = format!(
            "root {}\nport {}\nstate {}\n",
            to_hex(&self.root),
            self.udp_port,
            to_hex(&self.device.state().to_bytes())
        );
        text += &format!("store {}\n", to_hex(&self.device.store_bytes()));
        let fleet = self.device.fleet_bytes();
        if !fleet.is_empty() {
            text += &format!("fleet {}\n", to_hex(&fleet));
        }
        let revocations = self.device.revocations_bytes();
        if !revocations.is_empty() {
            text += &format!("revocations {}\n", to_hex(&revocations));
        }
        let access = self.device.access_bytes();
        if !access.is_empty() {
            text += &format!("access {}\n", to_hex(&access));
        }
        text += &format!("recovery {}\n", to_hex(&self.device.recovery_bytes()));
        for (name, channel) in [
            ("stable", ProgramChannel::Stable),
            ("beta", ProgramChannel::Beta),
        ] {
            if let Some(wasm) = self.device.program(channel) {
                text += &format!("program {name} {}\n", to_hex(wasm));
            }
        }
        if !self.own.used().is_empty() {
            text += &format!("own {}\n", to_hex(self.own.used()));
        }
        if let Err(e) = std::fs::write(path, text) {
            say!("device-sim: could not save state: {e}");
        }
    }

    /// The single-page app's files, when asked to serve them.
    fn site_file(&self, path: &str) -> Option<(&'static str, Vec<u8>)> {
        let name = match path.strip_prefix('/')? {
            "" => "index.html",
            name => name,
        };
        let (stem, ending) = name.rsplit_once('.')?;
        let kind = match ending {
            "html" => "text/html",
            "js" => "text/javascript",
            "wasm" => "application/wasm",
            _ => return None,
        };
        // Its files are all in one place.
        if !stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return None;
        }
        let body = std::fs::read(self.site.as_ref()?.join(name)).ok()?;
        Some((kind, body))
    }

    /// Plays sound into the room for the device to hear, and returns what
    /// the device plays back, heard at the same sample rate.
    fn audio(&mut self, heard_at: u32, samples: &[i16]) -> Vec<i16> {
        let spoken: Vec<f32> = samples.iter().map(|&s| f32::from(s) / 32768.0).collect();
        let at_device = self
            .room
            .transmit(&spoken, heard_at, AUDIO_RATE, &mut self.rng);
        let now = self.now();
        for chunk in at_device.chunks(320) {
            let chunk: Vec<i16> = chunk
                .iter()
                .map(|&s| (s.clamp(-1.0, 1.0) * 32767.0) as i16)
                .collect();
            self.device.push_audio(now, &chunk);
            self.act();
        }
        let mut played = Vec::new();
        let mut chunk = [0i16; 1024];
        loop {
            let n = self.device.poll_audio(&mut chunk);
            if n == 0 {
                break;
            }
            played.extend(chunk[..n].iter().map(|&s| f32::from(s) / 32768.0));
        }
        if played.is_empty() {
            return Vec::new();
        }
        self.room
            .transmit(&played, AUDIO_RATE, heard_at, &mut self.rng)
            .iter()
            .map(|&s| (s.clamp(-1.0, 1.0) * 32767.0) as i16)
            .collect()
    }

    fn state_json(&self) -> String {
        let state = self.device.state();
        format!(
            r#"{{"owned":{},"users":{},"output":{},"connections":{},"hostname":{},"light":"{}","colour":"{}"}}"#,
            !state.users.is_empty(),
            state.users.len(),
            state.output,
            self.device.connections(),
            state
                .network
                .as_ref()
                .map_or("null".to_string(), |n| format!("{:?}", n.hostname.as_str())),
            self.device.light(self.now()).showing.name(),
            self.device.light(self.now()).colour.name(),
        )
    }

    /// Answers one request on the control port.
    fn control(&mut self, mut stream: TcpStream) -> std::io::Result<()> {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte)?;
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head).to_string();
        let request_line = head.lines().next().unwrap_or_default().to_string();
        let length = head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; length];
        stream.read_exact(&mut body)?;

        let mut parts = request_line.split(' ');
        let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let (status, kind, reply): (&str, &str, Vec<u8>) = match (method, path) {
            ("OPTIONS", _) => ("204 No Content", "text/plain", Vec::new()),
            ("POST", "/audio") => {
                let rate = query
                    .split('&')
                    .find_map(|pair| pair.strip_prefix("rate="))
                    .and_then(|rate| rate.parse().ok())
                    .unwrap_or(48_000);
                let samples: Vec<i16> = body
                    .chunks_exact(2)
                    .map(|b| i16::from_le_bytes([b[0], b[1]]))
                    .collect();
                let played = self.audio(rate, &samples);
                let bytes = played.iter().flat_map(|s| s.to_le_bytes()).collect();
                ("200 OK", "application/octet-stream", bytes)
            }
            ("POST", "/button") => {
                let on = !self.device.state().output;
                self.device.set_output(on);
                self.act();
                ("200 OK", "application/json", self.state_json().into_bytes())
            }
            ("POST", "/listen") => {
                self.device.set_listening(true);
                ("200 OK", "application/json", self.state_json().into_bytes())
            }
            (_, "/bluetooth") if !(self.bluetooth && self.device.offers_setup(self.now())) => {
                ("404 Not Found", "text/plain", b"no Bluetooth".to_vec())
            }
            ("POST", "/bluetooth") => {
                let now = self.now();
                let taken = self.device.bluetooth_write(now, &body);
                self.act();
                match taken {
                    true => ("204 No Content", "text/plain", Vec::new()),
                    false => ("400 Bad Request", "text/plain", b"refused".to_vec()),
                }
            }
            ("GET", "/bluetooth") => match self.device.poll_bluetooth() {
                Some(value) => ("200 OK", "application/octet-stream", value),
                None => ("204 No Content", "text/plain", Vec::new()),
            },
            ("GET", "/state") => ("200 OK", "application/json", self.state_json().into_bytes()),
            ("GET", "/light") => {
                let ms = query
                    .strip_prefix("ms=")
                    .and_then(|ms| ms.parse::<u64>().ok())
                    .unwrap_or(1000)
                    .min(60_000);
                let now = self.now();
                let light = self.device.light(now);
                let on: String = (0..ms / 10)
                    .map(
                        |step| match self.device.light(now.add_us(step * 10_000)).on() {
                            true => '1',
                            false => '0',
                        },
                    )
                    .collect();
                let turn = match light.showing {
                    Showing::Address => {
                        AddressCode::new(self.address.octets(), self.udp_port).period_ms()
                    }
                    _ => 0,
                };
                let json = format!(
                    r#"{{"showing":"{}","colour":"{}","turn_ms":{turn},"on":"{on}"}}"#,
                    light.showing.name(),
                    light.colour.name(),
                );
                ("200 OK", "application/json", json.into_bytes())
            }
            ("POST", "/address") => match self.readdress(query) {
                Ok(()) => ("204 No Content", "text/plain", Vec::new()),
                Err(problem) => ("400 Bad Request", "text/plain", problem.into_bytes()),
            },
            ("POST", "/network") => {
                self.network(query);
                ("204 No Content", "text/plain", Vec::new())
            }
            ("POST", "/microphone") => match &self.microphone {
                Some(microphone) => {
                    microphone.lock().expect("microphone queue").extend(
                        body.chunks_exact(2).map(|pair| {
                            f32::from(i16::from_le_bytes([pair[0], pair[1]])) / 32768.0
                        }),
                    );
                    ("204 No Content", "text/plain", Vec::new())
                }
                None => (
                    "404 Not Found",
                    "text/plain",
                    b"no pretend microphone".to_vec(),
                ),
            },
            // The light, big, for a phone's camera: the nearest thing here
            // to a real device's light.
            ("GET", "/lamp") => ("200 OK", "text/html", include_bytes!("lamp.html").to_vec()),
            ("GET", "/qr.svg") => match &self.qr {
                Some(code) => ("200 OK", "image/svg+xml", code.svg().into_bytes()),
                None => ("404 Not Found", "text/plain", b"no QR code".to_vec()),
            },
            ("GET", path) => match self.site_file(path).or_else(|| self.page.as_mut()?(path)) {
                Some((kind, body)) => ("200 OK", kind, body),
                None => ("404 Not Found", "text/plain", b"not found".to_vec()),
            },
            _ => ("404 Not Found", "text/plain", b"not found".to_vec()),
        };
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
             Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: *\r\n\
             Access-Control-Allow-Methods: GET, POST, OPTIONS\r\nConnection: close\r\n\r\n",
            reply.len()
        )?;
        stream.write_all(&reply)
    }
}

/// This computer's address on the network it reaches the internet by.
fn lan_address() -> Option<Ipv4Addr> {
    // Connecting a UDP socket sends nothing; it only picks the route.
    let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    probe.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match probe.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

/// This computer's microphone and speakers.
#[cfg(feature = "audio")]
fn real_air() -> sound::Air {
    sound::Air::open().unwrap_or_else(|problem| {
        say!("device-sim: {problem}");
        std::process::exit(1)
    })
}

#[cfg(not(feature = "audio"))]
fn real_air() -> sound::Air {
    usage("--sound needs the program built with --features audio")
}

/// What the simulated device is, beyond a switch.
pub struct Product {
    /// The web app it serves to browsers.
    pub app: &'static [u8],
    /// What it does.
    pub machine: Option<Box<dyn Machine>>,
    /// Where it keeps pieces of its fleet's files, if it has something like a card.
    pub depot: Option<(Box<dyn Files>, DepotRoom)>,
    /// Where it keeps the logs of people's vaults, if it has something like a card.
    pub vaults: Option<Box<dyn Files>>,
    /// Further pages on the control port, for looking at the machine's side of
    /// the physical world: from the path to a content type and the page.
    pub page: Option<Page>,
}

/// See [`Product::page`].
pub type Page = Box<dyn FnMut(&str) -> Option<(&'static str, Vec<u8>)>>;

impl Default for Product {
    /// A switch.
    fn default() -> Self {
        Self {
            app: WEB_APP,
            machine: None,
            depot: None,
            vaults: None,
            page: None,
        }
    }
}

/// Runs the simulated device, as the command line says. Does not return.
pub fn run(product: Product) -> ! {
    let options = options();
    let stored = options.state.as_ref().map(Stored::load).unwrap_or_default();
    let root = stored.root.unwrap_or_else(|| {
        let mut root = [0u8; 32];
        random(&mut root);
        root
    });
    // The same port as last time, so that a browser that remembers the
    // device finds it again.
    let interface = if options.lan {
        Ipv4Addr::UNSPECIFIED
    } else {
        Ipv4Addr::LOCALHOST
    };
    let socket = UdpSocket::bind((interface, stored.udp_port))
        .or_else(|_| UdpSocket::bind((interface, 0)))
        .expect("bind UDP");
    let address = match (options.address, options.lan) {
        (Some(address), _) => address,
        (None, true) => lan_address().unwrap_or_else(|| {
            usage("could not tell this computer's network address: give it with --address")
        }),
        (None, false) => Ipv4Addr::LOCALHOST,
    };
    socket.set_nonblocking(true).expect("nonblocking UDP");
    let control = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], options.http_port)))
        .unwrap_or_else(|e| usage(&format!("cannot listen on port {}: {e}", options.http_port)));
    control.set_nonblocking(true).expect("nonblocking TCP");
    let mut opened: Vec<(TcpStream, StdInstant)> = Vec::new();
    let udp_port = socket.local_addr().expect("address").port();
    let http_port = control.local_addr().expect("address").port();

    // `HS_CONNECTIONS=1`: as on a small chip, where phones come by in turns.
    let connections = std::env::var("HS_CONNECTIONS").ok();
    let connections = connections.and_then(|n| n.parse().ok()).unwrap_or(4);
    let state = stored.state.as_deref();
    let mut device = Device::new(&root, state, product.app, random, connections);
    let mut own = OwnData::new(stored.own.clone());
    device.restore_data(&mut own);
    if let Some((files, room)) = product.depot {
        device.set_depot(files, room);
    }
    if let Some(files) = product.vaults {
        let (logs, entries) = (32, 384);
        device.set_vaults(files, VaultRoom { logs, entries });
    }
    if let Some(machine) = product.machine {
        device.set_machine(machine);
    }
    device.set_speaker(!options.no_speaker);
    let ways = options.onboarding.unwrap_or(Onboarding::SOUND);
    device.set_onboarding(ways);
    device.set_hosting(ways.includes(Onboarding::WIFI));
    let mut setup_sockets = Vec::new();
    if ways.includes(Onboarding::WIFI) {
        let at = options.setup_address.unwrap_or(Ipv4Addr::LOCALHOST);
        let week = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock is after 1970")
            .as_secs()
            / (7 * 24 * 3600);
        for week in week - 1..=week + 1 {
            let port = nearby::SETUP_PORT_BASE + week as u16;
            // Taken, if another simulated device is waiting to be set up.
            match UdpSocket::bind((at, port)) {
                Ok(socket) => {
                    socket.set_nonblocking(true).expect("nonblocking UDP");
                    setup_sockets.push((port, socket));
                }
                Err(e) => say!("device-sim: cannot listen at {at}:{port}: {e}"),
            }
        }
    }
    if let Some(store) = &stored.store {
        device.restore_store(store);
    }
    if let Some(fleet) = &stored.fleet {
        device.restore_fleet(fleet);
    }
    if let Some(revocations) = &stored.revocations {
        device.restore_revocations(revocations);
    }
    if let Some(access) = &stored.access {
        device.restore_access(access);
    }
    if let Some(recovery) = &stored.recovery {
        device.restore_recovery(recovery);
    }
    for (channel, wasm) in &stored.programs {
        device.restore_program(*channel, wasm);
    }
    let mut sim = Sim {
        device,
        own,
        root,
        site: options.site,
        state_file: options.state,
        udp_port,
        online: false,
        address,
        sockets: vec![(interface, socket)],
        via: HashMap::new(),
        setup_sockets,
        setup_via: HashMap::new(),
        bluetooth: ways.includes(Onboarding::BLUETOOTH),
        qr: None,
        microphone: None,
        // It has been on for a while, so that things can have been otherwise for a
        // while (`/network`).
        started: StdInstant::now()
            .checked_sub(Duration::from_secs(600))
            .unwrap_or_else(StdInstant::now),
        // A quiet room with a little echo.
        room: Channel::small_room().with_noise_dbfs(-45.0),
        rng: SimRng::new(u64::from_le_bytes(
            root[..8].try_into().expect("eight bytes"),
        )),
        resolved: None,
        outbound: Default::default(),
        links: Default::default(),
        page: product.page,
        radio: None,
    };
    if let Some(port) = options.air {
        sim.radio = air::Air::new(port, &root);
        match sim.radio {
            Some(_) => sim.device.set_radio(true),
            None => say!("device-sim: no place left in the air at port {port}"),
        }
    }
    if let Some(roots) = options.tailnet_roots {
        sim.device.set_tailnet_roots(roots);
    }
    sim.save();
    // A device that was set up before knows the time, as one with a
    // network would from a time server.
    let is_set_up = sim.device.state().network.is_some();
    // On a cable it is on the network whether it is set up or not.
    if is_set_up || ways.includes(Onboarding::CABLE) {
        sim.online = true;
        let now = sim.now();
        if is_set_up {
            sim.device
                .network_joined(now, sim.address.octets(), sim.udp_port);
        }
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock is after 1970")
            .as_secs();
        let now = sim.now();
        sim.device.set_unix_time(now, unix);
    }
    let pairing = sim.device.pairing_code().to_text().as_str().to_owned();
    // A machine with a screen has it lead to where this one can be set up from.
    match &options.app {
        Some(app) if options.no_hint => {
            let app = app.trim_end_matches('/');
            sim.device.set_app_address(&format!("{app}/"));
        }
        Some(app) => {
            let app = app.trim_end_matches('/');
            let link = format!("{app}/?at={address}:{udp_port}");
            sim.device.set_app_address(&link);
        }
        None if sim.site.is_some() => {
            let here = format!("http://localhost:{http_port}");
            let link = format!("{here}/?room={here}&at=127.0.0.1:{udp_port}");
            sim.device.set_app_address(&link);
        }
        None => {}
    }
    println!(
        r#"{{"udp_port":{udp_port},"control_port":{http_port},"address":"{address}","pairing":"{pairing}"}}"#
    );

    let loss: Option<u64> = std::env::var("HS_LOSS").ok().and_then(|n| n.parse().ok());
    let mut sent = 0u64;
    let mut air = if options.pretend_sound {
        let (air, microphone) = sound::Air::pretend();
        sim.microphone = Some(microphone);
        Some(air)
    } else if options.sound {
        Some(real_air())
    } else {
        None
    };

    if sim.site.is_some() {
        let here = format!("http://localhost:{http_port}");
        say!();
        say!("A Home Secure device is running on this computer.");
        say!();
        match &sim.device.state().network {
            None => {
                say!("It is new. To set it up, open this in Chrome (it stands in for");
                say!("scanning the device's QR code):");
                say!();
                if options.app.is_none() {
                    say!("  {}", sim.device.setup_link());
                } else {
                    say!("  {here}/?room={here}&at=127.0.0.1:{udp_port}#{pairing}");
                }
            }
            Some(network) => {
                say!(
                    "It is set up as {}. Open this in the",
                    network.hostname.as_str()
                );
                say!("browser you set it up with:");
                say!();
                say!("  {here}/?room={here}");
            }
        }
        say!();
        say!("Any Wi-Fi name and password will do: this device always joins, unless");
        say!("the password is wrong-password or the network's name is nowhere.");
        say!("From that address, sound goes to the device directly; nothing will");
        say!("play from the speakers.");
        say!();
        say!("Type b and Enter to press the device's button, l and Enter to hold");
        say!("it down (listen for a new network). Ctrl-C stops the device.");
        say!();
    }

    if let Some(app) = &options.app {
        let app = app.trim_end_matches('/');
        match &sim.device.state().network {
            None => {
                // A real device is found by its name on the network, on
                // port 443. This one cannot take that port or that name,
                // so the link says where it is.
                // Unless asked not to: then the phone has to read the
                // address from the light, as it would have to from a real
                // device whose name it cannot look up.
                let link = sim.device.setup_link();
                say!("To set it up from a phone instead, scan this with the phone's camera");
                say!("(it is the QR code a real device would have on it):");
                say!();
                match qr::Code::new(&link) {
                    Some(code) => {
                        eprint!("{}", code.terminal());
                        sim.qr = Some(code);
                    }
                    None => say!("  (too long to draw as a QR code)"),
                }
                say!();
                say!("  {link}");
                if sim.qr.is_some() {
                    say!();
                    say!("If the phone will not read the code from the terminal (some draw it");
                    say!("with stripes), open this on this computer and scan it from there:");
                    say!();
                    say!("  http://localhost:{http_port}/qr.svg");
                }
            }
            Some(_) => {
                say!("On the phone that set it up, open:");
                say!();
                say!("  {app}/");
            }
        }
        say!();
        if options.lan {
            say!("The phone must be on the same network as this computer. The device");
            say!("is at {address}, port {udp_port}.");
        } else {
            say!("Without --lan the device is only reachable from this computer, so a");
            say!("phone will not be able to connect to it.");
        }
        if options.sound {
            if options.no_speaker {
                say!("It is listening through this computer's microphone and, like most");
                say!("devices, has no speaker: it answers with its light, which is the dot");
                say!("at the start of the line at the bottom. Hold the phone close and turn");
                say!("its volume up. The line also shows how loud the microphone is hearing");
                say!("and what the device makes of it.");
            } else {
                say!("It is listening through this computer's microphone and will answer");
                say!("through its speakers: turn the volume up on both, and hold the phone");
                say!("close. The line at the bottom shows the device's light, how loud the");
                say!("microphone is hearing and what the device makes of it.");
            }
            say!("To see what a failure looks like, give the Wi-Fi password wrong-password");
            say!("or the network name nowhere.");
            if options.no_hint {
                say!();
                say!("The phone is not told where this device is. After the music it will");
                say!("fail to find it by name and ask what its light is doing: answer green,");
                say!("choose the camera, and point the phone at the light. For a light a");
                say!("camera can read, open this on this computer:");
                say!();
                say!("  http://localhost:{http_port}/lamp");
            }
        } else {
            say!("Without --sound the device cannot hear a phone, so a phone cannot set");
            say!("it up, only connect once it is.");
        }
        say!();
    }
    if let Some(air) = &air {
        say!("device-sim: {}", air.description);
    }

    // Key presses from the terminal.
    let (keys, pressed) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            if keys.send(line).is_err() {
                break;
            }
        }
    });

    // What has been heard so far, to say what is new; and whether the
    // device was in the middle of something, to say when that changes.
    let mut heard = sim.device.heard();
    let mut was_receiving = false;
    let mut was_answering = false;
    // The live line needs a terminal to redraw itself in (or to be told to
    // draw anyway, which is for tests).
    let live = air.is_some()
        && (std::io::stderr().is_terminal() || std::env::var_os("HS_LIVE_LINE").is_some());
    let mut drawn = StdInstant::now();
    let mut measured = StdInstant::now();
    let mut shown = sound::Level::default();
    let mut showing = None;
    let mut silent_since = Some(StdInstant::now());

    let mut packet = [0u8; 1500];
    loop {
        let mut idle = true;
        // A real device learns the time when it is provisioned and keeps it
        // with its own clock. The simulator's clock is the host's, so the
        // certificate it presents is always the current one.
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock is after 1970")
            .as_secs();
        let now = sim.now();
        if sim.device.unix_time(now).is_some() {
            sim.device.set_unix_time(now, unix);
        }

        for (local, socket) in &sim.sockets {
            loop {
                match socket.recv_from(&mut packet) {
                    Ok((n, from)) => {
                        idle = false;
                        if sim.online {
                            if !sim.outbound.contains(&from) {
                                sim.via.insert(from, *local);
                            }
                            let now =
                                Instant::from_micros(sim.started.elapsed().as_micros() as u64);
                            sim.device.handle_udp(now, from, &mut packet[..n]);
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => panic!("UDP receive: {e}"),
                }
            }
        }
        // On its own Wi-Fi. The device ignores what arrives when it would
        // not be offering it.
        for (port, socket) in &sim.setup_sockets {
            while let Ok((n, from)) = socket.recv_from(&mut packet) {
                idle = false;
                sim.setup_via.insert(from, *port);
                let now = Instant::from_micros(sim.started.elapsed().as_micros() as u64);
                sim.device
                    .handle_setup_udp(now, from, *port, &mut packet[..n]);
            }
        }
        // Its own network while the other is gone is where it is set up over.
        sim.device.hosting(sim.now());
        // By radio.
        let online = sim.online;
        let at = sim.now();
        if let Some(radio) = &mut sim.radio {
            radio.on_network(online);
            if !online {
                if let Some(channel) = sim.device.visit(at, air::CHANNELS) {
                    let stay = Duration::from_millis(hs_device::VISIT_MS);
                    radio.visit(channel, StdInstant::now() + stay);
                }
                if let Some(channel) = sim.device.tune(at) {
                    radio.tune(channel);
                }
            }
            while let Some((mac, mut packet)) = radio.receive() {
                idle = false;
                if let Some(from) = SocketAddr::from_radio(mac) {
                    sim.device.handle_udp(at, from, &mut packet);
                }
            }
        }
        if let Ok(key) = pressed.try_recv() {
            match key.trim() {
                "b" => {
                    let on = !sim.device.state().output;
                    sim.device.set_output(on);
                }
                "l" => {
                    sim.device.set_listening(true);
                    say!("device-sim: listening for a new network");
                }
                "m" => match &mut air {
                    Some(air) => {
                        let level = std::mem::take(&mut air.level);
                        say!(
                            "device-sim: microphone since last asked: {:.0} dB, peak {:.0}% of full scale",
                            level.db(),
                            level.peak * 100.0
                        );
                    }
                    None => say!("device-sim: not using the microphone (start with --sound)"),
                },
                _ => {}
            }
        }
        // A browser opens connections before it has anything to ask. They wait here, so that
        // the device does not wait for them.
        if let Ok((stream, _)) = control.accept()
            && stream.set_nonblocking(true).is_ok()
        {
            opened.push((stream, StdInstant::now()));
        }
        opened.retain(|(_, since)| since.elapsed().as_secs() < 60);
        let asks = |(stream, _): &mut (TcpStream, StdInstant)| match stream.peek(&mut [0]) {
            Err(e) => e.kind() != ErrorKind::WouldBlock,
            Ok(n) => n > 0,
        };
        for (stream, _) in opened.extract_if(.., asks).collect::<Vec<_>>() {
            idle = false;
            if let Err(e) = sim.control(stream) {
                say!("device-sim: control request failed: {e}");
            }
        }
        if let Some(air) = &mut air {
            let heard = air.hear();
            for chunk in heard.chunks(320) {
                idle = false;
                sim.device.push_audio(sim.now(), chunk);
                sim.act();
            }
            let mut chunk = [0i16; 1024];
            loop {
                let n = sim.device.poll_audio(&mut chunk);
                air.say(&chunk[..n]);
                if n == 0 {
                    break;
                }
            }
        }
        // Say what the light is showing when that changes.
        let light = sim.device.light(sim.now());
        if showing != Some(light.showing) {
            showing = Some(light.showing);
            say!(
                "device-sim: light: {}",
                meter::light_in_words(light.showing)
            );
        }
        // Say what the ear has made of what it heard.
        let now_heard = sim.device.heard();
        let hearing = sim.device.hearing();
        let receiving = matches!(hearing, hs_device::Hearing::Receiving { .. });
        if receiving && !was_receiving {
            say!("device-sim: count-in heard, a message is arriving");
        }
        was_receiving = receiving;
        for line in meter::news(heard, now_heard) {
            say!("device-sim: {line}");
        }
        heard = now_heard;
        let answering = match &air {
            Some(air) => air.playing(),
            None => sim.device.speaking(),
        };
        if answering != was_answering {
            say!(
                "device-sim: {}",
                if answering {
                    "answering through the speakers"
                } else {
                    "finished answering"
                }
            );
        }
        was_answering = answering;
        if let Some(air) = &mut air
            && drawn.elapsed() >= Duration::from_millis(40)
        {
            drawn = StdInstant::now();
            // The light is redrawn often enough to flash on the beat; the
            // loudness is a tenth of a second's worth.
            let level = air.recent;
            if measured.elapsed() >= Duration::from_millis(100) {
                measured = StdInstant::now();
                shown = std::mem::take(&mut air.recent);
            }
            // A microphone that gives nothing at all is muted or missing,
            // which is worth saying once.
            if level.peak > 0.0 {
                silent_since = None;
            } else if silent_since.is_some_and(|since| since.elapsed() > Duration::from_secs(3)) {
                silent_since = None;
                say!("device-sim: the microphone is giving pure silence. Is it muted, or is");
                say!("device-sim: another input chosen in the system's sound settings?");
            }
            if live {
                eprint!(
                    "\r{}\x1b[K",
                    meter::line(light, shown.db(), shown.peak, hearing, answering)
                );
                LIVE_LINE_SHOWN.store(true, Ordering::Relaxed);
            }
        }
        let now = sim.now();
        if sim
            .device
            .poll_timeout()
            .is_some_and(|deadline| deadline.as_micros() <= now.as_micros())
        {
            sim.device.handle_timeout(now);
        }
        sim.act();
        // The Tailscale node's TCP, both ways.
        while let Some(event) = sim.links.poll() {
            idle = false;
            let now = sim.now();
            match event {
                tcp::Event::Connected(conn) => sim.device.tcp_connected(now, conn),
                tcp::Event::Data(conn, bytes) => sim.device.tcp_received(now, conn, &bytes),
                tcp::Event::Closed(conn) => sim.device.tcp_closed(now, conn),
            }
        }
        sim.act();
        while let Some((conn, bytes)) = sim.device.poll_tcp() {
            idle = false;
            sim.links.send(conn, bytes);
        }
        while let Some((n, to)) = sim.device.poll_udp(sim.now(), &mut packet) {
            idle = false;
            if let Some(mac) = to.radio() {
                if let Some(radio) = &sim.radio {
                    radio.send(mac, &packet[..n]);
                }
                continue;
            }
            if let Some(port) = sim.setup_via.get(&to) {
                if let Some((_, socket)) = sim.setup_sockets.iter().find(|(p, _)| p == port) {
                    let _ = socket.send_to(&packet[..n], to);
                }
                continue;
            }
            // From the address the browser spoke to. If the device has
            // lost that address, the packet has nowhere to go from. To
            // anyone it spoke to first (its lookup server), from the
            // address it has now.
            if !sim.via.contains_key(&to) {
                sim.outbound.insert(to);
            }
            let from = sim.via.get(&to).copied().unwrap_or(sim.address);
            // What devices say to each other belongs to no connection: it goes from where
            // this one is now, whoever spoke first.
            let has = sim.sockets.iter().any(|(local, _)| *local == from);
            let from = if !has && packet[0] == 0 {
                sim.address
            } else {
                from
            };
            if let Some((_, socket)) = sim.sockets.iter().find(|(local, _)| *local == from) {
                sent += 1;
                // `HS_LOSS`: one in so many packets is lost on the way.
                if loss.is_some_and(|loss| sent * 2_654_435_761 % (1 << 32) < (1 << 32) / loss) {
                    continue;
                }
                let _ = socket.send_to(&packet[..n], to);
            }
        }
        if idle {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}
