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
//! {"udp_port":…,"control_port":…,"pairing":"<the QR code's text>"}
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

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::{Duration, Instant as StdInstant, SystemTime, UNIX_EPOCH};

use hs_device::{AUDIO_RATE, Action, Device, Instant};
use hs_sim::channel::Channel;
use hs_sim::rng::SimRng;

static WEB_APP: &[u8] = include_bytes!("../../../web/device-app/index.html");

fn random(buf: &mut [u8]) {
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .expect("OS randomness");
}

struct Sim {
    device: Device<SocketAddr>,
    udp_port: u16,
    started: StdInstant,
    room: Channel,
    rng: SimRng,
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
                    eprintln!(
                        "device-sim: joining {:?} as {}.local",
                        String::from_utf8_lossy(network.ssid.as_bytes()),
                        network.hostname.as_str()
                    );
                    self.device.network_joined([127, 0, 0, 1], self.udp_port);
                }
                Action::Persist => eprintln!("device-sim: state saved"),
                Action::SetOutput(on) => {
                    eprintln!("device-sim: output {}", if on { "on" } else { "off" })
                }
                Action::StoreProgram(channel) => {
                    eprintln!("device-sim: program stored ({channel:?})")
                }
            }
        }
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
            r#"{{"owned":{},"users":{},"output":{},"connections":{},"hostname":{}}}"#,
            !state.users.is_empty(),
            state.users.len(),
            state.output,
            self.device.connections(),
            state
                .network
                .as_ref()
                .map_or("null".to_string(), |n| format!("{:?}", n.hostname.as_str())),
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
            ("GET", "/state") => ("200 OK", "application/json", self.state_json().into_bytes()),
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

fn main() {
    let mut root = [0u8; 32];
    random(&mut root);
    let socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind UDP");
    socket.set_nonblocking(true).expect("nonblocking UDP");
    let control = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind TCP");
    control.set_nonblocking(true).expect("nonblocking TCP");
    let udp_port = socket.local_addr().expect("address").port();

    let mut sim = Sim {
        device: Device::new(&root, None, WEB_APP, random, 4),
        udp_port,
        started: StdInstant::now(),
        room: Channel::small_room().with_snr_db(20.0),
        rng: SimRng::new(u64::from_le_bytes(
            root[..8].try_into().expect("eight bytes"),
        )),
    };
    println!(
        r#"{{"udp_port":{udp_port},"control_port":{},"pairing":"{}"}}"#,
        control.local_addr().expect("address").port(),
        sim.device.pairing_code().to_text().as_str()
    );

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

        loop {
            match socket.recv_from(&mut packet) {
                Ok((n, from)) => {
                    idle = false;
                    sim.device.handle_udp(sim.now(), from, &mut packet[..n]);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => panic!("UDP receive: {e}"),
            }
        }
        if let Ok((stream, _)) = control.accept() {
            idle = false;
            if let Err(e) = sim.control(stream) {
                eprintln!("device-sim: control request failed: {e}");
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
        while let Some((n, to)) = sim.device.poll_udp(sim.now(), &mut packet) {
            idle = false;
            let _ = socket.send_to(&packet[..n], to);
        }
        if idle {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}
