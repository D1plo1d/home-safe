//! A lookup server for tests: HTTP/3 over the same QUIC stack, with an
//! X.509 certificate, answering every request with a chosen status.

use std::net::SocketAddr;

use embedded_quic::{Config, Connection, Event, Identity, Instant, StreamId};
use hs_device::Device;
use hs_webtransport::{h3, qpack};

/// Where the server is.
pub const SERVER: [u8; 4] = [10, 0, 0, 9];
pub const PORT: u16 = 443;

type Conn = Connection<'static, 8, 2048, 64, 4096>;

static H3: [&[u8]; 1] = [b"h3"];

/// A request the server got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Got {
    pub method: String,
    pub scheme: String,
    pub authority: String,
    pub path: String,
    pub body: Vec<u8>,
}

pub struct Server {
    config: &'static Config<'static>,
    conn: Option<Box<Conn>>,
    streams: Vec<(StreamId, Vec<u8>)>,
    /// The status every request is answered with.
    pub status: u16,
    /// Requests seen.
    pub got: Vec<Got>,
    /// Drop everything sent to the server.
    pub deaf: bool,
}

fn entropy(dest: &mut [u8]) {
    use std::sync::atomic::{AtomicU8, Ordering};
    static NEXT: AtomicU8 = AtomicU8::new(1);
    for byte in dest {
        *byte = NEXT.fetch_add(13, Ordering::Relaxed);
    }
}

impl Server {
    /// A server presenting `certificate` (DER) for the test server key.
    pub fn new(certificate: &'static [u8]) -> Self {
        let secret: [u8; 32] = include_bytes!("../../../../tools/test-certs/server-key.raw")
            .as_slice()
            .try_into()
            .unwrap();
        let identity: &'static Identity =
            Box::leak(Box::new(Identity::from_p256_secret(&secret).unwrap()));
        let mut config = Config::new(&H3);
        config.identity = Some(identity);
        config.x509_certificate = Some(certificate);
        config.max_remote_uni_streams = 3;
        config.max_remote_bidi_streams = 4;
        Self {
            config: Box::leak(Box::new(config)),
            conn: None,
            streams: Vec::new(),
            status: 204,
            got: Vec::new(),
            deaf: false,
        }
    }

    pub fn address() -> SocketAddr {
        SocketAddr::from((SERVER, PORT))
    }

    fn receive(&mut self, now: Instant, packet: &mut [u8]) {
        if self.deaf {
            return;
        }
        match &mut self.conn {
            Some(conn) if !conn.is_closed() => conn.handle_datagram(now, packet),
            _ => {
                let mut conn = Conn::new_boxed();
                if conn
                    .accept(self.config, now, packet, None, entropy)
                    .is_err()
                {
                    return;
                }
                self.streams.clear();
                self.conn = Some(conn);
            }
        }
        self.pump();
    }

    fn pump(&mut self) {
        let Some(conn) = &mut self.conn else {
            return;
        };
        while let Some(event) = conn.poll_event() {
            match event {
                Event::Connected => {
                    let control = conn.open_uni().unwrap();
                    let mut preamble = [0u8; h3::CONTROL_STREAM_PREAMBLE_LEN];
                    let n = h3::control_stream_preamble(&mut preamble);
                    conn.stream_write(control, &preamble[..n], false).unwrap();
                }
                Event::StreamReadable(id) => {
                    let mut buf = [0u8; 2048];
                    let (n, fin) = conn.stream_read(id, &mut buf).unwrap();
                    // Only bidirectional streams are requests.
                    if id.0 & 2 != 0 {
                        continue;
                    }
                    let at = match self.streams.iter().position(|(known, _)| *known == id) {
                        Some(at) => at,
                        None => {
                            self.streams.push((id, Vec::new()));
                            self.streams.len() - 1
                        }
                    };
                    self.streams[at].1.extend_from_slice(&buf[..n]);
                    if !fin {
                        continue;
                    }
                    let bytes = self.streams.remove(at).1;
                    let (section, used) = h3::headers_frame(&bytes).unwrap().unwrap();
                    let mut scratch = [0u8; 512];
                    let request = qpack::decode_request(section, &mut scratch).unwrap();
                    let rest = &bytes[used..];
                    let (kind, a) = hs_webtransport::varint::decode(rest).unwrap();
                    let (len, b) = hs_webtransport::varint::decode(&rest[a..]).unwrap();
                    assert_eq!(kind, h3::FRAME_DATA);
                    self.got.push(Got {
                        method: request.method.unwrap().into(),
                        scheme: request.scheme.unwrap().into(),
                        authority: request.authority.unwrap().into(),
                        path: request.path.unwrap().into(),
                        body: rest[a + b..a + b + len as usize].to_vec(),
                    });
                    // HEADERS: the status as a literal with a static name
                    // reference (24, `:status 103`), then the stream's end.
                    let mut section = vec![0, 0, 0x5f, 24 - 15, 3];
                    section.extend_from_slice(self.status.to_string().as_bytes());
                    let mut frame = vec![h3::FRAME_HEADERS as u8, section.len() as u8];
                    frame.extend_from_slice(&section);
                    conn.stream_write(id, &frame, true).unwrap();
                }
                _ => {}
            }
        }
    }
}

/// Passes packets between the device and the server, and runs both
/// sides' timers, until `until` or until nothing more happens. Packets the
/// device sends elsewhere are dropped. Returns the time reached.
pub fn run(
    device: &mut Device<SocketAddr>,
    server: &mut Server,
    mut now: Instant,
    until: Instant,
) -> Instant {
    let mut buf = [0u8; 2048];
    let mut idle = 0;
    loop {
        idle += 1;
        assert!(idle < 10_000, "timers that fire without anything happening");
        let mut moved = false;
        while let Some((n, to)) = device.poll_udp(now, &mut buf) {
            moved = true;
            if to == Server::address() {
                server.receive(now, &mut buf[..n]);
            }
        }
        if let Some(conn) = &mut server.conn {
            while let Some(n) = conn.poll_transmit(now, &mut buf) {
                moved = true;
                device.handle_udp(now, Server::address(), &mut buf[..n]);
            }
        }
        if moved {
            idle = 0;
            continue;
        }
        // Nothing to send: go to the next timer.
        let next = [
            device.poll_timeout(),
            server.conn.as_ref().and_then(|conn| conn.poll_timeout()),
        ]
        .into_iter()
        .flatten()
        .min_by_key(|at| at.as_micros());
        let Some(next) = next else {
            return now;
        };
        if next.as_micros() > until.as_micros() {
            return now;
        }
        if next.as_micros() > now.as_micros() {
            idle = 0;
            now = next;
        }
        if device
            .poll_timeout()
            .is_some_and(|at| at.as_micros() <= now.as_micros())
        {
            device.handle_timeout(now);
        }
        if let Some(conn) = &mut server.conn
            && conn
                .poll_timeout()
                .is_some_and(|at| at.as_micros() <= now.as_micros())
        {
            conn.handle_timeout(now);
            server.pump();
        }
    }
}
