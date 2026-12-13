//! A WebTransport echo server built from the pieces the device will run:
//! the vendored `embedded-quic` stack (fixed memory, no allocator) and the
//! `hs-webtransport` codecs, presenting an `hs-cert` certificate. Only the
//! socket, the clock and the randomness are host conveniences.
//!
//! It prints one JSON line saying where it listens and which certificate
//! hashes a paired browser would pin, in the format `tools/wt-probe/chrome_probe.mjs` reads,
//! then serves one connection at a time until killed.

use std::collections::HashMap;
use std::io::Read;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant as StdInstant};

use embedded_quic::{Config, Connection, Event, Identity, Instant, StreamId};
use hs_webtransport::h3::{self, BidiStream, UniStream};
use hs_webtransport::{qpack, session};

/// Sized for one WebTransport session: 16 stream slots, 2 kB per stream,
/// 64 packet slots, 4 kB of datagram queue each way.
///
/// The stack keeps a slot in reserve for every stream the peer is still
/// allowed to open, so the slot count has to cover the two limits below
/// plus the streams the server opens itself.
type Conn<'a> = Connection<'a, 16, 2048, 64, 4096>;

/// HTTP/3's three (control, QPACK encoder, QPACK decoder) plus two for the
/// application.
const MAX_REMOTE_UNI_STREAMS: u64 = 5;
/// The CONNECT request plus four for the application.
const MAX_REMOTE_BIDI_STREAMS: u64 = 5;

static ALPN: [&[u8]; 1] = [b"h3"];

fn random(buf: &mut [u8]) {
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .expect("OS randomness");
}

/// What the device holds and what a paired browser holds.
struct Pairing {
    transport: hs_cert::TransportSecret,
    pairing_secret: [u8; 32],
}

impl Pairing {
    fn random() -> Self {
        let mut seed = [0u8; 32];
        random(&mut seed);
        let mut pairing_secret = [0u8; 32];
        random(&mut pairing_secret);
        Self {
            transport: hs_cert::TransportSecret::from_seed(&seed),
            pairing_secret,
        }
    }

    /// The device's side: this week's certificate and the private key that
    /// goes with it.
    fn device_identity(&self, now: u64) -> (Identity, hs_cert::Certificate) {
        let period = hs_cert::Period::at(now);
        let certificate =
            hs_cert::certificate(&self.transport.public(), &self.pairing_secret, period)
                .expect("valid transport key");
        let leaf = self.transport.leaf_key(period).expect("valid leaf key");
        let identity = Identity::from_p256_secret(leaf.expose()).expect("valid scalar");
        (identity, certificate)
    }
}

/// The browser's side: the hashes to pin, worked out from the 33-byte public
/// key and the pairing secret alone.
fn browser_hashes(transport: &[u8; 33], pairing_secret: &[u8; 32], now: u64) -> String {
    let transport = hs_cert::TransportPublic::from_bytes(transport).expect("valid public key");
    let hashes =
        hs_cert::certificate_hashes(&transport, pairing_secret, now).expect("valid public key");
    let hex = |hash: &[u8; 32]| hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
    format!(
        r#"["{}","{}","{}"]"#,
        hex(&hashes[0]),
        hex(&hashes[1]),
        hex(&hashes[2])
    )
}

enum Stream {
    /// Not enough bytes yet to tell what the stream is for.
    Unknown(Vec<u8>),
    /// Control and QPACK streams, and anything else we do not act on.
    Ignore,
    /// An HTTP request whose HEADERS frame is still arriving.
    Request(Vec<u8>),
    /// A WebTransport stream: echo everything back.
    Echo { pending: Vec<u8>, finish: bool },
}

struct Session {
    streams: HashMap<u64, Stream>,
    control_opened: bool,
    connect_stream: Option<u64>,
}

impl Session {
    fn new() -> Self {
        Self {
            streams: HashMap::new(),
            control_opened: false,
            connect_stream: None,
        }
    }

    fn on_connected(&mut self, conn: &mut Conn<'_>) {
        if self.control_opened {
            return;
        }
        let mut preamble = [0u8; h3::CONTROL_STREAM_PREAMBLE_LEN];
        let n = h3::control_stream_preamble(&mut preamble);
        let id = conn
            .open_uni()
            .expect("a stream slot for the control stream");
        let sent = conn
            .stream_write(id, &preamble[..n], false)
            .expect("control stream write");
        assert_eq!(sent, n, "settings fit the send buffer");
        self.control_opened = true;
    }

    fn on_readable(&mut self, conn: &mut Conn<'_>, id: StreamId) {
        let mut chunk = [0u8; 2048];
        loop {
            let Ok((n, fin)) = conn.stream_read(id, &mut chunk) else {
                break;
            };
            self.on_data(conn, id, &chunk[..n], fin);
            if fin || n == 0 {
                break;
            }
        }
    }

    fn on_data(&mut self, conn: &mut Conn<'_>, id: StreamId, data: &[u8], fin: bool) {
        let unidirectional = id.0 & 2 != 0;
        let stream = self
            .streams
            .entry(id.0)
            .or_insert_with(|| Stream::Unknown(Vec::new()));
        match stream {
            Stream::Ignore => {}
            Stream::Unknown(buf) => {
                buf.extend_from_slice(data);
                let (next, skip) = if unidirectional {
                    match h3::classify_uni(buf) {
                        None => return,
                        // Echoing needs a way back; one-way data is dropped.
                        Some((UniStream::WebTransport { .. }, n)) => (Stream::Ignore, n),
                        Some((_, n)) => (Stream::Ignore, n),
                    }
                } else {
                    match h3::classify_bidi(buf) {
                        None => return,
                        Some((BidiStream::Request, n)) => (Stream::Request(Vec::new()), n),
                        Some((BidiStream::WebTransport { .. }, n)) => (
                            Stream::Echo {
                                pending: Vec::new(),
                                finish: false,
                            },
                            n,
                        ),
                    }
                };
                let rest = buf[skip..].to_vec();
                *stream = next;
                self.on_data(conn, id, &rest, fin);
            }
            Stream::Request(buf) => {
                buf.extend_from_slice(data);
                let section = match h3::headers_frame(buf) {
                    Ok(Some((section, _))) => section.to_vec(),
                    Ok(None) => return,
                    Err(e) => {
                        eprintln!("wt-host: bad request frame: {e}");
                        *stream = Stream::Ignore;
                        return;
                    }
                };
                let mut scratch = [0u8; 512];
                let accepted = match qpack::decode_request(&section, &mut scratch) {
                    Ok(request) => {
                        eprintln!("wt-host: request {request:?}");
                        request.is_webtransport_connect() && self.connect_stream.is_none()
                    }
                    Err(e) => {
                        eprintln!("wt-host: undecodable request: {e}");
                        false
                    }
                };
                if accepted {
                    let _ = conn.stream_write(id, &qpack::response_ok(), false);
                    self.connect_stream = Some(id.0);
                } else {
                    let _ = conn.stream_write(id, &qpack::response_not_found(), true);
                }
                // The CONNECT stream stays open for the life of the session;
                // anything further on it (capsules) is not needed here.
                *stream = Stream::Ignore;
            }
            Stream::Echo { pending, finish } => {
                pending.extend_from_slice(data);
                *finish |= fin;
                self.flush(conn, id);
            }
        }
    }

    fn flush(&mut self, conn: &mut Conn<'_>, id: StreamId) {
        let Some(Stream::Echo { pending, finish }) = self.streams.get_mut(&id.0) else {
            return;
        };
        while !pending.is_empty() {
            match conn.stream_write(id, pending, false) {
                Ok(n) if n > 0 => {
                    pending.drain(..n);
                }
                _ => return,
            }
        }
        if *finish {
            let _ = conn.stream_finish(id);
            *finish = false;
        }
    }

    fn on_datagrams(&mut self, conn: &mut Conn<'_>) {
        let mut buf = [0u8; 1500];
        while let Ok(n) = conn.datagram_recv(&mut buf) {
            let Some((session, payload)) = session::datagram_split(&buf[..n]) else {
                continue;
            };
            if Some(session) != self.connect_stream {
                continue;
            }
            let mut header = [0u8; session::MAX_HEADER_LEN];
            let h = session::datagram_header(session, &mut header);
            let mut reply = header[..h].to_vec();
            reply.extend_from_slice(payload);
            let _ = conn.datagram_send(&reply);
        }
    }
}

fn main() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock is after 1970")
        .as_secs();
    let pairing = Pairing::random();
    let (identity, certificate) = pairing.device_identity(now);
    let certificate = certificate.as_der();
    let public = pairing.transport.public().to_bytes();
    let paired = browser_hashes(&public, &pairing.pairing_secret, now);
    // Someone who knows the device's public key but not the pairing secret.
    let stranger = browser_hashes(&public, &[0; 32], now);

    let mut config = Config::new(&ALPN);
    config.identity = Some(&identity);
    config.x509_certificate = Some(certificate);
    // A browser refuses to connect at all unless it may open its three
    // HTTP/3 unidirectional streams.
    config.max_remote_uni_streams = MAX_REMOTE_UNI_STREAMS;
    config.max_remote_bidi_streams = MAX_REMOTE_BIDI_STREAMS;

    let socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
    let port = socket.local_addr().expect("address").port();
    println!(
        r#"[{{"name":"own-stack","about":"Our stack, derived certificate, hashes computed as a paired browser would","port":{port},"sha256s":{paired},"expect":true}},{{"name":"own-stack-stranger","about":"Same device, hashes computed without the pairing secret","port":{port},"sha256s":{stranger},"expect":false}}]"#
    );
    eprintln!(
        "wt-host: one connection is {} kB of fixed QUIC state",
        std::mem::size_of::<Conn<'_>>() / 1024
    );

    let started = StdInstant::now();
    let now = || Instant::from_micros(started.elapsed().as_micros() as u64);
    let mut conn: Box<Conn<'_>> = Box::new(Conn::new());
    let mut peer: Option<SocketAddr> = None;
    let mut session = Session::new();
    let mut buf = [0u8; 1500];

    loop {
        // Sleep until a datagram arrives or the connection's next timer.
        let wait = match (peer, conn.poll_timeout()) {
            (Some(_), Some(deadline)) => {
                Duration::from_micros(deadline.as_micros().saturating_sub(now().as_micros()))
                    .clamp(Duration::from_millis(1), Duration::from_millis(50))
            }
            _ => Duration::from_millis(50),
        };
        socket.set_read_timeout(Some(wait)).expect("timeout");
        if let Ok((n, from)) = socket.recv_from(&mut buf) {
            match peer {
                None => {
                    *conn = Conn::new();
                    session = Session::new();
                    match conn.accept(&config, now(), &mut buf[..n], None, random) {
                        Ok(()) => peer = Some(from),
                        Err(e) => eprintln!("wt-host: first packet not accepted: {e:?}"),
                    }
                }
                Some(current) if current == from => conn.handle_datagram(now(), &mut buf[..n]),
                Some(_) => {}
            }
        }
        let Some(to) = peer else { continue };

        if conn
            .poll_timeout()
            .is_some_and(|deadline| deadline <= now())
        {
            conn.handle_timeout(now());
        }
        while let Some(event) = conn.poll_event() {
            match event {
                Event::Connected => session.on_connected(&mut conn),
                Event::StreamOpened(id) | Event::StreamReadable(id) => {
                    session.on_readable(&mut conn, id)
                }
                Event::StreamWritable(id) => session.flush(&mut conn, id),
                Event::DatagramReceived => session.on_datagrams(&mut conn),
                Event::Closed(reason) => eprintln!("wt-host: closed: {reason:?}"),
                _ => {}
            }
        }
        while let Some(n) = conn.poll_transmit(now(), &mut buf) {
            let _ = socket.send_to(&buf[..n], to);
        }
        if conn.is_closed() {
            peer = None;
        }
    }
}
