//! A Tailscale node: the control channel, the map, WireGuard sessions with
//! the few peers that talk to this device, disco, a DERP relay, and the
//! IPv4/UDP inside the tunnel. Everything inside the tunnel is UDP to one
//! port: the device's WebTransport server. Nothing else is reachable
//! through it.
//!
//! The caller owns the sockets: TCP to the control server and to one DERP
//! relay (the node says when it wants each, [`Node::wants`]), and one UDP
//! socket for WireGuard, disco and STUN. Output goes to a sink as [`Out`].
//!
//! **The relay.** The device is a server: peers start every exchange. A
//! peer reaches the device through the device's home relay (the region
//! with the shortest STUN round trip, reported to the control server), and
//! keeps that connection open while it talks to the device, so the device
//! answers through the same relay. So one relay connection is enough.
//! When a peer asks for a direct path (disco's call-me-maybe), the device
//! pings the addresses it gives and moves to the first that answers.

use crate::control::{self, Channel, Record};
use crate::crypto::{self, Key};
use crate::json::{Token, Tokenizer};
use crate::netmap::{Netmap, Reader};
use crate::noise::IkSent;
use crate::{derp, disco, h2, stun, tls, wg};

/// Peers with WireGuard sessions at once.
pub const ACTIVE: usize = 4;
/// Room kept for the control server's records.
pub const CONTROL_RX: usize = control::MAX_RECORD;
/// Longest sign-in address kept.
pub const AUTH_URL: usize = 96;
/// Inner IPv4 and UDP headers.
pub const INNER_HEADERS: usize = 28;
/// Room for a relay's TLS handshake messages (its certificate chain).
pub const SCRATCH: usize = 6144;
/// Longest host name kept (control server, relay).
pub const HOST: usize = 64;
/// Longest auth key kept.
pub const AUTH_KEY: usize = 100;
/// The largest packet carried (WireGuard over a 1280-byte tunnel MTU, with
/// room to spare).
const PACKET: usize = 1600;
/// TLS record header, DERP frame header and the peer's key, in front of a
/// packet sent through the relay.
const RELAY_HEAD: usize = 5 + 5 + 32;
const TX: usize = RELAY_HEAD + PACKET + 1 + 16;
/// Plaintext from the relay handed on at a time.
const RELAY_CHUNK: usize = 512;

/// The roots this node is built with for Tailscale's relays
/// (`tools/roots/tailscale`).
pub const ROOTS: &[u8] = include_bytes!("../roots.bin");

/// Something to do with the outside world.
pub enum Out<'a> {
    /// Send a UDP datagram from the node's port.
    Udp {
        /// Address and port.
        to: ([u8; 4], u16),
        /// The datagram.
        bytes: &'a [u8],
    },
    /// Send on a TCP connection.
    Tcp {
        /// Which.
        conn: Conn,
        /// The bytes.
        bytes: &'a [u8],
    },
    /// A datagram from the tailnet for the device's server.
    Inner {
        /// Tailnet address of the sender.
        from: [u8; 4],
        /// Its port.
        port: u16,
        /// The payload.
        payload: &'a mut [u8],
    },
}

/// The node's TCP connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conn {
    /// To the control server.
    Control,
    /// To the home DERP relay.
    Relay,
}

/// A connection the node wants opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Want {
    /// Which.
    pub conn: Conn,
    host: [u8; HOST],
    host_len: u8,
    /// The address, when the node knows it; otherwise look `host` up.
    pub ipv4: Option<[u8; 4]>,
    /// The port.
    pub port: u16,
}

impl Want {
    /// The host name.
    pub fn host(&self) -> &str {
        core::str::from_utf8(&self.host[..self.host_len as usize]).unwrap_or("")
    }
}

/// The node's keys. Made once and kept.
#[derive(Clone)]
pub struct Keys {
    /// Identifies the machine to the control server.
    pub machine: Key,
    /// WireGuard.
    pub node: Key,
    /// Disco.
    pub disco: Key,
}

/// Where a packet goes or came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    /// Straight to an address and port.
    Direct([u8; 4], u16),
    /// Through the DERP relay, to a node key.
    Relay(Key),
}

/// Control channel progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    /// Not set up.
    Off,
    /// Waiting to connect.
    Idle,
    /// A connection is being opened.
    Connecting,
    /// Upgrade request sent.
    Upgrading,
    /// Registering: waiting for the server, or for someone to sign in.
    Registering,
    /// Signed in; the map streams.
    Mapped,
    /// The server refused or broke the channel; trying again later.
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelayStage {
    Down,
    Connecting,
    Handshaking,
    Upgrading,
    Ready,
}

/// A peer this node has sessions with; free while `key` is all zeros.
struct Active {
    key: Key,
    current: Option<wg::Session>,
    previous: Option<wg::Session>,
    sent: Option<wg::Sent>,
    last_timestamp: [u8; 12],
    box_key: Option<(Key, Key)>,
    path: Path,
    has_path: bool,
    /// Direct addresses offered by call-me-maybe, pinged and not yet
    /// answered.
    trying: [([u8; 4], u16); 2],
    told_endpoints: bool,
    used: u64,
}

impl Active {
    const FREE: Self = Self {
        key: [0; 32],
        current: None,
        previous: None,
        sent: None,
        last_timestamp: [0; 12],
        box_key: None,
        path: Path::Direct([0; 4], 0),
        has_path: false,
        trying: [([0; 4], 0); 2],
        told_endpoints: false,
        used: 0,
    };

    fn free(&self) -> bool {
        self.key == [0; 32]
    }

    fn set_path(&mut self, path: Path) {
        // A direct path, once found, is kept over the relay.
        if matches!(path, Path::Relay(_)) && self.has_path && matches!(self.path, Path::Direct(..))
        {
            return;
        }
        self.path = path;
        self.has_path = true;
    }
}

/// A Tailscale node with room for `PEERS` peers and `REGIONS` relay
/// regions.
pub struct Node<const PEERS: usize, const REGIONS: usize> {
    keys: Keys,
    node_public: Key,
    disco_public: Key,
    capability_version: u16,
    hostname: [u8; HOST],
    hostname_len: u8,
    control_host: [u8; HOST],
    control_host_len: u8,
    control_port: u16,
    control_key: Key,
    auth_key: [u8; AUTH_KEY],
    auth_key_len: u8,
    /// Port of the device's server inside the tunnel.
    pub server_port: u16,
    /// The map.
    pub map: Netmap<PEERS, REGIONS>,
    reader: Reader<PEERS, REGIONS>,
    active: [Active; ACTIVE],
    next_index: u32,
    /// Where the control channel is.
    pub control: Control,
    control_retry_at: u64,
    control_failures: u8,
    handshake: Option<IkSent>,
    channel: Option<Channel>,
    http: h2::Client,
    rx: [u8; CONTROL_RX],
    rx_len: usize,
    register_stream: u32,
    map_stream: u32,
    register_json: Tokenizer,
    register_key: u8,
    auth_url: [u8; AUTH_URL],
    auth_url_len: u8,
    authorized: bool,
    logging_out: bool,
    map_update: bool,
    /// Endpoints this node reports: its LAN address, then what STUN says.
    endpoints: [([u8; 4], u16); 2],
    // The relay.
    relay: RelayStage,
    relay_region: u16,
    relay_retry_at: u64,
    relay_failures: u8,
    tls: Option<tls::Client>,
    frames: derp::Reader<PACKET>,
    relay_plain: [u8; RELAY_CHUNK],
    relay_plain_len: usize,
    scratch: [u8; SCRATCH],
    // STUN.
    rtt: [u16; REGIONS],
    probe_sent: [u32; REGIONS],
    probe_tx: [u8; 8],
    probe_next: usize,
    probe_round_at: u64,
    first_probe_at: u64,
    home: u16,
    // Buffers.
    packet: [u8; PACKET],
    tx: [u8; TX],
}

impl<const PEERS: usize, const REGIONS: usize> Node<PEERS, REGIONS> {
    /// A node that does nothing until [`Self::configure`], for a `static`:
    /// the large state is never built on the stack and moved.
    pub const fn empty() -> Self {
        Self {
            keys: Keys {
                machine: [0; 32],
                node: [0; 32],
                disco: [0; 32],
            },
            node_public: [0; 32],
            disco_public: [0; 32],
            capability_version: 0,
            hostname: [0; HOST],
            hostname_len: 0,
            control_host: [0; HOST],
            control_host_len: 0,
            control_port: 0,
            control_key: [0; 32],
            auth_key: [0; AUTH_KEY],
            auth_key_len: 0,
            server_port: 0,
            map: Netmap::new(),
            reader: Reader::new(),
            active: [Active::FREE; ACTIVE],
            next_index: 0,
            control: Control::Off,
            control_retry_at: 0,
            control_failures: 0,
            handshake: None,
            channel: None,
            http: h2::Client::new(),
            rx: [0; CONTROL_RX],
            rx_len: 0,
            register_stream: 0,
            map_stream: 0,
            register_json: Tokenizer::new(),
            register_key: 0,
            auth_url: [0; AUTH_URL],
            auth_url_len: 0,
            authorized: false,
            logging_out: false,
            map_update: false,
            endpoints: [([0; 4], 0); 2],
            relay: RelayStage::Down,
            relay_region: 0,
            relay_retry_at: 0,
            relay_failures: 0,
            tls: None,
            frames: derp::Reader::new(),
            relay_plain: [0; RELAY_CHUNK],
            relay_plain_len: 0,
            scratch: [0; SCRATCH],
            rtt: [0; REGIONS],
            probe_sent: [0; REGIONS],
            probe_tx: [0; 8],
            probe_next: 0,
            probe_round_at: 0,
            first_probe_at: 0,
            home: 0,
            packet: [0; PACKET],
            tx: [0; TX],
        }
    }

    /// Sets the node up and starts it: it will want a connection to the
    /// control server at `control_host:control_port`, whose key is
    /// `control_key`. With an auth key it joins without a sign-in.
    #[allow(clippy::too_many_arguments)]
    pub fn configure(
        &mut self,
        keys: Keys,
        hostname: &str,
        capability_version: u16,
        server_port: u16,
        control_host: &str,
        control_port: u16,
        control_key: &Key,
        auth_key: Option<&str>,
    ) {
        self.stop();
        self.node_public = crypto::public(&keys.node);
        self.disco_public = crypto::public(&keys.disco);
        self.keys = keys;
        self.capability_version = capability_version;
        self.server_port = server_port;
        copy_str(&mut self.hostname, &mut self.hostname_len, hostname);
        copy_str(
            &mut self.control_host,
            &mut self.control_host_len,
            control_host,
        );
        self.control_port = control_port;
        self.control_key = *control_key;
        let key = auth_key.unwrap_or("");
        let n = key.len().min(AUTH_KEY);
        self.auth_key[..n].copy_from_slice(&key.as_bytes()[..n]);
        self.auth_key_len = n as u8;
        self.control = Control::Idle;
        self.control_retry_at = 0;
        self.control_failures = 0;
    }

    /// Stops: forgets the map, sessions and connections. The caller closes
    /// its sockets.
    pub fn stop(&mut self) {
        self.control = Control::Off;
        self.handshake = None;
        self.channel = None;
        self.rx_len = 0;
        self.auth_url_len = 0;
        self.authorized = false;
        self.logging_out = false;
        self.map.peer_count = 0;
        self.map.region_count = 0;
        self.map.ipv4 = None;
        self.map.name_len = 0;
        self.reader = Reader::new();
        for a in self.active.iter_mut() {
            *a = Active::FREE;
        }
        self.relay = RelayStage::Down;
        self.tls = None;
        self.home = 0;
        self.rtt = [0; REGIONS];
        self.probe_round_at = 0;
        self.first_probe_at = 0;
        self.probe_next = 0;
    }

    /// Asks the control server to log this node out (it leaves the tailnet
    /// and its sign-in is forgotten); the node stops once the server
    /// answers. Without a channel it stops at once.
    pub fn log_out(&mut self, sink: &mut (impl FnMut(Out<'_>) + ?Sized)) {
        if self.channel.is_some() {
            self.logging_out = true;
            self.register(sink);
        } else {
            self.stop();
        }
    }

    /// This node's WireGuard key.
    pub fn node_public(&self) -> &Key {
        &self.node_public
    }

    /// The address a person must open to let this node in, while one is
    /// needed.
    pub fn sign_in_url(&self) -> Option<&str> {
        if self.control == Control::Registering && self.auth_url_len > 0 {
            core::str::from_utf8(&self.auth_url[..self.auth_url_len as usize]).ok()
        } else {
            None
        }
    }

    /// The home relay region, once connected to it.
    pub fn relay_region(&self) -> Option<u16> {
        (self.relay == RelayStage::Ready).then_some(self.relay_region)
    }

    /// Whether the relay connection the caller holds should be closed (the
    /// node moved to another region or gave up on it).
    pub fn relay_down(&self) -> bool {
        self.relay == RelayStage::Down
    }

    /// The node's LAN address, reported to peers as a direct endpoint.
    pub fn set_lan(&mut self, ip: [u8; 4], port: u16) {
        if self.endpoints[0] != (ip, port) {
            self.endpoints[0] = (ip, port);
            self.map_update = true;
        }
    }

    // ---- Connections --------------------------------------------------

    /// A connection the node wants opened now. Calling it marks that
    /// connection as being opened: answer with [`Self::connected`] or
    /// [`Self::closed`].
    pub fn wants(&mut self, now_ms: u64) -> Option<Want> {
        if matches!(self.control, Control::Idle | Control::Failed)
            && now_ms >= self.control_retry_at
        {
            self.control = Control::Connecting;
            return Some(Want {
                conn: Conn::Control,
                host: self.control_host,
                host_len: self.control_host_len,
                ipv4: parse_ipv4(&self.control_host[..self.control_host_len as usize]),
                port: self.control_port,
            });
        }
        if self.relay == RelayStage::Down
            && self.home != 0
            && now_ms >= self.relay_retry_at
            && self.control == Control::Mapped
        {
            let region = *self.map.regions().iter().find(|r| r.id == self.home)?;
            self.relay = RelayStage::Connecting;
            self.relay_region = region.id;
            let mut host = [0u8; HOST];
            let n = (region.host_len as usize).min(HOST);
            host[..n].copy_from_slice(&region.host[..n]);
            return Some(Want {
                conn: Conn::Relay,
                host,
                host_len: n as u8,
                ipv4: (region.ipv4 != [0; 4]).then_some(region.ipv4),
                port: region.derp_port,
            });
        }
        None
    }

    /// A connection the node wanted is open.
    pub fn connected(
        &mut self,
        conn: Conn,
        now_ms: u64,
        rand: &mut dyn FnMut(&mut [u8]),
        sink: &mut (impl FnMut(Out<'_>) + ?Sized),
    ) {
        match conn {
            Conn::Control => {
                let mut ephemeral = [0u8; 32];
                rand(&mut ephemeral);
                let mut b64 = [0u8; control::INITIATION_B64];
                self.handshake = Some(control::initiate(
                    &self.keys.machine,
                    &ephemeral,
                    &self.control_key,
                    self.capability_version,
                    &mut b64,
                ));
                self.channel = None;
                self.http = h2::Client::new();
                self.rx_len = 0;
                self.control = Control::Upgrading;
                let host = self.control_host;
                let host =
                    core::str::from_utf8(&host[..self.control_host_len as usize]).unwrap_or("");
                if let Some(n) = control::upgrade_request(host, &b64, &mut self.tx) {
                    sink(Out::Tcp {
                        conn,
                        bytes: &self.tx[..n],
                    });
                }
            }
            Conn::Relay => {
                let Some(region) = self
                    .map
                    .regions()
                    .iter()
                    .find(|r| r.id == self.relay_region)
                    .copied()
                else {
                    self.relay = RelayStage::Down;
                    return;
                };
                let mut ephemeral = [0u8; 32];
                let mut random = [0u8; 32];
                rand(&mut ephemeral);
                rand(&mut random);
                match tls::Client::start(region.host(), &ephemeral, &random, &mut self.tx) {
                    Ok((client, n)) => {
                        self.tls = Some(client);
                        self.frames = derp::Reader::new();
                        self.relay_plain_len = 0;
                        self.relay = RelayStage::Handshaking;
                        sink(Out::Tcp {
                            conn,
                            bytes: &self.tx[..n],
                        });
                    }
                    Err(_) => self.closed(Conn::Relay, now_ms),
                }
            }
        }
    }

    /// A connection closed, or could not be opened.
    pub fn closed(&mut self, conn: Conn, now_ms: u64) {
        match conn {
            Conn::Control => {
                if self.control == Control::Off {
                    return;
                }
                self.channel = None;
                self.handshake = None;
                self.control_failures = self.control_failures.saturating_add(1);
                self.control = Control::Failed;
                self.control_retry_at = now_ms + backoff(self.control_failures);
            }
            Conn::Relay => {
                if self.relay != RelayStage::Down || self.tls.is_some() {
                    self.relay_failures = self.relay_failures.saturating_add(1);
                    self.relay_retry_at = now_ms + backoff(self.relay_failures);
                }
                self.tls = None;
                self.relay = RelayStage::Down;
            }
        }
    }

    /// Bytes from a TCP connection. `roots` are bundles a relay's
    /// certificate may also chain to (the device's own); `unix_seconds` is
    /// the time of day. Returns false if the connection should be closed
    /// (the node has already counted it closed).
    #[allow(clippy::too_many_arguments)]
    pub fn tcp(
        &mut self,
        conn: Conn,
        now_ms: u64,
        unix_seconds: u64,
        input: &[u8],
        roots: &[hs_chain::Anchors<'_>],
        rand: &mut dyn FnMut(&mut [u8]),
        sink: &mut (impl FnMut(Out<'_>) + ?Sized),
    ) -> bool {
        match conn {
            Conn::Control => {
                self.control_bytes(input, now_ms, sink);
                !matches!(self.control, Control::Failed | Control::Off)
            }
            Conn::Relay => self.relay_bytes(input, now_ms, unix_seconds, roots, rand, sink),
        }
    }

    // ---- Control ------------------------------------------------------

    fn control_bytes(
        &mut self,
        mut input: &[u8],
        now_ms: u64,
        sink: &mut (impl FnMut(Out<'_>) + ?Sized),
    ) {
        while !input.is_empty() {
            let take = (CONTROL_RX - self.rx_len).min(input.len());
            self.rx[self.rx_len..self.rx_len + take].copy_from_slice(&input[..take]);
            self.rx_len += take;
            input = &input[take..];
            self.drain(now_ms, sink);
            if matches!(self.control, Control::Failed | Control::Off) {
                break;
            }
        }
    }

    fn drain(&mut self, now_ms: u64, sink: &mut (impl FnMut(Out<'_>) + ?Sized)) {
        loop {
            if self.control == Control::Upgrading {
                match control::upgrade_answer(&self.rx[..self.rx_len]) {
                    control::Upgrade::Partial => return,
                    control::Upgrade::Refused => {
                        self.fail(now_ms);
                        return;
                    }
                    control::Upgrade::Switched(head) => {
                        let need = head + control::RECORD_HEADER + crate::noise::IK_RESP;
                        if self.rx_len < need {
                            return;
                        }
                        let Some(sent) = self.handshake.take() else {
                            return;
                        };
                        self.channel =
                            control::finish(sent, &self.keys.machine, &self.rx[head..need]);
                        self.consume(need);
                        if self.channel.is_none() {
                            self.fail(now_ms);
                            return;
                        }
                        self.control = Control::Registering;
                        let mut frames = [0u8; 64];
                        let n = self.http.start(&mut frames).unwrap_or(0);
                        self.send_plain(&frames[..n], sink);
                        self.register(sink);
                    }
                }
                continue;
            }
            let Some(channel) = self.channel.as_mut() else {
                return;
            };
            match channel.open(&mut self.rx[..self.rx_len]) {
                Record::Partial(_) => return,
                Record::Broken => {
                    self.fail(now_ms);
                    return;
                }
                Record::Data { plain, used } => {
                    let mut events = Pending::default();
                    let (register_stream, map_stream) = (self.register_stream, self.map_stream);
                    self.http.read(&self.rx[plain], &mut |e| {
                        on_event(
                            &mut events,
                            e,
                            &mut self.reader,
                            &mut self.map,
                            &mut self.register_json,
                            &mut self.register_key,
                            &mut self.auth_url,
                            &mut self.auth_url_len,
                            &mut self.authorized,
                            register_stream,
                            map_stream,
                        )
                    });
                    self.consume(used);
                    if events.failed {
                        self.fail(now_ms);
                        return;
                    }
                    if events.register_done {
                        if self.logging_out {
                            self.stop();
                            return;
                        }
                        if self.authorized {
                            self.control = Control::Mapped;
                            self.control_failures = 0;
                            self.auth_url_len = 0;
                            self.map_request(true, sink);
                        } else {
                            // Wait for the sign-in: ask again, following
                            // the address.
                            self.register(sink);
                        }
                    }
                    if self.http.owes() {
                        let mut frames = [0u8; 64];
                        let n = self.http.owed(&mut frames).unwrap_or(0);
                        self.send_plain(&frames[..n], sink);
                    }
                }
            }
        }
    }

    fn fail(&mut self, now_ms: u64) {
        self.channel = None;
        self.control_failures = self.control_failures.saturating_add(1);
        self.control = Control::Failed;
        self.control_retry_at = now_ms + backoff(self.control_failures);
    }

    fn consume(&mut self, n: usize) {
        self.rx.copy_within(n..self.rx_len, 0);
        self.rx_len -= n;
    }

    fn send_plain(&mut self, plain: &[u8], sink: &mut (impl FnMut(Out<'_>) + ?Sized)) {
        let Some(channel) = self.channel.as_mut() else {
            return;
        };
        for chunk in plain.chunks(control::MAX_PLAINTEXT.min(TX - 32)) {
            let buf = &mut self.tx;
            buf[control::RECORD_HEADER..control::RECORD_HEADER + chunk.len()]
                .copy_from_slice(chunk);
            if let Some(n) = channel.seal(buf, chunk.len()) {
                sink(Out::Tcp {
                    conn: Conn::Control,
                    bytes: &buf[..n],
                });
            }
        }
    }

    fn post(&mut self, path: &str, body: &[u8], sink: &mut (impl FnMut(Out<'_>) + ?Sized)) -> u32 {
        let mut frames = [0u8; 1024];
        let Some((stream, n)) = self.http.post("controlplane", path, &mut frames) else {
            return 0;
        };
        let Some(m) = self.http.body(stream, body, true, &mut frames[n..]) else {
            return 0;
        };
        self.send_plain(&frames[..n + m], sink);
        stream
    }

    fn register(&mut self, sink: &mut (impl FnMut(Out<'_>) + ?Sized)) {
        let mut body = [0u8; 700];
        let mut w = Json::new(&mut body);
        w.raw(b"{\"Version\":");
        w.number(self.capability_version as u64);
        w.raw(b",\"NodeKey\":\"nodekey:");
        w.hex(&self.node_public);
        w.raw(b"\",\"Hostinfo\":{\"Hostname\":\"");
        w.text(&self.hostname[..self.hostname_len as usize]);
        w.raw(b"\",\"OS\":\"homesecure\"}");
        if self.logging_out {
            // An expiry in the past logs the node out.
            w.raw(b",\"Expiry\":\"1970-01-01T00:02:03Z\"");
        } else if self.auth_key_len > 0 {
            w.raw(b",\"Auth\":{\"AuthKey\":\"");
            w.text(&self.auth_key[..self.auth_key_len as usize]);
            w.raw(b"\"}");
        }
        if self.auth_url_len > 0 && !self.logging_out {
            w.raw(b",\"Followup\":\"");
            w.text(&self.auth_url[..self.auth_url_len as usize]);
            w.raw(b"\"");
        }
        w.raw(b"}");
        let len = w.at;
        self.register_json = Tokenizer::new();
        self.register_stream = self.post("/machine/register", &body[..len], sink);
    }

    fn map_request(&mut self, stream: bool, sink: &mut (impl FnMut(Out<'_>) + ?Sized)) {
        let mut body = [0u8; 700];
        let mut w = Json::new(&mut body);
        w.raw(b"{\"Version\":");
        w.number(self.capability_version as u64);
        w.raw(b",\"NodeKey\":\"nodekey:");
        w.hex(&self.node_public);
        w.raw(b"\",\"DiscoKey\":\"discokey:");
        w.hex(&self.disco_public);
        w.raw(if stream {
            b"\",\"Stream\":true,\"Compress\":\"\",\"Endpoints\":["
        } else {
            b"\",\"OmitPeers\":true,\"Compress\":\"\",\"Endpoints\":["
        });
        let mut first = true;
        for (ip, port) in self.endpoints {
            if port == 0 {
                continue;
            }
            if !first {
                w.raw(b",");
            }
            first = false;
            w.raw(b"\"");
            w.ip(ip);
            w.raw(b":");
            w.number(port as u64);
            w.raw(b"\"");
        }
        w.raw(b"],\"Hostinfo\":{\"Hostname\":\"");
        w.text(&self.hostname[..self.hostname_len as usize]);
        w.raw(b"\",\"OS\":\"homesecure\"");
        if self.home != 0 {
            w.raw(b",\"NetInfo\":{\"PreferredDERP\":");
            w.number(self.home as u64);
            w.raw(b"}");
        }
        w.raw(b"}}");
        let len = w.at;
        let s = self.post("/machine/map", &body[..len], sink);
        if stream {
            self.map_stream = s;
            self.reader = Reader::new();
        }
        self.map_update = false;
    }

    // ---- Timers -------------------------------------------------------

    /// Call about once a second: relay choice by STUN, endpoint updates.
    pub fn tick(
        &mut self,
        now_ms: u64,
        rand: &mut dyn FnMut(&mut [u8]),
        sink: &mut (impl FnMut(Out<'_>) + ?Sized),
    ) {
        if self.control != Control::Mapped || self.map.region_count == 0 {
            return;
        }
        if self.first_probe_at == 0 {
            self.first_probe_at = now_ms;
        }
        // A round of STUN probes every five minutes, four regions a tick.
        if now_ms >= self.probe_round_at {
            if self.probe_next == 0 {
                rand(&mut self.probe_tx);
            }
            for _ in 0..4 {
                if self.probe_next >= self.map.region_count {
                    break;
                }
                let r = self.map.regions[self.probe_next];
                if r.stun_port != 0 && r.ipv4 != [0; 4] {
                    let mut req = [0u8; stun::REQUEST_LEN];
                    stun::request(&self.probe_id(self.probe_next), &mut req);
                    self.probe_sent[self.probe_next] = now_ms as u32 | 1;
                    sink(Out::Udp {
                        to: (r.ipv4, r.stun_port),
                        bytes: &req,
                    });
                }
                self.probe_next += 1;
            }
            if self.probe_next >= self.map.region_count {
                self.probe_next = 0;
                self.probe_round_at = now_ms + 300_000;
            }
        }
        // Choose a home: the shortest round trip; without any answer after
        // five seconds (UDP blocked), the first region.
        let best = (0..self.map.region_count)
            .filter(|&i| self.rtt[i] != 0)
            .min_by_key(|&i| self.rtt[i]);
        let home = match best {
            Some(i) => self.map.regions[i].id,
            None if self.home == 0 && now_ms >= self.first_probe_at + 5000 => {
                self.map.regions[0].id
            }
            None => self.home,
        };
        if home != self.home && home != 0 {
            // Keep a working relay unless the new one is clearly closer.
            let old = (0..self.map.region_count).find(|&j| self.map.regions[j].id == self.home);
            let switch = self.home == 0
                || self.relay != RelayStage::Ready
                || best.is_some_and(|i| {
                    old.is_none_or(|j| self.rtt[j] == 0 || self.rtt[i] + 20 < self.rtt[j])
                });
            if switch {
                self.home = home;
                self.map_update = true;
                if self.relay != RelayStage::Down {
                    // The caller sees `relay_down` and closes its socket.
                    self.tls = None;
                    self.relay = RelayStage::Down;
                    self.relay_retry_at = 0;
                }
            }
        }
        if self.map_update && self.channel.is_some() {
            self.map_request(false, sink);
        }
    }

    fn probe_id(&self, region_index: usize) -> [u8; 12] {
        let mut id = [0u8; 12];
        id[..8].copy_from_slice(&self.probe_tx);
        id[8..10].copy_from_slice(&(region_index as u16).to_be_bytes());
        id
    }

    // ---- The relay ----------------------------------------------------

    fn relay_bytes(
        &mut self,
        input: &[u8],
        now_ms: u64,
        unix_seconds: u64,
        roots: &[hs_chain::Anchors<'_>],
        rand: &mut dyn FnMut(&mut [u8]),
        sink: &mut (impl FnMut(Out<'_>) + ?Sized),
    ) -> bool {
        let Ok(builtin) = hs_chain::Anchors::new(ROOTS) else {
            return false;
        };
        let mut anchors = [builtin; 4];
        let mut count = 1;
        for r in roots.iter().take(3) {
            anchors[count] = *r;
            count += 1;
        }
        let trust = tls::Trust {
            anchors: &anchors[..count],
            unix_seconds,
        };
        // Ciphertext a piece at a time, so that the plaintext of each piece
        // fits the relay buffer.
        for piece in input.chunks(RELAY_CHUNK - 32) {
            let mut at = 0;
            while at < piece.len() {
                let Some(client) = self.tls.as_mut() else {
                    return false;
                };
                let mut owed = [0u8; 64];
                let plain = &mut self.relay_plain;
                let plain_len = &mut self.relay_plain_len;
                let result = client.read(
                    &piece[at..],
                    &mut self.scratch,
                    &trust,
                    &mut owed,
                    &mut |d| {
                        let n = d.len().min(RELAY_CHUNK - *plain_len);
                        plain[*plain_len..*plain_len + n].copy_from_slice(&d[..n]);
                        *plain_len += n;
                    },
                );
                let Ok(read) = result else {
                    self.closed(Conn::Relay, now_ms);
                    return false;
                };
                at += read.used;
                if read.written > 0 {
                    sink(Out::Tcp {
                        conn: Conn::Relay,
                        bytes: &owed[..read.written],
                    });
                }
                if self.relay == RelayStage::Handshaking
                    && self.tls.as_ref().is_some_and(tls::Client::is_open)
                {
                    self.relay = RelayStage::Upgrading;
                    let region = self
                        .map
                        .regions()
                        .iter()
                        .find(|r| r.id == self.relay_region)
                        .copied();
                    let mut request = [0u8; 200];
                    let n = region.and_then(|r| derp::upgrade_request(r.host(), &mut request));
                    if let Some(n) = n {
                        self.relay_send(&request[..n], sink);
                    }
                }
                self.relay_frames(now_ms, rand, sink);
                if read.used == 0 {
                    break;
                }
            }
        }
        self.relay != RelayStage::Down
    }

    /// Hands the relay's plaintext to the frame reader and acts on frames.
    fn relay_frames(
        &mut self,
        now_ms: u64,
        rand: &mut dyn FnMut(&mut [u8]),
        sink: &mut (impl FnMut(Out<'_>) + ?Sized),
    ) {
        let mut at = 0;
        while at < self.relay_plain_len {
            let (used, frame) = self
                .frames
                .feed(&self.relay_plain[at..self.relay_plain_len]);
            at += used;
            let Some(frame) = frame else { continue };
            // Copy what is needed out of the reader before acting.
            let mut packet_len = 0;
            let mut from = [0u8; 32];
            let kind = match frame {
                derp::Frame::ServerKey(key) => {
                    from = key;
                    derp::kind::SERVER_KEY
                }
                derp::Frame::Packet { from: f, data } => {
                    from = f;
                    packet_len = data.len().min(PACKET);
                    self.packet[..packet_len].copy_from_slice(&data[..packet_len]);
                    derp::kind::RECV_PACKET
                }
                derp::Frame::Ping(data) => {
                    from[..8].copy_from_slice(&data);
                    derp::kind::PING
                }
                derp::Frame::Other(k) => k,
            };
            match kind {
                derp::kind::SERVER_KEY if self.relay == RelayStage::Upgrading => {
                    let mut nonce = [0u8; 24];
                    rand(&mut nonce);
                    let mut frame = [0u8; 200];
                    let Some(n) = derp::client_info(
                        &self.keys.node,
                        &self.node_public,
                        &from,
                        &nonce,
                        &mut frame,
                    ) else {
                        continue;
                    };
                    let Some(m) = derp::note_preferred(true, &mut frame[n..]) else {
                        continue;
                    };
                    self.relay_send(&frame[..n + m], sink);
                    self.relay = RelayStage::Ready;
                    self.relay_failures = 0;
                }
                derp::kind::RECV_PACKET if self.relay == RelayStage::Ready => {
                    let mut packet = self.packet;
                    self.receive(
                        now_ms,
                        Path::Relay(from),
                        &mut packet[..packet_len],
                        rand,
                        sink,
                    );
                }
                derp::kind::PING => {
                    let mut data = [0u8; 8];
                    data.copy_from_slice(&from[..8]);
                    let mut frame = [0u8; 16];
                    if let Some(n) = derp::pong(&data, &mut frame) {
                        self.relay_send(&frame[..n], sink);
                    }
                }
                _ => {}
            }
        }
        self.relay_plain_len = 0;
    }

    /// Seals plaintext for the relay and sends it.
    fn relay_send(&mut self, plain: &[u8], sink: &mut (impl FnMut(Out<'_>) + ?Sized)) {
        let Some(client) = self.tls.as_mut() else {
            return;
        };
        for chunk in plain.chunks(TX - tls::Client::OVERHEAD) {
            self.tx[5..5 + chunk.len()].copy_from_slice(chunk);
            if let Ok(n) = client.seal(&mut self.tx, chunk.len()) {
                sink(Out::Tcp {
                    conn: Conn::Relay,
                    bytes: &self.tx[..n],
                });
            }
        }
    }

    /// Sends the packet in `self.tx[RELAY_HEAD..RELAY_HEAD + len]` along
    /// `path`.
    fn send_tx(&mut self, path: Path, len: usize, sink: &mut (impl FnMut(Out<'_>) + ?Sized)) {
        match path {
            Path::Direct(ip, port) => sink(Out::Udp {
                to: (ip, port),
                bytes: &self.tx[RELAY_HEAD..RELAY_HEAD + len],
            }),
            Path::Relay(key) => {
                if self.relay != RelayStage::Ready {
                    return;
                }
                let Some(client) = self.tls.as_mut() else {
                    return;
                };
                // The DERP frame header and the peer's key in front of the
                // packet; the TLS record around all of it.
                let frame = 5 + 32 + len;
                self.tx[5] = derp::kind::SEND_PACKET;
                self.tx[6..10].copy_from_slice(&((32 + len) as u32).to_be_bytes());
                self.tx[10..42].copy_from_slice(&key);
                if let Ok(n) = client.seal(&mut self.tx, frame) {
                    sink(Out::Tcp {
                        conn: Conn::Relay,
                        bytes: &self.tx[..n],
                    });
                }
            }
        }
    }

    // ---- Data plane ---------------------------------------------------

    fn slot_for(&mut self, key: &Key, now: u64) -> usize {
        if let Some(i) = self.active.iter().position(|a| &a.key == key) {
            return i;
        }
        let i = self
            .active
            .iter()
            .position(Active::free)
            .unwrap_or_else(|| {
                let mut oldest = 0;
                for (i, a) in self.active.iter().enumerate() {
                    if a.used < self.active[oldest].used {
                        oldest = i;
                    }
                }
                oldest
            });
        self.active[i] = Active {
            key: *key,
            used: now,
            ..Active::FREE
        };
        i
    }

    fn index(&mut self) -> u32 {
        self.next_index = self.next_index.wrapping_add(0x9e37_79b9) | 1;
        self.next_index
    }

    /// A packet on the node's UDP port: WireGuard, disco or STUN.
    pub fn udp(
        &mut self,
        now_ms: u64,
        from: ([u8; 4], u16),
        packet: &mut [u8],
        rand: &mut dyn FnMut(&mut [u8]),
        sink: &mut (impl FnMut(Out<'_>) + ?Sized),
    ) {
        // STUN answers to this node's probes.
        if packet.len() >= 20 && packet[..2] == [0x01, 0x01] {
            for i in 0..self.map.region_count {
                if let Some(addr) = stun::response(&self.probe_id(i), packet) {
                    let sent = self.probe_sent[i];
                    if sent != 0 {
                        let rtt = (now_ms as u32).wrapping_sub(sent).clamp(1, 60_000);
                        self.rtt[i] = rtt as u16;
                        self.probe_sent[i] = 0;
                    }
                    if self.endpoints[1] != addr {
                        self.endpoints[1] = addr;
                        self.map_update = true;
                    }
                    return;
                }
            }
            return;
        }
        self.receive(now_ms, Path::Direct(from.0, from.1), packet, rand, sink);
    }

    fn receive(
        &mut self,
        now_ms: u64,
        from: Path,
        packet: &mut [u8],
        rand: &mut dyn FnMut(&mut [u8]),
        sink: &mut (impl FnMut(Out<'_>) + ?Sized),
    ) {
        let now = now_ms / 1000;
        if disco::is_disco(packet) {
            self.receive_disco(now, from, packet, rand, sink);
            return;
        }
        match packet.first() {
            Some(&wg::TYPE_INIT) => {
                let Some(received) =
                    wg::receive_initiation(&self.keys.node, &self.node_public, packet)
                else {
                    return;
                };
                // Only peers in the map, and only newer handshakes.
                if self.map.peer_by_key(&received.peer).is_none() {
                    return;
                }
                let i = self.slot_for(&received.peer, now);
                let index = self.index();
                let a = &mut self.active[i];
                if received.timestamp <= a.last_timestamp {
                    return;
                }
                a.last_timestamp = received.timestamp;
                let mut ephemeral = [0u8; 32];
                rand(&mut ephemeral);
                let mut resp = [0u8; wg::RESP_LEN];
                let keys = wg::respond(received, &ephemeral, index, &mut resp);
                a.previous = a.current.take();
                a.current = Some(wg::Session::new(keys, now));
                a.set_path(from);
                a.used = now;
                let path = a.path;
                self.tx[RELAY_HEAD..RELAY_HEAD + wg::RESP_LEN].copy_from_slice(&resp);
                self.send_tx(path, wg::RESP_LEN, sink);
            }
            Some(&wg::TYPE_RESP) => {
                let Some(index) = wg::receiver_index(packet) else {
                    return;
                };
                let (node, node_public) = (self.keys.node, self.node_public);
                for a in self.active.iter_mut().filter(|a| !a.free()) {
                    if a.sent.as_ref().is_some_and(|s| s.index == index) {
                        let Some(sent) = a.sent.take() else { break };
                        if let Some(keys) = wg::receive_response(sent, &node, &node_public, packet)
                        {
                            a.previous = a.current.take();
                            a.current = Some(wg::Session::new(keys, now));
                            a.set_path(from);
                            a.used = now;
                        }
                        break;
                    }
                }
            }
            Some(&wg::TYPE_DATA) => {
                let Some(index) = wg::receiver_index(packet) else {
                    return;
                };
                let Some(a) = self.active.iter_mut().filter(|a| !a.free()).find(|a| {
                    a.current
                        .as_ref()
                        .is_some_and(|s| s.keys.local_index == index)
                        || a.previous
                            .as_ref()
                            .is_some_and(|s| s.keys.local_index == index)
                }) else {
                    return;
                };
                let session = if a
                    .current
                    .as_ref()
                    .is_some_and(|s| s.keys.local_index == index)
                {
                    a.current.as_mut()
                } else {
                    a.previous.as_mut()
                };
                let Some(session) = session.filter(|s| s.usable(now)) else {
                    return;
                };
                let Some(range) = session.open(packet) else {
                    return;
                };
                a.set_path(from);
                a.used = now;
                let key = a.key;
                self.inner(&key, &mut packet[range], sink);
            }
            _ => {}
        }
    }

    /// Checks the IPv4/UDP inside: from the peer's own tailnet address, to
    /// this node's address and server port.
    fn inner(&self, key: &Key, ip: &mut [u8], sink: &mut (impl FnMut(Out<'_>) + ?Sized)) {
        if ip.is_empty() {
            return; // keepalive
        }
        let Some(peer) = self.map.peer_by_key(key) else {
            return;
        };
        if ip.len() < INNER_HEADERS || ip[0] != 0x45 || ip[9] != 17 {
            return;
        }
        let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        if total > ip.len() || total < INNER_HEADERS {
            return;
        }
        let src: [u8; 4] = [ip[12], ip[13], ip[14], ip[15]];
        let dst: [u8; 4] = [ip[16], ip[17], ip[18], ip[19]];
        let dst_port = u16::from_be_bytes([ip[22], ip[23]]);
        if src != peer.ipv4 || Some(dst) != self.map.ipv4 || dst_port != self.server_port {
            return;
        }
        let port = u16::from_be_bytes([ip[20], ip[21]]);
        sink(Out::Inner {
            from: src,
            port,
            payload: &mut ip[INNER_HEADERS..total],
        });
    }

    /// Sends a UDP datagram from the device's server to a tailnet peer.
    /// Without a session, this starts a handshake instead and the
    /// datagram is dropped (QUIC sends again).
    #[allow(clippy::too_many_arguments)]
    pub fn send(
        &mut self,
        now_ms: u64,
        unix_nanos: u64,
        to: [u8; 4],
        port: u16,
        payload: &[u8],
        rand: &mut dyn FnMut(&mut [u8]),
        sink: &mut (impl FnMut(Out<'_>) + ?Sized),
    ) {
        let now = now_ms / 1000;
        let Some(peer) = self.map.peer_by_ip(to) else {
            return;
        };
        let key = peer.key;
        let fallback = if self.relay == RelayStage::Ready {
            Path::Relay(key)
        } else {
            peer.endpoints
                .first()
                .filter(|_| peer.endpoint_count > 0)
                .map(|&(ip, p)| Path::Direct(ip, p))
                .unwrap_or(Path::Relay(key))
        };
        let Some(me) = self.map.ipv4 else { return };
        let total = INNER_HEADERS + payload.len();
        if RELAY_HEAD + wg::DATA_HEADER + total.next_multiple_of(16) + crypto::TAG + 17 > TX {
            return;
        }
        let i = self.slot_for(&key, now);
        let index = self.index();
        let (node, server_port) = (self.keys.node, self.server_port);
        let a = &mut self.active[i];
        a.used = now;
        let path = if a.has_path { a.path } else { fallback };
        match a.current.as_mut().filter(|s| s.usable(now)) {
            Some(session) => {
                let buf = &mut self.tx[RELAY_HEAD..];
                let at = wg::DATA_HEADER;
                buf[at + INNER_HEADERS..at + total].copy_from_slice(payload);
                write_inner(&mut buf[at..at + total], me, to, server_port, port);
                let Some(n) = session.seal(buf, total) else {
                    return;
                };
                self.send_tx(path, n, sink);
            }
            None => {
                if a.sent.is_some() {
                    return;
                }
                let mut ephemeral = [0u8; 32];
                rand(&mut ephemeral);
                let mut init = [0u8; wg::INIT_LEN];
                a.sent = Some(wg::initiate(
                    &node, &key, &ephemeral, index, unix_nanos, &mut init,
                ));
                self.tx[RELAY_HEAD..RELAY_HEAD + wg::INIT_LEN].copy_from_slice(&init);
                self.send_tx(path, wg::INIT_LEN, sink);
            }
        }
    }

    fn receive_disco(
        &mut self,
        now: u64,
        from: Path,
        packet: &mut [u8],
        rand: &mut dyn FnMut(&mut [u8]),
        sink: &mut (impl FnMut(Out<'_>) + ?Sized),
    ) {
        let Some(sender) = disco::sender(packet) else {
            return;
        };
        let Some(peer) = self.map.peer_by_disco(&sender) else {
            return;
        };
        let key = peer.key;
        // Through the relay, a peer's disco comes from its own node key.
        if let Path::Relay(k) = from
            && k != key
        {
            return;
        }
        let i = self.slot_for(&key, now);
        let disco_private = self.keys.disco;
        let disco_public = self.disco_public;
        let node_public = self.node_public;
        let endpoints = self.endpoints;
        let box_key = match self.active[i].box_key {
            Some((s, k)) if s == sender => k,
            _ => {
                let k = crypto::box_key(&disco_private, &sender);
                self.active[i].box_key = Some((sender, k));
                k
            }
        };
        let mut nonce = [0u8; 24];
        rand(&mut nonce);
        let mut out = [0u8; 200];
        match disco::open(&box_key, packet) {
            Some(disco::Message::Ping { tx, .. }) => {
                let (ip, port) = match from {
                    Path::Direct(ip, port) => (disco::mapped(ip), port),
                    Path::Relay(_) => ([0; 16], 0),
                };
                if matches!(from, Path::Direct(..)) {
                    self.active[i].set_path(from);
                }
                // Through the relay, also say once where this node might be
                // reached directly.
                let tell = matches!(from, Path::Relay(_)) && !self.active[i].told_endpoints;
                if let Some(n) = disco::seal(
                    &box_key,
                    &disco_public,
                    &nonce,
                    &disco::Message::Pong { tx, ip, port },
                    &mut out,
                ) {
                    self.tx[RELAY_HEAD..RELAY_HEAD + n].copy_from_slice(&out[..n]);
                    self.send_tx(from, n, sink);
                }
                if tell {
                    let mut list = [0u8; 36];
                    let mut len = 0;
                    for (ip, port) in endpoints {
                        if port != 0 {
                            list[len..len + 16].copy_from_slice(&disco::mapped(ip));
                            list[len + 16..len + 18].copy_from_slice(&port.to_be_bytes());
                            len += 18;
                        }
                    }
                    if len > 0 {
                        rand(&mut nonce);
                        if let Some(n) = disco::seal(
                            &box_key,
                            &disco_public,
                            &nonce,
                            &disco::Message::CallMeMaybe(&list[..len]),
                            &mut out,
                        ) {
                            self.active[i].told_endpoints = true;
                            self.tx[RELAY_HEAD..RELAY_HEAD + n].copy_from_slice(&out[..n]);
                            self.send_tx(from, n, sink);
                        }
                    }
                }
            }
            Some(disco::Message::Pong { .. }) => {
                let a = &mut self.active[i];
                if let Path::Direct(ip, port) = from
                    && a.trying.contains(&(ip, port))
                {
                    a.path = from;
                    a.has_path = true;
                    a.trying = [([0; 4], 0); 2];
                }
            }
            Some(disco::Message::CallMeMaybe(list)) => {
                // Ping the IPv4 addresses offered; the first to answer
                // becomes the path.
                let mut targets = [([0u8; 4], 0u16); 2];
                let mut n = 0;
                for e in list.as_chunks::<18>().0 {
                    if n < 2 && e[..12] == disco::mapped([0; 4])[..12] {
                        targets[n] = (
                            [e[12], e[13], e[14], e[15]],
                            u16::from_be_bytes([e[16], e[17]]),
                        );
                        n += 1;
                    }
                }
                self.active[i].trying = targets;
                for &(ip, port) in &targets[..n] {
                    let mut tx = [0u8; 12];
                    rand(&mut tx);
                    rand(&mut nonce);
                    let ping = disco::Message::Ping {
                        tx,
                        node_key: node_public,
                    };
                    if let Some(m) = disco::seal(&box_key, &disco_public, &nonce, &ping, &mut out) {
                        sink(Out::Udp {
                            to: (ip, port),
                            bytes: &out[..m],
                        });
                    }
                }
            }
            _ => {}
        }
    }
}

/// Seconds before trying again after `failures` failures: 2, 4, 8 ... 60.
fn backoff(failures: u8) -> u64 {
    1000 * (1u64 << failures.min(6)).min(60)
}

fn copy_str(buf: &mut [u8; HOST], len: &mut u8, s: &str) {
    let n = s.len().min(HOST);
    buf[..n].copy_from_slice(&s.as_bytes()[..n]);
    *len = n as u8;
}

fn parse_ipv4(s: &[u8]) -> Option<[u8; 4]> {
    let s = core::str::from_utf8(s).ok()?;
    let mut ip = [0u8; 4];
    let mut parts = s.split('.');
    for slot in ip.iter_mut() {
        *slot = parts.next()?.parse().ok()?;
    }
    parts.next().is_none().then_some(ip)
}

#[derive(Default)]
struct Pending {
    register_done: bool,
    failed: bool,
}

#[allow(clippy::too_many_arguments)]
fn on_event<const P: usize, const R: usize>(
    pending: &mut Pending,
    e: h2::Event<'_>,
    reader: &mut Reader<P, R>,
    map: &mut Netmap<P, R>,
    register_json: &mut Tokenizer,
    register_key: &mut u8,
    auth_url: &mut [u8; AUTH_URL],
    auth_url_len: &mut u8,
    authorized: &mut bool,
    register_stream: u32,
    map_stream: u32,
) {
    match e {
        h2::Event::Status(s, code) if code != 200 && (s == register_stream || s == map_stream) => {
            pending.failed = true
        }
        h2::Event::Data(s, data) if s == map_stream => {
            if reader.feed(data, map).is_err() {
                pending.failed = true;
            }
        }
        h2::Event::Data(s, data) if s == register_stream => {
            let _ = register_json.feed(data, &mut |t, depth| {
                if depth != 1 {
                    return;
                }
                match t {
                    Token::Key(k, _) => {
                        *register_key = match k {
                            b"MachineAuthorized" => 1,
                            b"AuthURL" => 2,
                            _ => 0,
                        }
                    }
                    Token::Bool(b) if *register_key == 1 => *authorized = b,
                    Token::Str(s, true) if *register_key == 2 && s.len() <= AUTH_URL => {
                        auth_url[..s.len()].copy_from_slice(s);
                        *auth_url_len = s.len() as u8;
                    }
                    _ => {}
                }
            });
        }
        h2::Event::End(s) if s == register_stream => pending.register_done = true,
        // The long poll ended: connect again.
        h2::Event::End(s) if s == map_stream => pending.failed = true,
        h2::Event::GoAway | h2::Event::Reset(_) => pending.failed = true,
        _ => {}
    }
}

fn write_inner(b: &mut [u8], src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) {
    let total = b.len() as u16;
    b[..20].copy_from_slice(&[
        0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    b[2..4].copy_from_slice(&total.to_be_bytes());
    b[12..16].copy_from_slice(&src);
    b[16..20].copy_from_slice(&dst);
    let sum = checksum(&b[..20], 0);
    b[10..12].copy_from_slice(&sum.to_be_bytes());
    let udp_len = total - 20;
    b[20..22].copy_from_slice(&src_port.to_be_bytes());
    b[22..24].copy_from_slice(&dst_port.to_be_bytes());
    b[24..26].copy_from_slice(&udp_len.to_be_bytes());
    b[26..28].copy_from_slice(&[0, 0]);
    let mut pseudo = 0u32;
    for w in [src, dst] {
        pseudo += u32::from(u16::from_be_bytes([w[0], w[1]]))
            + u32::from(u16::from_be_bytes([w[2], w[3]]));
    }
    pseudo += 17 + u32::from(udp_len);
    let mut sum = checksum(&b[20..], pseudo);
    if sum == 0 {
        sum = 0xffff;
    }
    b[26..28].copy_from_slice(&sum.to_be_bytes());
}

fn checksum(data: &[u8], start: u32) -> u16 {
    let mut sum = start;
    for pair in data.chunks(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

struct Json<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl<'a> Json<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, at: 0 }
    }
    fn raw(&mut self, b: &[u8]) {
        if let Some(d) = self.buf.get_mut(self.at..self.at + b.len()) {
            d.copy_from_slice(b);
            self.at += b.len();
        }
    }
    fn text(&mut self, b: &[u8]) {
        for &c in b {
            if c == b'"' || c == b'\\' || c < 0x20 {
                continue;
            }
            self.raw(&[c]);
        }
    }
    fn hex(&mut self, b: &[u8]) {
        const H: &[u8; 16] = b"0123456789abcdef";
        for &c in b {
            self.raw(&[H[(c >> 4) as usize], H[(c & 15) as usize]]);
        }
    }
    fn number(&mut self, mut v: u64) {
        let mut d = [0u8; 20];
        let mut n = 0;
        loop {
            d[n] = b'0' + (v % 10) as u8;
            n += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        d[..n].reverse();
        let digits = d;
        self.raw(&digits[..n]);
    }
    fn ip(&mut self, ip: [u8; 4]) {
        for (i, o) in ip.iter().enumerate() {
            if i > 0 {
                self.raw(b".");
            }
            self.number(*o as u64);
        }
    }
}
