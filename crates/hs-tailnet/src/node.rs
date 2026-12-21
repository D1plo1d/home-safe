//! A Tailscale node: the control channel, the map, WireGuard sessions with
//! the few peers that talk to this device, disco, and the IPv4/UDP inside
//! the tunnel. Everything inside the tunnel is UDP to one port: the
//! device's WebTransport server. Nothing else is reachable through it.
//!
//! The caller owns the sockets: one TCP connection to the control server
//! (port 80), one UDP socket for WireGuard and disco, and optionally a TLS
//! connection to a DERP relay whose frames it hands to [`Node::derp`].

use crate::control::{self, Channel, Record};
use crate::crypto::{self, Key};
use crate::h2;
use crate::json::{Token, Tokenizer};
use crate::netmap::{Netmap, Reader};
use crate::noise::IkSent;
use crate::{derp, disco, wg};

/// Peers with WireGuard sessions at once.
pub const ACTIVE: usize = 4;
/// Room kept for the control server's records.
pub const CONTROL_RX: usize = control::MAX_RECORD;
/// Room for what this side sends the control server at once.
pub const CONTROL_TX: usize = 1024;
/// Longest sign-in address kept.
pub const AUTH_URL: usize = 96;
/// Inner IPv4 and UDP headers.
pub const INNER_HEADERS: usize = 28;

/// The node's keys. Made once and kept in flash.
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

/// What to do after a packet.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Nothing.
    None,
    /// Send `out[..len]` along `path`.
    Send(Path, usize),
    /// A UDP datagram from the tailnet for this device's server.
    Inner {
        /// Tailnet address of the sender.
        from: [u8; 4],
        /// Its port.
        port: u16,
        /// Where the payload sits in the packet buffer.
        payload: core::ops::Range<usize>,
    },
}

/// Control channel progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    /// Not connected.
    Idle,
    /// Upgrade request sent.
    Upgrading,
    /// Registering: waiting for the server, or for someone to sign in.
    Registering,
    /// Signed in; the map streams.
    Mapped,
    /// The server refused or broke the channel.
    Failed,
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
        used: 0,
    };

    fn free(&self) -> bool {
        self.key == [0; 32]
    }

    fn set_path(&mut self, path: Path) {
        self.path = path;
        self.has_path = true;
    }
}

/// A Tailscale node with room for `PEERS` peers and `REGIONS` relays.
pub struct Node<const PEERS: usize, const REGIONS: usize> {
    keys: Keys,
    node_public: Key,
    disco_public: Key,
    capability_version: u16,
    hostname: Option<&'static str>,
    /// The map.
    pub map: Netmap<PEERS, REGIONS>,
    reader: Reader<PEERS, REGIONS>,
    active: [Active; ACTIVE],
    next_index: u32,
    /// Where the control channel is.
    pub control: Control,
    handshake: Option<IkSent>,
    channel: Option<Channel>,
    http: h2::Client,
    rx: [u8; CONTROL_RX],
    rx_len: usize,
    register_stream: u32,
    map_stream: u32,
    register_json: Tokenizer,
    register_key: u8,
    /// The address a person must open to let this node in.
    pub auth_url: [u8; AUTH_URL],
    /// Its length; zero for none.
    pub auth_url_len: u8,
    authorized: bool,
    auth_key: Option<&'static str>,
    /// Port of the device's server inside the tunnel.
    pub server_port: u16,
    /// Endpoints this node reports: LAN and STUN-learned addresses.
    pub endpoints: [([u8; 4], u16); 2],
}

impl<const PEERS: usize, const REGIONS: usize> Node<PEERS, REGIONS> {
    /// A node with these keys. `auth_key` registers without a sign-in.
    pub fn new(
        keys: Keys,
        hostname: &'static str,
        capability_version: u16,
        server_port: u16,
        auth_key: Option<&'static str>,
    ) -> Self {
        let mut node = Self::empty();
        node.reset(keys, hostname, capability_version, server_port, auth_key);
        node
    }

    /// A node with no keys yet, for a `static`; set it up with
    /// [`Self::reset`] where it lies, so the large state is never copied.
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
            hostname: None,
            map: Netmap::new(),
            reader: Reader::new(),
            active: [Active::FREE; ACTIVE],
            next_index: 0,
            control: Control::Idle,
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
            auth_key: None,
            server_port: 0,
            endpoints: [([0; 4], 0); 2],
        }
    }

    /// Gives the node its keys and settings, forgetting any map and
    /// sessions.
    pub fn reset(
        &mut self,
        keys: Keys,
        hostname: &'static str,
        capability_version: u16,
        server_port: u16,
        auth_key: Option<&'static str>,
    ) {
        self.node_public = crypto::public(&keys.node);
        self.disco_public = crypto::public(&keys.disco);
        self.keys = keys;
        self.capability_version = capability_version;
        self.hostname = Some(hostname);
        self.map.peer_count = 0;
        self.map.region_count = 0;
        self.map.ipv4 = None;
        self.reader = Reader::new();
        for a in self.active.iter_mut() {
            *a = Active::FREE;
        }
        self.control = Control::Idle;
        self.handshake = None;
        self.channel = None;
        self.rx_len = 0;
        self.auth_url_len = 0;
        self.authorized = false;
        self.auth_key = auth_key;
        self.server_port = server_port;
    }

    /// This node's WireGuard key.
    pub fn node_public(&self) -> &Key {
        &self.node_public
    }

    // ---- Control ----------------------------------------------------

    /// Starts the control channel: the bytes to send on a new TCP
    /// connection to the control server's port 80.
    pub fn control_start(
        &mut self,
        host: &str,
        control_public: &Key,
        ephemeral: &Key,
        out: &mut [u8],
    ) -> Option<usize> {
        let mut b64 = [0u8; control::INITIATION_B64];
        self.handshake = Some(control::initiate(
            &self.keys.machine,
            ephemeral,
            control_public,
            self.capability_version,
            &mut b64,
        ));
        self.channel = None;
        self.http = h2::Client::new();
        self.rx_len = 0;
        self.control = Control::Upgrading;
        control::upgrade_request(host, &b64, out)
    }

    /// Bytes from the control server. Returns the bytes to send back,
    /// written to `out`.
    pub fn control_bytes(&mut self, mut input: &[u8], out: &mut [u8]) -> usize {
        let mut written = 0;
        while !input.is_empty() {
            let take = (CONTROL_RX - self.rx_len).min(input.len());
            self.rx[self.rx_len..self.rx_len + take].copy_from_slice(&input[..take]);
            self.rx_len += take;
            input = &input[take..];
            written += self.drain(&mut out[written..]);
            if self.control == Control::Failed {
                break;
            }
        }
        written
    }

    fn drain(&mut self, out: &mut [u8]) -> usize {
        let mut written = 0;
        loop {
            if self.control == Control::Upgrading {
                match control::upgrade_answer(&self.rx[..self.rx_len]) {
                    control::Upgrade::Partial => return written,
                    control::Upgrade::Refused => {
                        self.control = Control::Failed;
                        return written;
                    }
                    control::Upgrade::Switched(head) => {
                        let need = head + control::RECORD_HEADER + crate::noise::IK_RESP;
                        if self.rx_len < need {
                            return written;
                        }
                        let Some(sent) = self.handshake.take() else {
                            return written;
                        };
                        self.channel =
                            control::finish(sent, &self.keys.machine, &self.rx[head..need]);
                        self.consume(need);
                        if self.channel.is_none() {
                            self.control = Control::Failed;
                            return written;
                        }
                        self.control = Control::Registering;
                        let mut frames = [0u8; 64];
                        let n = self.http.start(&mut frames).unwrap_or(0);
                        written += self.send_plain(&frames[..n], &mut out[written..]);
                        written += self.register(&mut out[written..]);
                    }
                }
                continue;
            }
            let Some(channel) = self.channel.as_mut() else {
                return written;
            };
            match channel.open(&mut self.rx[..self.rx_len]) {
                Record::Partial(_) => return written,
                Record::Broken => {
                    self.control = Control::Failed;
                    return written;
                }
                Record::Data { plain, used } => {
                    let (start, end) = (plain.start, plain.end);
                    // The plaintext goes to HTTP/2 where it lies.
                    let mut events_out = Pending::default();
                    let (register_stream, map_stream) = (self.register_stream, self.map_stream);
                    self.http.read(&self.rx[start..end], &mut |e| {
                        self_event(
                            &mut events_out,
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
                    if events_out.register_done {
                        if self.authorized {
                            self.control = Control::Mapped;
                            written += self.map_request(true, &mut out[written..]);
                        } else {
                            // Wait for the sign-in: ask again, following the URL.
                            written += self.register(&mut out[written..]);
                        }
                    }
                    if events_out.failed {
                        self.control = Control::Failed;
                    }
                    if self.http.owes() {
                        let mut frames = [0u8; 64];
                        let n = self.http.owed(&mut frames).unwrap_or(0);
                        written += self.send_plain(&frames[..n], &mut out[written..]);
                    }
                }
            }
        }
    }

    fn consume(&mut self, n: usize) {
        self.rx.copy_within(n..self.rx_len, 0);
        self.rx_len -= n;
    }

    fn send_plain(&mut self, plain: &[u8], out: &mut [u8]) -> usize {
        let Some(channel) = self.channel.as_mut() else {
            return 0;
        };
        let mut written = 0;
        for chunk in plain.chunks(control::MAX_PLAINTEXT) {
            let need = control::RECORD_HEADER + chunk.len() + crypto::TAG;
            let Some(buf) = out.get_mut(written..written + need) else {
                return written;
            };
            buf[control::RECORD_HEADER..control::RECORD_HEADER + chunk.len()]
                .copy_from_slice(chunk);
            written += channel.seal(buf, chunk.len()).unwrap_or(0);
        }
        written
    }

    fn post(&mut self, path: &str, body: &[u8], out: &mut [u8]) -> (u32, usize) {
        let mut frames = [0u8; CONTROL_TX];
        let Some((stream, n)) = self.http.post("controlplane", path, &mut frames) else {
            return (0, 0);
        };
        let Some(m) = self.http.body(stream, body, true, &mut frames[n..]) else {
            return (0, 0);
        };
        (stream, self.send_plain(&frames[..n + m], out))
    }

    fn register(&mut self, out: &mut [u8]) -> usize {
        let mut body = [0u8; 600];
        let mut w = Json::new(&mut body);
        w.raw(b"{\"Version\":");
        w.number(self.capability_version as u64);
        w.raw(b",\"NodeKey\":\"nodekey:");
        w.hex(&self.node_public);
        w.raw(b"\",\"Hostinfo\":{\"Hostname\":\"");
        w.text(self.hostname.unwrap_or("").as_bytes());
        w.raw(b"\",\"OS\":\"homesecure\"}");
        if let Some(key) = self.auth_key {
            w.raw(b",\"Auth\":{\"AuthKey\":\"");
            w.text(key.as_bytes());
            w.raw(b"\"}");
        }
        if self.auth_url_len > 0 {
            w.raw(b",\"Followup\":\"");
            let url = self.auth_url;
            w.text(&url[..self.auth_url_len as usize]);
            w.raw(b"\"");
        }
        w.raw(b"}");
        let len = w.at;
        self.register_json = Tokenizer::new();
        let (stream, n) = self.post("/machine/register", &body[..len], out);
        self.register_stream = stream;
        n
    }

    /// A map request: streaming (the long poll) or a one-off that reports
    /// new endpoints.
    pub fn map_request(&mut self, stream: bool, out: &mut [u8]) -> usize {
        let mut body = [0u8; 600];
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
        w.text(self.hostname.unwrap_or("").as_bytes());
        w.raw(b"\",\"OS\":\"homesecure\"}}");
        let len = w.at;
        let (s, n) = self.post("/machine/map", &body[..len], out);
        if stream {
            self.map_stream = s;
            self.reader = Reader::new();
        }
        n
    }

    // ---- Data plane -------------------------------------------------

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

    /// A packet on the WireGuard port (or relayed). `packet` is decrypted
    /// in place; replies go in `out`. `now` is seconds of a steady clock,
    /// `ephemeral` fresh random bytes for a handshake.
    pub fn receive(
        &mut self,
        now: u64,
        from: Path,
        packet: &mut [u8],
        ephemeral: &Key,
        out: &mut [u8],
    ) -> Action {
        if disco::is_disco(packet) {
            return self.receive_disco(now, from, packet, out);
        }
        match packet.first() {
            Some(&wg::TYPE_INIT) => {
                let Some(received) =
                    wg::receive_initiation(&self.keys.node, &self.node_public, packet)
                else {
                    return Action::None;
                };
                // Only peers in the map, and only newer handshakes.
                if self.map.peer_by_key(&received.peer).is_none() {
                    return Action::None;
                }
                let i = self.slot_for(&received.peer, now);
                let index = self.index();
                let a = &mut self.active[i];
                if received.timestamp <= a.last_timestamp {
                    return Action::None;
                }
                a.last_timestamp = received.timestamp;
                let Some(resp) = out
                    .get_mut(..wg::RESP_LEN)
                    .and_then(|o| <&mut [u8; wg::RESP_LEN]>::try_from(o).ok())
                else {
                    return Action::None;
                };
                let keys = wg::respond(received, ephemeral, index, resp);
                a.previous = a.current.take();
                a.current = Some(wg::Session::new(keys, now));
                a.set_path(from);
                a.used = now;
                Action::Send(from, wg::RESP_LEN)
            }
            Some(&wg::TYPE_RESP) => {
                let Some(index) = wg::receiver_index(packet) else {
                    return Action::None;
                };
                let (node, node_public) = (self.keys.node, self.node_public);
                for a in self.active.iter_mut().filter(|a| !a.free()) {
                    if a.sent.as_ref().is_some_and(|s| s.index == index) {
                        let sent = a.sent.take().expect("checked");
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
                Action::None
            }
            Some(&wg::TYPE_DATA) => {
                let Some(index) = wg::receiver_index(packet) else {
                    return Action::None;
                };
                let Some(a) = self.active.iter_mut().filter(|a| !a.free()).find(|a| {
                    a.current
                        .as_ref()
                        .is_some_and(|s| s.keys.local_index == index)
                        || a.previous
                            .as_ref()
                            .is_some_and(|s| s.keys.local_index == index)
                }) else {
                    return Action::None;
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
                    return Action::None;
                };
                let Some(range) = session.open(packet) else {
                    return Action::None;
                };
                a.set_path(from);
                a.used = now;
                let key = a.key;
                self.inner(&key, &packet[range.clone()], range.start)
            }
            _ => Action::None,
        }
    }

    /// Checks the IPv4/UDP inside: from the peer's own tailnet address, to
    /// this node's address and server port.
    fn inner(&self, key: &Key, ip: &[u8], offset: usize) -> Action {
        if ip.is_empty() {
            return Action::None; // keepalive
        }
        let Some(peer) = self.map.peer_by_key(key) else {
            return Action::None;
        };
        if ip.len() < INNER_HEADERS || ip[0] != 0x45 || ip[9] != 17 {
            return Action::None;
        }
        let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        if total > ip.len() || total < INNER_HEADERS {
            return Action::None;
        }
        let src: [u8; 4] = ip[12..16].try_into().unwrap_or([0; 4]);
        let dst: [u8; 4] = ip[16..20].try_into().unwrap_or([0; 4]);
        let dst_port = u16::from_be_bytes([ip[22], ip[23]]);
        if src != peer.ipv4 || Some(dst) != self.map.ipv4 || dst_port != self.server_port {
            return Action::None;
        }
        Action::Inner {
            from: src,
            port: u16::from_be_bytes([ip[20], ip[21]]),
            payload: offset + INNER_HEADERS..offset + total,
        }
    }

    /// Sends a UDP datagram from this device's server to a tailnet peer.
    #[allow(clippy::too_many_arguments)]
    /// `buf` holds the payload at [`Self::PAYLOAD_AT`] and has room for
    /// 16 bytes more after it. Without a session, this starts a handshake
    /// instead and the datagram is dropped (QUIC sends again).
    pub fn send(
        &mut self,
        now: u64,
        unix_nanos: u64,
        to: [u8; 4],
        port: u16,
        len: usize,
        ephemeral: &Key,
        buf: &mut [u8],
    ) -> Action {
        let Some(peer) = self.map.peer_by_ip(to) else {
            return Action::None;
        };
        let key = peer.key;
        let fallback = peer
            .endpoints
            .first()
            .filter(|_| peer.endpoint_count > 0)
            .map(|&(ip, p)| Path::Direct(ip, p))
            .unwrap_or(Path::Relay(key));
        let Some(me) = self.map.ipv4 else {
            return Action::None;
        };
        let i = self.slot_for(&key, now);
        let index = self.index();
        let (node, server_port) = (self.keys.node, self.server_port);
        let a = &mut self.active[i];
        a.used = now;
        let path = if a.has_path { a.path } else { fallback };
        match a.current.as_mut().filter(|s| s.usable(now)) {
            Some(session) => {
                let at = wg::DATA_HEADER;
                let total = INNER_HEADERS + len;
                if buf.len() < at + total + 16 + crypto::TAG {
                    return Action::None;
                }
                write_inner(&mut buf[at..at + total], me, to, server_port, port);
                match session.seal(buf, total) {
                    Some(n) => Action::Send(path, n),
                    None => Action::None,
                }
            }
            None => {
                if a.sent.is_some() {
                    return Action::None;
                }
                let Some(init) = buf
                    .get_mut(..wg::INIT_LEN)
                    .and_then(|b| <&mut [u8; wg::INIT_LEN]>::try_from(b).ok())
                else {
                    return Action::None;
                };
                a.sent = Some(wg::initiate(
                    &node, &key, ephemeral, index, unix_nanos, init,
                ));
                Action::Send(path, wg::INIT_LEN)
            }
        }
    }

    /// Where a datagram's payload goes in the buffer given to [`Self::send`].
    pub const PAYLOAD_AT: usize = wg::DATA_HEADER + INNER_HEADERS;

    fn receive_disco(&mut self, now: u64, from: Path, packet: &mut [u8], out: &mut [u8]) -> Action {
        let Some(sender) = disco::sender(packet) else {
            return Action::None;
        };
        let Some(peer) = self.map.peer_by_disco(&sender) else {
            return Action::None;
        };
        let key = peer.key;
        let i = self.slot_for(&key, now);
        let disco_private = self.keys.disco;
        let disco_public = self.disco_public;
        let a = &mut self.active[i];
        let box_key = match a.box_key {
            Some((s, k)) if s == sender => k,
            _ => {
                let k = crypto::box_key(&disco_private, &sender);
                a.box_key = Some((sender, k));
                k
            }
        };
        match disco::open(&box_key, packet) {
            Some(disco::Message::Ping { tx, .. }) => {
                let (ip, port) = match from {
                    Path::Direct(ip, port) => (disco::mapped(ip), port),
                    Path::Relay(_) => ([0; 16], 0),
                };
                let mut nonce = [0u8; 24];
                nonce[..12].copy_from_slice(&tx);
                nonce[12..20].copy_from_slice(&now.to_le_bytes());
                if matches!(from, Path::Direct(..)) {
                    a.set_path(from);
                }
                match disco::seal(
                    &box_key,
                    &disco_public,
                    &nonce,
                    &disco::Message::Pong { tx, ip, port },
                    out,
                ) {
                    Some(n) => Action::Send(from, n),
                    None => Action::None,
                }
            }
            Some(disco::Message::Pong { .. }) => {
                if matches!(from, Path::Direct(..)) {
                    a.set_path(from);
                }
                Action::None
            }
            _ => Action::None,
        }
    }

    /// A frame from the DERP relay.
    pub fn derp(
        &mut self,
        now: u64,
        frame: derp::Frame<'_>,
        ephemeral: &Key,
        out: &mut [u8],
    ) -> Action {
        match frame {
            derp::Frame::Packet { from, data } => {
                self.receive(now, Path::Relay(from), data, ephemeral, out)
            }
            derp::Frame::Ping(data) => match derp::pong(&data, out) {
                Some(n) => Action::Send(Path::Relay([0; 32]), n),
                None => Action::None,
            },
            _ => Action::None,
        }
    }
}

#[derive(Default)]
struct Pending {
    register_done: bool,
    failed: bool,
}

#[allow(clippy::too_many_arguments)]
fn self_event<const P: usize, const R: usize>(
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
