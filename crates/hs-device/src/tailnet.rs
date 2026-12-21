//! Tailscale (feature `tailscale`): the device as a node on its owner's
//! tailnet, so that a phone with Tailscale on reaches it from anywhere.
//!
//! The node (`hs_tailnet`) shares the device's UDP port: WireGuard, disco
//! and STUN are told apart from QUIC and from the cluster's packets by
//! their first bytes. Datagrams from the tunnel are handled as if they had
//! come from the peer's tailnet address, and whatever the device sends to
//! a tailnet address goes back through the tunnel, so QUIC, WebTransport
//! and everything above them are the same as on the home network. The
//! node's TCP connections (the control server, one relay) are the
//! platform's: [`crate::Action::Connect`], [`crate::Device::tcp_received`]
//! and the rest.
//!
//! Turning it on is the owner's (app request [`OP_TAILSCALE_ON`]), with the
//! control server's address and key; the device then signs in with an
//! auth key, or gives the app an address for a person to approve it at.
//! The setting is kept with the device's state; the sign-in is the
//! control server's to remember. The node's keys come from the root
//! secret.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use hs_tailnet::node::{Conn, Control, Keys, Node, Out};

use crate::Instant;
pub use crate::state::TailscaleSettings as Settings;

/// The node: room for 32 peers and 32 relay regions (Tailscale has about
/// 30).
pub(crate) type TailNode = Node<32, 32>;

/// Tailscale's capability version this node speaks.
pub const CAPABILITY_VERSION: u16 = 130;

/// What the app asks: `40` → the state (below).
pub const OP_TAILSCALE: u8 = 0x40;
/// `41 ‖ port[2] ‖ control key[32] ‖ host length[1] ‖ host ‖ auth key
/// length[1] ‖ auth key` → status. The owner's only.
pub const OP_TAILSCALE_ON: u8 = 0x41;
/// `42` → status: log out of the tailnet and turn Tailscale off. The
/// owner's only.
pub const OP_TAILSCALE_OFF: u8 = 0x42;
/// Event datagram: the Tailscale state changed; ask again.
pub const EVENT_TAILSCALE: u8 = b'T';

/// Off.
pub const STATE_OFF: u8 = 0;
/// Connecting to the control server, or registering.
pub const STATE_STARTING: u8 = 1;
/// Waiting for a person to approve it: `‖ url length[1] ‖ url`.
pub const STATE_SIGN_IN: u8 = 2;
/// On the tailnet: `‖ ipv4[4] ‖ name length[1] ‖ name ‖ relay region[2]`.
pub const STATE_JOINED: u8 = 3;
/// The control server cannot be reached or refused; trying again.
pub const STATE_TROUBLE: u8 = 4;

/// Which TCP connection, for the platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpConn {
    /// To the control server.
    Control,
    /// To a DERP relay (TLS inside, the device's own).
    Relay,
}

impl From<Conn> for TcpConn {
    fn from(c: Conn) -> Self {
        match c {
            Conn::Control => Self::Control,
            Conn::Relay => Self::Relay,
        }
    }
}

impl From<TcpConn> for Conn {
    fn from(c: TcpConn) -> Self {
        match c {
            TcpConn::Control => Self::Control,
            TcpConn::Relay => Self::Relay,
        }
    }
}

/// The node and what it has for the platform.
pub(crate) struct Tailnet {
    pub node: Box<TailNode>,
    pub tcp_out: VecDeque<(TcpConn, Vec<u8>)>,
    pub udp_out: VecDeque<([u8; 4], u16, Vec<u8>)>,
    pub inner: Vec<([u8; 4], u16, Vec<u8>)>,
    pub connects: VecDeque<(TcpConn, String, Option<[u8; 4]>, u16)>,
    pub closes: VecDeque<TcpConn>,
    /// The state as last told to browsers.
    pub told: Vec<u8>,
    /// When the node was last ticked, in milliseconds.
    pub ticked: u64,
    /// Roots for the relay's certificate besides the node's own (tests).
    pub extra_roots: Vec<u8>,
    relay_open: bool,
}

impl Tailnet {
    pub fn new() -> Self {
        Self {
            node: Box::new(TailNode::empty()),
            tcp_out: VecDeque::new(),
            udp_out: VecDeque::new(),
            inner: Vec::new(),
            connects: VecDeque::new(),
            closes: VecDeque::new(),
            told: Vec::new(),
            ticked: 0,
            extra_roots: Vec::new(),
            relay_open: false,
        }
    }

    /// A sink that queues the node's output.
    fn sink<'a>(
        tcp_out: &'a mut VecDeque<(TcpConn, Vec<u8>)>,
        udp_out: &'a mut VecDeque<([u8; 4], u16, Vec<u8>)>,
        inner: &'a mut Vec<([u8; 4], u16, Vec<u8>)>,
    ) -> impl FnMut(Out<'_>) + 'a {
        move |o| match o {
            Out::Tcp { conn, bytes } => {
                // Coalesce with what is already queued for the connection.
                match tcp_out.back_mut() {
                    Some((c, b)) if *c == TcpConn::from(conn) && b.len() + bytes.len() <= 4096 => {
                        b.extend_from_slice(bytes)
                    }
                    _ => tcp_out.push_back((conn.into(), bytes.to_vec())),
                }
            }
            Out::Udp { to, bytes } => udp_out.push_back((to.0, to.1, bytes.to_vec())),
            Out::Inner {
                from,
                port,
                payload,
            } => inner.push((from, port, payload.to_vec())),
        }
    }

    /// Runs `f` on the node with a sink, then asks what it wants opened.
    pub fn with<R>(
        &mut self,
        now_ms: u64,
        f: impl FnOnce(&mut TailNode, &mut dyn FnMut(Out<'_>)) -> R,
    ) -> R {
        let r = {
            let mut sink = Self::sink(&mut self.tcp_out, &mut self.udp_out, &mut self.inner);
            f(&mut self.node, &mut sink)
        };
        self.after(now_ms);
        r
    }

    fn after(&mut self, now_ms: u64) {
        while let Some(want) = self.node.wants(now_ms) {
            let conn = TcpConn::from(want.conn);
            if conn == TcpConn::Relay {
                self.relay_open = true;
            }
            self.connects
                .push_back((conn, want.host().into(), want.ipv4, want.port));
        }
        if self.relay_open
            && self.node.relay_down()
            && !self.connects.iter().any(|c| c.0 == TcpConn::Relay)
        {
            self.relay_open = false;
            self.tcp_out.retain(|(c, _)| *c != TcpConn::Relay);
            self.closes.push_back(TcpConn::Relay);
        }
    }

    /// The state for the app.
    pub fn status(&self) -> Vec<u8> {
        let node = &self.node;
        let mut out = Vec::new();
        match node.control {
            Control::Off => out.push(STATE_OFF),
            Control::Mapped if node.map.ipv4.is_some() => {
                out.push(STATE_JOINED);
                out.extend_from_slice(&node.map.ipv4.unwrap_or([0; 4]));
                let name = &node.map.name[..node.map.name_len as usize];
                let name = name.strip_suffix(b".").unwrap_or(name);
                out.push(name.len() as u8);
                out.extend_from_slice(name);
                out.extend_from_slice(&node.relay_region().unwrap_or(0).to_be_bytes());
            }
            Control::Failed => out.push(STATE_TROUBLE),
            _ => match node.sign_in_url() {
                Some(url) => {
                    out.push(STATE_SIGN_IN);
                    out.push(url.len() as u8);
                    out.extend_from_slice(url.as_bytes());
                }
                None => out.push(STATE_STARTING),
            },
        }
        out
    }

    /// The device's tailnet address and name, once joined.
    pub fn address(&self) -> Option<([u8; 4], &[u8])> {
        let node = &self.node;
        if node.control != Control::Mapped {
            return None;
        }
        let name = &node.map.name[..node.map.name_len as usize];
        Some((node.map.ipv4?, name.strip_suffix(b".").unwrap_or(name)))
    }
}

/// The node's keys, from the device's root secret.
pub(crate) fn keys(root: &[u8; 32]) -> Keys {
    let derive = |label: &[u8]| hs_tailnet::crypto::hash(&[b"home secure tailscale ", label, root]);
    Keys {
        machine: derive(b"machine"),
        node: derive(b"node"),
        disco: derive(b"disco"),
    }
}

/// Whether a packet on the device's port is the node's: WireGuard, disco,
/// or an answer to its STUN probes. QUIC always sets the second bit of the
/// first byte, which these never do (disco's magic is checked first), and
/// the cluster's packets start with zero.
pub fn is_tailnet_packet(packet: &[u8]) -> bool {
    hs_tailnet::disco::is_disco(packet)
        || (packet.len() >= 32 && (1..=4).contains(&packet[0]) && packet[1..4] == [0, 0, 0])
        || (packet.len() >= 20
            && packet[..2] == [0x01, 0x01]
            && packet[4..8] == [0x21, 0x12, 0xa4, 0x42])
}

/// Whether an address is in Tailscale's range (100.64.0.0/10).
pub fn is_tailnet_address(ip: [u8; 4]) -> bool {
    ip[0] == 100 && ip[1] & 0xc0 == 64
}

pub(crate) fn millis(now: Instant) -> u64 {
    now.as_micros() / 1000
}

/// Makes the node, if the state says Tailscale is on.
pub(crate) fn start(shared: &mut crate::Shared) {
    let Some(settings) = shared.state.tailscale.clone() else {
        shared.tailnet = None;
        return;
    };
    configure(shared, &settings, None);
}

fn configure(shared: &mut crate::Shared, settings: &Settings, auth_key: Option<&str>) {
    let hostname = shared
        .state
        .network
        .as_ref()
        .map_or("home-secure", |n| n.hostname.as_str());
    let hostname: String = hostname.into();
    let port = shared
        .reachable
        .map_or(crate::DEFAULT_PORT, |(_, port)| port);
    let lan = shared.reachable;
    let tn = shared.tailnet.get_or_insert_with(Tailnet::new);
    tn.node.configure(
        shared.tailnet_keys.clone(),
        &hostname,
        CAPABILITY_VERSION,
        port,
        &settings.host,
        settings.port,
        &settings.key,
        auth_key,
    );
    if let Some((ip, port)) = lan {
        tn.node.set_lan(ip, port);
    }
    tn.extra_roots = shared.tailnet_test_roots.clone();
    tn.told.clear();
    tn.after(shared.now_ms);
}

/// The platform's next TCP action.
pub(crate) fn poll_action(shared: &mut crate::Shared) -> Option<crate::Action> {
    let tn = shared.tailnet.as_mut()?;
    if let Some(conn) = tn.closes.pop_front() {
        return Some(crate::Action::Close(conn));
    }
    let (conn, host, ipv4, port) = tn.connects.pop_front()?;
    Some(crate::Action::Connect {
        conn,
        host,
        ipv4,
        port,
    })
}

/// The state for the app (request `40`).
pub(crate) fn status(shared: &crate::Shared) -> Vec<u8> {
    match (&shared.tailnet, shared.leaving) {
        (Some(tn), None) => tn.status(),
        _ => alloc::vec![STATE_OFF],
    }
}

/// Drops the node once it has logged out, or after ten seconds.
pub(crate) fn tend_leaving(shared: &mut crate::Shared, now_ms: u64) {
    let Some(deadline) = shared.leaving else {
        return;
    };
    let stopped = shared
        .tailnet
        .as_ref()
        .is_none_or(|tn| tn.node.control == Control::Off);
    if stopped || now_ms >= deadline {
        shared.leaving = None;
        shared.tailnet = None;
        shared
            .actions
            .push_back(crate::Action::Close(TcpConn::Control));
        shared
            .actions
            .push_back(crate::Action::Close(TcpConn::Relay));
    }
}

/// App requests `40`, `41`, `42`; `None` for any other.
pub(crate) fn request(
    shared: &mut crate::Shared,
    user: Option<&crate::Fingerprint>,
    request: &[u8],
) -> Option<Vec<u8>> {
    use crate::app::{STATUS_BAD_REQUEST, STATUS_NOT_OWNER, STATUS_OK};
    let (&op, rest) = request.split_first()?;
    if !(OP_TAILSCALE..=OP_TAILSCALE_OFF).contains(&op) {
        return None;
    }
    let owner = user.is_some() && user == shared.state.users.first();
    let reply = |shared: &crate::Shared| {
        let mut out = alloc::vec![STATUS_OK];
        out.extend_from_slice(&status(shared));
        out
    };
    Some(match op {
        OP_TAILSCALE if rest.is_empty() => reply(shared),
        OP_TAILSCALE_ON => {
            if !owner {
                return Some(alloc::vec![STATUS_NOT_OWNER]);
            }
            let parse = || -> Option<(Settings, Option<String>)> {
                let port = u16::from_be_bytes(rest.get(..2)?.try_into().ok()?);
                let key: [u8; 32] = rest.get(2..34)?.try_into().ok()?;
                let host_len = usize::from(*rest.get(34)?);
                let host = core::str::from_utf8(rest.get(35..35 + host_len)?).ok()?;
                let at = 35 + host_len;
                let auth_len = usize::from(*rest.get(at)?);
                let auth = core::str::from_utf8(rest.get(at + 1..at + 1 + auth_len)?).ok()?;
                if at + 1 + auth_len != rest.len() || host.is_empty() || port == 0 {
                    return None;
                }
                Some((
                    Settings {
                        host: host.into(),
                        port,
                        key,
                    },
                    (!auth.is_empty()).then(|| auth.into()),
                ))
            };
            let Some((settings, auth)) = parse() else {
                return Some(alloc::vec![STATUS_BAD_REQUEST]);
            };
            shared.leaving = None;
            if shared.state.tailscale.as_ref() != Some(&settings) {
                shared.state.tailscale = Some(settings.clone());
                shared.actions.push_back(crate::Action::Persist);
            }
            // Started afresh unless already running for this tailnet with
            // nothing new to say.
            let running = shared
                .tailnet
                .as_ref()
                .is_some_and(|tn| tn.node.control != Control::Off);
            if !running || auth.is_some() {
                if running {
                    shared
                        .actions
                        .push_back(crate::Action::Close(TcpConn::Control));
                    shared
                        .actions
                        .push_back(crate::Action::Close(TcpConn::Relay));
                }
                configure(shared, &settings, auth.as_deref());
            }
            reply(shared)
        }
        OP_TAILSCALE_OFF if rest.is_empty() => {
            if !owner {
                return Some(alloc::vec![STATUS_NOT_OWNER]);
            }
            if shared.state.tailscale.take().is_some() {
                shared.actions.push_back(crate::Action::Persist);
            }
            let now_ms = shared.now_ms;
            if let Some(tn) = shared.tailnet.as_mut() {
                tn.with(now_ms, |node, sink| node.log_out(sink));
                shared.leaving = Some(now_ms + 10_000);
            }
            reply(shared)
        }
        _ => alloc::vec![STATUS_BAD_REQUEST],
    })
}
