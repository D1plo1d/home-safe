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
//! Turning it on is the owner's (app request [`TailscaleOn`](hs_proto::app::TailscaleOn)), with the
//! control server's address and key; the device then signs in with an
//! auth key, or gives the app an address for a person to approve it at.
//! The setting is kept with the device's state; the sign-in is the
//! control server's to remember. The node's keys come from the root
//! secret.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use hs_proto::app::{AnswerResult, RequestAsk, Status, Tailscale, TailscaleState};
use hs_tailnet::node::{Conn, Control, Keys, Node, Out};

use crate::Instant;
pub use crate::state::TailscaleSettings as Settings;

/// The node: room for 32 peers and 32 relay regions (Tailscale has about
/// 30).
pub(crate) type TailNode = Node<32, 32>;

/// Tailscale's capability version this node speaks.
pub const CAPABILITY_VERSION: u16 = 130;

/// Event datagram: the Tailscale state changed; ask again.
pub const EVENT_TAILSCALE: u8 = b'T';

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
        let mut told = Tailscale::default();
        let ipv4 = node.map.ipv4.unwrap_or([0; 4]);
        match node.control {
            Control::Off => {}
            Control::Mapped if node.map.ipv4.is_some() => {
                let name = &node.map.name[..node.map.name_len as usize];
                let name = name.strip_suffix(b".").unwrap_or(name);
                told.state = TailscaleState::JOINED;
                told.ipv4 = &ipv4;
                told.name = core::str::from_utf8(name).unwrap_or_default();
                told.relay_region = node.relay_region().unwrap_or(0).into();
            }
            Control::Failed => told.state = TailscaleState::TROUBLE,
            _ => match node.sign_in_url() {
                Some(url) => {
                    told.state = TailscaleState::SIGN_IN;
                    told.sign_in_url = url;
                }
                None => told.state = TailscaleState::STARTING,
            },
        }
        crate::app::done(AnswerResult::Tailscale(told))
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

/// The state for the app, as an answer.
pub(crate) fn status(shared: &crate::Shared) -> Vec<u8> {
    match (&shared.tailnet, shared.leaving) {
        (Some(tn), None) => tn.status(),
        _ => crate::app::done(AnswerResult::Tailscale(Tailscale::default())),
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

/// The app's requests about Tailscale; `None` for any other.
#[inline(never)]
pub(crate) fn request(
    shared: &mut crate::Shared,
    user: Option<&crate::Fingerprint>,
    ask: RequestAsk<'_>,
) -> Option<Vec<u8>> {
    let owner = user.is_some() && user == shared.state.users.first();
    match ask {
        RequestAsk::Tailscale => {}
        RequestAsk::TailscaleOn(_) | RequestAsk::TailscaleOff if !owner => {
            return Some(crate::app::status(Status::NOT_OWNER));
        }
        RequestAsk::TailscaleOn(on) => {
            let settings = Settings {
                host: on.host.into(),
                port: u16::try_from(on.port).ok()?,
                key: on.control_key.try_into().ok()?,
            };
            // Both are kept with a length of one byte.
            let fits = |text: &str| text.len() <= 255;
            if on.host.is_empty() || !fits(on.host) || !fits(on.auth_key) || settings.port == 0 {
                return None;
            }
            let auth = (!on.auth_key.is_empty()).then_some(on.auth_key);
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
                configure(shared, &settings, auth);
            }
        }
        RequestAsk::TailscaleOff => {
            if shared.state.tailscale.take().is_some() {
                shared.actions.push_back(crate::Action::Persist);
            }
            let now_ms = shared.now_ms;
            if let Some(tn) = shared.tailnet.as_mut() {
                tn.with(now_ms, |node, sink| node.log_out(sink));
                shared.leaving = Some(now_ms + 10_000);
            }
        }
        _ => return None,
    }
    Some(status(shared))
}
