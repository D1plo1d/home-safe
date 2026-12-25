//! Telling a lookup server where the device is.
//!
//! A device that has been given a lookup (a token and a server, in the
//! provisioning request or by its owner over a session) sends the server
//! its addresses whenever they differ from what the server last accepted.
//! The record is sealed with a key the server never sees, and carries a MAC
//! the server checks, so the server only keeps it. Formats are in
//! `docs/protocols/lookup.md`.
//!
//! The request is HTTPS over HTTP/3 ([`crate::https`]), from the device's
//! own UDP socket. The platform only looks the server's name up
//! ([`crate::Action::Resolve`], answered with [`crate::Device::resolved`]).
//! The server may be gone for good; then the device tries less and less
//! often, and everything else carries on.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use embedded_quic::{Config, Instant, PeerAuth};
use hs_lookup::{Host, Keys};

use crate::Shared;
use crate::https::Exchange;

/// The first wait after a failure, doubled after each, up to [`MAX_WAIT_MS`].
const FIRST_WAIT_MS: u64 = 60_000;
/// The longest wait between attempts.
const MAX_WAIT_MS: u64 = 3_600_000;

/// How long one attempt may take, from looking the name up to the answer.
pub(crate) const ATTEMPT_MICROS: u64 = 20_000_000;

/// What the server speaks.
static H3: [&[u8]; 1] = [b"h3"];

/// A request on its way out.
pub(crate) struct Upload {
    host: Host,
    /// The server's address, once known.
    ipv4: Option<[u8; 4]>,
    /// The request, until a connection is made for it.
    pub(crate) exchange: Option<Exchange>,
    /// Given up on after this.
    pub(crate) deadline: Instant,
}

/// Where publishing stands.
#[derive(Default)]
pub(crate) struct Publishing {
    /// A request is out; these are the addresses it carries.
    sending: Option<Vec<u8>>,
    /// The request.
    pub(crate) upload: Option<Upload>,
    /// A connection configuration for each server name the device has
    /// sent to. A connection borrows its configuration for as long as it
    /// lives, so these are never freed; a device has one server at a time.
    configs: Vec<(String, &'static Config<'static>)>,
    /// Not before this.
    not_before: Option<Instant>,
    /// Failures since the last success.
    failures: u32,
    /// The last counter used. Counters only go up.
    counter: u64,
}

impl Publishing {
    /// Try at the next chance, whatever happened before: the lookup is new,
    /// or its owner asked.
    pub(crate) fn now(&mut self) {
        self.not_before = None;
        self.failures = 0;
    }
}

/// Where a device can be reached.
pub(crate) enum At {
    /// Its number.
    Ipv4([u8; 4]),
    /// Its name.
    Name(String),
}

/// Every address the device knows itself to have, and the port there, the one to try
/// first first. None until the platform has said where the device is.
pub(crate) fn reachable_at(shared: &Shared) -> Vec<(At, u16)> {
    let mut out = Vec::new();
    // A name without a port is no use to anyone. The number comes before
    // the name because, while it is current, it works on phones that cannot
    // look a `.local` name up.
    if let (Some((ipv4, port)), Some(network)) = (shared.reachable, &shared.state.network) {
        out.push((At::Ipv4(ipv4), port));
        let mut name = String::from(network.hostname.as_str());
        name.push_str(".local");
        out.push((At::Name(name), port));
    }
    // On a tailnet: its address there, then its name there, at the same
    // port. The app decides when to try them.
    #[cfg(feature = "tailscale")]
    if let (Some(tn), None) = (&shared.tailnet, shared.leaving)
        && let Some((ip, name)) = tn.address()
    {
        let port = shared
            .reachable
            .map_or(crate::DEFAULT_PORT, |(_, port)| port);
        out.push((At::Ipv4(ip), port));
        if let Ok(name) = core::str::from_utf8(name)
            && !name.is_empty()
            && name.len() <= 255
        {
            out.push((At::Name(name.into()), port));
        }
    }
    out
}

/// The same as the lookup server's record has them (`docs/protocols/lookup.md`).
pub(crate) fn addresses(shared: &Shared) -> Vec<u8> {
    let mut out = Vec::new();
    for (at, port) in reachable_at(shared) {
        let (kind, host) = match &at {
            At::Ipv4(ip) => (crate::app::ADDRESS_IPV4, &ip[..]),
            At::Name(name) => (crate::app::ADDRESS_NAME, name.as_bytes()),
        };
        out.push(kind);
        out.extend_from_slice(&port.to_be_bytes());
        // At most 255 bytes, so the length fits.
        out.push(host.len() as u8);
        out.extend_from_slice(host);
    }
    out
}

/// When there is something to send and it may be sent. Only once the
/// device knows the time (`clock`): the counter is made from it.
pub(crate) fn due(shared: &Shared, clock: bool) -> Option<Instant> {
    let publishing = &shared.publishing;
    if publishing.sending.is_some() || !clock {
        return None;
    }
    shared.state.lookup.as_ref()?;
    let now = addresses(shared);
    (!now.is_empty() && now != shared.state.published)
        .then_some(publishing.not_before.unwrap_or(Instant::from_micros(0)))
}

/// Sends the device's addresses if they are due. `wall` is the time of day
/// at `now`, in milliseconds since 1970, or zero if it is not known.
pub(crate) fn tend(shared: &mut Shared, now: Instant, wall: u64) {
    // A request still waiting for its name or a connection when its time
    // is up has failed. One with a connection is ended by the device.
    if let Some(upload) = &shared.publishing.upload
        && upload.exchange.is_some()
        && upload.deadline.as_micros() <= now.as_micros()
    {
        sent(shared, now, None);
    }
    if !due(shared, wall != 0).is_some_and(|at| at.as_micros() <= now.as_micros()) {
        return;
    }
    let Some(lookup) = shared.state.lookup.clone() else {
        return;
    };
    let addresses = addresses(shared);
    let publishing = &mut shared.publishing;
    // The counter is the record's nonce as well as its version: never the
    // same twice. Milliseconds since 1970 go up across restarts; within
    // one, it is at least one more than the last.
    publishing.counter = wall.max(publishing.counter + 1);
    let keys = Keys::new(&lookup.token);
    let Ok(update) = keys.update(publishing.counter, &addresses) else {
        return;
    };
    let path = alloc::format!("/r/{}", keys.id_hex());
    let host = lookup.host;
    // A server given as an address needs no looking up.
    let ipv4 = host
        .name()
        .parse::<core::net::Ipv4Addr>()
        .ok()
        .map(|ip| ip.octets());
    if ipv4.is_none() {
        shared
            .actions
            .push_back(crate::Action::Resolve(String::from(host.name())));
    }
    shared.publishing.upload = Some(Upload {
        exchange: Some(Exchange::put(host.as_str(), &path, &update)),
        host,
        ipv4,
        deadline: now.add_us(ATTEMPT_MICROS),
    });
    shared.publishing.sending = Some(addresses);
}

/// The platform's answer to [`crate::Action::Resolve`].
pub(crate) fn resolved(shared: &mut Shared, now: Instant, name: &str, ipv4: Option<[u8; 4]>) {
    let Some(upload) = &mut shared.publishing.upload else {
        return;
    };
    if upload.ipv4.is_some() || upload.host.name() != name {
        return;
    }
    match ipv4 {
        Some(ipv4) => upload.ipv4 = Some(ipv4),
        None => sent(shared, now, None),
    }
}

/// A request ready for a connection: where to, how to connect, and the
/// request itself. Taken once; the caller reports back with [`sent`].
pub(crate) fn ready(
    shared: &mut Shared,
) -> Option<([u8; 4], u16, &'static Config<'static>, Exchange)> {
    let publishing = &mut shared.publishing;
    let upload = publishing.upload.as_mut()?;
    let ipv4 = upload.ipv4?;
    upload.exchange.as_ref()?;
    let name = upload.host.name();
    let config = match publishing.configs.iter().find(|(known, _)| known == name) {
        Some((_, config)) => *config,
        None => {
            let leaked: &'static str = Box::leak(String::from(name).into_boxed_str());
            let mut config = Config::new(&H3);
            // The name the server's certificate is for, unless the server
            // was given as an address.
            config.server_name = name
                .parse::<core::net::Ipv4Addr>()
                .is_err()
                .then_some(leaked);
            config.peer_auth = PeerAuth::AnyX509Server;
            // HTTP/3 servers open three unidirectional streams of their own.
            config.max_remote_uni_streams = 3;
            config.max_remote_bidi_streams = 0;
            let config: &'static Config<'static> = Box::leak(Box::new(config));
            publishing.configs.push((String::from(name), config));
            config
        }
    };
    let exchange = upload.exchange.take()?;
    Some((ipv4, upload.host.port(), config, exchange))
}

/// The version of the roots the device has, or zero.
#[cfg(feature = "certificates")]
pub(crate) fn roots_version(shared: &Shared) -> u32 {
    hs_chain::Anchors::new(&shared.state.roots).map_or(0, |anchors| anchors.version())
}

/// Whether the server's certificates may be trusted, once the handshake is
/// over: they lead to one of the device's roots, for the server's name, at
/// `unix_seconds` (`None` if the device does not know the time). With no
/// roots, the device does not check.
#[cfg(feature = "certificates")]
#[inline(never)]
pub(crate) fn trusted(shared: &Shared, chain: &[&[u8]], unix_seconds: Option<u64>) -> bool {
    if shared.state.roots.is_empty() {
        return true;
    }
    let (Ok(anchors), Some(upload), Some(now)) = (
        hs_chain::Anchors::new(&shared.state.roots),
        &shared.publishing.upload,
        unix_seconds,
    ) else {
        return false;
    };
    let name = upload.host.name();
    let name = match name.parse::<core::net::Ipv4Addr>() {
        Ok(ip) => hs_chain::Name::Ipv4(ip.octets()),
        Err(_) => hs_chain::Name::Dns(name),
    };
    hs_chain::verify(chain, &anchors, name, now).is_ok()
}

/// Without certificate checking, every server is taken on its key alone.
#[cfg(not(feature = "certificates"))]
pub(crate) fn trusted(_: &Shared, _: &[&[u8]], _: Option<u64>) -> bool {
    true
}

/// When the request out now needs the device's attention, if it does:
/// dialling, once a connection is `free`, or giving up. A request with a
/// connection is timed by the connection.
pub(crate) fn deadline(shared: &Shared, free: bool) -> Option<Instant> {
    let upload = shared.publishing.upload.as_ref()?;
    upload.exchange.as_ref()?;
    if upload.ipv4.is_some() && free {
        return Some(Instant::from_micros(0));
    }
    Some(upload.deadline)
}

/// How the last request went: the HTTP status, or nothing if there was no
/// answer.
pub(crate) fn sent(shared: &mut Shared, now: Instant, status: Option<u16>) {
    let publishing = &mut shared.publishing;
    publishing.upload = None;
    let Some(addresses) = publishing.sending.take() else {
        return;
    };
    if status.is_some_and(|status| (200..300).contains(&status)) {
        publishing.failures = 0;
        shared.state.published = addresses;
        shared.actions.push_back(crate::Action::Persist);
        return;
    }
    // Nobody has claimed the record yet (404), the server is somewhere
    // else, or it is gone. Try again later, and less often each time. A
    // browser that claims the record asks the device to try at once.
    let wait = FIRST_WAIT_MS
        .saturating_mul(1 << publishing.failures.min(10))
        .min(MAX_WAIT_MS);
    publishing.failures += 1;
    publishing.not_before = Some(now.add_us(wait * 1000));
}
