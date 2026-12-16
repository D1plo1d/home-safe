//! Telling a lookup server where the device is.
//!
//! A device that has been given a lookup (a token and a server, in the
//! provisioning request or by its owner over a session) sends the server
//! its addresses whenever they differ from what the server last accepted.
//! The record is sealed with a key the server never sees, and carries a MAC
//! the server checks, so the server only keeps it. Formats are in
//! `docs/protocols/lookup.md`.
//!
//! The device has no HTTP client of its own: it asks its platform to send
//! a request ([`crate::Action::Publish`]) and is told how it went
//! ([`crate::Device::published`]). The server may be gone for good; then
//! the device tries less and less often, and everything else carries on.

use alloc::vec::Vec;

use embedded_quic::Instant;
use hs_lookup::{Host, Keys, put_request};

use crate::Shared;

/// The first wait after a failure, doubled after each, up to [`MAX_WAIT_MS`].
const FIRST_WAIT_MS: u64 = 60_000;
/// The longest wait between attempts.
const MAX_WAIT_MS: u64 = 3_600_000;

/// An HTTP request for the platform to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Publication {
    /// Where to send it: a name to look up or an address, and a port.
    pub host: Host,
    /// The whole request, ready to write to a TCP connection to `host`.
    /// Plain HTTP: what it carries is sealed already.
    pub request: Vec<u8>,
}

/// Where publishing stands.
#[derive(Default)]
pub(crate) struct Publishing {
    /// A request is out; these are the addresses it carries.
    sending: Option<Vec<u8>>,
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

/// The device's addresses as its Addresses request lists them, without the
/// status byte. Empty until the platform has said where the device is.
pub(crate) fn addresses(shared: &Shared) -> Vec<u8> {
    let mut out = Vec::new();
    let mut entry = |kind: u8, port: u16, host: &[&[u8]]| {
        out.push(kind);
        out.extend_from_slice(&port.to_be_bytes());
        out.push(host.iter().map(|part| part.len()).sum::<usize>() as u8);
        host.iter().for_each(|part| out.extend_from_slice(part));
    };
    // A name without a port is no use to anyone. The number comes before
    // the name because, while it is current, it works on phones that cannot
    // look a `.local` name up.
    if let (Some((ipv4, port)), Some(network)) = (shared.reachable, &shared.state.network) {
        entry(crate::app::ADDRESS_IPV4, port, &[&ipv4]);
        // A hostname is at most 63 bytes, so the length fits.
        entry(
            crate::app::ADDRESS_NAME,
            port,
            &[network.hostname.as_str().as_bytes(), b".local"],
        );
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
    shared
        .actions
        .push_back(crate::Action::Publish(Publication {
            request: put_request(&lookup, &keys, &update),
            host: lookup.host,
        }));
    shared.publishing.sending = Some(addresses);
}

/// How the last request went: the HTTP status, or nothing if there was no
/// answer.
pub(crate) fn sent(shared: &mut Shared, now: Instant, status: Option<u16>) {
    let publishing = &mut shared.publishing;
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
