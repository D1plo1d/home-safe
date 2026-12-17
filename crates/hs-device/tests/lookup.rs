//! A device telling a lookup server where it is, over HTTP/3.

mod h3_server;

use std::net::SocketAddr;

use h3_server::{Got, Server};
use hs_crypto::identity::Fingerprint;
use hs_device::app::{OP_ADDRESSES, OP_LOOKUP, OP_ROOTS, STATUS_NOT_OWNER, STATUS_OK};
use hs_device::{Action, Device, Host, Instant, Lookup, Network, State};
use hs_lookup::{Keys, STORED_LEN, UPDATE_LEN};
use hs_provision::{Hostname, Ssid, WifiSecret};

const NOW: Instant = Instant::from_micros(5_000_000);
const UNIX: u64 = 1_797_000_000;
const DIRECT: &[u8] = include_bytes!("../../../tools/test-certs/direct.der");

fn entropy(dest: &mut [u8]) {
    use std::sync::atomic::{AtomicU8, Ordering};
    static NEXT: AtomicU8 = AtomicU8::new(1);
    for byte in dest {
        *byte = NEXT.fetch_add(7, Ordering::Relaxed);
    }
}

fn lookup() -> Lookup {
    Lookup {
        token: [9; 16],
        host: Host::new(b"lookup.test").unwrap(),
    }
}

/// A device that was set up with a lookup, switched on and back on its
/// network, knowing the time.
fn device(lookup: Option<Lookup>) -> Device<SocketAddr> {
    device_at(lookup, UNIX)
}

/// The same, thinking it is `unix` seconds since 1970.
fn device_at(lookup: Option<Lookup>, unix: u64) -> Device<SocketAddr> {
    let stored = State {
        network: Some(Network {
            ssid: Ssid::new(b"Attic Network").unwrap(),
            secret: WifiSecret::new(b"correct horse battery").unwrap(),
            hostname: Hostname::new("greenhouse-1").unwrap(),
        }),
        users: vec![Fingerprint([5; 32])],
        lookup,
        ..State::default()
    }
    .to_bytes();
    let mut device = Device::new(&[3; 32], Some(&stored), b"<p>app</p>", entropy, 2);
    device.set_unix_time(NOW, unix);
    device
}

/// The names the device asks its platform to look up, from `now`.
fn resolves(device: &mut Device<SocketAddr>, now: Instant) -> Vec<String> {
    if device
        .poll_timeout()
        .is_some_and(|due| due.as_micros() <= now.as_micros())
    {
        device.handle_timeout(now);
    }
    std::iter::from_fn(|| device.poll_action())
        .filter_map(|action| match action {
            Action::Resolve(name) => Some(name),
            _ => None,
        })
        .collect()
}

/// Looks the server up for the device and lets the two talk until the
/// device is done; what the server got, and the time then.
fn deliver(
    device: &mut Device<SocketAddr>,
    server: &mut Server,
    now: Instant,
) -> (Vec<Got>, Instant) {
    device.resolved(now, "lookup.test", Some(h3_server::SERVER));
    let now = h3_server::run(device, server, now, now.add_us(30_000_000));
    (std::mem::take(&mut server.got), now)
}

/// The update a request carries, checked as the server checks it, and
/// what it says once opened with the token.
fn opened(got: &Got) -> (u64, Vec<u8>) {
    let keys = Keys::new(&lookup().token);
    assert_eq!(
        (
            got.method.as_str(),
            got.scheme.as_str(),
            got.authority.as_str()
        ),
        ("PUT", "https", "lookup.test")
    );
    assert_eq!(got.path, format!("/r/{}", keys.id_hex()));
    assert_eq!(got.body.len(), UPDATE_LEN);
    assert!(keys.verify(&got.body), "the server would take it");
    keys.open(&got.body[..STORED_LEN])
        .expect("sealed with the token")
}

#[test]
fn a_device_tells_its_server_where_it_is_once() {
    let mut device = device(Some(lookup()));
    let mut server = Server::new(DIRECT);
    // Not on a network yet: nothing to say.
    assert!(resolves(&mut device, NOW).is_empty());
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    // The platform is asked for the server's address, once.
    assert_eq!(resolves(&mut device, NOW), ["lookup.test"]);
    assert!(resolves(&mut device, NOW.add_us(1_000_000)).is_empty());
    let (got, now) = deliver(&mut device, &mut server, NOW.add_us(1_000_000));
    assert_eq!(got.len(), 1);
    let (counter, addresses) = opened(&got[0]);
    // What the Addresses request lists, without its status byte; and a
    // counter that is the time in milliseconds.
    assert_eq!(addresses, device.request(&[OP_ADDRESSES])[1..]);
    assert_eq!(counter, UNIX * 1000);
    assert_eq!(device.state().published, addresses);
    assert!(std::iter::from_fn(|| device.poll_action()).any(|action| action == Action::Persist));
    // The connection is closed once the answer is in.
    assert_eq!(device.connections(), 0);
    // The same address again, after a restart even: nothing to send.
    device.network_joined(now, [192, 168, 1, 23], 443);
    assert!(resolves(&mut device, now.add_us(1_000_000)).is_empty());
    let restarted = State::from_bytes(&device.state().to_bytes()).unwrap();
    let mut again =
        Device::<SocketAddr>::new(&[3; 32], Some(&restarted.to_bytes()), b"", entropy, 2);
    again.set_unix_time(NOW, UNIX + 100);
    again.network_joined(NOW, [192, 168, 1, 23], 443);
    assert!(resolves(&mut again, NOW).is_empty());
    // A new address: sent, with a higher counter.
    again.network_joined(NOW, [192, 168, 1, 77], 443);
    assert_eq!(resolves(&mut again, NOW).len(), 1);
    let (got, _) = deliver(&mut again, &mut server, NOW);
    let (later, addresses) = opened(&got[0]);
    assert!(later > counter);
    assert_eq!(addresses[4..8], [192, 168, 1, 77]);
}

#[test]
fn a_device_that_cannot_reach_its_server_tries_less_and_less_often() {
    let mut device = device(Some(lookup()));
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    let mut now = NOW;
    let mut waits = Vec::new();
    assert_eq!(resolves(&mut device, now).len(), 1);
    for _ in 0..9 {
        // The name has no address.
        device.resolved(now, "lookup.test", None);
        // Run the device's timers (it has others) until it asks again.
        let failed = now;
        loop {
            let due = device.poll_timeout().unwrap();
            now = Instant::from_micros(due.as_micros().max(now.as_micros()));
            if !resolves(&mut device, now).is_empty() {
                break;
            }
            if due.as_micros() <= now.as_micros() {
                now = now.add_us(1_000);
            }
        }
        waits.push((now.as_micros() - failed.as_micros()) / 1_000_000);
    }
    assert_eq!(waits, [60, 120, 240, 480, 960, 1920, 3600, 3600, 3600]);
    // A counter is never used twice, however the attempts fall.
    // (Checked by the server too: it keeps only a higher one.)
}

#[test]
fn a_server_that_does_not_answer_is_given_up_on() {
    let mut device = device(Some(lookup()));
    let mut server = Server::new(DIRECT);
    server.deaf = true;
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    assert_eq!(resolves(&mut device, NOW).len(), 1);
    device.resolved(NOW, "lookup.test", Some(h3_server::SERVER));
    // Given up on when the handshake times out (10 s), its connection
    // gone.
    let later = NOW.add_us(11_000_000);
    h3_server::run(&mut device, &mut server, NOW, later);
    assert!(server.got.is_empty());
    assert_eq!(device.connections(), 0);
    assert!(device.state().published.is_empty());
    // And tried again a minute after that, when the server hears it.
    server.deaf = false;
    assert!(resolves(&mut device, NOW.add_us(69_000_000)).is_empty());
    let retry = NOW.add_us(71_000_000);
    assert_eq!(resolves(&mut device, retry).len(), 1);
    let (got, _) = deliver(&mut device, &mut server, retry);
    assert_eq!(got.len(), 1);
    assert!(!device.state().published.is_empty());
}

#[test]
fn a_server_given_as_an_address_is_not_looked_up() {
    let mut device = device(Some(Lookup {
        token: [9; 16],
        host: Host::new(b"10.0.0.9").unwrap(),
    }));
    let mut server = Server::new(DIRECT);
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    assert!(resolves(&mut device, NOW).is_empty());
    h3_server::run(&mut device, &mut server, NOW, NOW.add_us(30_000_000));
    assert_eq!(server.got.len(), 1);
    assert_eq!(server.got[0].authority, "10.0.0.9");
    assert!(!device.state().published.is_empty());
}

#[test]
fn a_device_with_no_lookup_or_no_clock_sends_nothing() {
    let mut device = device(None);
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    assert!(resolves(&mut device, NOW.add_us(10_000_000)).is_empty());
    // A lookup but no idea of the time: nothing yet, and nothing due.
    let stored = State {
        lookup: Some(lookup()),
        ..device.state().clone()
    }
    .to_bytes();
    let mut timeless = Device::<SocketAddr>::new(&[3; 32], Some(&stored), b"", entropy, 2);
    timeless.network_joined(NOW, [192, 168, 1, 23], 443);
    assert!(resolves(&mut timeless, NOW.add_us(10_000_000)).is_empty());
    timeless.set_unix_time(NOW, UNIX);
    assert_eq!(resolves(&mut timeless, NOW.add_us(10_000_000)).len(), 1);
}

#[test]
fn the_owner_sets_the_lookup_and_anyone_let_in_may_learn_it() {
    let mut device = device(None);
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    assert_eq!(device.request(&[OP_LOOKUP]), [STATUS_OK]);
    let mut set = vec![OP_LOOKUP];
    set.extend_from_slice(&lookup().to_bytes());
    assert_eq!(device.request(&set), [STATUS_OK]);
    assert_eq!(device.state().lookup, Some(lookup()));
    let mut told = vec![STATUS_OK];
    told.extend_from_slice(&lookup().to_bytes());
    assert_eq!(device.request(&[OP_LOOKUP]), told);
    // Setting it sends at once, and setting it again sends again: how a
    // browser that has just claimed the record has it filled.
    assert_eq!(resolves(&mut device, NOW).len(), 1);
    // Nobody has claimed the record yet: the server says 404, and the
    // device does not count it as sent.
    let mut server = Server::new(DIRECT);
    server.status = 404;
    let (got, now) = deliver(&mut device, &mut server, NOW);
    assert_eq!(got.len(), 1);
    assert!(device.state().published.is_empty());
    assert!(resolves(&mut device, now.add_us(1_000_000)).is_empty());
    assert_eq!(device.request(&set), [STATUS_OK]);
    assert_eq!(resolves(&mut device, now.add_us(1_000_000)).len(), 1);
    // Nonsense is refused, and a zero clears it.
    assert_ne!(device.request(&[OP_LOOKUP, 1, 2, 3])[0], STATUS_OK);
    assert_eq!(device.request(&[OP_LOOKUP, 0]), [STATUS_OK]);
    assert_eq!(device.state().lookup, None);
}

const ROOT: &[u8] = include_bytes!("../../../tools/test-certs/root.der");
const STRANGER: &[u8] = include_bytes!("../../../tools/test-certs/stranger.der");
const IMPOSTOR: &[u8] = include_bytes!("../../../tools/test-certs/impostor.der");

/// A bundle of roots, as the app gives one.
fn roots(version: u32, roots: &[&[u8]]) -> Vec<u8> {
    let mut out = version.to_be_bytes().to_vec();
    out.push(roots.len() as u8);
    for root in roots {
        let mut anchor = [0u8; 256];
        let n = hs_chain::anchor_from_root(root, &mut anchor).unwrap();
        out.extend_from_slice(&anchor[..n]);
    }
    out
}

fn give_roots(device: &mut Device<SocketAddr>, bundle: &[u8]) -> Vec<u8> {
    let mut request = vec![OP_ROOTS];
    request.extend_from_slice(bundle);
    device.request(&request)
}

#[test]
fn a_device_with_roots_sends_only_to_a_server_they_vouch_for() {
    let mut device = device(Some(lookup()));
    assert_eq!(device.request(&[OP_ROOTS]), [STATUS_OK, 0, 0, 0, 0]);
    assert_eq!(
        give_roots(&mut device, &roots(5, &[ROOT])),
        [STATUS_OK, 0, 0, 0, 5]
    );
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    assert_eq!(resolves(&mut device, NOW).len(), 1);
    // A server whose certificate another root signed hears nothing.
    let mut impostor = Server::new(IMPOSTOR);
    let (got, now) = deliver(&mut device, &mut impostor, NOW);
    assert!(got.is_empty());
    assert!(device.state().published.is_empty());
    assert_eq!(device.connections(), 0);
    // The real one, a minute later, is told.
    let mut server = Server::new(DIRECT);
    let retry = now.add_us(61_000_000);
    assert_eq!(resolves(&mut device, retry).len(), 1);
    let (got, _) = deliver(&mut device, &mut server, retry);
    assert_eq!(got.len(), 1);
    assert!(!device.state().published.is_empty());
}

#[test]
fn only_the_owner_gives_roots() {
    // The owner, and someone the owner let in.
    let mut device = device(Some(lookup()));
    let mut users = device.state().users.clone();
    let guest = Fingerprint([6; 32]);
    users.push(guest);
    let stored = State {
        users,
        ..device.state().clone()
    };
    device = Device::new(&[3; 32], Some(&stored.to_bytes()), b"", entropy, 2);
    let five = roots(5, &[ROOT]);
    // A guest may ask which roots the device has, and may not give any:
    // whoever chooses them can pose as the lookup server.
    assert_eq!(
        device.request_from(Some(&guest), &[OP_ROOTS]),
        [STATUS_OK, 0, 0, 0, 0]
    );
    let mut giving = vec![OP_ROOTS];
    giving.extend_from_slice(&roots(9, &[STRANGER]));
    assert_eq!(
        device.request_from(Some(&guest), &giving),
        [STATUS_NOT_OWNER]
    );
    assert_eq!(device.request_from(None, &giving), [STATUS_NOT_OWNER]);
    assert!(device.state().roots.is_empty());
    // The owner may.
    assert_eq!(give_roots(&mut device, &five), [STATUS_OK, 0, 0, 0, 5]);
    assert_eq!(device.state().roots, five);
    assert_eq!(
        device.request_from(Some(&guest), &giving),
        [STATUS_NOT_OWNER]
    );
    assert_eq!(device.state().roots, five);
    // The owner's bundle replaces what the device has, whatever its
    // version, so that no bundle can lock the owner out.
    let four = roots(4, &[STRANGER, ROOT]);
    assert_eq!(give_roots(&mut device, &four), [STATUS_OK, 0, 0, 0, 4]);
    assert_eq!(device.state().roots, four);
    // Nonsense is refused.
    assert_ne!(
        give_roots(&mut device, &[0, 0, 0, 9, 1, 2, 3])[0],
        STATUS_OK
    );
    assert_eq!(device.state().roots, four);
    // Kept across a restart.
    let restarted = State::from_bytes(&device.state().to_bytes()).unwrap();
    assert_eq!(restarted.roots, four);
}

#[test]
fn a_device_with_roots_checks_names_and_times() {
    // Its server given as an address the certificate does not name.
    let mut device = device(Some(Lookup {
        token: [9; 16],
        host: Host::new(b"10.0.0.9").unwrap(),
    }));
    give_roots(&mut device, &roots(1, &[ROOT]));
    let mut server = Server::new(DIRECT);
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    h3_server::run(&mut device, &mut server, NOW, NOW.add_us(30_000_000));
    assert!(server.got.is_empty());
    // A device that thinks it is 2045, after the certificate has run out.
    let mut device = device_at(Some(lookup()), 2_376_000_000);
    give_roots(&mut device, &roots(1, &[ROOT]));
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    assert_eq!(resolves(&mut device, NOW).len(), 1);
    let (got, _) = deliver(&mut device, &mut server, NOW);
    assert!(got.is_empty());
}
