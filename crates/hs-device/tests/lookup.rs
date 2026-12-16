//! A device telling a lookup server where it is.

use hs_crypto::identity::Fingerprint;
use hs_device::app::{OP_ADDRESSES, OP_LOOKUP, STATUS_OK};
use hs_device::{Action, Device, Host, Instant, Lookup, Network, Publication, State};
use hs_lookup::{Keys, STORED_LEN, UPDATE_LEN};
use hs_provision::{Hostname, Ssid, WifiSecret};

const NOW: Instant = Instant::from_micros(5_000_000);
const UNIX: u64 = 1_797_000_000;

fn entropy(dest: &mut [u8]) {
    dest.fill(7);
}

fn lookup() -> Lookup {
    Lookup {
        token: [9; 16],
        host: Host::new(b"lookup.example.net").unwrap(),
    }
}

/// A device that was set up with a lookup, switched on and back on its
/// network, knowing the time.
fn device(lookup: Option<Lookup>) -> Device<u8> {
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
    device.set_unix_time(NOW, UNIX);
    device
}

/// What the device asks its platform to send, if anything, at `now`.
fn publications(device: &mut Device<u8>, now: Instant) -> Vec<Publication> {
    if device
        .poll_timeout()
        .is_some_and(|due| due.as_micros() <= now.as_micros())
    {
        device.handle_timeout(now);
    }
    std::iter::from_fn(|| device.poll_action())
        .filter_map(|action| match action {
            Action::Publish(publication) => Some(publication),
            _ => None,
        })
        .collect()
}

/// The update an HTTP request carries, checked as the server checks it,
/// and what it says once opened with the token.
fn opened(publication: &Publication) -> (u64, Vec<u8>) {
    let keys = Keys::new(&lookup().token);
    let request = &publication.request;
    let head = std::str::from_utf8(&request[..request.len() - UPDATE_LEN]).unwrap();
    assert!(head.starts_with(&format!(
        "PUT /r/{} HTTP/1.1\r\nHost: lookup.example.net\r\n",
        keys.id_hex()
    )));
    let update = &request[request.len() - UPDATE_LEN..];
    assert!(keys.verify(update), "the server would take it");
    keys.open(&update[..STORED_LEN])
        .expect("sealed with the token")
}

#[test]
fn a_device_tells_its_server_where_it_is_once() {
    let mut device = device(Some(lookup()));
    // Not on a network yet: nothing to say.
    assert!(publications(&mut device, NOW).is_empty());
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    let sent = publications(&mut device, NOW);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].host, Host::new(b"lookup.example.net").unwrap());
    let (counter, addresses) = opened(&sent[0]);
    // What the Addresses request lists, without its status byte; and a
    // counter that is the time in milliseconds.
    assert_eq!(addresses, device.request(&[OP_ADDRESSES])[1..]);
    assert_eq!(counter, UNIX * 1000);
    // Nothing more while it is out.
    assert!(publications(&mut device, NOW.add_us(120_000_000)).is_empty());
    device.published(NOW, Some(204));
    assert_eq!(device.state().published, addresses);
    assert!(std::iter::from_fn(|| device.poll_action()).any(|action| action == Action::Persist));
    // The same address again, after a restart even: nothing to send.
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    assert!(publications(&mut device, NOW.add_us(1_000_000)).is_empty());
    let restarted = State::from_bytes(&device.state().to_bytes()).unwrap();
    let mut again = Device::<u8>::new(&[3; 32], Some(&restarted.to_bytes()), b"", entropy, 2);
    again.set_unix_time(NOW, UNIX + 100);
    again.network_joined(NOW, [192, 168, 1, 23], 443);
    assert!(publications(&mut again, NOW).is_empty());
    // A new address: sent, with a higher counter.
    again.network_joined(NOW, [192, 168, 1, 77], 443);
    let sent = publications(&mut again, NOW);
    let (later, addresses) = opened(&sent[0]);
    assert!(later > counter);
    assert_eq!(addresses[4..8], [192, 168, 1, 77]);
}

#[test]
fn a_device_that_cannot_reach_its_server_tries_less_and_less_often() {
    let mut device = device(Some(lookup()));
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    let mut now = NOW;
    let mut waits = Vec::new();
    assert_eq!(publications(&mut device, now).len(), 1);
    for _ in 0..9 {
        device.published(now, None);
        // Run the device's timers (it has others) until it sends again.
        let failed = now;
        loop {
            let due = device.poll_timeout().unwrap();
            now = Instant::from_micros(due.as_micros().max(now.as_micros()));
            device.handle_timeout(now);
            let sent: Vec<_> = std::iter::from_fn(|| device.poll_action())
                .filter(|action| matches!(action, Action::Publish(_)))
                .collect();
            if !sent.is_empty() {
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
fn a_device_with_no_lookup_or_no_clock_sends_nothing() {
    let mut device = device(None);
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    assert!(publications(&mut device, NOW.add_us(10_000_000)).is_empty());
    // A lookup but no idea of the time: nothing yet, and nothing due.
    let stored = State {
        lookup: Some(lookup()),
        ..device.state().clone()
    }
    .to_bytes();
    let mut timeless = Device::<u8>::new(&[3; 32], Some(&stored), b"", entropy, 2);
    timeless.network_joined(NOW, [192, 168, 1, 23], 443);
    assert!(publications(&mut timeless, NOW.add_us(10_000_000)).is_empty());
    timeless.set_unix_time(NOW, UNIX);
    assert_eq!(publications(&mut timeless, NOW.add_us(10_000_000)).len(), 1);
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
    assert_eq!(publications(&mut device, NOW).len(), 1);
    device.published(NOW, Some(404));
    assert!(publications(&mut device, NOW.add_us(1_000_000)).is_empty());
    assert_eq!(device.request(&set), [STATUS_OK]);
    assert_eq!(publications(&mut device, NOW.add_us(1_000_000)).len(), 1);
    // Nonsense is refused, and a zero clears it.
    assert_ne!(device.request(&[OP_LOOKUP, 1, 2, 3])[0], STATUS_OK);
    assert_eq!(device.request(&[OP_LOOKUP, 0]), [STATUS_OK]);
    assert_eq!(device.state().lookup, None);
}
