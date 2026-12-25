//! What a device says about where it can be reached.

mod asking;

use asking::{Ask, ask, told};
use hs_crypto::identity::Fingerprint;
use hs_device::app::STATUS_BAD_REQUEST;
use hs_device::proto::app::AddressHost;
use hs_device::{AddressCode, Colour, Device, Instant, Network, Showing, State, TELLING_MS};

use hs_provision::{Hostname, Ssid, WifiSecret};

const NOW: Instant = Instant::from_micros(5_000_000);

fn entropy(dest: &mut [u8]) {
    dest.fill(7);
}

/// A device that was set up before and has just been switched on.
fn restarted() -> Device<u8> {
    let stored = State {
        network: Some(Network {
            ssid: Ssid::new(b"Attic Network").unwrap(),
            secret: WifiSecret::new(b"correct horse battery").unwrap(),
            hostname: Hostname::new("greenhouse-1").unwrap(),
        }),
        users: vec![Fingerprint([5; 32])],
        ..State::default()
    }
    .to_bytes();
    Device::new(&[3; 32], Some(&stored), b"<p>app</p>", entropy, 2)
}

/// The addresses in a response, with their ports.
fn entries(response: &[u8]) -> Vec<(u32, AddressHost<'_>)> {
    let addresses = told!(Addresses, response).address.iter();
    addresses
        .map(|address| (address.port, address.host.expect("a kind there is")))
        .collect()
}

#[test]
fn a_device_reports_its_address_and_its_name() {
    let mut device = restarted();
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    assert_eq!(
        entries(&device.request(&ask(Ask::Addresses))),
        [
            (443, AddressHost::Ipv4(&[192, 168, 1, 23])),
            (443, AddressHost::Name("greenhouse-1.local")),
        ]
    );
}

#[test]
fn the_report_follows_the_device_to_a_new_address() {
    let mut device = restarted();
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    // The router hands out a different address, and this platform listens
    // on another port.
    device.network_joined(NOW, [10, 0, 0, 7], 8443);
    assert_eq!(
        entries(&device.request(&ask(Ask::Addresses))),
        [
            (8443, AddressHost::Ipv4(&[10, 0, 0, 7])),
            (8443, AddressHost::Name("greenhouse-1.local")),
        ]
    );
}

#[test]
fn nothing_is_reported_until_the_address_is_known() {
    // Set up, but the platform has not said where the device is.
    assert!(entries(&restarted().request(&ask(Ask::Addresses))).is_empty());
    // New: no network and no name.
    let mut new = Device::<u8>::new(&[3; 32], None, b"<p>app</p>", entropy, 2);
    assert!(entries(&new.request(&ask(Ask::Addresses))).is_empty());
    new.network_joined(NOW, [192, 168, 1, 23], 443);
    assert!(entries(&new.request(&ask(Ask::Addresses))).is_empty());
}

#[test]
fn the_longest_name_fits() {
    let name = "a".repeat(63);
    let stored = State {
        network: Some(Network {
            ssid: Ssid::new(b"Attic Network").unwrap(),
            secret: WifiSecret::new(b"").unwrap(),
            hostname: Hostname::new(&name).unwrap(),
        }),
        ..State::default()
    }
    .to_bytes();
    let mut device = Device::<u8>::new(&[3; 32], Some(&stored), b"", entropy, 1);
    device.network_joined(NOW, [10, 0, 0, 2], 443);
    let answer = device.request(&ask(Ask::Addresses));
    let listed = entries(&answer);
    assert_eq!(listed[1].1, AddressHost::Name(&format!("{name}.local")));
    assert_eq!(listed.len(), 2);
}

/// Before there were messages this was asked with the byte 04. That is refused as any
/// device refuses what it does not know, which is how a page tells one from the
/// other (web/bootstrap/www/older.js).
#[test]
fn what_is_no_message_is_answered_with_one_byte() {
    let mut device = restarted();
    for request in [&[][..], &[4], &[0x40], &[0x7f, 1]] {
        assert_eq!(device.request(request), [STATUS_BAD_REQUEST]);
    }
    // One that is, but not of anything the device knows, is answered with one.
    for request in [&[0x80, 1][..], &[0xfa, 0x7f, 0], &[0x82, 1, 9]] {
        let answer = device.request(request);
        assert_eq!(asking::status(&answer), asking::Status::BAD_REQUEST);
    }
}

#[test]
fn the_light_tells_the_address_for_a_while_after_every_join() {
    let mut device = restarted();
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    let code = AddressCode::new([192, 168, 1, 23], 443);
    // Green, and on and off as the pattern says, from the moment of
    // joining: sampled in the middle of every unit for two turns.
    for unit in 0..2 * code.period_ms() / AddressCode::UNIT_MS {
        let ms = unit * AddressCode::UNIT_MS + 50;
        let light = device.light(NOW.add_us(ms * 1000));
        assert_eq!(
            (light.showing, light.colour),
            (Showing::Address, Colour::Green)
        );
        assert_eq!(light.on(), code.on(ms), "unit {unit}");
    }
    // Nobody came: after a while it is simply online.
    let later = NOW.add_us(TELLING_MS * 1000);
    assert_eq!(device.light(later).showing, Showing::Online);
    assert!(device.light(later).on());
    // A new address from the router: it tells that one, from the start.
    device.network_joined(later, [192, 168, 1, 77], 443);
    let code = AddressCode::new([192, 168, 1, 77], 443);
    for unit in 0..code.period_ms() / AddressCode::UNIT_MS {
        let ms = unit * AddressCode::UNIT_MS + 50;
        let light = device.light(later.add_us(ms * 1000));
        assert_eq!(light.showing, Showing::Address);
        assert_eq!(light.on(), code.on(ms), "unit {unit}");
    }
}

#[test]
fn a_device_being_set_up_again_does_not_tell_an_address() {
    // Put back into listening, a device shows that it is waiting, which
    // matters more to the person holding a phone to it.
    let mut device = restarted();
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    device.set_listening(true);
    assert_eq!(device.light(NOW.add_us(50_000)).showing, Showing::Waiting);
}
