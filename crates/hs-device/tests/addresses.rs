//! What a device says about where it can be reached.

use hs_crypto::identity::Fingerprint;
use hs_device::app::{ADDRESS_IPV4, ADDRESS_NAME, OP_ADDRESSES, STATUS_BAD_REQUEST, STATUS_OK};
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

/// The entries of a response, as (kind, port, host).
fn entries(response: &[u8]) -> Vec<(u8, u16, Vec<u8>)> {
    assert_eq!(response[0], STATUS_OK);
    let mut rest = &response[1..];
    let mut out = Vec::new();
    while let [kind, high, low, length, tail @ ..] = rest {
        let (host, tail) = tail.split_at(usize::from(*length));
        out.push((*kind, u16::from_be_bytes([*high, *low]), host.to_vec()));
        rest = tail;
    }
    assert!(rest.is_empty(), "a whole number of entries");
    out
}

#[test]
fn a_device_reports_its_address_and_its_name() {
    let mut device = restarted();
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    assert_eq!(
        entries(&device.request(&[OP_ADDRESSES])),
        [
            (ADDRESS_IPV4, 443, vec![192, 168, 1, 23]),
            (ADDRESS_NAME, 443, b"greenhouse-1.local".to_vec()),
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
        entries(&device.request(&[OP_ADDRESSES])),
        [
            (ADDRESS_IPV4, 8443, vec![10, 0, 0, 7]),
            (ADDRESS_NAME, 8443, b"greenhouse-1.local".to_vec()),
        ]
    );
}

#[test]
fn nothing_is_reported_until_the_address_is_known() {
    // Set up, but the platform has not said where the device is.
    assert_eq!(restarted().request(&[OP_ADDRESSES]), [STATUS_OK]);
    // New: no network and no name.
    let mut new = Device::<u8>::new(&[3; 32], None, b"<p>app</p>", entropy, 2);
    assert_eq!(new.request(&[OP_ADDRESSES]), [STATUS_OK]);
    new.network_joined(NOW, [192, 168, 1, 23], 443);
    assert_eq!(new.request(&[OP_ADDRESSES]), [STATUS_OK]);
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
    let listed = entries(&device.request(&[OP_ADDRESSES]));
    assert_eq!(listed[1].2, format!("{name}.local").into_bytes());
    assert_eq!(listed.len(), 2);
}

#[test]
fn the_request_takes_no_arguments() {
    let mut device = restarted();
    assert_eq!(device.request(&[OP_ADDRESSES, 0]), [STATUS_BAD_REQUEST]);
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
