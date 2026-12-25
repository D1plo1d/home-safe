//! The Wi-Fi network a device makes while its owner's is gone: when it is there, and
//! who may switch it. That sessions work over it, `web/bootstrap/tests/nearby.mjs`
//! has in a real browser.

mod asking;

use asking::{Ask, Status, ask, said, told};
use hs_crypto::identity::Fingerprint;
use hs_device::{Action, Device, Instant, Network, State};
use hs_provision::{Hostname, Ssid, WifiSecret};

const OWNER: Fingerprint = Fingerprint([5; 32]);
const GUEST: Fingerprint = Fingerprint([6; 32]);
const MS: u64 = 1000;

fn entropy(dest: &mut [u8]) {
    dest.fill(7);
}

fn at(seconds: u64) -> Instant {
    Instant::from_micros(seconds * 1000 * MS)
}

fn device(stored: Option<&[u8]>) -> Device<u8> {
    let new = State {
        network: Some(Network {
            ssid: Ssid::new(b"Attic Network").unwrap(),
            secret: WifiSecret::new(b"correct horse battery").unwrap(),
            hostname: Hostname::new("greenhouse").unwrap(),
        }),
        users: vec![OWNER, GUEST],
        ..State::default()
    }
    .to_bytes();
    let stored = Some(stored.unwrap_or(&new));
    let mut device = Device::new(&[1; 32], stored, b"<p>app</p>", entropy, 1);
    device.set_hosting(true);
    device
}

/// Asks every 20 ms from one second to another; what it said last.
fn wait(device: &mut Device<u8>, from: u64, to: u64) -> Option<u8> {
    let ticks = from * 50..=to * 50;
    ticks.fold(None, |_, tick| {
        device.hosting(Instant::from_micros(tick * 20 * MS))
    })
}

fn switch(device: &mut Device<u8>, on: bool) {
    let request = ask(Ask::SetOwnWifi(on));
    let answer = device.request_from(Some(&OWNER), &request);
    assert_eq!(told!(OwnWifi, &answer).on, on);
}

#[test]
fn it_is_there_when_the_network_has_been_gone_for_a_minute() {
    let mut device = device(None);
    device.on_channel(9);
    device.network_joined(at(1), [192, 168, 1, 9], 443);
    // Off, unless it is switched on.
    device.network_lost(at(10));
    assert_eq!(wait(&mut device, 10, 200), None);
    device.network_joined(at(200), [192, 168, 1, 9], 443);
    switch(&mut device, true);
    assert_eq!(wait(&mut device, 200, 300), None);
    device.network_lost(at(300));
    assert_eq!(wait(&mut device, 300, 359), None);
    // Where the owner's was.
    assert_eq!(wait(&mut device, 359, 361), Some(9));
    assert_eq!(wait(&mut device, 361, 2000), Some(9));
    // Nobody is connected: it goes as soon as the network is back.
    device.network_joined(at(2000), [192, 168, 1, 9], 443);
    assert_eq!(wait(&mut device, 2000, 2001), None);
    // A short outage is let be.
    device.network_lost(at(2100));
    assert_eq!(wait(&mut device, 2100, 2140), None);
    device.network_joined(at(2140), [192, 168, 1, 9], 443);
    assert_eq!(wait(&mut device, 2140, 2300), None);
    device.network_lost(at(2300));
    assert_eq!(wait(&mut device, 2300, 2330), None);
}

#[test]
fn after_a_power_cut_without_a_router_it_is_there_too() {
    let mut before = device(None);
    switch(&mut before, true);
    assert!(std::iter::from_fn(|| before.poll_action()).any(|a| a == Action::Persist));
    let mut after = device(Some(&before.state().to_bytes()));
    assert_eq!(wait(&mut after, 1, 59), None);
    assert_eq!(wait(&mut after, 59, 62), Some(6));
    // Being set up anew needs the radio for that.
    after.set_listening(true);
    assert_eq!(after.hosting(at(63)), None);
    // Not on a channel where it would have to look out for radar.
    after.set_listening(false);
    after.on_channel(100);
    assert_eq!(after.hosting(at(64)), Some(6));
}

#[test]
fn whoever_is_let_in_knows_its_name_and_only_the_owner_switches_it() {
    let mut device = device(None);
    let answer = device.request_from(Some(&GUEST), &ask(Ask::OwnWifi));
    let wifi = told!(OwnWifi, &answer);
    let (name, password) = device.backup_wifi().unwrap();
    assert!(!wifi.on);
    assert_eq!(wifi.name.as_bytes(), name);
    assert_eq!(wifi.password.as_bytes(), password);
    assert!(wifi.name.starts_with("Home Secure ") && wifi.name.ends_with(" backup"));
    // As long as such a password may be, and a name.
    assert!((8..=63).contains(&password.len()) && name.len() <= 32);
    let on = ask(Ask::SetOwnWifi(true));
    assert_eq!(
        device.request_from(Some(&GUEST), &on),
        said(Status::NOT_OWNER)
    );
    assert!(!device.state().hosts);

    // Where there is no way to make one, there is none to tell of.
    device.set_hosting(false);
    for request in [ask(Ask::OwnWifi), on] {
        assert_eq!(
            device.request_from(Some(&OWNER), &request),
            said(Status::BAD_REQUEST)
        );
    }
    assert!(!device.state().hosts);
}
