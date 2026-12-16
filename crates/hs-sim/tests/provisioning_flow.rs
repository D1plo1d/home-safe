//! First-contact provisioning, end to end: QR code, sealed request over
//! sound, device joins Wi-Fi, sealed status back over sound.

use hs_crypto::identity::IdentitySecret;
use hs_modem::{Demodulator, Modulator};
use hs_provision::{
    DeviceSecrets, Hostname, MAX_REQUEST_FRAME_LEN, ProvisionRequest, ProvisionStatus, Ssid,
    WifiSecret, seal_request,
};
use hs_sim::channel::Channel;
use hs_sim::provisioning::{self, BROWSER_RATE, DEVICE_RATE};
use hs_sim::rng::SimRng;

const JOINED: ProvisionStatus = ProvisionStatus::Joined {
    ipv4: [192, 168, 4, 27],
    port: 4433,
};

fn request(owner: &IdentitySecret) -> ProvisionRequest {
    ProvisionRequest {
        unix_time: 1_797_000_000,
        owner: owner.public().fingerprint(),
        ssid: Ssid::new("Attic Network".as_bytes()).unwrap(),
        wifi_secret: WifiSecret::new(b"correct horse battery staple").unwrap(),
        hostname: Hostname::new("greenhouse-1").unwrap(),
        lookup: None,
    }
}

#[test]
fn happy_path_in_an_ordinary_room() {
    let mut rng = SimRng::new(1);
    let owner = IdentitySecret::generate(&mut rng);
    let root = provisioning::device_root(&mut rng);
    let room = Channel::small_room().with_noise_dbfs(-39.0);

    let t = provisioning::run(&root, &request(&owner), &room, |_| JOINED, &mut rng);

    assert_eq!(t.device_received, Some(request(&owner)));
    assert_eq!(t.browser_received, Some(JOINED));
    // The whole exchange is a short piece of music: the phone's part is
    // over in fifteen seconds (the data in the first ten, the rest an
    // ending that a device spends joining the network), and the answer is
    // three seconds and the ring of its last hit.
    let request = t.request_audio.len() as f32 / BROWSER_RATE as f32;
    let reply = t.reply_audio.len() as f32 / DEVICE_RATE as f32;
    assert!(request < 15.5, "request {request} s");
    assert!(reply < 5.0, "reply {reply} s");
}

#[test]
fn wrong_wifi_password_is_reported_back() {
    let mut rng = SimRng::new(2);
    let owner = IdentitySecret::generate(&mut rng);
    let root = provisioning::device_root(&mut rng);
    let t = provisioning::run(
        &root,
        &request(&owner),
        &Channel::small_room().with_noise_dbfs(-39.0),
        |_| ProvisionStatus::AuthenticationFailed,
        &mut rng,
    );
    assert_eq!(
        t.browser_received,
        Some(ProvisionStatus::AuthenticationFailed)
    );
}

#[test]
fn largest_possible_request_gets_through() {
    let mut rng = SimRng::new(3);
    let owner = IdentitySecret::generate(&mut rng);
    let root = provisioning::device_root(&mut rng);
    let big = ProvisionRequest {
        ssid: Ssid::new(&[b'S'; 32]).unwrap(),
        wifi_secret: WifiSecret::new(&[b'a'; 64]).unwrap(),
        hostname: Hostname::new(&"h".repeat(63)).unwrap(),
        // The longest lookup there is: a token and a 64-byte server name.
        lookup: Some(hs_provision::Lookup {
            token: [7; 16],
            host: hs_lookup::Host::new(&[b'l'; 64]).unwrap(),
        }),
        ..request(&owner)
    };
    let t = provisioning::run(
        &root,
        &big,
        &Channel::small_room().with_noise_dbfs(-39.0),
        |_| JOINED,
        &mut rng,
    );
    assert_eq!(t.request_frame_len, MAX_REQUEST_FRAME_LEN);
    assert_eq!(t.device_received, Some(big));
    assert_eq!(t.browser_received, Some(JOINED));
}

/// A different device in the same room hears the same sound and must learn
/// nothing and do nothing.
#[test]
fn a_bystander_device_ignores_the_request() {
    let mut rng = SimRng::new(4);
    let owner = IdentitySecret::generate(&mut rng);
    let target = DeviceSecrets::from_root(&provisioning::device_root(&mut rng));
    let bystander = DeviceSecrets::from_root(&provisioning::device_root(&mut rng));

    let mut frame = [0u8; MAX_REQUEST_FRAME_LEN];
    let (n, _) = seal_request(
        target.pairing_code(),
        &request(&owner),
        &mut rng,
        &mut frame,
    )
    .unwrap();
    let audio: Vec<f32> = Modulator::new(BROWSER_RATE, &frame[..n]).unwrap().collect();
    let heard = Channel::default().transmit(&audio, BROWSER_RATE, DEVICE_RATE, &mut rng);

    let mut demod = Demodulator::new(DEVICE_RATE).unwrap();
    demod.push(&heard);
    let received = demod.poll().expect("frame heard").expect("frame decodes");
    assert!(bystander.open_request(&received).is_err());
    assert!(target.open_request(&received).is_ok());
}

/// An attacker who replays a recorded reply from an earlier attempt (say,
/// a "joined" from a session they observed) cannot make the browser accept it.
#[test]
fn replayed_reply_from_an_earlier_attempt_is_rejected() {
    let mut rng = SimRng::new(5);
    let owner = IdentitySecret::generate(&mut rng);
    let device = DeviceSecrets::from_root(&provisioning::device_root(&mut rng));
    let code = device.pairing_code();

    let mut f1 = [0u8; MAX_REQUEST_FRAME_LEN];
    let (n1, _) = seal_request(code, &request(&owner), &mut rng, &mut f1).unwrap();
    let (_, mut sealer1) = device.open_request(&f1[..n1]).unwrap();
    let old_reply = sealer1.seal(&JOINED, &mut rng).unwrap();

    let mut f2 = [0u8; MAX_REQUEST_FRAME_LEN];
    let (_, mut opener2) = seal_request(code, &request(&owner), &mut rng, &mut f2).unwrap();
    assert!(opener2.open(&old_reply).is_err());
}

#[test]
fn nothing_is_accepted_when_the_room_is_too_loud() {
    let mut rng = SimRng::new(6);
    let owner = IdentitySecret::generate(&mut rng);
    let root = provisioning::device_root(&mut rng);
    let t = provisioning::run(
        &root,
        &request(&owner),
        &Channel::small_room().with_snr_db(-15.0),
        |_| JOINED,
        &mut rng,
    );
    assert_eq!(t.device_received, None);
    assert_eq!(t.browser_received, None);
}
