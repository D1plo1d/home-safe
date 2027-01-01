//! First contact, through the device core: sound in, actions and sound out.

use hs_crypto::identity::{Fingerprint, IdentitySecret};
use hs_device::{
    AUDIO_RATE, Action, Colour, Device, Heard, Hearing, Instant, Onboarding, Showing, State, nearby,
};
use hs_modem::{Demodulator, Modulator};
use hs_provision::{
    Hostname, MAX_REQUEST_FRAME_LEN, PairingCode, ProvisionRequest, ProvisionStatus, ReplyOpener,
    Ssid, WifiSecret, seal_request,
};

fn entropy(dest: &mut [u8]) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static STATE: AtomicU64 = AtomicU64::new(1);
    for b in dest {
        let mut z = STATE.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        *b = (z ^ (z >> 31)) as u8;
    }
}

const NOW: Instant = Instant::from_micros(5_000_000);
const UNIX: u64 = 1_765_584_000;

fn device(stored: Option<&[u8]>) -> Device<u8> {
    Device::new(&[3; 32], stored, b"<p>app</p>", entropy, 2)
}

fn owner() -> Fingerprint {
    IdentitySecret::from_seed([5; 64]).public().fingerprint()
}

fn request(owner: Fingerprint) -> ProvisionRequest {
    ProvisionRequest {
        unix_time: UNIX,
        owner,
        ssid: Ssid::new(b"Attic Network").unwrap(),
        wifi_secret: WifiSecret::new(b"correct horse battery").unwrap(),
        hostname: Hostname::new("greenhouse-1").unwrap(),
        lookup: None,
    }
}

/// What a browser does: seal the request and turn it into sound.
fn say(code: &PairingCode, request: &ProvisionRequest) -> (Vec<i16>, ReplyOpener) {
    let mut frame = [0u8; MAX_REQUEST_FRAME_LEN];
    let (len, opener) = seal_request(code, request, &mut entropy, &mut frame).unwrap();
    let mut modulator = Modulator::new(AUDIO_RATE, &frame[..len]).unwrap();
    let mut samples: Vec<i16> = std::iter::from_fn(|| modulator.next_i16()).collect();
    samples.extend([0i16; 4000]);
    (samples, opener)
}

fn play_to(device: &mut Device<u8>, samples: &[i16]) {
    for chunk in samples.chunks(320) {
        device.push_audio(NOW, chunk);
    }
}

/// What the device's speaker plays, heard by the browser.
fn hear(device: &mut Device<u8>, mut opener: ReplyOpener) -> Option<ProvisionStatus> {
    let mut demodulator = Demodulator::new(AUDIO_RATE).unwrap();
    let mut chunk = [0i16; 320];
    let mut status = None;
    loop {
        let n = device.poll_audio(&mut chunk);
        if n == 0 {
            break;
        }
        demodulator.push_i16(&chunk[..n]);
    }
    demodulator.push_i16(&[0i16; 4000]);
    while let Some(frame) = demodulator.poll() {
        if let Ok(frame) = frame {
            status = opener.open(&frame).ok().or(status);
        }
    }
    status
}

fn actions(device: &mut Device<u8>) -> Vec<Action> {
    std::iter::from_fn(|| device.poll_action()).collect()
}

#[test]
fn a_new_device_is_provisioned_over_sound() {
    let mut device = device(None);
    assert!(device.is_listening());
    assert_eq!(device.unix_time(NOW), None);
    let code = device.pairing_code().clone();

    let (sound, opener) = say(&code, &request(owner()));
    play_to(&mut device, &sound);

    // The device asks its platform to join the network, and now knows the
    // time.
    let asked = actions(&mut device);
    let [Action::JoinNetwork(network)] = &asked[..] else {
        panic!("expected one request to join, got {asked:?}");
    };
    assert_eq!(network.ssid.as_bytes(), b"Attic Network");
    assert_eq!(network.secret.expose(), b"correct horse battery");
    assert_eq!(network.hostname.as_str(), "greenhouse-1");
    assert_eq!(device.unix_time(NOW), Some(UNIX));
    assert!(
        device.state().users.is_empty(),
        "not enrolled until it is online"
    );

    // The platform reports success; the device enrols the owner, asks to
    // be saved, and says so over sound.
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    assert_eq!(actions(&mut device), [Action::Persist]);
    assert_eq!(device.state().users, [owner()]);
    assert!(!device.is_listening());
    assert_eq!(
        hear(&mut device, opener),
        Some(ProvisionStatus::Joined {
            ipv4: [192, 168, 1, 23],
            port: 443
        })
    );

    // After a restart it comes back as it was, and is not listening.
    let stored = device.state().to_bytes();
    let restarted = self::device(Some(&stored));
    assert_eq!(restarted.state(), &State::from_bytes(&stored).unwrap());
    assert!(!restarted.is_listening());
    assert_eq!(restarted.pairing_code(), &code);
}

/// What a browser with Bluetooth does: seal the request and write it a
/// chunk at a time. Returns whether every write was accepted.
fn write_to(
    device: &mut Device<u8>,
    code: &PairingCode,
    request: &ProvisionRequest,
) -> (bool, ReplyOpener) {
    let mut frame = [0u8; MAX_REQUEST_FRAME_LEN];
    let (len, opener) = seal_request(code, request, &mut entropy, &mut frame).unwrap();
    let accepted = nearby::chunks(&frame[..len])
        .all(|(chunk, used)| device.bluetooth_write(NOW, &chunk[..used]));
    (accepted, opener)
}

/// What the device then notifies, put together and opened.
fn notified(device: &mut Device<u8>, opener: &mut ReplyOpener) -> Option<ProvisionStatus> {
    let mut assembler = nearby::Assembler::new();
    while let Some(chunk) = device.poll_bluetooth() {
        assert!(chunk.len() <= nearby::CHUNK_LEN);
        if let Some(frame) = assembler.push(&chunk).unwrap() {
            return Some(opener.open(frame).unwrap());
        }
    }
    None
}

#[test]
fn a_new_device_is_provisioned_over_bluetooth() {
    let mut device = device(None);
    device.set_onboarding(Onboarding::SOUND.and(Onboarding::BLUETOOTH));
    let code = device.pairing_code().clone();
    assert!(code.onboarding.includes(Onboarding::BLUETOOTH));
    assert!(!code.onboarding.includes(Onboarding::WIFI));
    assert_eq!(device.local_name(), nearby::local_name(&code.identity));
    assert!(device.offers_setup(NOW));

    // The wrong password first: the answer says so, and the device goes on
    // listening.
    let (accepted, mut opener) = write_to(&mut device, &code, &request(owner()));
    assert!(accepted);
    assert!(
        actions(&mut device)
            .iter()
            .any(|a| matches!(a, Action::JoinNetwork(_)))
    );
    assert_eq!(device.light(NOW).showing, Showing::Joining);
    assert_eq!(notified(&mut device, &mut opener), None);
    device.network_failed(ProvisionStatus::AuthenticationFailed);
    assert_eq!(
        notified(&mut device, &mut opener),
        Some(ProvisionStatus::AuthenticationFailed)
    );
    assert!(device.offers_setup(NOW));

    // Then the right one. Nothing is said aloud.
    let (accepted, mut opener) = write_to(&mut device, &code, &request(owner()));
    assert!(accepted);
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    assert_eq!(
        notified(&mut device, &mut opener),
        Some(ProvisionStatus::Joined {
            ipv4: [192, 168, 1, 23],
            port: 443
        })
    );
    assert!(!device.speaking());
    assert_eq!(device.state().users, [owner()]);

    // It goes on offering for a moment, so that the answer gets there, but
    // takes no more requests.
    assert!(!device.is_listening());
    assert!(device.offers_setup(NOW));
    let (accepted, _) = write_to(&mut device, &code, &request(owner()));
    assert!(!accepted);
    let later = NOW.add_us(10_000_000);
    assert!(!device.offers_setup(later));
    device.handle_timeout(later);
    assert!(!device.offers_setup(later));
}

#[test]
fn a_bluetooth_request_for_another_device_is_refused_at_its_last_write() {
    let mut device = device(None);
    let other = hs_provision::DeviceSecrets::from_root(&[4; 32]);
    let (accepted, _) = write_to(&mut device, other.pairing_code(), &request(owner()));
    assert!(!accepted);
    assert_eq!(device.light(NOW).showing, Showing::NotForThisDevice);
    assert!(actions(&mut device).is_empty());
    assert_eq!(device.poll_bluetooth(), None);
}

#[test]
fn an_owned_device_tells_a_stranger_so_over_bluetooth() {
    let mut device = device(None);
    let code = device.pairing_code().clone();
    write_to(&mut device, &code, &request(owner()));
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    while device.poll_bluetooth().is_some() {}
    device.set_listening(true);
    let (accepted, mut opener) = write_to(&mut device, &code, &request(Fingerprint([9; 32])));
    assert!(accepted);
    assert_eq!(
        notified(&mut device, &mut opener),
        Some(ProvisionStatus::AlreadyOwned)
    );
    assert_eq!(device.state().users, [owner()]);
}

#[test]
fn a_failed_join_is_reported_and_can_be_retried() {
    let mut device = device(None);
    let code = device.pairing_code().clone();
    let (sound, opener) = say(&code, &request(owner()));
    play_to(&mut device, &sound);
    actions(&mut device);

    device.network_failed(ProvisionStatus::AuthenticationFailed);
    assert_eq!(
        hear(&mut device, opener),
        Some(ProvisionStatus::AuthenticationFailed)
    );
    assert!(device.state().users.is_empty());
    assert!(device.state().network.is_none());
    assert!(device.is_listening());

    let (sound, opener) = say(&code, &request(owner()));
    play_to(&mut device, &sound);
    assert!(matches!(actions(&mut device)[..], [Action::JoinNetwork(_)]));
    device.network_joined(NOW, [10, 0, 0, 2], 443);
    assert!(matches!(
        hear(&mut device, opener),
        Some(ProvisionStatus::Joined { .. })
    ));
}

#[test]
fn an_owned_device_refuses_a_second_owner() {
    let mut device = device(None);
    let code = device.pairing_code().clone();
    let (sound, _) = say(&code, &request(owner()));
    play_to(&mut device, &sound);
    device.network_joined(NOW, [10, 0, 0, 2], 443);
    actions(&mut device);
    let mut drain = [0i16; 1024];
    while device.poll_audio(&mut drain) > 0 {}

    // Put back into listening mode by its button, and addressed by someone
    // else who has seen the QR code.
    device.set_listening(true);
    let stranger = IdentitySecret::from_seed([6; 64]).public().fingerprint();
    let (sound, opener) = say(&code, &request(stranger));
    play_to(&mut device, &sound);
    assert_eq!(actions(&mut device), []);
    assert_eq!(
        hear(&mut device, opener),
        Some(ProvisionStatus::AlreadyOwned)
    );
    assert_eq!(device.state().users, [owner()]);

    // The owner may send it to a new network.
    let (sound, opener) = say(&code, &request(owner()));
    play_to(&mut device, &sound);
    assert!(matches!(actions(&mut device)[..], [Action::JoinNetwork(_)]));
    device.network_joined(NOW, [10, 0, 0, 9], 443);
    assert!(matches!(
        hear(&mut device, opener),
        Some(ProvisionStatus::Joined { .. })
    ));
    assert_eq!(device.state().users, [owner()]);
}

#[test]
fn sound_meant_for_another_device_is_ignored() {
    let mut device = device(None);
    let other: Device<u8> = Device::new(&[4; 32], None, b"", entropy, 1);
    let (sound, _) = say(other.pairing_code(), &request(owner()));
    play_to(&mut device, &sound);
    assert_eq!(actions(&mut device), []);
    assert_eq!(device.poll_audio(&mut [0i16; 64]), 0);
}

#[test]
fn the_output_can_be_set_from_the_device() {
    let mut device = device(None);
    device.set_output(true);
    assert_eq!(
        actions(&mut device),
        [Action::SetOutput(true), Action::Persist]
    );
    device.set_output(true);
    assert_eq!(actions(&mut device), []);
    assert!(device.state().output);
}

#[test]
fn no_connections_without_the_time() {
    let mut device = device(None);
    let mut packet = [0u8; 1200];
    device.handle_udp(NOW, 1, &mut packet);
    assert_eq!(device.connections(), 0);
    assert_eq!(device.poll_timeout(), None);
}

#[test]
fn the_ear_says_what_it_is_doing() {
    let mut device = device(None);
    let code = device.pairing_code().clone();
    let quiet = Hearing::Listening {
        resemblance: 0,
        needed: Demodulator::RESEMBLANCE_NEEDED,
    };
    device.push_audio(NOW, &[0i16; 3200]);
    assert_eq!(device.hearing(), quiet);
    assert_eq!(device.heard(), Heard::default());
    assert!(!device.speaking());

    // A request made from another device's QR code arrives intact, and is
    // not for this one.
    let other = Device::<u8>::new(&[4; 32], None, b"", entropy, 2);
    let (sound, _) = say(other.pairing_code(), &request(owner()));
    let mut receiving = Vec::new();
    for chunk in sound.chunks(320) {
        device.push_audio(NOW, chunk);
        if let Hearing::Receiving { received, expected } = device.hearing() {
            receiving.push((received, expected));
        }
    }
    // It was seen arriving: first without its length, then counting up to it.
    assert!(matches!(receiving.first(), Some((_, None))));
    let &(last, Some(expected)) = receiving.last().unwrap() else {
        panic!("the length was never known");
    };
    assert!(last + 3 >= expected && last <= expected);
    assert_eq!(
        device.heard(),
        Heard {
            not_for_this_device: 1,
            ..Heard::default()
        }
    );
    assert!(actions(&mut device).is_empty());

    // The same sound with a stretch wiped out arrives damaged.
    let (mut sound, _) = say(&code, &request(owner()));
    let middle = sound.len() / 2;
    sound[middle - 16_000..middle + 16_000].fill(0);
    play_to(&mut device, &sound);
    assert_eq!(device.heard().damaged, 1);

    // The count-in alone (four hits, 120 ms apart) is a false start.
    let (sound, _) = say(&code, &request(owner()));
    let mut opening = sound[..(0.12 * 4.0 * AUDIO_RATE as f32) as usize].to_vec();
    opening.extend([0i16; 16_000]);
    play_to(&mut device, &opening);
    assert_eq!(device.heard().false_starts, 1);

    // A good request counts, and the device speaks its answer once it has
    // joined, until the answer is over.
    let (sound, opener) = say(&code, &request(owner()));
    play_to(&mut device, &sound);
    assert_eq!(
        device.heard(),
        Heard {
            false_starts: 1,
            damaged: 1,
            not_for_this_device: 1,
            requests: 1
        }
    );
    assert!(!device.speaking());
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    assert!(device.speaking());
    assert_eq!(device.hearing(), Hearing::Off);
    assert!(hear(&mut device, opener).is_some());
    assert!(!device.speaking());
}

#[test]
fn the_answer_waits_for_the_end_of_the_piece() {
    let mut device = device(None);
    let code = device.pairing_code().clone();
    let (sound, opener) = say(&code, &request(owner()));

    // The request is understood well before the piece that carries it is
    // over. Suppose the network is joined at once.
    let mut heard = 0;
    for chunk in sound.chunks(320) {
        device.push_audio(NOW, chunk);
        heard += chunk.len();
        if device.heard().requests == 1 {
            break;
        }
    }
    let left = sound.len() - 4000 - heard;
    assert!(left > AUDIO_RATE as usize, "{left} samples of ending");
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    assert!(device.speaking());

    // The device says nothing until the ending has gone by, and a moment
    // more for the room.
    let mut played = Vec::new();
    let mut chunk = [0i16; 320];
    loop {
        let n = device.poll_audio(&mut chunk);
        if n == 0 {
            break;
        }
        played.extend_from_slice(&chunk[..n]);
    }
    let silence = played.iter().take_while(|&&s| s == 0).count();
    assert!(silence >= left, "{silence} of {left}");
    assert!(
        silence < left + AUDIO_RATE as usize / 4,
        "{silence} of {left}"
    );

    // And then the answer, whole.
    let mut demodulator = Demodulator::new(AUDIO_RATE).unwrap();
    demodulator.push_i16(&played);
    demodulator.push_i16(&[0; 1600]);
    let mut opener = opener;
    let frame = demodulator.poll().expect("an answer").expect("undamaged");
    assert!(opener.open(&frame).is_ok());
}

/// Plays sound to a device as a microphone would deliver it: in pieces of
/// 20 ms, with the clock moving. Returns the time afterwards.
fn play_in_time(device: &mut Device<u8>, from: Instant, samples: &[i16]) -> Instant {
    let mut now = from;
    for chunk in samples.chunks(320) {
        now = now.add_us(chunk.len() as u64 * 1_000_000 / u64::from(AUDIO_RATE));
        device.push_audio(now, chunk);
    }
    now
}

#[test]
fn the_light_tells_the_story_of_being_set_up() {
    let mut device = device(None);
    device.set_speaker(false);
    let code = device.pairing_code().clone();
    let (sound, _) = say(&code, &request(owner()));

    // New: a blue blip, waiting.
    let light = device.light(NOW);
    assert_eq!(
        (light.showing, light.colour),
        (Showing::Waiting, Colour::Blue)
    );

    // Two seconds into the song it is keeping time: on at each beat (every
    // 480 ms from the first hit), dark between them, white.
    let start = NOW;
    let samples = |micros: u64| (micros * u64::from(AUDIO_RATE) / 1_000_000) as usize;
    let mut at = 2 * AUDIO_RATE as usize;
    let mut now = play_in_time(&mut device, start, &sound[..at]);
    assert_eq!(device.light(now).showing, Showing::Hearing);
    for beat in 5..9 {
        for (after_the_beat, lit) in [(40_000, true), (300_000, false)] {
            let to = samples(beat * 480_000 + after_the_beat);
            now = play_in_time(&mut device, now, &sound[at..to]);
            at = to;
            assert_eq!(device.light(now).on(), lit, "beat {beat}");
            assert_eq!(device.light(now).colour, Colour::White);
        }
    }

    // The request is understood before the piece is over. From that moment
    // the light says what the device is doing about it: joining, an amber
    // flicker, though the music is still playing.
    while device.heard().requests == 0 {
        now = play_in_time(&mut device, now, &sound[at..at + 320]);
        at += 320;
    }
    assert!(
        sound.len() > at + AUDIO_RATE as usize,
        "the ending is still to come"
    );
    assert!(matches!(actions(&mut device)[0], Action::JoinNetwork(_)));
    let light = device.light(now);
    assert_eq!(
        (light.showing, light.colour),
        (Showing::Joining, Colour::Amber)
    );

    // Joined: green at once. It has no speaker, so it says nothing; its
    // light tells a camera where it is (it begins with the long flash of
    // the start mark), and when nobody has come after a while it is steady
    // green for good.
    device.network_joined(now, [192, 168, 1, 23], 443);
    assert!(!device.speaking());
    let light = device.light(now);
    assert_eq!(
        (light.showing, light.colour, light.on()),
        (Showing::Address, Colour::Green, true)
    );
    let later = now.add_us(hs_device::TELLING_MS * 1000);
    let light = device.light(later);
    assert_eq!(
        (light.showing, light.colour, light.on()),
        (Showing::Online, Colour::Green, true)
    );
    assert!(device.light(later.add_us(3_600_000_000)).on());
}

#[test]
fn the_light_says_what_went_wrong_until_the_next_attempt() {
    let mut device = device(None);
    let code = device.pairing_code().clone();
    let (sound, _) = say(&code, &request(owner()));
    let now = play_in_time(&mut device, NOW, &sound);

    // Joining: an amber flicker.
    let light = device.light(now);
    assert_eq!(
        (light.showing, light.colour),
        (Showing::Joining, Colour::Amber)
    );

    // The password is refused: red, and still red an hour later.
    device.network_failed(ProvisionStatus::AuthenticationFailed);
    for later in [0, 60_000_000, 3_600_000_000] {
        let light = device.light(now.add_us(later));
        assert_eq!(
            (light.showing, light.colour),
            (Showing::WrongPassword, Colour::Red)
        );
    }
    // The next attempt takes the light back: white on the beat, then
    // joining, and this time the network is not there: magenta.
    let again = now.add_us(120_000_000);
    let now = play_in_time(&mut device, again, &sound[..2 * AUDIO_RATE as usize]);
    assert_eq!(device.light(now).showing, Showing::Hearing);
    let now = play_in_time(&mut device, now, &sound[2 * AUDIO_RATE as usize..]);
    assert_eq!(device.light(now).showing, Showing::Joining);
    device.network_failed(ProvisionStatus::NetworkNotFound);
    let light = device.light(now);
    assert_eq!(
        (light.showing, light.colour),
        (Showing::NetworkNotFound, Colour::Magenta)
    );
}

/// Now and then a bit of the ending sounds like another beginning.
#[test]
fn the_ending_of_the_music_does_not_change_what_the_light_says() {
    let mut device = device(None);
    let code = device.pairing_code().clone();
    let (sound, _) = say(&code, &request(owner()));
    let mut played = 0;
    while actions(&mut device).is_empty() {
        device.push_audio(NOW, &sound[played..played + 320]);
        played += 320;
    }
    device.network_failed(ProvisionStatus::NetworkNotFound);
    // What is a beginning anywhere else, and then nothing.
    let mut start = sound[..(0.48 * AUDIO_RATE as f32) as usize].to_vec();
    start.extend([0; AUDIO_RATE as usize]);
    let heard = device.heard().false_starts;
    play_to(&mut device, &start);
    assert_eq!(device.heard().false_starts, heard + 1, "it was one");
    assert_eq!(device.light(NOW).showing, Showing::NetworkNotFound);
}

/// Nor what was heard, if that was for another device.
#[test]
fn the_ending_does_not_make_the_light_forget_whose_the_request_was() {
    let mut first = device(None);
    let code = first.pairing_code().clone();
    let (sound, _) = say(&code, &request(owner()));
    play_to(&mut first, &sound);
    first.network_joined(NOW, [10, 0, 0, 2], 443);
    let mut device = device(Some(&first.state().to_bytes()));
    device.set_listening(true);
    let (sound, _) = say(&code, &request(Fingerprint([9; 32])));
    let mut played = 0;
    while device.light(NOW).showing != Showing::NotForThisDevice {
        device.push_audio(NOW, &sound[played..played + 320]);
        played += 320;
    }
    let mut start = sound[..(0.48 * AUDIO_RATE as f32) as usize].to_vec();
    start.extend([0; AUDIO_RATE as usize]);
    let heard = device.heard().false_starts;
    play_to(&mut device, &start);
    assert_eq!(device.heard().false_starts, heard + 1, "it was one");
    assert_eq!(device.light(NOW).showing, Showing::NotForThisDevice);
}

#[test]
fn the_light_says_when_it_heard_something_it_could_not_use() {
    // Cut off after the count-in: cyan, for half a minute, then waiting.
    let mut device = device(None);
    let code = device.pairing_code().clone();
    let (sound, _) = say(&code, &request(owner()));
    let mut cut = sound[..(0.48 * AUDIO_RATE as f32) as usize].to_vec();
    cut.extend([0i16; 16_000]);
    let now = play_in_time(&mut device, NOW, &cut);
    let light = device.light(now);
    assert_eq!(
        (light.showing, light.colour),
        (Showing::Garbled, Colour::Cyan)
    );
    assert_eq!(
        device.light(now.add_us(20_000_000)).showing,
        Showing::Garbled
    );
    assert_eq!(
        device.light(now.add_us(31_000_000)).showing,
        Showing::Waiting
    );

    // A request made from another device's QR code: cyan, another rhythm.
    let other = Device::<u8>::new(&[9; 32], None, b"", entropy, 1);
    let (foreign, _) = say(other.pairing_code(), &request(owner()));
    let now = play_in_time(&mut device, now.add_us(60_000_000), &foreign);
    assert_eq!(device.light(now).showing, Showing::NotForThisDevice);

    // A device that restarts knowing a network shows that it is joining it.
    let mut known = self::device(None);
    let (sound, _) = say(&known.pairing_code().clone(), &request(owner()));
    play_to(&mut known, &sound);
    known.network_joined(NOW, [10, 0, 0, 2], 443);
    let stored = known.state().to_bytes();
    let restarted = self::device(Some(&stored));
    assert_eq!(restarted.light(NOW).showing, Showing::Joining);
}

#[test]
fn a_lookup_given_by_sound_is_kept_and_used() {
    let mut device = device(None);
    let code = device.pairing_code().clone();
    let lookup = hs_device::Lookup {
        token: [4; 16],
        host: hs_device::Host::new(b"lookup.example.net").unwrap(),
    };
    let (sound, _) = say(
        &code,
        &ProvisionRequest {
            lookup: Some(lookup.clone()),
            ..request(owner())
        },
    );
    play_to(&mut device, &sound);
    assert!(matches!(actions(&mut device)[..], [Action::JoinNetwork(_)]));
    device.network_joined(NOW, [192, 168, 1, 23], 443);
    assert_eq!(device.state().lookup, Some(lookup));
    // Joined, given the time by the request: it says where it is at once.
    device.handle_timeout(NOW);
    let asked = actions(&mut device);
    assert!(
        asked
            .iter()
            .any(|action| matches!(action, Action::Resolve(name) if name == "lookup.example.net")),
        "{asked:?}"
    );
}

#[test]
fn a_machine_can_show_the_qr_code_until_the_device_has_an_owner() {
    use hs_device::{Machine, Setup, Showing};
    use std::sync::{Arc, Mutex};

    type Told = Arc<Mutex<Vec<(Option<String>, Showing)>>>;
    struct Screen(Told);
    impl Machine for Screen {
        fn request(&mut self, _owner: bool, _request: &[u8]) -> Vec<u8> {
            vec![0]
        }
        fn setup(&mut self, setup: &Setup<'_>) {
            assert!(!format!("{setup:?}").contains('#'), "no secret in a log");
            // What can be shown at any time says which device it is, and no more.
            let (_, back) = setup.way_back.split_once('#').unwrap();
            let back = PairingCode::from_text(back).unwrap();
            assert_eq!(back.pairing_secret, [0; 32]);
            let mut frame = [0; hs_provision::MAX_REQUEST_FRAME_LEN];
            let request = &self::request(owner());
            hs_provision::seal_request(&back, request, &mut entropy, &mut frame).unwrap_err();
            if let Some(link) = setup.link {
                let code = PairingCode::from_text(link.split_once('#').unwrap().1).unwrap();
                assert_eq!(
                    (code.identity, &code.transport.0),
                    (back.identity, &back.transport.0)
                );
            }
            let link = setup.link.map(str::to_owned);
            self.0.lock().unwrap().push((link, setup.showing));
        }
    }

    let told = Told::default();
    let news = || core::mem::take(&mut *told.lock().unwrap());
    let mut packet = [0; 1500];
    let mut device = device(None);
    device.set_machine(Box::new(Screen(told.clone())));
    let mut at = |device: &mut Device<u8>, ms: u64| {
        let _ = device.poll_udp(Instant::from_micros(ms * 1000), &mut packet);
    };
    // Told once, and what it is told is what a browser can use.
    at(&mut device, 1);
    at(&mut device, 21);
    let link = device.setup_link();
    assert_eq!(news(), [(Some(link.clone()), Showing::Waiting)]);
    let (app, code) = link.split_once('#').unwrap();
    assert_eq!(app, hs_device::DEFAULT_APP_ADDRESS);
    let code = PairingCode::from_text(code).unwrap();
    assert_eq!(&code, device.pairing_code());
    // Another address is told of.
    device.set_app_address("https://app.example/?at=10.0.0.2:4433");
    at(&mut device, 41);
    let link = device.setup_link();
    assert!(link.starts_with("https://app.example/?at=10.0.0.2:4433#"));
    assert_eq!(news(), [(Some(link.clone()), Showing::Waiting)]);

    // The wrong password: it can be tried again, from the same code.
    let (samples, _) = say(&code, &self::request(owner()));
    play_to(&mut device, &samples);
    device.network_failed(ProvisionStatus::AuthenticationFailed);
    at(&mut device, 100_000);
    assert_eq!(news(), [(Some(link), Showing::WrongPassword)]);

    // Once there is an owner there is nothing to show, not even when the
    // device listens for another network.
    let (samples, _) = say(&code, &self::request(owner()));
    play_to(&mut device, &samples);
    device.network_joined(Instant::from_micros(100_001_000), [10, 0, 0, 2], 443);
    at(&mut device, 100_002);
    assert_eq!(news(), [(None, Showing::Address)]);
    device.set_listening(true);
    at(&mut device, 500_000);
    assert_eq!(news(), [(None, Showing::Waiting)]);
    // It goes on while packets do not get away.
    device.set_listening(false);
    device.tend_machine(Instant::from_micros(500_020_000));
    assert_eq!(news().len(), 1);
}

#[test]
fn a_machine_answers_users_and_nobody_else() {
    use hs_device::{Machine, app};

    struct Echo;
    impl Machine for Echo {
        fn request(&mut self, owner: bool, request: &[u8]) -> Vec<u8> {
            [&[0, u8::from(owner)], request].concat()
        }
    }

    let mut device = device(None);
    let request = [app::OP_MACHINE, 7, 8];
    let users = [owner(), Fingerprint([9; 32])];
    // No more than a switch yet.
    assert_eq!(
        device.request_from(Some(&users[0]), &request),
        [app::STATUS_BAD_REQUEST]
    );

    let code = device.pairing_code().clone();
    let (samples, opener) = say(&code, &self::request(users[0]));
    play_to(&mut device, &samples);
    device.network_joined(Instant::from_micros(1), [10, 0, 0, 2], 443);
    drop(opener);
    device.set_machine(Box::new(Echo));
    assert_eq!(device.request_from(Some(&users[0]), &request), [0, 1, 7, 8]);
    assert_eq!(
        device.request_from(Some(&users[1]), &request),
        [app::STATUS_NOT_OWNER]
    );
    assert_eq!(
        device.request_from(None, &request),
        [app::STATUS_BAD_REQUEST]
    );
}
