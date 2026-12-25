//! The measurements. Platform-independent, so the same code can be run on a
//! host for a smoke test and on the emulated device for real numbers.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;

use embedded_quic as quic;
use hs_crypto::dh::DhSecret;
use hs_crypto::identity::{Fingerprint, IdentitySecret};
use hs_crypto::kdf::{SymmetricKey, sha256};
use hs_crypto::{Entropy, aead};
use hs_modem::{Demodulator, Modulator};
use hs_provision::{
    DeviceSecrets, Hostname, MAX_REQUEST_FRAME_LEN, ProvisionRequest, ProvisionStatus, Ssid,
    WifiSecret, seal_request,
};

/// What the suite needs from the machine it runs on.
pub trait Platform {
    /// Instructions retired so far.
    fn instructions(&mut self) -> u64;
    /// Reports one result.
    fn report(&mut self, name: &str, instructions: u64);
}

/// The device's audio sample rate.
const AUDIO_RATE: u32 = 16_000;
/// Audio arrives from the microphone driver in blocks of this many samples.
const AUDIO_BLOCK: usize = 320;

/// Deterministic bytes. These keys protect nothing.
struct Stream(u64);

impl Stream {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl Entropy for Stream {
    fn fill(&mut self, dest: &mut [u8]) {
        for b in dest {
            *b = self.next() as u8;
        }
    }
}

fn measure<T>(p: &mut impl Platform, name: &str, f: impl FnOnce() -> T) -> T {
    let start = p.instructions();
    let out = black_box(f());
    let spent = p.instructions() - start;
    p.report(name, spent);
    out
}

/// ML-DSA-44, as membership cards use it: what a device spends checking a
/// card, and what signing would cost it.
fn cards(p: &mut impl Platform) {
    use hs_card::{Card, FleetKey, FleetPublic};
    let key = measure(p, "mldsa44_signing_key_from_seed", || {
        FleetKey::from_seed(&[7; 32])
    });
    let public = key.public();
    let bytes = *public.as_bytes();
    let card = Card {
        identity: Fingerprint([3; 32]),
        transport: [4; 64],
        signer: [5; 32],
        cell: 1,
        issued: 1_765_000_000_000,
    };
    let signed = measure(p, "mldsa44_sign_card", || key.sign_card(&card));
    let public = measure(p, "mldsa44_public_key_decode", || {
        FleetPublic::from_bytes(&bytes).expect("decodes")
    });
    let checked = measure(p, "mldsa44_verify_card", || Card::verify(&signed, &public));
    assert_eq!(checked, Some(card));
}

/// Checkpoints and proofs, in a branch of a thousand items: a writer's
/// change, a holder catching up, a proof made and checked, and signing.
fn proofs(p: &mut impl Platform) {
    use hs_proof::checkpoint::{Checkpoint, Signer, branch_of};
    use hs_proof::{Change, Prefix, Shard, key_of};
    let name = |i: u32| key_of(&i.to_be_bytes());
    let mut branch = Shard::new();
    branch.write((0..1000).map(|i| Change::Set(name(i), vec![i as u8; 64])));
    let mut holder = branch
        .cut(Prefix::of(&name(500), 4))
        .expect("under the root");
    let elsewhere = (0..1000)
        .map(name)
        .find(|key| !holder.prefix().contains(key))
        .expect("most keys are elsewhere");
    let update = measure(p, "proof_write_one_of_1000", || {
        branch.write([Change::Set(elsewhere, vec![1; 64])])
    })
    .expect("under the root");
    measure(p, "proof_apply_update", || holder.apply(&update)).expect("outside the shard");
    let root = measure(p, "proof_shard_root", || holder.root().hash());
    assert_eq!(root, branch.root().hash());
    let key = name(500);
    let proof = measure(p, "proof_prove_one_of_1000", || holder.prove(&key)).expect("held");
    let ok = measure(p, "proof_verify_one_of_1000", || {
        proof.verify(&root, &key, holder.get(&key))
    });
    assert!(ok);
    let signer = measure(p, "checkpoint_signer_from_seed", || {
        Signer::from_seed(&[5; 32])
    });
    let checkpoint = Checkpoint {
        writer: [1; 32],
        branch: branch_of(b"status"),
        version: 1,
        time: 1_766_160_000_000,
        count: 1000,
        root,
    };
    let signed = measure(p, "checkpoint_sign", || signer.sign(&checkpoint));
    let public = signer.public();
    let checked = measure(p, "checkpoint_verify", || {
        Checkpoint::verify(&signed, &public)
    });
    assert_eq!(checked, Some(checkpoint));
}

/// Runs every measurement, reporting each through `p`.
pub fn run(p: &mut impl Platform) {
    let mut rng = Stream(0x686f_6d65);
    primitives(p, &mut rng);
    session(p, &mut rng);
    certificates(p, &mut rng);
    cards(p);
    proofs(p);
    let (device, frame) = provisioning(p, &mut rng);
    modem(p, &mut rng, &device, &frame);
    quic_layer(p, &mut rng, "quic");
    // The same if the chip's own hardware does the encryption, as on the ESP32-S31: what
    // is left for the processor. Here nothing is encrypted at all.
    static NONE: quic::GcmHardware = quic::GcmHardware {
        seal: |_, _, _, _| Some([0; 16]),
        open: |_, _, _, _, _| Some(true),
        block: |_, _| true,
    };
    quic::set_gcm_hardware(&NONE);
    quic_layer(p, &mut rng, "quic_hw");
}

fn primitives(p: &mut impl Platform, rng: &mut Stream) {
    let mut block = [0u8; 1024];
    rng.fill(&mut block);
    measure(p, "sha256_1k", || sha256(&[&block]));

    let key = SymmetricKey::from_bytes(rng.array());
    let tag = measure(p, "chacha20poly1305_seal_1k", || {
        aead::seal(&key, 1, b"", &mut block)
    });
    measure(p, "chacha20poly1305_open_1k", || {
        aead::open(&key, 1, b"", &mut block, &tag)
    })
    .expect("authentic");

    let a = DhSecret::generate(rng);
    let b = DhSecret::generate(rng);
    let b_public = b.public();
    measure(p, "x25519_public", || a.public());
    measure(p, "x25519_shared", || a.diffie_hellman(&b_public)).expect("contributory");

    let seed = rng.array();
    let identity = measure(p, "mlkem768_keygen", || IdentitySecret::from_seed(seed));
    let public = identity.public();
    measure(p, "identity_fingerprint", || public.fingerprint());
    let (ciphertext, sent) = measure(p, "mlkem768_encapsulate", || public.encapsulate(rng));
    let received = measure(p, "mlkem768_decapsulate", || {
        identity.decapsulate(&ciphertext)
    });
    assert!(sent.expose() == received.expose());
}

/// The transport key and the weekly certificate.
fn certificates(p: &mut impl Platform, rng: &mut Stream) {
    let seed: [u8; 32] = rng.array();
    let transport = measure(p, "transport_key_derive", || {
        hs_cert::TransportSecret::from_seed(&seed)
    });
    let certificate = measure(p, "cert_build", || {
        hs_cert::certificate(&transport.public(), hs_cert::Period(2924))
    });
    core::hint::black_box(certificate.hash());
}

/// The end-to-end session handshake, as the device experiences it.
fn session(p: &mut impl Platform, rng: &mut Stream) {
    use hs_session::{CLIENT_HELLO_LEN, DEVICE_REPLY_LEN, client_start, device_accept};

    let device = IdentitySecret::generate(rng);
    let user = IdentitySecret::generate(rng);
    let device_public = device.public();
    let device_fingerprint = device_public.fingerprint();
    let user_fingerprint = user.public().fingerprint();

    let mut hello = alloc::boxed::Box::new([0u8; CLIENT_HELLO_LEN]);
    let pending = client_start(&device_public, &user, rng, &mut hello);
    let mut reply = [0u8; DEVICE_REPLY_LEN];
    let answered = measure(p, "session_device_accept", || {
        device_accept(
            &device,
            &device_fingerprint,
            |who| *who == user_fingerprint,
            &hello,
            rng,
            &mut reply,
        )
    })
    .expect("hello accepted");
    let (mut client, finish) = pending.finish(&user, &reply).expect("reply authentic");
    let (mut on_device, _) =
        measure(p, "session_device_finish", || answered.finish(&finish)).expect("confirmed");

    let mut record = [0u8; 1024 + hs_session::RECORD_OVERHEAD];
    let (_, mut sealer, _) = client.streams.open();
    sealer
        .seal_record(&[0x5a; 1024], false, &mut record)
        .expect("fits");
    let (_, mut opener) = on_device.streams.accept(0).expect("new stream");
    let opened = measure(p, "session_open_record_1k", || {
        opener.open_record(&mut record).map(|r| r.is_some())
    });
    assert!(opened == Ok(true));
}

fn provisioning(p: &mut impl Platform, rng: &mut Stream) -> (DeviceSecrets, Vec<u8>) {
    let root = rng.array();
    let device = measure(p, "device_boot_derive_secrets", || {
        DeviceSecrets::from_root(&root)
    });

    let request = ProvisionRequest {
        unix_time: 1_797_000_000,
        owner: Fingerprint(rng.array()),
        ssid: Ssid::new(b"Attic Network").expect("valid"),
        wifi_secret: WifiSecret::new(b"correct horse battery staple").expect("valid"),
        hostname: Hostname::new("greenhouse-1").expect("valid"),
        lookup: None,
    };
    let mut frame = [0u8; MAX_REQUEST_FRAME_LEN];
    let (len, mut opener) =
        seal_request(device.pairing_code(), &request, rng, &mut frame).expect("sealed");
    let frame = frame[..len].to_vec();

    let (opened, mut sealer) =
        measure(p, "provision_open_request", || device.open_request(&frame)).expect("opens");
    assert!(opened == request);

    let status = ProvisionStatus::Joined {
        ipv4: [192, 0, 2, 1],
        port: 4433,
    };
    let reply = measure(p, "provision_seal_reply", || sealer.seal(&status, rng)).expect("sealed");
    assert!(opener.open(&reply) == Ok(status));
    (device, frame)
}

/// Uniform noise at roughly the level of a quiet room on a 16-bit microphone.
fn room_noise(rng: &mut Stream, samples: usize) -> Vec<i16> {
    (0..samples)
        .map(|_| ((rng.next() >> 48) as i16) / 128)
        .collect()
}

/// Feeds audio the way a microphone driver delivers it: 16-bit blocks.
fn feed(demod: &mut Demodulator, audio: &[i16]) -> Option<Vec<u8>> {
    let mut received = None;
    for block in audio.chunks(AUDIO_BLOCK) {
        demod.push_i16(block);
        while let Some(result) = demod.poll() {
            received = result.ok();
        }
    }
    received
}

fn modem(p: &mut impl Platform, rng: &mut Stream, device: &DeviceSecrets, frame: &[u8]) {
    // Listening to a room with nothing in it: what the device does for as
    // long as it sits in provisioning mode.
    let noise = room_noise(rng, AUDIO_RATE as usize / 2);
    let mut demod = Demodulator::new(AUDIO_RATE).expect("supported rate");
    // Warm up so buffers are allocated and the search is in steady state.
    feed(&mut demod, &noise);
    measure(p, "modem_listen_idle_500ms", || feed(&mut demod, &noise));

    // Receiving the provisioning request.
    let mut audio = room_noise(rng, AUDIO_RATE as usize / 10);
    let frame_start = audio.len();
    let mut tx = Modulator::new(AUDIO_RATE, frame)
        .expect("fits")
        .with_amplitude(0.5);
    while let Some(sample) = tx.next_i16() {
        audio.push(sample);
    }
    let frame_samples = audio.len() - frame_start;
    audio.extend(room_noise(rng, AUDIO_RATE as usize / 10));
    p.report(
        "info_request_audio_ms",
        frame_samples as u64 * 1000 / AUDIO_RATE as u64,
    );

    let mut demod = Demodulator::new(AUDIO_RATE).expect("supported rate");
    let heard =
        measure(p, "modem_receive_request", || feed(&mut demod, &audio)).expect("frame received");
    assert!(heard == frame);
    assert!(device.open_request(&heard).is_ok());

    // Sending the reply, as 16-bit samples for the amplifier.
    let reply = [0x5au8; hs_provision::REPLY_FRAME_LEN];
    let samples = measure(p, "modem_transmit_reply", || {
        let mut tx = Modulator::reply(AUDIO_RATE, &reply).expect("fits");
        let mut sink = 0i32;
        let mut count = 0u64;
        while let Some(sample) = tx.next_i16() {
            sink = sink.wrapping_add(i32::from(sample));
            count += 1;
        }
        black_box(sink);
        count
    });
    p.report("info_reply_audio_ms", samples * 1000 / AUDIO_RATE as u64);
}

/// Stream slots, per-stream buffer, sent-packet slots and datagram queue
/// sized for one WebTransport session, as in `crates/hs-device`.
type Conn<'a> = quic::Connection<'a, 16, 2048, 64, 4096>;

/// Moves datagrams between the two ends until neither has anything to send,
/// then fires whichever timer is due next (delayed acknowledgements, pacing,
/// loss probes). Returns the instructions spent inside the server, and
/// whether anything happened at all.
fn pump(
    p: &mut impl Platform,
    client: &mut Conn<'_>,
    server: &mut Conn<'_>,
    now: &mut u64,
) -> (u64, bool) {
    let mut server_cost = 0;
    let mut any = false;
    let mut buf = [0u8; 1500];
    loop {
        let mut progressed = false;
        *now += 200;
        let t = quic::Instant::from_micros(*now);
        while let Some(n) = client.poll_transmit(t, &mut buf) {
            progressed = true;
            let start = p.instructions();
            server.handle_datagram(t, &mut buf[..n]);
            server_cost += p.instructions() - start;
        }
        loop {
            let start = p.instructions();
            let sent = server.poll_transmit(t, &mut buf);
            server_cost += p.instructions() - start;
            let Some(n) = sent else { break };
            progressed = true;
            client.handle_datagram(t, &mut buf[..n]);
        }
        any |= progressed;
        if progressed {
            continue;
        }

        // Quiet: jump to the earliest timer, if one is set.
        let deadlines = [client.poll_timeout(), server.poll_timeout()];
        let Some(next) = deadlines.iter().flatten().map(|d| d.as_micros()).min() else {
            return (server_cost, any);
        };
        if next > *now + 2_000_000 {
            // Only idle timeouts remain.
            return (server_cost, any);
        }
        *now = (*now).max(next);
        let t = quic::Instant::from_micros(*now);
        if client.poll_timeout().is_some_and(|d| d <= t) {
            client.handle_timeout(t);
        }
        if server.poll_timeout().is_some_and(|d| d <= t) {
            let start = p.instructions();
            server.handle_timeout(t);
            server_cost += p.instructions() - start;
        }
        any = true;
    }
}

fn quic_layer(p: &mut impl Platform, rng: &mut Stream, called: &str) {
    static ALPN: [&[u8]; 1] = [b"h3"];
    let identity = loop {
        if let Some(id) = quic::Identity::from_p256_secret(&rng.array()) {
            break id;
        }
    };
    let pinned = [identity.spki_sha256()];
    let mut server_cfg = quic::Config::new(&ALPN);
    server_cfg.identity = Some(&identity);
    let mut client_cfg = quic::Config::new(&ALPN);
    client_cfg.peer_auth = quic::PeerAuth::Pinned(&pinned);

    let mut client = alloc::boxed::Box::new(Conn::new());
    let mut server = alloc::boxed::Box::new(Conn::new());
    let mut now = 1_000u64;
    let mut fill = |b: &mut [u8]| rng.fill(b);

    client
        .connect(&client_cfg, quic::Instant::from_micros(now), &mut fill)
        .expect("client starts");
    let mut buf = [0u8; 1500];
    let n = client
        .poll_transmit(quic::Instant::from_micros(now), &mut buf)
        .expect("client Initial");

    // The whole handshake as the device experiences it: everything the
    // server computes from the first packet until both sides are connected.
    let start = p.instructions();
    server
        .accept(
            &server_cfg,
            quic::Instant::from_micros(now),
            &mut buf[..n],
            None,
            &mut fill,
        )
        .expect("server accepts");
    let mut handshake = p.instructions() - start;
    handshake += pump(p, &mut client, &mut server, &mut now).0;

    let mut connected = false;
    while let Some(event) = client.poll_event() {
        connected |= matches!(event, quic::Event::Connected);
    }
    assert!(connected, "handshake did not complete");
    while server.poll_event().is_some() {}
    p.report(&format!("{called}_handshake_server"), handshake);

    // Bulk transfer in each direction: what QUIC's own encryption and
    // bookkeeping cost per kilobyte, on top of our inner encryption.
    const TOTAL: usize = 32 * 1024;
    let payload = vec![0xa5u8; 1024];
    let id = client.open_bidi().expect("stream");
    let (mut sent, mut received, mut echoed) = (0usize, 0usize, 0usize);
    let mut upload_cost = 0u64;
    let mut scratch = [0u8; 2048];
    while received < TOTAL {
        if sent < TOTAL {
            let chunk = payload.len().min(TOTAL - sent);
            sent += client
                .stream_write(id, &payload[..chunk], false)
                .unwrap_or(0);
        }
        upload_cost += pump(p, &mut client, &mut server, &mut now).0;
        let start = p.instructions();
        while server.poll_event().is_some() {}
        while let Ok((n, _)) = server.stream_read(id, &mut scratch) {
            if n == 0 {
                break;
            }
            received += n;
        }
        upload_cost += p.instructions() - start;
        while client.poll_event().is_some() {}
    }
    p.report(&format!("{called}_server_receive_32k"), upload_cost);

    let mut download_cost = 0u64;
    let mut written = 0usize;
    while echoed < TOTAL {
        let start = p.instructions();
        if written < TOTAL {
            let chunk = payload.len().min(TOTAL - written);
            written += server
                .stream_write(id, &payload[..chunk], false)
                .unwrap_or(0);
        }
        download_cost += p.instructions() - start;
        download_cost += pump(p, &mut client, &mut server, &mut now).0;
        while client.poll_event().is_some() {}
        while let Ok((n, _)) = client.stream_read(id, &mut scratch) {
            if n == 0 {
                break;
            }
            echoed += n;
        }
        while server.poll_event().is_some() {}
    }
    p.report(&format!("{called}_server_send_32k"), download_cost);

    // Pictures go as datagrams, each of which is a packet.
    while server.poll_event().is_some() {}
    let mut pictures_cost = 0u64;
    let (mut written, mut arrived) = (0usize, 0usize);
    let most = server.datagram_max_size().expect("datagrams");
    let piece = vec![0x5au8; most];
    while written < TOTAL || pump_left(&mut arrived, &mut client, &mut scratch) {
        let start = p.instructions();
        while written < TOTAL && server.datagram_send(&piece).is_ok() {
            written += most;
        }
        pictures_cost += p.instructions() - start;
        let (cost, any) = pump(p, &mut client, &mut server, &mut now);
        pictures_cost += cost;
        pump_left(&mut arrived, &mut client, &mut scratch);
        if !any {
            break;
        }
    }
    p.report(
        &format!("{called}_server_datagrams_32k"),
        pictures_cost * TOTAL as u64 / arrived as u64,
    );
}

/// Takes what datagrams have come. Returns whether there were any.
fn pump_left(arrived: &mut usize, client: &mut Conn<'_>, scratch: &mut [u8]) -> bool {
    let before = *arrived;
    while client.poll_event().is_some() {}
    while let Ok(n) = client.datagram_recv(scratch) {
        *arrived += n;
    }
    *arrived != before
}
