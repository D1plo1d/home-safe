//! The session handshake and record layer, including what an attacker in
//! the middle of the transport can and cannot do.

use hs_crypto::Entropy;
use hs_crypto::identity::{Fingerprint, IdentityPublic, IdentitySecret};
use hs_session::{
    CLIENT_FINISH_LEN, CLIENT_HELLO_LEN, ClientHandshake, DEVICE_REPLY_LEN, Error, Session,
    client_start, device_accept,
};

fn entropy(seed: u64) -> impl Entropy {
    let mut state = seed;
    move |dest: &mut [u8]| {
        for b in dest {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *b = (z ^ (z >> 31)) as u8;
        }
    }
}

struct World {
    device: IdentitySecret,
    device_public: IdentityPublic,
    device_fingerprint: Fingerprint,
    user: IdentitySecret,
    user_fingerprint: Fingerprint,
}

fn world() -> World {
    let device = IdentitySecret::from_seed([1; 64]);
    let user = IdentitySecret::from_seed([2; 64]);
    World {
        device_public: device.public(),
        device_fingerprint: device.public().fingerprint(),
        user_fingerprint: user.public().fingerprint(),
        device,
        user,
    }
}

fn hello(w: &World, seed: u64) -> (ClientHandshake, Box<[u8; CLIENT_HELLO_LEN]>) {
    let mut hello = Box::new([0u8; CLIENT_HELLO_LEN]);
    let pending = client_start(&w.device_public, &w.user, &mut entropy(seed), &mut hello);
    (pending, hello)
}

/// Runs a complete, honest handshake.
fn connect(w: &World, seed: u64) -> (Session, Session) {
    let (pending, hello) = hello(w, seed);
    let mut reply = [0u8; DEVICE_REPLY_LEN];
    let answered = device_accept(
        &w.device,
        &w.device_fingerprint,
        |user| *user == w.user_fingerprint,
        &hello,
        &mut entropy(seed + 1),
        &mut reply,
    )
    .unwrap();
    let (client, finish) = pending.finish(&w.user, &reply).unwrap();
    let (device, who) = answered.finish(&finish).unwrap();
    assert_eq!(who, w.user_fingerprint);
    (client, device)
}

#[test]
fn handshake_then_streams_both_ways() {
    let w = world();
    let (client, device) = connect(&w, 10);

    let (mut c_seal, mut c_open) = client.stream(4);
    let (mut d_seal, mut d_open) = device.stream(4);
    for message in [&b"turn on the light"[..], b"", b"and again"] {
        let mut record = message.to_vec();
        let tag = c_seal.seal(&mut record);
        assert!(message.is_empty() || record != message);
        d_open.open(&mut record, &tag).unwrap();
        assert_eq!(record, message);

        let mut record = message.to_vec();
        let tag = d_seal.seal(&mut record);
        c_open.open(&mut record, &tag).unwrap();
        assert_eq!(record, message);
    }
}

#[test]
fn streams_and_sessions_do_not_mix() {
    let w = world();
    let (client, device) = connect(&w, 10);
    let (other_client, _) = connect(&w, 20);

    let mut record = *b"for stream four";
    let tag = client.stream(4).0.seal(&mut record);
    // Another stream, the same stream in the other direction, and the same
    // stream of another session all refuse it.
    for mut opener in [
        device.stream(8).1,
        client.stream(4).1,
        other_client.stream(4).1,
    ] {
        let mut copy = record;
        assert_eq!(opener.open(&mut copy, &tag), Err(Error::BadRecord));
    }
    let mut copy = record;
    device.stream(4).1.open(&mut copy, &tag).unwrap();
    assert_eq!(&copy, b"for stream four");
}

#[test]
fn stream_records_cannot_be_dropped_reordered_or_replayed() {
    let w = world();
    let (client, device) = connect(&w, 10);
    let (mut seal, _) = client.stream(0);
    let mut first = *b"one";
    let t1 = seal.seal(&mut first);
    let mut second = *b"two";
    let t2 = seal.seal(&mut second);

    let (_, mut open) = device.stream(0);
    // Second before first: refused.
    assert_eq!(open.open(&mut second.clone(), &t2), Err(Error::BadRecord));
    open.open(&mut first.clone(), &t1).unwrap();
    // The first again: refused. Then the second, in its place: accepted.
    assert_eq!(open.open(&mut first.clone(), &t1), Err(Error::BadRecord));
    open.open(&mut second, &t2).unwrap();
    assert_eq!(&second, b"two");
}

#[test]
fn datagrams_tolerate_loss_and_reordering_but_not_replay() {
    let w = world();
    let (client, device) = connect(&w, 10);
    let (mut seal, _) = client.datagrams();
    let (_, mut open) = device.datagrams();

    let sealed: Vec<_> = (0..200u32)
        .map(|i| {
            let mut d = i.to_le_bytes();
            let (number, tag) = seal.seal(&mut d);
            assert_eq!(number, u64::from(i));
            (number, d, tag)
        })
        .collect();
    let mut try_open = |i: usize| {
        let (number, mut d, tag) = sealed[i];
        open.open(number, &mut d, &tag)
            .map(|()| u32::from_le_bytes(d))
    };

    assert_eq!(try_open(0), Ok(0));
    assert_eq!(try_open(2), Ok(2));
    assert_eq!(try_open(1), Ok(1)); // late, but new
    assert_eq!(try_open(1), Err(Error::BadRecord)); // replay
    assert_eq!(try_open(2), Err(Error::BadRecord));
    assert_eq!(try_open(100), Ok(100)); // a big jump forward
    assert_eq!(try_open(100), Err(Error::BadRecord));
    assert_eq!(try_open(30), Err(Error::BadRecord)); // 70 behind: too old
    assert_eq!(try_open(40), Ok(40)); // 60 behind: still in the window
    assert_eq!(try_open(40), Err(Error::BadRecord));
    assert_eq!(try_open(199), Ok(199));
    assert_eq!(try_open(136), Ok(136)); // exactly 63 behind
    assert_eq!(try_open(135), Err(Error::BadRecord)); // exactly 64 behind
}

#[test]
fn a_forged_datagram_does_not_block_the_real_one() {
    let w = world();
    let (client, device) = connect(&w, 10);
    let (mut seal, _) = client.datagrams();
    let (_, mut open) = device.datagrams();
    let mut real = *b"real";
    let (number, tag) = seal.seal(&mut real);

    let mut forged = *b"fake";
    assert_eq!(open.open(number, &mut forged, &tag), Err(Error::BadRecord));
    assert_eq!(
        open.open(number + 50, &mut real.clone(), &tag),
        Err(Error::BadRecord)
    );
    open.open(number, &mut real, &tag).unwrap();
    assert_eq!(&real, b"real");
}

#[test]
fn a_user_who_is_not_enrolled_is_refused() {
    let w = world();
    let (_, hello) = hello(&w, 10);
    let mut reply = [0u8; DEVICE_REPLY_LEN];
    let result = device_accept(
        &w.device,
        &w.device_fingerprint,
        |_| false,
        &hello,
        &mut entropy(11),
        &mut reply,
    );
    assert_eq!(result.err(), Some(Error::Rejected));
    assert_eq!(reply, [0u8; DEVICE_REPLY_LEN], "nothing is sent back");
}

/// Someone who knows an enrolled user's public key, but not their secret,
/// can get the device to answer, and no further.
#[test]
fn knowing_a_users_public_key_is_not_enough() {
    let w = world();
    let thief = IdentitySecret::from_seed([9; 64]);
    // The hello only uses the victim's public key, so the thief can build it.
    let (pending, hello) = hello(&w, 10);
    let mut reply = [0u8; DEVICE_REPLY_LEN];
    let answered = device_accept(
        &w.device,
        &w.device_fingerprint,
        |user| *user == w.user_fingerprint,
        &hello,
        &mut entropy(11),
        &mut reply,
    )
    .unwrap();
    assert_eq!(answered.claimed_client(), w.user_fingerprint);

    // Without the victim's secret the reply cannot be opened...
    assert_eq!(pending.finish(&thief, &reply).err(), Some(Error::Rejected));
    // ...and the device accepts no guess at the final message.
    assert_eq!(
        answered.finish(&[0u8; CLIENT_FINISH_LEN]).err(),
        Some(Error::Rejected)
    );
}

/// The outer transport is not trusted. Whoever sits in it and pretends to
/// be the device cannot answer a hello.
#[test]
fn an_impostor_device_cannot_answer() {
    let w = world();
    let impostor = IdentitySecret::from_seed([7; 64]);
    let (pending, hello) = hello(&w, 10);

    // The impostor cannot even read who is calling.
    let mut reply = [0u8; DEVICE_REPLY_LEN];
    let result = device_accept(
        &impostor,
        &w.device_fingerprint,
        |_| true,
        &hello,
        &mut entropy(11),
        &mut reply,
    );
    assert_eq!(result.err(), Some(Error::Rejected));

    // And whatever it makes up, the client refuses.
    entropy(12).fill(&mut reply);
    assert_eq!(pending.finish(&w.user, &reply).err(), Some(Error::Rejected));
}

/// A client that was given the wrong device key (say, by a tampered
/// connection record) does not end up talking to the real device.
#[test]
fn a_client_with_the_wrong_device_key_is_refused() {
    let w = world();
    let other = IdentitySecret::from_seed([7; 64]).public();
    let mut hello = Box::new([0u8; CLIENT_HELLO_LEN]);
    client_start(&other, &w.user, &mut entropy(10), &mut hello);
    let mut reply = [0u8; DEVICE_REPLY_LEN];
    let result = device_accept(
        &w.device,
        &w.device_fingerprint,
        |_| true,
        &hello,
        &mut entropy(11),
        &mut reply,
    );
    assert_eq!(result.err(), Some(Error::Rejected));
}

/// Flip bits throughout all three messages. No altered handshake may end
/// with both sides holding a session.
#[test]
fn tampering_anywhere_breaks_the_handshake() {
    let w = world();
    let accept = |hello: &[u8; CLIENT_HELLO_LEN], reply: &mut [u8; DEVICE_REPLY_LEN]| {
        device_accept(
            &w.device,
            &w.device_fingerprint,
            |user| *user == w.user_fingerprint,
            hello,
            &mut entropy(11),
            reply,
        )
    };

    // The hello.
    for bit in (0..CLIENT_HELLO_LEN * 8).step_by(211) {
        let (pending, mut hello) = hello(&w, 10);
        hello[bit / 8] ^= 1 << (bit % 8);
        let mut reply = [0u8; DEVICE_REPLY_LEN];
        if let Ok(answered) = accept(&hello, &mut reply) {
            // The device may answer (a changed one-time key is still a
            // key), but the client must then refuse the reply, and the
            // device must not accept a guess.
            assert!(pending.finish(&w.user, &reply).is_err(), "hello bit {bit}");
            assert!(answered.finish(&[0u8; CLIENT_FINISH_LEN]).is_err());
        }
    }
    // The reply.
    for bit in (0..DEVICE_REPLY_LEN * 8).step_by(131) {
        let (pending, hello) = hello(&w, 10);
        let mut reply = [0u8; DEVICE_REPLY_LEN];
        accept(&hello, &mut reply).unwrap();
        reply[bit / 8] ^= 1 << (bit % 8);
        assert!(pending.finish(&w.user, &reply).is_err(), "reply bit {bit}");
    }
    // The finish.
    for bit in 0..CLIENT_FINISH_LEN * 8 {
        let (pending, hello) = hello(&w, 10);
        let mut reply = [0u8; DEVICE_REPLY_LEN];
        let answered = accept(&hello, &mut reply).unwrap();
        let (_, mut finish) = pending.finish(&w.user, &reply).unwrap();
        finish[bit / 8] ^= 1 << (bit % 8);
        assert!(answered.finish(&finish).is_err(), "finish bit {bit}");
    }
}

#[test]
fn unknown_versions_are_refused() {
    let w = world();
    let (_, mut hello) = hello(&w, 10);
    hello[0] = 2;
    let mut reply = [0u8; DEVICE_REPLY_LEN];
    let result = device_accept(
        &w.device,
        &w.device_fingerprint,
        |_| true,
        &hello,
        &mut entropy(11),
        &mut reply,
    );
    assert_eq!(result.err(), Some(Error::Rejected));
}

#[test]
fn message_sizes() {
    assert_eq!(CLIENT_HELLO_LEN, 3473);
    assert_eq!(DEVICE_REPLY_LEN, 2192);
    assert_eq!(CLIENT_FINISH_LEN, 16);
}
