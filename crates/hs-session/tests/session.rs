//! The session handshake and record layer, including what an attacker in
//! the middle of the transport can and cannot do.

use hs_crypto::Entropy;
use hs_crypto::identity::{Fingerprint, IdentityPublic, IdentitySecret};
use hs_session::{
    CLIENT_FINISH_LEN, CLIENT_HELLO_LEN, ClientHandshake, DATAGRAM_OVERHEAD, DEVICE_REPLY_LEN,
    Error, MAX_RECORD_LEN, Opener, RECORD_OVERHEAD, STREAM_HEADER_LEN, Sealer, Session, StreamKind,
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

/// Seals one record into a fresh buffer.
fn sealed(sealer: &mut Sealer, content: &[u8], last: bool) -> Vec<u8> {
    let mut out = vec![0u8; content.len() + RECORD_OVERHEAD];
    let n = sealer.seal_record(content, last, &mut out).unwrap();
    assert_eq!(n, out.len());
    out
}

/// Opens one whole record and returns its content and whether it was last.
fn opened(opener: &mut Opener, record: &[u8]) -> Result<(Vec<u8>, bool), Error> {
    let mut bytes = record.to_vec();
    let record = opener.open_record(&mut bytes)?.expect("a whole record");
    assert_eq!(record.consumed, bytes_len(record.content) + RECORD_OVERHEAD);
    Ok((record.content.to_vec(), record.last))
}

fn bytes_len(b: &[u8]) -> usize {
    b.len()
}

#[test]
fn handshake_then_streams_both_ways() {
    let w = world();
    let (mut client, mut device) = connect(&w, 10);

    // The client opens a stream; its header tells the device which.
    let (header, mut c_seal, mut c_open) = client.streams.open();
    let (kind, used) = StreamKind::parse(&header).unwrap().unwrap();
    assert_eq!((kind, used), (StreamKind::Records(0), STREAM_HEADER_LEN));
    let (mut d_seal, mut d_open) = device.streams.accept(0).unwrap();

    for message in [&b"turn on the light"[..], b"", b"and again"] {
        let record = sealed(&mut c_seal, message, false);
        assert!(message.is_empty() || !record.windows(message.len()).any(|w| w == message));
        assert_eq!(
            opened(&mut d_open, &record).unwrap(),
            (message.to_vec(), false)
        );

        let record = sealed(&mut d_seal, message, false);
        assert_eq!(
            opened(&mut c_open, &record).unwrap(),
            (message.to_vec(), false)
        );
    }

    // And the device opens one of its own, also numbered zero, with
    // different keys.
    let (header, mut d2_seal, _) = device.streams.open();
    assert_eq!(
        StreamKind::parse(&header).unwrap().unwrap().0,
        StreamKind::Records(0)
    );
    let (_, mut c2_open) = client.streams.accept(0).unwrap();
    let record = sealed(&mut d2_seal, b"from the device", true);
    assert_eq!(opened(&mut c_open, &record), Err(Error::BadRecord));
    assert_eq!(
        opened(&mut c2_open, &record).unwrap(),
        (b"from the device".to_vec(), true)
    );
}

#[test]
fn stream_headers() {
    assert_eq!(StreamKind::parse(&[]), Ok(None));
    assert_eq!(
        StreamKind::parse(&StreamKind::HANDSHAKE_HEADER),
        Ok(Some((StreamKind::Handshake, 1)))
    );
    assert_eq!(
        StreamKind::parse(&[0, 0xff, 0xff]),
        Ok(Some((StreamKind::Handshake, 1)))
    );

    let w = world();
    let (mut client, _) = connect(&w, 10);
    client.streams.open();
    let (header, ..) = client.streams.open();
    assert_eq!(header, [1, 0, 0, 0, 0, 0, 0, 0, 1]);
    // Arriving a byte at a time.
    for n in 1..STREAM_HEADER_LEN {
        assert_eq!(StreamKind::parse(&header[..n]), Ok(None));
    }
    let mut with_data = header.to_vec();
    with_data.extend_from_slice(b"records follow");
    assert_eq!(
        StreamKind::parse(&with_data),
        Ok(Some((StreamKind::Records(1), STREAM_HEADER_LEN)))
    );
    assert_eq!(
        StreamKind::parse(&StreamKind::IDENTITY_HEADER),
        Ok(Some((StreamKind::Identity, 1)))
    );
    assert_eq!(
        StreamKind::parse(&StreamKind::PROVISION_HEADER),
        Ok(Some((StreamKind::Provision, 1)))
    );
    assert_eq!(StreamKind::parse(&[4, 0, 0]), Err(Error::BadRecord));
}

#[test]
fn streams_and_sessions_do_not_mix() {
    let w = world();
    let (mut client, mut device) = connect(&w, 10);
    let (mut other_client, mut other_device) = connect(&w, 20);

    let (_, mut seal_0, mut back_0) = client.streams.open();
    let (_, _seal_1, _) = client.streams.open();
    let record = sealed(&mut seal_0, b"for stream zero", false);

    // Another stream of the same session.
    let (_, mut open_1) = device.streams.accept(1).unwrap();
    assert_eq!(opened(&mut open_1, &record), Err(Error::BadRecord));
    // The same stream, in the other direction.
    assert_eq!(opened(&mut back_0, &record), Err(Error::BadRecord));
    // The same stream number in another session.
    let (_, mut elsewhere) = other_device.streams.accept(0).unwrap();
    assert_eq!(opened(&mut elsewhere, &record), Err(Error::BadRecord));
    let (_, _, mut elsewhere) = other_client.streams.open();
    assert_eq!(opened(&mut elsewhere, &record), Err(Error::BadRecord));

    let (_, mut open_0) = device.streams.accept(0).unwrap();
    assert_eq!(opened(&mut open_0, &record).unwrap().0, b"for stream zero");
}

#[test]
fn stream_records_cannot_be_dropped_reordered_or_replayed() {
    let w = world();
    let (mut client, mut device) = connect(&w, 10);
    let (_, mut seal, _) = client.streams.open();
    let first = sealed(&mut seal, b"one", false);
    let second = sealed(&mut seal, b"two", false);

    let (_, mut open) = device.streams.accept(0).unwrap();
    // Second before first: refused.
    assert_eq!(opened(&mut open, &second), Err(Error::BadRecord));
    assert_eq!(opened(&mut open, &first).unwrap().0, b"one");
    // The first again: refused. Then the second, in its place: accepted.
    assert_eq!(opened(&mut open, &first), Err(Error::BadRecord));
    assert_eq!(opened(&mut open, &second).unwrap().0, b"two");
}

#[test]
fn a_whole_stream_cannot_be_played_back() {
    let w = world();
    let (mut client, mut device) = connect(&w, 10);
    for _ in 0..200 {
        client.streams.open();
    }
    let mut accept = |number| device.streams.accept(number).map(|_| ());

    assert_eq!(accept(0), Ok(()));
    assert_eq!(accept(0), Err(Error::BadRecord)); // the recording, played again
    assert_eq!(accept(2), Ok(()));
    assert_eq!(accept(1), Ok(())); // streams may arrive out of order
    assert_eq!(accept(1), Err(Error::BadRecord));
    assert_eq!(accept(100), Ok(()));
    assert_eq!(accept(37), Ok(())); // 63 behind
    assert_eq!(accept(36), Err(Error::BadRecord)); // 64 behind: too old to track
    assert_eq!(accept(100), Err(Error::BadRecord));
}

#[test]
fn a_stream_cut_short_is_noticed() {
    let w = world();
    let (mut client, mut device) = connect(&w, 10);
    let (_, mut seal, _) = client.streams.open();
    let (_, mut open) = device.streams.accept(0).unwrap();

    let first = sealed(&mut seal, b"unlock the door, then", false);
    let last = sealed(&mut seal, b"lock it again", true);

    assert!(!opened(&mut open, &first).unwrap().1);
    // The transport says the stream is over, but the sender never said so.
    assert_eq!(open.end_of_stream(), Err(Error::Truncated));
    assert_eq!(
        opened(&mut open, &last).unwrap(),
        (b"lock it again".to_vec(), true)
    );
    assert_eq!(open.end_of_stream(), Ok(()));

    // Nothing is accepted after the final record.
    let extra = sealed(&mut seal, b"more", false);
    assert_eq!(opened(&mut open, &extra), Err(Error::BadRecord));
}

#[test]
fn the_last_record_mark_cannot_be_added_or_removed() {
    let w = world();
    let (mut client, mut device) = connect(&w, 10);
    let (_, mut seal, _) = client.streams.open();
    let (_, mut open) = device.streams.accept(0).unwrap();

    let mut record = sealed(&mut seal, b"not the end", false);
    record[0] ^= 0x80;
    assert_eq!(opened(&mut open, &record), Err(Error::BadRecord));
    record[0] ^= 0x80;
    assert!(!opened(&mut open, &record).unwrap().1);

    let mut record = sealed(&mut seal, b"the end", true);
    record[0] ^= 0x80;
    assert_eq!(opened(&mut open, &record), Err(Error::BadRecord));
}

#[test]
fn records_arrive_in_arbitrary_pieces() {
    let w = world();
    let (mut client, mut device) = connect(&w, 10);
    let (_, mut seal, _) = client.streams.open();
    let (_, mut open) = device.streams.accept(0).unwrap();

    let messages: Vec<Vec<u8>> = [0usize, 1, 17, 300, MAX_RECORD_LEN]
        .iter()
        .map(|&n| (0..n).map(|i| (i * 7 + n) as u8).collect())
        .collect();
    let mut wire = Vec::new();
    for (i, message) in messages.iter().enumerate() {
        wire.extend(sealed(&mut seal, message, i + 1 == messages.len()));
    }

    // Deliver in pieces of awkward sizes, as a transport would.
    let mut buffered = Vec::new();
    let mut received = Vec::new();
    for piece in wire.chunks(113) {
        buffered.extend_from_slice(piece);
        while let Some(record) = open.open_record(&mut buffered).unwrap() {
            received.push((record.content.to_vec(), record.last));
            let consumed = record.consumed;
            buffered.drain(..consumed);
        }
    }
    assert!(buffered.is_empty());
    assert_eq!(received.len(), messages.len());
    for (i, (content, last)) in received.iter().enumerate() {
        assert_eq!(content, &messages[i]);
        assert_eq!(*last, i + 1 == messages.len());
    }
    assert_eq!(open.end_of_stream(), Ok(()));
}

#[test]
fn record_size_limits() {
    let w = world();
    let (mut client, mut device) = connect(&w, 10);
    let (_, mut seal, _) = client.streams.open();
    let (_, mut open) = device.streams.accept(0).unwrap();

    let mut out = vec![0u8; MAX_RECORD_LEN + RECORD_OVERHEAD + 10];
    let too_long = vec![0u8; MAX_RECORD_LEN + 1];
    assert_eq!(
        seal.seal_record(&too_long, false, &mut out),
        Err(Error::TooLong)
    );
    assert_eq!(
        seal.seal_record(b"abc", false, &mut out[..20]),
        Err(Error::TooLong)
    );
    // A refused record uses up nothing: the next one is still in sequence.
    let n = seal.seal_record(b"abc", false, &mut out).unwrap();
    assert_eq!(n, 3 + RECORD_OVERHEAD);
    assert_eq!(opened(&mut open, &out[..n]).unwrap().0, b"abc");

    // A header that claims more than a record may hold is refused at once,
    // before any more of it has to be buffered.
    let claimed = (MAX_RECORD_LEN as u16 + 1).to_be_bytes();
    assert_eq!(
        open.open_record(&mut claimed.clone()).err(),
        Some(Error::BadRecord)
    );
    // An incomplete header or record is simply not ready.
    assert_eq!(open.open_record(&mut [0u8; 1]), Ok(None));
    assert_eq!(open.open_record(&mut [0, 5, 1, 2]), Ok(None));
}

#[test]
fn datagrams_tolerate_loss_and_reordering_but_not_replay() {
    let w = world();
    let (mut client, mut device) = connect(&w, 10);

    let sealed: Vec<Vec<u8>> = (0..200u32)
        .map(|i| {
            let mut out = vec![0u8; 4 + DATAGRAM_OVERHEAD];
            let n = client
                .datagrams_out
                .seal_datagram(&i.to_le_bytes(), &mut out)
                .unwrap();
            assert_eq!(n, out.len());
            assert_eq!(out[..8], u64::from(i).to_be_bytes());
            out
        })
        .collect();
    let mut try_open = |i: usize| {
        let mut datagram = sealed[i].clone();
        device
            .datagrams_in
            .open_datagram(&mut datagram)
            .map(|content| u32::from_le_bytes(content.try_into().unwrap()))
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
    let (mut client, mut device) = connect(&w, 10);
    let mut real = [0u8; 4 + DATAGRAM_OVERHEAD];
    client
        .datagrams_out
        .seal_datagram(b"real", &mut real)
        .unwrap();

    let mut forged = real;
    forged[10] ^= 1;
    assert_eq!(
        device.datagrams_in.open_datagram(&mut forged),
        Err(Error::BadRecord)
    );
    // The right contents under a number from the future.
    let mut renumbered = real;
    renumbered[7] = 50;
    assert_eq!(
        device.datagrams_in.open_datagram(&mut renumbered),
        Err(Error::BadRecord)
    );
    // Too short to be a datagram at all.
    assert_eq!(
        device
            .datagrams_in
            .open_datagram(&mut [0u8; DATAGRAM_OVERHEAD - 1]),
        Err(Error::BadRecord)
    );
    assert_eq!(
        device.datagrams_in.open_datagram(&mut real).unwrap(),
        b"real"
    );

    // Datagrams do not cross directions.
    let mut back = [0u8; 4 + DATAGRAM_OVERHEAD];
    device
        .datagrams_out
        .seal_datagram(b"back", &mut back)
        .unwrap();
    assert_eq!(
        device.datagrams_in.open_datagram(&mut back.clone()),
        Err(Error::BadRecord)
    );
    assert_eq!(
        client.datagrams_in.open_datagram(&mut back).unwrap(),
        b"back"
    );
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
