//! Disco messages against Tailscale's own Rust implementation.

use hs_tailnet::{crypto, disco};
use ts_disco_protocol::{Packet, Ping, Pong};
use ts_keys::{DiscoPrivateKey, NodePublicKey};

#[test]
fn reads_a_tailscale_ping_and_answers_with_a_pong() {
    let theirs = DiscoPrivateKey::from([21u8; 32]);
    let their_public: [u8; 32] = theirs.public_key().into();
    let ours = [22u8; 32];
    let our_public = crypto::public(&ours);

    let mut buf = Packet::vec_for_message(Ping::size_with_padding(0));
    let packet = Packet::init_from_bytes::<Ping>(&mut buf, |ping| {
        ping.tx_id = [1; 12];
        ping.node_key = NodePublicKey::from([2u8; 32]);
    })
    .unwrap();
    packet
        .encrypt_in_place(&theirs, &our_public.into(), [3; 24])
        .unwrap();

    assert!(disco::is_disco(&buf));
    assert_eq!(disco::sender(&buf), Some(their_public));
    let key = crypto::box_key(&ours, &their_public);
    let message = disco::open(&key, &mut buf).expect("opens");
    assert_eq!(
        message,
        disco::Message::Ping {
            tx: [1; 12],
            node_key: [2; 32]
        }
    );

    let mut out = [0u8; 200];
    let pong = disco::Message::Pong {
        tx: [1; 12],
        ip: disco::mapped([192, 0, 2, 7]),
        port: 41641,
    };
    let n = disco::seal(&key, &our_public, &[4; 24], &pong, &mut out).unwrap();
    let mut back = out[..n].to_vec();
    let encrypted = Packet::from_encrypted_bytes_mut(&mut back).unwrap();
    let plain = encrypted
        .decrypt_in_place(&theirs)
        .expect("Tailscale opens it");
    let pong: &Pong = plain.as_msg().unwrap();
    assert_eq!(pong.tx_id, [1; 12]);
    assert_eq!(pong.src.socket_addr().to_string(), "192.0.2.7:41641");
}

#[test]
fn refuses_a_tampered_packet() {
    let ours = [22u8; 32];
    let theirs = [23u8; 32];
    let key = crypto::box_key(&ours, &crypto::public(&theirs));
    let mut out = [0u8; 200];
    let n = disco::seal(
        &key,
        &crypto::public(&theirs),
        &[0; 24],
        &disco::Message::Ping {
            tx: [9; 12],
            node_key: [8; 32],
        },
        &mut out,
    )
    .unwrap();
    out[n - 1] ^= 1;
    assert!(disco::open(&key, &mut out[..n]).is_none());
}
