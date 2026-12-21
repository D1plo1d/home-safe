//! WireGuard against Tailscale's own Rust implementation (`ts_tunnel`),
//! with this crate answering and with it starting.

use std::time::Instant;

use hs_tailnet::{crypto, wg};
use ts_keys::{NodeKeyPair, NodePrivateKey};
use ts_packet::PacketMut;
use ts_tunnel::{Endpoint, PeerConfig, PeerId};

const NOW_NANOS: u64 = 1_766_000_000_000_000_000;

struct Ours {
    private: [u8; 32],
    public: [u8; 32],
}

fn setup() -> (Endpoint, Ours, [u8; 32]) {
    let ts_private: [u8; 32] = [7; 32];
    let pair = NodeKeyPair::from(NodePrivateKey::from(ts_private));
    let ts_public: [u8; 32] = pair.public.into();
    let ours_private = [9u8; 32];
    let ours = Ours {
        private: ours_private,
        public: crypto::public(&ours_private),
    };
    let mut endpoint = Endpoint::new(pair);
    endpoint.upsert_peer(
        PeerId(1),
        PeerConfig {
            key: ours.public.into(),
            psk: [0; 32],
        },
    );
    (endpoint, ours, ts_public)
}

fn only(mut map: std::collections::HashMap<PeerId, Vec<PacketMut>>) -> Vec<Vec<u8>> {
    map.remove(&PeerId(1))
        .unwrap_or_default()
        .into_iter()
        .map(|p| p.as_ref().to_vec())
        .collect()
}

/// A payload padded the way a WireGuard sender pads, then encrypted.
fn seal(session: &mut wg::Session, payload: &[u8]) -> Vec<u8> {
    let mut buf =
        vec![0u8; wg::DATA_HEADER + payload.len().next_multiple_of(16) + wg::DATA_TRAILER];
    buf[wg::DATA_HEADER..wg::DATA_HEADER + payload.len()].copy_from_slice(payload);
    let n = session.seal(&mut buf, payload.len()).unwrap();
    buf.truncate(n);
    buf
}

#[test]
fn answers_tailscale() {
    let (mut ts, ours, _) = setup();
    let t0 = Instant::now();
    let sent = ts.send(
        t0,
        [(PeerId(1), vec![PacketMut::from(b"hello device".to_vec())])],
    );
    let packets = only(sent.to_peers);
    assert_eq!(packets.len(), 1, "a handshake initiation first");
    let received = wg::receive_initiation(&ours.private, &ours.public, &packets[0])
        .expect("initiation checks");
    let mut response = [0u8; wg::RESP_LEN];
    let keys = wg::respond(received, &[3; 32], 0x1234, &mut response);
    let mut session = wg::Session::new(keys, 0);
    let after = ts.recv(t0, [PacketMut::from(response.to_vec())]);
    let data = only(after.to_peers);
    assert_eq!(data.len(), 1, "the queued packet follows the handshake");
    let mut packet = data[0].clone();
    assert_eq!(wg::receiver_index(&packet), Some(0x1234));
    let range = session.open(&mut packet).expect("decrypts");
    assert_eq!(&packet[range.start..range.start + 12], b"hello device");
    // Replays are refused.
    assert!(session.open(&mut data[0].clone()).is_none());

    let reply = seal(&mut session, b"hello phone");
    let delivered = only(ts.recv(t0, [PacketMut::from(reply)]).to_local);
    assert_eq!(delivered.len(), 1);
    assert_eq!(&delivered[0][..11], b"hello phone");
}

#[test]
fn starts_with_tailscale() {
    let (mut ts, ours, ts_public) = setup();
    let t0 = Instant::now();
    let mut init = [0u8; wg::INIT_LEN];
    let sent = wg::initiate(
        &ours.private,
        &ts_public,
        &[5; 32],
        0x77,
        NOW_NANOS,
        &mut init,
    );
    let answer = only(ts.recv(t0, [PacketMut::from(init.to_vec())]).to_peers);
    assert_eq!(answer.len(), 1, "a handshake response");
    let keys = wg::receive_response(sent, &ours.private, &ours.public, &answer[0])
        .expect("response checks");
    let mut session = wg::Session::new(keys, 0);
    let packet = seal(&mut session, b"from the device");
    let delivered = only(ts.recv(t0, [PacketMut::from(packet)]).to_local);
    assert_eq!(&delivered[0][..15], b"from the device");
    let back = only(
        ts.send(
            t0,
            [(PeerId(1), vec![PacketMut::from(b"and back".to_vec())])],
        )
        .to_peers,
    );
    let mut back = back[0].clone();
    let range = session.open(&mut back).unwrap();
    assert_eq!(&back[range.start..range.start + 8], b"and back");
}

#[test]
fn refuses_initiations_for_someone_else() {
    let (mut ts, _ours, _) = setup();
    let packets = only(
        ts.send(
            Instant::now(),
            [(PeerId(1), vec![PacketMut::from(vec![1; 4])])],
        )
        .to_peers,
    );
    let other = [11u8; 32];
    assert!(wg::receive_initiation(&other, &crypto::public(&other), &packets[0]).is_none());
}
