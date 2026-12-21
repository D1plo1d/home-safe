//! A whole node: it joins a tailnet through a control server made of
//! Tailscale's own pieces (its Noise responder and record codec, the `h2`
//! server), signs in, reads the map, then talks WireGuard and disco with a
//! peer that is Tailscale's own WireGuard and disco code.

use std::time::{Duration, Instant};

use bytes::BytesMut;
use hs_tailnet::crypto;
use hs_tailnet::node::{Action, Control, Keys, Node, Path};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::codec::{Decoder, Encoder};
use ts_control_noise::BiCodec;
use ts_keys::{DiscoPrivateKey, NodeKeyPair, NodePrivateKey, X25519KeyPair};
use ts_noise::ik::ReceivedHandshake;
use ts_packet::PacketMut;
use ts_tunnel::{Endpoint, PeerConfig, PeerId};

const SERVER: [u8; 32] = [51; 32];
const PEER_NODE: [u8; 32] = [52; 32];
const PEER_DISCO: [u8; 32] = [53; 32];
const DEVICE_IP: [u8; 4] = [100, 101, 7, 23];
const PEER_IP: [u8; 4] = [100, 64, 0, 5];

fn hex(k: &[u8]) -> String {
    k.iter().map(|b| format!("{b:02x}")).collect()
}

fn unbase64(s: &str) -> Vec<u8> {
    let a = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut bits, mut n, mut out) = (0u32, 0, vec![]);
    for c in s.bytes().filter(|&c| c != b'=') {
        bits = bits << 6 | a.iter().position(|&x| x == c).unwrap() as u32;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    out
}

async fn control_server(mut tcp: tokio::io::DuplexStream) {
    // The upgrade request and the Noise handshake.
    let mut head = vec![];
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tcp.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    assert!(head.starts_with("POST /ts2021 HTTP/1.1"));
    let b64 = head
        .lines()
        .find_map(|l| l.strip_prefix("X-Tailscale-Handshake: "))
        .unwrap();
    let init = unbase64(b64);
    let version = u16::from_be_bytes([init[0], init[1]]);
    let mut packet = init[5..].to_vec();
    let pair = X25519KeyPair {
        private: x25519_dalek::StaticSecret::from(SERVER),
        public: x25519_dalek::PublicKey::from(crypto::public(&SERVER)),
    };
    let received = ReceivedHandshake::new(
        &mut packet,
        format!("Tailscale Control Protocol v{version}").as_bytes(),
        &pair,
    )
    .unwrap();
    let mut resp = vec![0u8; ReceivedHandshake::RESP_SIZE];
    let session = received.finish(&mut resp);
    tcp.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\n\r\n").await.unwrap();
    tcp.write_all(&[2, 0, resp.len() as u8]).await.unwrap();
    tcp.write_all(&resp).await.unwrap();

    // Records between the TCP side and a plaintext pipe for HTTP/2.
    let (plain_server, mut plain_pump) = tokio::io::duplex(1 << 16);
    let codec = std::sync::Arc::new(std::sync::Mutex::new(BiCodec::from(session)));
    let (mut tcp_rd, mut tcp_wr) = tokio::io::split(tcp);
    let (mut pump_rd, mut pump_wr) = tokio::io::split(plain_pump_take(&mut plain_pump));
    let c1 = codec.clone();
    tokio::spawn(async move {
        let mut buf = BytesMut::new();
        loop {
            let mut chunk = [0u8; 4096];
            let n = tcp_rd.read(&mut chunk).await.unwrap();
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
            loop {
                let plain = c1.lock().unwrap().decode(&mut buf).unwrap();
                match plain {
                    Some(p) => pump_wr.write_all(&p).await.unwrap(),
                    None => break,
                }
            }
        }
    });
    tokio::spawn(async move {
        loop {
            let mut chunk = [0u8; 3000];
            let n = pump_rd.read(&mut chunk).await.unwrap();
            if n == 0 {
                return;
            }
            let mut out = BytesMut::new();
            codec.lock().unwrap().encode(&chunk[..n], &mut out).unwrap();
            tcp_wr.write_all(&out).await.unwrap();
        }
    });

    let mut conn = h2::server::handshake(plain_server).await.unwrap();
    let mut registers = 0;
    while let Some(request) = conn.accept().await {
        let (request, mut respond) = request.unwrap();
        let path = request.uri().path().to_string();
        let mut body = request.into_body();
        let mut got = vec![];
        while let Some(chunk) = body.data().await {
            got.extend_from_slice(&chunk.unwrap());
        }
        let got: serde_json::Value = serde_json::from_slice(&got).unwrap();
        let ok = http::Response::builder().status(200).body(()).unwrap();
        match path.as_str() {
            "/machine/register" => {
                registers += 1;
                assert!(got["NodeKey"].as_str().unwrap().starts_with("nodekey:"));
                let answer = if registers == 1 {
                    json!({"MachineAuthorized": false, "AuthURL": "https://login.example.com/a/abc123"})
                } else {
                    assert_eq!(got["Followup"], "https://login.example.com/a/abc123");
                    json!({"MachineAuthorized": true, "User": {"ID": 1}})
                };
                let mut send = respond.send_response(ok, false).unwrap();
                send.send_data(answer.to_string().into(), true).unwrap();
            }
            "/machine/map" => {
                assert_eq!(got["Stream"], true);
                assert_eq!(got["Compress"], "");
                let peer_node = hex(&crypto::public(&PEER_NODE));
                let peer_disco = hex(&crypto::public(&PEER_DISCO));
                let map = json!({
                    "Node": {"ID": 1, "Name": "greenhouse-1.tail1234.ts.net.", "Addresses": ["100.101.7.23/32", "fd7a:115c:a1e0::1/128"]},
                    "Peers": [{"ID": 7, "Key": format!("nodekey:{peer_node}"), "DiscoKey": format!("discokey:{peer_disco}"),
                               "Addresses": ["100.64.0.5/32"], "Endpoints": ["192.0.2.50:41641"], "HomeDERP": 1, "Online": true}],
                    "DERPMap": {"Regions": {"1": {"RegionID": 1, "Nodes": [{"Name": "1a", "RegionID": 1, "HostName": "derp1a.example.com", "IPv4": "198.51.100.1"}]}}}
                }).to_string();
                let mut framed = (map.len() as u32).to_le_bytes().to_vec();
                framed.extend_from_slice(map.as_bytes());
                let mut send = respond.send_response(ok, false).unwrap();
                send.send_data(framed.into(), false).unwrap();
                // The long poll stays open.
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    drop(send);
                });
            }
            other => panic!("unexpected {other}"),
        }
    }
}

// The pump end is used whole; this keeps the call site readable.
fn plain_pump_take(d: &mut tokio::io::DuplexStream) -> tokio::io::DuplexStream {
    std::mem::replace(d, tokio::io::duplex(1).0)
}

fn inner_packet(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let total = 28 + payload.len();
    let mut p = vec![
        0x45,
        0,
        (total >> 8) as u8,
        total as u8,
        0,
        0,
        0x40,
        0,
        64,
        17,
        0,
        0,
    ];
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(&sport.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    p
}

#[tokio::test]
async fn joins_a_tailnet_and_talks_with_a_peer() {
    let (device_side, server_side) = tokio::io::duplex(1 << 16);
    tokio::spawn(control_server(server_side));
    let keys = Keys {
        machine: [61; 32],
        node: [62; 32],
        disco: [63; 32],
    };
    let mut node = Box::new(Node::<16, 8>::new(keys, "greenhouse-1", 130, 443, None));
    println!("node state: {} bytes", std::mem::size_of::<Node<16, 8>>());
    let (mut rd, mut wr) = tokio::io::split(device_side);
    let mut out = vec![0u8; 8192];
    let n = node
        .control_start(
            "controlplane.example.com",
            &crypto::public(&SERVER),
            &[64; 32],
            &mut out,
        )
        .unwrap();
    wr.write_all(&out[..n]).await.unwrap();
    let mut buf = vec![0u8; 1460];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut saw_url = false;
    while node.map.peer_count == 0 {
        let n = tokio::time::timeout_at(deadline, rd.read(&mut buf))
            .await
            .expect("control answers")
            .unwrap();
        assert!(n > 0);
        // Pieces the size of TCP segments.
        let reply = node.control_bytes(&buf[..n], &mut out);
        wr.write_all(&out[..reply]).await.unwrap();
        assert_ne!(node.control, Control::Failed);
        if node.auth_url_len > 0 {
            saw_url = true;
        }
    }
    assert!(saw_url, "the sign-in address reached the device");
    assert_eq!(
        &node.auth_url[..node.auth_url_len as usize],
        b"https://login.example.com/a/abc123"
    );
    assert_eq!(node.control, Control::Mapped);
    assert_eq!(node.map.ipv4, Some(DEVICE_IP));
    assert_eq!(node.map.regions()[0].host(), "derp1a.example.com");

    // The peer, as Tailscale's WireGuard, opens a session and sends a
    // datagram to the device's server.
    let peer_pair = NodeKeyPair::from(NodePrivateKey::from(PEER_NODE));
    let mut peer = Endpoint::new(peer_pair);
    peer.upsert_peer(
        PeerId(1),
        PeerConfig {
            key: (*node.node_public()).into(),
            psk: [0; 32],
        },
    );
    let t0 = Instant::now();
    let phone = Path::Direct([192, 0, 2, 50], 41641);
    let datagram = inner_packet(PEER_IP, DEVICE_IP, 50000, 443, b"QUIC initial");
    let init = peer
        .send(t0, [(PeerId(1), vec![PacketMut::from(datagram)])])
        .to_peers
        .remove(&PeerId(1))
        .unwrap();
    let mut packet = init[0].as_ref().to_vec();
    let mut reply = vec![0u8; 1500];
    let action = node.receive(1, phone, &mut packet, &[65; 32], &mut reply);
    let Action::Send(path, n) = action else {
        panic!("{action:?}")
    };
    assert_eq!(path, phone);
    let data = peer
        .recv(t0, [PacketMut::from(reply[..n].to_vec())])
        .to_peers
        .remove(&PeerId(1))
        .unwrap();
    let mut packet = data[0].as_ref().to_vec();
    let action = node.receive(1, phone, &mut packet, &[66; 32], &mut reply);
    let Action::Inner {
        from,
        port,
        payload,
    } = action
    else {
        panic!("{action:?}")
    };
    assert_eq!((from, port), (PEER_IP, 50000));
    assert_eq!(&packet[payload], b"QUIC initial");

    // A datagram from a tailnet address that is not the peer's is dropped.
    let spoofed = inner_packet([100, 64, 0, 99], DEVICE_IP, 50000, 443, b"x");
    let data = peer
        .send(t0, [(PeerId(1), vec![PacketMut::from(spoofed)])])
        .to_peers
        .remove(&PeerId(1))
        .unwrap();
    let mut packet = data[0].as_ref().to_vec();
    assert_eq!(
        node.receive(1, phone, &mut packet, &[67; 32], &mut reply),
        Action::None
    );

    // The device answers.
    let mut send_buf = vec![0u8; 1500];
    let answer = b"QUIC handshake";
    send_buf[Node::<16, 8>::PAYLOAD_AT..Node::<16, 8>::PAYLOAD_AT + answer.len()]
        .copy_from_slice(answer);
    let action = node.send(
        2,
        1_766_000_000_000_000_000,
        PEER_IP,
        50000,
        answer.len(),
        &[68; 32],
        &mut send_buf,
    );
    let Action::Send(path, n) = action else {
        panic!("{action:?}")
    };
    assert_eq!(path, phone);
    let delivered = peer
        .recv(t0, [PacketMut::from(send_buf[..n].to_vec())])
        .to_local
        .remove(&PeerId(1))
        .unwrap();
    let ip = delivered[0].as_ref();
    assert_eq!(&ip[12..16], &DEVICE_IP);
    assert_eq!(&ip[16..20], &PEER_IP);
    assert_eq!(&ip[28..28 + answer.len()], answer);
    let sum: u32 = ip[..20]
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum();
    assert_eq!((sum & 0xffff) + (sum >> 16), 0xffff, "IPv4 header checksum");

    // Disco: the peer's ping gets a pong it can open.
    let theirs = DiscoPrivateKey::from(PEER_DISCO);
    let mut ping =
        ts_disco_protocol::Packet::vec_for_message(ts_disco_protocol::Ping::size_with_padding(0));
    ts_disco_protocol::Packet::init_from_bytes::<ts_disco_protocol::Ping>(&mut ping, |p| {
        p.tx_id = [9; 12];
        p.node_key = NodePrivateKey::from(PEER_NODE).public_key();
    })
    .unwrap()
    .encrypt_in_place(&theirs, &crypto::public(&[63; 32]).into(), [1; 24])
    .unwrap();
    let action = node.receive(3, phone, &mut ping, &[69; 32], &mut reply);
    let Action::Send(_, n) = action else {
        panic!("{action:?}")
    };
    let mut pong = reply[..n].to_vec();
    let plain = ts_disco_protocol::Packet::from_encrypted_bytes_mut(&mut pong)
        .unwrap()
        .decrypt_in_place(&theirs)
        .unwrap();
    let pong: &ts_disco_protocol::Pong = plain.as_msg().unwrap();
    assert_eq!(pong.tx_id, [9; 12]);
    assert_eq!(pong.src.socket_addr().to_string(), "192.0.2.50:41641");
}
