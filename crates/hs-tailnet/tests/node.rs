//! A whole node: it joins a tailnet through a control server made of
//! Tailscale's own pieces (its Noise responder and record codec, the `h2`
//! server), signs in, reads the map, then talks WireGuard and disco with a
//! peer that is Tailscale's own WireGuard and disco code: directly, and
//! through a DERP relay behind rustls.

// Ring without post-quantum key exchange is fine for a test server.
#![allow(deprecated)]

use std::time::{Duration, Instant};

use bytes::BytesMut;
use hs_tailnet::crypto;
use hs_tailnet::node::{Conn, Control, Keys, Node, Out};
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

async fn control_server(mut tcp: tokio::io::DuplexStream, peer_endpoints: Vec<&'static str>) {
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
                               "Addresses": ["100.64.0.5/32"], "Endpoints": peer_endpoints, "HomeDERP": 1, "Online": true}],
                    "DERPMap": {"Regions": {"1": {"RegionID": 1, "Nodes": [{"Name": "1a", "RegionID": 1, "HostName": "relay.test", "IPv4": "127.0.0.1"}]}}}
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

/// What the node asked to have done, collected from its sink.
type Datagram = (([u8; 4], u16), Vec<u8>);

#[derive(Default)]
struct Outbox {
    control: Vec<u8>,
    relay: Vec<u8>,
    udp: Vec<Datagram>,
    inner: Vec<([u8; 4], u16, Vec<u8>)>,
}

impl Outbox {
    fn sink(&mut self) -> impl FnMut(Out<'_>) + '_ {
        move |o| match o {
            Out::Tcp {
                conn: Conn::Control,
                bytes,
            } => self.control.extend_from_slice(bytes),
            Out::Tcp {
                conn: Conn::Relay,
                bytes,
            } => self.relay.extend_from_slice(bytes),
            Out::Udp { to, bytes } => self.udp.push((to, bytes.to_vec())),
            Out::Inner {
                from,
                port,
                payload,
            } => self.inner.push((from, port, payload.to_vec())),
        }
    }
}

fn rand() -> impl FnMut(&mut [u8]) {
    let mut n = 0u8;
    move |b: &mut [u8]| {
        for x in b {
            n = n.wrapping_mul(13).wrapping_add(71);
            *x = n;
        }
    }
}

type TestNode = Node<16, 8>;

/// 2026-12-21, for the relay's certificate.
const UNIX: u64 = 1_797_811_200;

/// Starts a node and runs it until it has the map.
async fn joined(peer_endpoints: Vec<&'static str>) -> (Box<TestNode>, impl FnMut(&mut [u8])) {
    let (device_side, server_side) = tokio::io::duplex(1 << 16);
    tokio::spawn(control_server(server_side, peer_endpoints));
    let mut node: Box<TestNode> = Box::new(Node::empty());
    let keys = Keys {
        machine: [61; 32],
        node: [62; 32],
        disco: [63; 32],
    };
    node.configure(
        keys,
        "greenhouse-1",
        130,
        443,
        "control.test",
        80,
        &crypto::public(&SERVER),
        None,
    );
    let mut rand = rand();
    let want = node.wants(0).expect("wants the control server");
    assert_eq!(
        (want.conn, want.host(), want.port),
        (Conn::Control, "control.test", 80)
    );
    let (mut rd, mut wr) = tokio::io::split(device_side);
    let mut out = Outbox::default();
    node.connected(Conn::Control, 0, &mut rand, &mut out.sink());
    wr.write_all(&std::mem::take(&mut out.control))
        .await
        .unwrap();
    let mut buf = vec![0u8; 1460];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut saw_url = false;
    while node.map.peer_count == 0 {
        let n = tokio::time::timeout_at(deadline, rd.read(&mut buf))
            .await
            .expect("control answers")
            .unwrap();
        assert!(n > 0);
        assert!(node.tcp(
            Conn::Control,
            0,
            UNIX,
            &buf[..n],
            &[],
            &mut rand,
            &mut out.sink()
        ));
        wr.write_all(&std::mem::take(&mut out.control))
            .await
            .unwrap();
        if let Some(url) = node.sign_in_url() {
            assert_eq!(url, "https://login.example.com/a/abc123");
            saw_url = true;
        }
    }
    assert!(saw_url, "the sign-in address reached the device");
    assert_eq!(node.control, Control::Mapped);
    assert_eq!(node.map.ipv4, Some(DEVICE_IP));
    // Keep the control connection's reader alive for the test's length.
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while rd.read(&mut buf).await.is_ok_and(|n| n > 0) {}
        drop(wr);
    });
    (node, rand)
}

fn peer_endpoint(node: &TestNode) -> Endpoint {
    let mut peer = Endpoint::new(NodeKeyPair::from(NodePrivateKey::from(PEER_NODE)));
    peer.upsert_peer(
        PeerId(1),
        PeerConfig {
            key: (*node.node_public()).into(),
            psk: [0; 32],
        },
    );
    peer
}

fn disco_ping(node: &TestNode, tx: [u8; 12]) -> Vec<u8> {
    let theirs = DiscoPrivateKey::from(PEER_DISCO);
    let mut ping =
        ts_disco_protocol::Packet::vec_for_message(ts_disco_protocol::Ping::size_with_padding(0));
    ts_disco_protocol::Packet::init_from_bytes::<ts_disco_protocol::Ping>(&mut ping, |p| {
        p.tx_id = tx;
        p.node_key = NodePrivateKey::from(PEER_NODE).public_key();
    })
    .unwrap()
    .encrypt_in_place(&theirs, &crypto::public(&[63; 32]).into(), [1; 24])
    .unwrap();
    let _ = node;
    ping
}

/// Opens a disco packet as the peer: its type byte and body.
fn disco_open(mut packet: Vec<u8>) -> (u8, Vec<u8>) {
    let theirs = DiscoPrivateKey::from(PEER_DISCO);
    let plain = ts_disco_protocol::Packet::from_encrypted_bytes_mut(&mut packet)
        .unwrap()
        .decrypt_in_place(&theirs)
        .unwrap();
    (
        plain.ty_raw().unwrap(),
        zerocopy::IntoBytes::as_bytes(plain)[62 + 16 + 2..].to_vec(),
    )
}

#[tokio::test]
async fn joins_and_talks_directly() {
    let (mut node, mut rand) = joined(vec!["192.0.2.50:41641"]).await;
    let mut peer = peer_endpoint(&node);
    let t0 = Instant::now();
    let phone = ([192, 0, 2, 50], 41641);
    let datagram = inner_packet(PEER_IP, DEVICE_IP, 50000, 443, b"QUIC initial");
    let init = peer
        .send(t0, [(PeerId(1), vec![PacketMut::from(datagram)])])
        .to_peers
        .remove(&PeerId(1))
        .unwrap();
    let mut out = Outbox::default();
    node.udp(
        1000,
        phone,
        &mut init[0].as_ref().to_vec(),
        &mut rand,
        &mut out.sink(),
    );
    let (to, response) = out.udp.pop().expect("a handshake response");
    assert_eq!(to, phone);
    let data = peer
        .recv(t0, [PacketMut::from(response)])
        .to_peers
        .remove(&PeerId(1))
        .unwrap();
    node.udp(
        1000,
        phone,
        &mut data[0].as_ref().to_vec(),
        &mut rand,
        &mut out.sink(),
    );
    assert_eq!(out.inner, vec![(PEER_IP, 50000, b"QUIC initial".to_vec())]);

    // A datagram from a tailnet address that is not the peer's is dropped.
    let spoofed = inner_packet([100, 64, 0, 99], DEVICE_IP, 50000, 443, b"x");
    let data = peer
        .send(t0, [(PeerId(1), vec![PacketMut::from(spoofed)])])
        .to_peers
        .remove(&PeerId(1))
        .unwrap();
    node.udp(
        1000,
        phone,
        &mut data[0].as_ref().to_vec(),
        &mut rand,
        &mut out.sink(),
    );
    assert_eq!(out.inner.len(), 1);

    // The device answers.
    node.send(
        2000,
        1_766_000_000_000_000_000,
        PEER_IP,
        50000,
        b"QUIC handshake",
        &mut rand,
        &mut out.sink(),
    );
    let (to, packet) = out.udp.pop().unwrap();
    assert_eq!(to, phone);
    let delivered = peer
        .recv(t0, [PacketMut::from(packet)])
        .to_local
        .remove(&PeerId(1))
        .unwrap();
    let ip = delivered[0].as_ref();
    assert_eq!((&ip[12..16], &ip[16..20]), (&DEVICE_IP[..], &PEER_IP[..]));
    assert_eq!(&ip[28..42], b"QUIC handshake");
    let sum: u32 = ip[..20]
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum();
    assert_eq!((sum & 0xffff) + (sum >> 16), 0xffff, "IPv4 header checksum");

    // Disco: the peer's ping gets a pong it can open, with its address.
    node.udp(
        3000,
        phone,
        &mut disco_ping(&node, [9; 12]),
        &mut rand,
        &mut out.sink(),
    );
    let (_, pong) = out.udp.pop().unwrap();
    let (kind, body) = disco_open(pong);
    assert_eq!(kind, 2);
    assert_eq!(&body[..12], &[9; 12]);
}

// ---- The relay -------------------------------------------------------

const CERTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/test-certs");
const RELAY_PRIVATE: [u8; 32] = [77; 32];

/// A DERP relay: rustls with the RSA test chain for relay.test, and the
/// relay's side of the protocol, with the peer's packets injected by hand.
struct Relay {
    tls: rustls::ServerConnection,
    plain: Vec<u8>,
    upgraded: bool,
    client: Option<[u8; 32]>,
    /// Packets the node sent through the relay: (to, packet).
    sent: Vec<([u8; 32], Vec<u8>)>,
}

impl Relay {
    fn new() -> Self {
        use rustls_pki_types::pem::PemObject;
        let chain: Vec<rustls_pki_types::CertificateDer<'static>> =
            rustls_pki_types::CertificateDer::pem_file_iter(format!(
                "{CERTS}/rsa-server-chain.pem"
            ))
            .unwrap()
            .map(|c| c.unwrap())
            .collect();
        let key =
            rustls_pki_types::PrivateKeyDer::from_pem_file(format!("{CERTS}/rsa-server-key.pem"))
                .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
        Self {
            tls: rustls::ServerConnection::new(std::sync::Arc::new(config)).unwrap(),
            plain: vec![],
            upgraded: false,
            client: None,
            sent: vec![],
        }
    }

    /// Bytes from the node; returns bytes for it.
    fn take_in(&mut self, bytes: &[u8]) -> Vec<u8> {
        use std::io::Read;
        let mut at = bytes;
        while !at.is_empty() {
            self.tls.read_tls(&mut at).unwrap();
            self.tls.process_new_packets().unwrap();
        }
        let mut buf = [0u8; 4096];
        while let Ok(n) = self.tls.reader().read(&mut buf) {
            if n == 0 {
                break;
            }
            self.plain.extend_from_slice(&buf[..n]);
        }
        if !self.upgraded
            && let Some(end) = self.plain.windows(4).position(|w| w == b"\r\n\r\n")
        {
            {
                let head = String::from_utf8(self.plain[..end].to_vec()).unwrap();
                assert!(head.starts_with("GET /derp HTTP/1.1"));
                assert!(head.contains("Upgrade: DERP") && head.contains("Derp-Fast-Start: 1"));
                self.plain.drain(..end + 4);
                self.upgraded = true;
                let mut frame = vec![1u8, 0, 0, 0, 40];
                frame.extend_from_slice(&hs_tailnet::derp::MAGIC);
                frame.extend_from_slice(&crypto::public(&RELAY_PRIVATE));
                self.write(&frame);
            }
        }
        // Frames from the node.
        while self.upgraded && self.plain.len() >= 5 {
            let len = u32::from_be_bytes(self.plain[1..5].try_into().unwrap()) as usize;
            if self.plain.len() < 5 + len {
                break;
            }
            let frame: Vec<u8> = self.plain.drain(..5 + len).collect();
            let body = &frame[5..];
            match frame[0] {
                2 => {
                    // Client info: the node's key, and details boxed to
                    // the relay's key.
                    let key: [u8; 32] = body[..32].try_into().unwrap();
                    let nonce: [u8; 24] = body[32..56].try_into().unwrap();
                    let tag: [u8; 16] = body[56..72].try_into().unwrap();
                    let mut text = body[72..].to_vec();
                    assert!(crypto::secretbox_open(
                        &crypto::box_key(&RELAY_PRIVATE, &key),
                        &nonce,
                        &mut text,
                        &tag
                    ));
                    self.client = Some(key);
                }
                4 => self
                    .sent
                    .push((body[..32].try_into().unwrap(), body[32..].to_vec())),
                7 => assert_eq!(body, [1]),
                other => panic!("unexpected frame {other}"),
            }
        }
        self.out()
    }

    fn write(&mut self, plain: &[u8]) {
        use std::io::Write;
        self.tls.writer().write_all(plain).unwrap();
    }

    fn out(&mut self) -> Vec<u8> {
        let mut wire = vec![];
        while self.tls.wants_write() {
            self.tls.write_tls(&mut wire).unwrap();
        }
        wire
    }

    /// A packet from the peer to the node.
    fn deliver(&mut self, from: [u8; 32], packet: &[u8]) -> Vec<u8> {
        let mut frame = vec![5u8];
        frame.extend_from_slice(&((32 + packet.len()) as u32).to_be_bytes());
        frame.extend_from_slice(&from);
        frame.extend_from_slice(packet);
        self.write(&frame);
        self.out()
    }
}

fn rsa_roots() -> Vec<u8> {
    let der = std::fs::read(format!("{CERTS}/rsa-root.der")).unwrap();
    let mut out = 1u32.to_be_bytes().to_vec();
    out.push(1);
    let mut a = [0u8; 1024];
    let n = hs_chain::anchor_from_root(&der, &mut a).unwrap();
    out.extend_from_slice(&a[..n]);
    out
}

#[tokio::test]
async fn reached_through_the_relay_and_moved_to_a_direct_path() {
    // The peer gives no endpoints: the relay is the only way.
    let (mut node, mut rand) = joined(vec![]).await;
    let roots_bytes = rsa_roots();
    let roots = [hs_chain::Anchors::new(&roots_bytes).unwrap()];
    let mut out = Outbox::default();
    node.set_lan([192, 168, 1, 20], 41641);

    // No STUN answers: after five seconds the first region is home.
    let mut now = 1000;
    let mut want = None;
    while want.is_none() && now < 20_000 {
        node.tick(now, &mut rand, &mut out.sink());
        want = node.wants(now);
        now += 1000;
    }
    let want = want.expect("wants the relay");
    assert_eq!(
        (want.conn, want.host(), want.ipv4, want.port),
        (Conn::Relay, "relay.test", Some([127, 0, 0, 1]), 443)
    );
    assert!(!out.udp.is_empty(), "STUN probes went out");

    // TLS and the DERP upgrade.
    let mut relay = Relay::new();
    node.connected(Conn::Relay, now, &mut rand, &mut out.sink());
    for _ in 0..10 {
        let to_relay = std::mem::take(&mut out.relay);
        if to_relay.is_empty() {
            break;
        }
        let back = relay.take_in(&to_relay);
        for piece in back.chunks(700) {
            assert!(node.tcp(
                Conn::Relay,
                now,
                UNIX,
                piece,
                &roots,
                &mut rand,
                &mut out.sink()
            ));
        }
    }
    assert_eq!(
        relay.client,
        Some(*node.node_public()),
        "the node said who it is"
    );
    assert_eq!(node.relay_region(), Some(1));

    // The peer pings over the relay: a pong and a call-me-maybe come back
    // the same way.
    let peer_key = crypto::public(&PEER_NODE);
    let wire = relay.deliver(peer_key, &disco_ping(&node, [5; 12]));
    assert!(node.tcp(
        Conn::Relay,
        now,
        UNIX,
        &wire,
        &roots,
        &mut rand,
        &mut out.sink()
    ));
    relay.take_in(&std::mem::take(&mut out.relay));
    assert_eq!(relay.sent.len(), 2);
    let (to, pong) = relay.sent.remove(0);
    assert_eq!(to, peer_key);
    assert_eq!(disco_open(pong).0, 2);
    let (_, cmm) = relay.sent.remove(0);
    let (kind, body) = disco_open(cmm);
    assert_eq!(kind, 3, "call-me-maybe");
    assert_eq!(
        &body[12..18],
        &[192, 168, 1, 20, 0xa2, 0xa9],
        "the LAN endpoint"
    );

    // WireGuard over the relay.
    let mut peer = peer_endpoint(&node);
    let t0 = Instant::now();
    let datagram = inner_packet(PEER_IP, DEVICE_IP, 50000, 443, b"QUIC over DERP");
    let init = peer
        .send(t0, [(PeerId(1), vec![PacketMut::from(datagram)])])
        .to_peers
        .remove(&PeerId(1))
        .unwrap();
    let wire = relay.deliver(peer_key, init[0].as_ref());
    assert!(node.tcp(
        Conn::Relay,
        now,
        UNIX,
        &wire,
        &roots,
        &mut rand,
        &mut out.sink()
    ));
    relay.take_in(&std::mem::take(&mut out.relay));
    let (_, response) = relay.sent.remove(0);
    let data = peer
        .recv(t0, [PacketMut::from(response)])
        .to_peers
        .remove(&PeerId(1))
        .unwrap();
    let wire = relay.deliver(peer_key, data[0].as_ref());
    assert!(node.tcp(
        Conn::Relay,
        now,
        UNIX,
        &wire,
        &roots,
        &mut rand,
        &mut out.sink()
    ));
    assert_eq!(
        out.inner,
        vec![(PEER_IP, 50000, b"QUIC over DERP".to_vec())]
    );

    node.send(
        now,
        1_766_000_000_000_000_000,
        PEER_IP,
        50000,
        b"answer over DERP",
        &mut rand,
        &mut out.sink(),
    );
    relay.take_in(&std::mem::take(&mut out.relay));
    let (_, packet) = relay.sent.remove(0);
    let delivered = peer
        .recv(t0, [PacketMut::from(packet)])
        .to_local
        .remove(&PeerId(1))
        .unwrap();
    assert_eq!(&delivered[0].as_ref()[28..44], b"answer over DERP");

    // The peer offers a direct address; the node pings it, and once it
    // answers, sends there instead.
    let theirs = DiscoPrivateKey::from(PEER_DISCO);
    let mut cmm = ts_disco_protocol::Packet::vec_for_message(18);
    {
        let pkt = unsafe_free_init_cmm(&mut cmm);
        pkt.encrypt_in_place(&theirs, &crypto::public(&[63; 32]).into(), [2; 24])
            .unwrap();
    }
    let wire = relay.deliver(peer_key, &cmm);
    out.udp.clear();
    assert!(node.tcp(
        Conn::Relay,
        now,
        UNIX,
        &wire,
        &roots,
        &mut rand,
        &mut out.sink()
    ));
    let (to, ping) = out.udp.pop().expect("a ping to the offered address");
    assert_eq!(to, ([203, 0, 113, 50], 41641));
    let (kind, body) = disco_open(ping);
    assert_eq!(kind, 1);
    // The peer answers from there.
    let mut pong = ts_disco_protocol::Packet::vec_for_message(ts_disco_protocol::Pong::size());
    ts_disco_protocol::Packet::init_from_bytes::<ts_disco_protocol::Pong>(&mut pong, |p| {
        p.tx_id = body[..12].try_into().unwrap();
    })
    .unwrap()
    .encrypt_in_place(&theirs, &crypto::public(&[63; 32]).into(), [3; 24])
    .unwrap();
    node.udp(
        now,
        ([203, 0, 113, 50], 41641),
        &mut pong,
        &mut rand,
        &mut out.sink(),
    );
    node.send(
        now,
        1_766_000_000_000_000_000,
        PEER_IP,
        50000,
        b"now direct",
        &mut rand,
        &mut out.sink(),
    );
    let (to, packet) = out.udp.pop().unwrap();
    assert_eq!(to, ([203, 0, 113, 50], 41641));
    let delivered = peer
        .recv(t0, [PacketMut::from(packet)])
        .to_local
        .remove(&PeerId(1))
        .unwrap();
    assert_eq!(&delivered[0].as_ref()[28..38], b"now direct");
}

/// A call-me-maybe offering 203.0.113.50:41641.
fn unsafe_free_init_cmm(
    buf: &mut [u8],
) -> &mut ts_disco_protocol::Packet<ts_disco_protocol::Plaintext> {
    ts_disco_protocol::Packet::init_from_bytes::<ts_disco_protocol::CallMeMaybe>(buf, |m| {
        let addr: std::net::SocketAddr = "203.0.113.50:41641".parse().unwrap();
        let bytes = mapped_endpoint(addr);
        zerocopy::IntoBytes::as_mut_bytes(m).copy_from_slice(&bytes);
    })
    .unwrap()
}

fn mapped_endpoint(addr: std::net::SocketAddr) -> [u8; 18] {
    let std::net::SocketAddr::V4(v4) = addr else {
        unreachable!()
    };
    let mut e = [0u8; 18];
    e[10] = 0xff;
    e[11] = 0xff;
    e[12..16].copy_from_slice(&v4.ip().octets());
    e[16..18].copy_from_slice(&v4.port().to_be_bytes());
    e
}
