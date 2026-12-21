//! The control channel's handshake and records against Tailscale's own
//! Rust implementation playing the control server.

use bytes::BytesMut;
use hs_tailnet::control::{self, Record};
use hs_tailnet::crypto;
use tokio_util::codec::{Decoder, Encoder};
use ts_control_noise::BiCodec;
use ts_keys::X25519KeyPair;
use ts_noise::ik::ReceivedHandshake;

fn unbase64(s: &[u8]) -> Vec<u8> {
    let a = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bits = 0u32;
    let mut n = 0;
    let mut out = vec![];
    for &c in s.iter().filter(|&&c| c != b'=') {
        bits = bits << 6 | a.iter().position(|&x| x == c).unwrap() as u32;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    out
}

#[test]
fn talks_to_a_tailscale_control_server() {
    let server_private = [31u8; 32];
    let server_public = crypto::public(&server_private);
    let machine = [32u8; 32];
    let version = 130u16;

    let mut b64 = [0u8; control::INITIATION_B64];
    let sent = control::initiate(&machine, &[33; 32], &server_public, version, &mut b64);
    let mut request = [0u8; 512];
    let n = control::upgrade_request("controlplane.tailscale.com", &b64, &mut request).unwrap();
    let text = std::str::from_utf8(&request[..n]).unwrap();
    assert!(text.starts_with("POST /ts2021 HTTP/1.1\r\n"));
    assert!(text.contains("Upgrade: tailscale-control-protocol\r\n"));

    // The server's side, as Tailscale's code does it.
    let init = unbase64(&b64);
    assert_eq!(u16::from_be_bytes([init[0], init[1]]), version);
    assert_eq!(init[2], 1);
    let mut packet = init[5..].to_vec();
    let prologue = format!("Tailscale Control Protocol v{version}");
    let pair = X25519KeyPair {
        private: x25519_dalek::StaticSecret::from(server_private),
        public: x25519_dalek::PublicKey::from(server_public),
    };
    let received =
        ReceivedHandshake::new(&mut packet, prologue.as_bytes(), &pair).expect("server accepts");
    assert_eq!(
        received.peer_static_pub.to_bytes(),
        crypto::public(&machine)
    );
    let mut resp = vec![0u8; ReceivedHandshake::RESP_SIZE];
    let session = received.finish(&mut resp);
    let mut wire = vec![2u8, 0, resp.len() as u8];
    wire.extend_from_slice(&resp);

    let http = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\n\r\n";
    assert_eq!(
        control::upgrade_answer(&http[..20]),
        control::Upgrade::Partial
    );
    assert_eq!(
        control::upgrade_answer(http),
        control::Upgrade::Switched(http.len())
    );
    let mut channel = control::finish(sent, &machine, &wire).expect("handshake finishes");
    let mut server = BiCodec::from(session);

    // Server to device: two records, read whole and split.
    let mut out = BytesMut::new();
    server.encode(b"first".as_slice(), &mut out).unwrap();
    server.encode(vec![7u8; 5000].as_slice(), &mut out).unwrap();
    let mut bytes = out.to_vec();
    let mut got = vec![];
    let mut at = 0;
    while at < bytes.len() {
        match channel.open(&mut bytes[at..]) {
            Record::Data { plain, used } => {
                got.extend_from_slice(&bytes[at + plain.start..at + plain.end]);
                at += used;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(&got[..5], b"first");
    assert_eq!(got.len(), 5005);

    // A record cut short asks for the rest.
    let mut short = BytesMut::new();
    server.encode(b"later".as_slice(), &mut short).unwrap();
    assert_eq!(
        channel.open(&mut short.to_vec()[..6]),
        Record::Partial(3 + 5 + 16)
    );

    // Device to server.
    let mut buf = [0u8; 64];
    buf[3..8].copy_from_slice(b"hello");
    let n = channel.seal(&mut buf, 5).unwrap();
    let mut incoming = BytesMut::from(&buf[..n]);
    let plain = server
        .decode(&mut incoming)
        .unwrap()
        .expect("a whole record");
    assert_eq!(&plain[..], b"hello");
}
