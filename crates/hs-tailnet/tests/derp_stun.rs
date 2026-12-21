//! DERP frames and STUN requests.

use hs_tailnet::{crypto, derp, stun};

#[test]
fn derp_handshake_and_packets() {
    let server_private = [41u8; 32];
    let server = crypto::public(&server_private);
    let node_private = [42u8; 32];
    let node = crypto::public(&node_private);

    let mut wire = vec![derp::kind::SERVER_KEY, 0, 0, 0, 40];
    wire.extend_from_slice(&derp::MAGIC);
    wire.extend_from_slice(&server);
    // A packet from a peer, then a ping, then a frame too big to keep.
    let mut packet = vec![derp::kind::RECV_PACKET, 0, 0, 0, 32 + 5];
    packet.extend_from_slice(&[9u8; 32]);
    packet.extend_from_slice(b"hello");
    wire.extend_from_slice(&packet);
    wire.extend_from_slice(&[derp::kind::PING, 0, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
    wire.extend_from_slice(&[derp::kind::HEALTH, 0, 0, 7, 0]);
    wire.extend(std::iter::repeat_n(b'x', 1792));
    wire.extend_from_slice(&[derp::kind::KEEP_ALIVE, 0, 0, 0, 0]);

    let mut reader = derp::Reader::<1500>::new();
    let mut seen = vec![];
    for piece in wire.chunks(3) {
        let mut at = 0;
        while at < piece.len() {
            let (used, frame) = reader.feed(&piece[at..]);
            at += used;
            if let Some(frame) = frame {
                seen.push(format!(
                    "{:?}",
                    match frame {
                        derp::Frame::Packet { from, data } =>
                            format!("packet {} {}", from[0], String::from_utf8_lossy(data)),
                        derp::Frame::ServerKey(k) => format!("key {}", k == server),
                        other => format!("{other:?}"),
                    }
                ));
            }
        }
    }
    assert_eq!(
        seen,
        vec![
            "\"key true\"",
            "\"packet 9 hello\"",
            "\"Ping([1, 2, 3, 4, 5, 6, 7, 8])\"",
            "\"Other(20)\"",
            "\"Other(6)\""
        ]
    );

    // The client info opens with the server's key.
    let mut out = [0u8; 256];
    let n = derp::client_info(&node_private, &node, &server, &[5; 24], &mut out).unwrap();
    assert_eq!(out[0], derp::kind::CLIENT_INFO);
    let body = &mut out[5..n];
    assert_eq!(&body[..32], &node);
    let tag: [u8; 16] = body[56..72].try_into().unwrap();
    let key = crypto::box_key(&server_private, &node);
    assert!(crypto::secretbox_open(
        &key,
        &[5; 24],
        &mut body[72..],
        &tag
    ));
    let json: serde_json::Value = serde_json::from_slice(&body[72..]).unwrap();
    assert_eq!(json["version"], 2);

    let n = derp::upgrade_request("derp1a.tailscale.com", &mut out).unwrap();
    assert!(
        std::str::from_utf8(&out[..n])
            .unwrap()
            .contains("Upgrade: DERP\r\n")
    );
}

#[test]
fn stun_round_trip_with_a_stun_library() {
    use stun_rs::{
        MessageClass, MessageDecoderBuilder, MessageEncoderBuilder, StunMessageBuilder,
        attributes::stun::{Fingerprint, Software, XorMappedAddress},
        methods::BINDING,
    };
    let tx = [7u8; 12];
    let mut req = [0u8; stun::REQUEST_LEN];
    stun::request(&tx, &mut req);
    let (msg, _) = MessageDecoderBuilder::default()
        .build()
        .decode(&req)
        .expect("a valid STUN message");
    assert_eq!(
        msg.get::<Software>()
            .unwrap()
            .as_software()
            .unwrap()
            .as_str(),
        "tailnode"
    );
    assert!(msg.get::<Fingerprint>().is_some(), "fingerprint checks");

    let addr: std::net::SocketAddr = "203.0.113.9:40001".parse().unwrap();
    let resp = StunMessageBuilder::new(BINDING, MessageClass::SuccessResponse)
        .with_transaction_id(*msg.transaction_id())
        .with_attribute(XorMappedAddress::from(addr))
        .build();
    let mut buf = vec![0u8; 128];
    let n = MessageEncoderBuilder::default()
        .build()
        .encode(&mut buf, &resp)
        .unwrap();
    assert_eq!(
        stun::response(&tx, &buf[..n]),
        Some(([203, 0, 113, 9], 40001))
    );
    assert_eq!(stun::response(&[8; 12], &buf[..n]), None);
}
