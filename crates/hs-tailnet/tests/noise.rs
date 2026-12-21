//! The IK handshake against the vectors in Tailscale's own Rust
//! implementation, and both ends against each other.

use hs_tailnet::noise::{IK_INIT, IK_RESP, IkReceived, IkSent};

fn key(start: u8) -> [u8; 32] {
    core::array::from_fn(|i| start + i as u8)
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn matches_tailscale_vectors() {
    let (is, ie, rs, re) = (key(0), key(32), key(64), key(96));
    let prologue = b"TEST HANDSHAKE";
    let mut init = [0u8; IK_INIT];
    let sent = IkSent::start(
        &is,
        &ie,
        &hs_tailnet::crypto::public(&rs),
        prologue,
        &mut init,
    );
    assert_eq!(
        init.to_vec(),
        hex(
            "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254ad5b8febedeb97415be53612205e6bfab385e34cb127dd8854c4f9afb10f9b0e49075a6f14f9d5bc61412f096ae4950589aef8286944be93ca02ab76a5483b51"
        )
    );
    let received = IkReceived::read(&rs, prologue, &init).unwrap();
    assert_eq!(received.initiator, hs_tailnet::crypto::public(&is));
    let mut resp = [0u8; IK_RESP];
    let (r_i2r, r_r2i) = received.answer(&re, &mut resp);
    assert_eq!(
        resp.to_vec(),
        hex(
            "675dd574ed7789310b3d2e7681f3790b466c773b1521fecf36577958371ea52f5ef5508032efff8066fc858410f411e8"
        )
    );
    let (send, receive) = sent.finish(&is, &resp).unwrap();
    assert_eq!((send, receive), (r_i2r, r_r2i));
}

#[test]
fn refuses_a_tampered_response() {
    let (is, ie, rs, re) = (key(0), key(32), key(64), key(96));
    let mut init = [0u8; IK_INIT];
    let sent = IkSent::start(&is, &ie, &hs_tailnet::crypto::public(&rs), b"p", &mut init);
    let mut resp = [0u8; IK_RESP];
    IkReceived::read(&rs, b"p", &init)
        .unwrap()
        .answer(&re, &mut resp);
    resp[40] ^= 1;
    assert!(sent.finish(&is, &resp).is_none());
}
