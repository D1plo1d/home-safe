//! AES-GCM done by a platform's hardware, for which the same in software
//! stands in here. A file of its own: it is for the whole process.
mod common;
use aes::cipher::BlockCipherEncrypt;
use aes_gcm::aead::{AeadInOut, KeyInit};
use common::*;
use embedded_quic::*;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

static SEALED: AtomicU32 = AtomicU32::new(0);
static OPENED: AtomicU32 = AtomicU32::new(0);
static BLOCKS: AtomicU32 = AtomicU32::new(0);

static HARDWARE: GcmHardware = GcmHardware {
    seal: |key, nonce, aad, payload| {
        // It cannot take everything: then the software does it.
        if SEALED.fetch_add(1, Relaxed) % 5 == 4 {
            return None;
        }
        let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).ok()?;
        let tag = cipher.encrypt_inout_detached(&(*nonce).into(), aad, payload.into());
        Some(tag.unwrap().into())
    },
    open: |key, nonce, aad, payload, tag| {
        OPENED.fetch_add(1, Relaxed);
        let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).ok()?;
        let (nonce, tag) = ((*nonce).into(), (*tag).into());
        let opened = cipher.decrypt_inout_detached(&nonce, aad, payload.into(), &tag);
        Some(opened.is_ok())
    },
    block: |key, block| {
        BLOCKS.fetch_add(1, Relaxed);
        let Ok(cipher) = aes::Aes128::new_from_slice(key) else {
            return false;
        };
        cipher.encrypt_block(block.into());
        true
    },
};

#[test]
fn hardware_is_preferred_and_does_the_work() {
    set_gcm_hardware(&HARDWARE);
    let id = identity();
    let alpn: &'static [&'static [u8]] = leak([b"test".as_slice()]);
    let mut client = Config::new(alpn);
    client.peer_auth = PeerAuth::Pinned(leak([id.spki_sha256()]));
    let mut server = Config::new(alpn);
    server.identity = Some(id);
    let mut p = Pair::new(leak(client), leak(server));
    p.run_until(2000, |p| p.client.is_handshake_confirmed());
    let before = SEALED.load(Relaxed);
    let id = p.client.open_bidi().unwrap();
    assert_eq!(p.client.stream_write(id, b"hello", true).unwrap(), 5);
    let mut out = [0; 16];
    let mut n = 0;
    p.run_until(2000, |p| {
        n = p.server.stream_read(id, &mut out).map_or(0, |(n, _)| n);
        n > 0
    });
    assert_eq!(&out[..n], b"hello");
    assert!(SEALED.load(Relaxed) > before, "also after the handshake");
    assert!(OPENED.load(Relaxed) > 0 && BLOCKS.load(Relaxed) > 0);
}
