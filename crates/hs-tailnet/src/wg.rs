//! WireGuard, as Tailscale's peers speak it: the IKpsk2 handshake with an
//! all-zero pre-shared key, and transport packets. Fixed tables, no heap.
//!
//! What is left out: cookie replies (a peer under load asks for one; this
//! side drops the packet and the peer retries), and more than two sessions
//! a peer.

use crate::crypto::{self, Key, TAG};
use crate::noise::Symmetric;

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";

/// Message types, first byte of each packet.
pub const TYPE_INIT: u8 = 1;
/// Handshake response.
pub const TYPE_RESP: u8 = 2;
/// Cookie reply (not handled).
pub const TYPE_COOKIE: u8 = 3;
/// Transport data.
pub const TYPE_DATA: u8 = 4;

/// Handshake initiation size.
pub const INIT_LEN: usize = 148;
/// Handshake response size.
pub const RESP_LEN: usize = 92;
/// Bytes a data packet adds in front of the payload.
pub const DATA_HEADER: usize = 16;
/// Bytes it adds after: the tag.
pub const DATA_TRAILER: usize = TAG;

/// Seconds after which a session should be replaced.
pub const REKEY_AFTER: u64 = 120;
/// Seconds after which a session is no longer used.
pub const REJECT_AFTER: u64 = 180;
/// Messages after which a session is no longer used.
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);

/// TAI64N for a Unix time in nanoseconds.
pub fn tai64n(unix_nanos: u64) -> [u8; 12] {
    let mut t = [0u8; 12];
    t[..8].copy_from_slice(&((unix_nanos / 1_000_000_000) + (1 << 62)).to_be_bytes());
    t[8..].copy_from_slice(&((unix_nanos % 1_000_000_000) as u32).to_be_bytes());
    t
}

fn start(responder: &Key) -> Symmetric {
    let mut s = Symmetric::new(CONSTRUCTION);
    s.mix_hash(&[IDENTIFIER]);
    s.mix_hash(&[responder]);
    s
}

fn mac1_key(receiver: &Key) -> Key {
    crypto::hash(&[LABEL_MAC1, receiver])
}

/// An initiation this side has sent.
pub struct Sent {
    state: Symmetric,
    ephemeral: Key,
    /// The index the response will carry back.
    pub index: u32,
}

/// Writes a handshake initiation to `peer`.
pub fn initiate(
    static_private: &Key,
    peer: &Key,
    ephemeral_private: &Key,
    index: u32,
    unix_nanos: u64,
    out: &mut [u8; INIT_LEN],
) -> Sent {
    let mut s = start(peer);
    *out = [0u8; INIT_LEN];
    out[0] = TYPE_INIT;
    out[4..8].copy_from_slice(&index.to_le_bytes());
    let e = crypto::public(ephemeral_private);
    out[8..40].copy_from_slice(&e);
    s.mix_chain(&e);
    s.mix_hash(&[&e]);
    let k = s.mix_key(&crypto::dh(ephemeral_private, peer));
    let mut tag = [0u8; TAG];
    out[40..72].copy_from_slice(&crypto::public(static_private));
    s.encrypt(&k, &mut out[40..72], &mut tag);
    out[72..88].copy_from_slice(&tag);
    let k = s.mix_key(&crypto::dh(static_private, peer));
    out[88..100].copy_from_slice(&tai64n(unix_nanos));
    s.encrypt(&k, &mut out[88..100], &mut tag);
    out[100..116].copy_from_slice(&tag);
    let mac = crypto::mac16(&mac1_key(peer), &[&out[..116]]);
    out[116..132].copy_from_slice(&mac);
    Sent {
        state: s,
        ephemeral: *ephemeral_private,
        index,
    }
}

/// An initiation received and checked, before answering.
pub struct Received {
    state: Symmetric,
    ephemeral: Key,
    /// The initiator's static key.
    pub peer: Key,
    /// The initiator's index.
    pub peer_index: u32,
    /// Its timestamp, to refuse replays: must grow.
    pub timestamp: [u8; 12],
}

/// Checks an initiation addressed to this side.
pub fn receive_initiation(
    static_private: &Key,
    static_public: &Key,
    msg: &[u8],
) -> Option<Received> {
    if msg.len() != INIT_LEN || msg[0] != TYPE_INIT {
        return None;
    }
    let mac = crypto::mac16(&mac1_key(static_public), &[&msg[..116]]);
    if !bool::from(subtle::ConstantTimeEq::ct_eq(&mac[..], &msg[116..132])) {
        return None;
    }
    let mut s = start(static_public);
    let e: Key = msg[8..40].try_into().ok()?;
    s.mix_chain(&e);
    s.mix_hash(&[&e]);
    let k = s.mix_key(&crypto::dh(static_private, &e));
    let mut peer: Key = msg[40..72].try_into().ok()?;
    if !s.decrypt(&k, &mut peer, msg[72..88].try_into().ok()?) {
        return None;
    }
    let k = s.mix_key(&crypto::dh(static_private, &peer));
    let mut timestamp: [u8; 12] = msg[88..100].try_into().ok()?;
    if !s.decrypt(&k, &mut timestamp, msg[100..116].try_into().ok()?) {
        return None;
    }
    Some(Received {
        state: s,
        ephemeral: e,
        peer,
        peer_index: u32::from_le_bytes(msg[4..8].try_into().ok()?),
        timestamp,
    })
}

/// Answers a checked initiation; gives the session's keys.
pub fn respond(
    received: Received,
    ephemeral_private: &Key,
    index: u32,
    out: &mut [u8; RESP_LEN],
) -> Keys {
    let Received {
        mut state,
        ephemeral,
        peer,
        peer_index,
        ..
    } = received;
    *out = [0u8; RESP_LEN];
    out[0] = TYPE_RESP;
    out[4..8].copy_from_slice(&index.to_le_bytes());
    out[8..12].copy_from_slice(&peer_index.to_le_bytes());
    let e = crypto::public(ephemeral_private);
    out[12..44].copy_from_slice(&e);
    state.mix_chain(&e);
    state.mix_hash(&[&e]);
    state.mix_chain(&crypto::dh(ephemeral_private, &ephemeral));
    state.mix_chain(&crypto::dh(ephemeral_private, &peer));
    let k = state.mix_psk(&[0u8; 32]);
    let mut tag = [0u8; TAG];
    state.encrypt(&k, &mut [], &mut tag);
    out[44..60].copy_from_slice(&tag);
    let mac = crypto::mac16(&mac1_key(&peer), &[&out[..60]]);
    out[60..76].copy_from_slice(&mac);
    let (initiator_to_responder, responder_to_initiator) = state.split();
    Keys {
        send: responder_to_initiator,
        receive: initiator_to_responder,
        local_index: index,
        remote_index: peer_index,
    }
}

/// Checks a response to an initiation this side sent.
pub fn receive_response(
    sent: Sent,
    static_private: &Key,
    static_public: &Key,
    msg: &[u8],
) -> Option<Keys> {
    if msg.len() != RESP_LEN || msg[0] != TYPE_RESP {
        return None;
    }
    if u32::from_le_bytes(msg[8..12].try_into().ok()?) != sent.index {
        return None;
    }
    let mac = crypto::mac16(&mac1_key(static_public), &[&msg[..60]]);
    if !bool::from(subtle::ConstantTimeEq::ct_eq(&mac[..], &msg[60..76])) {
        return None;
    }
    let Sent {
        mut state,
        ephemeral,
        index,
    } = sent;
    let e: Key = msg[12..44].try_into().ok()?;
    state.mix_chain(&e);
    state.mix_hash(&[&e]);
    state.mix_chain(&crypto::dh(&ephemeral, &e));
    state.mix_chain(&crypto::dh(static_private, &e));
    let k = state.mix_psk(&[0u8; 32]);
    if !state.decrypt(&k, &mut [], msg[44..60].try_into().ok()?) {
        return None;
    }
    let (initiator_to_responder, responder_to_initiator) = state.split();
    Some(Keys {
        send: initiator_to_responder,
        receive: responder_to_initiator,
        local_index: index,
        remote_index: u32::from_le_bytes(msg[4..8].try_into().ok()?),
    })
}

/// What a finished handshake gives.
#[derive(Clone)]
pub struct Keys {
    /// Key for packets this side sends.
    pub send: Key,
    /// Key for packets it receives.
    pub receive: Key,
    /// The index peers address this session by.
    pub local_index: u32,
    /// The index this side addresses the peer's end by.
    pub remote_index: u32,
}

/// One session: keys, counters and a replay window.
#[derive(Clone)]
pub struct Session {
    /// The keys.
    pub keys: Keys,
    /// When it was made, in seconds of the caller's clock.
    pub born: u64,
    next_send: u64,
    window: Replay,
}

impl Session {
    /// A new session from a handshake's keys.
    pub fn new(keys: Keys, now: u64) -> Self {
        Self {
            keys,
            born: now,
            next_send: 0,
            window: Replay::default(),
        }
    }

    /// Whether it may still carry packets.
    pub fn usable(&self, now: u64) -> bool {
        now.saturating_sub(self.born) < REJECT_AFTER && self.next_send < REJECT_AFTER_MESSAGES
    }

    /// Encrypts in place. `packet` holds [`DATA_HEADER`] free bytes, the
    /// payload of `len` bytes, then room for padding to 16 and the tag.
    /// Returns the length to send.
    pub fn seal(&mut self, packet: &mut [u8], len: usize) -> Option<usize> {
        let padded = len.next_multiple_of(16);
        let total = DATA_HEADER + padded + TAG;
        if packet.len() < total {
            return None;
        }
        packet[DATA_HEADER + len..DATA_HEADER + padded].fill(0);
        let counter = self.next_send;
        self.next_send += 1;
        packet[..4].copy_from_slice(&[TYPE_DATA, 0, 0, 0]);
        packet[4..8].copy_from_slice(&self.keys.remote_index.to_le_bytes());
        packet[8..16].copy_from_slice(&counter.to_le_bytes());
        let tag = crypto::seal(
            &self.keys.send,
            counter,
            &[],
            &mut packet[DATA_HEADER..DATA_HEADER + padded],
        );
        packet[DATA_HEADER + padded..total].copy_from_slice(&tag);
        Some(total)
    }

    /// Checks and decrypts a data packet in place. Gives the payload's
    /// range (with padding; the IP header says the real length).
    pub fn open(&mut self, packet: &mut [u8]) -> Option<core::ops::Range<usize>> {
        if packet.len() < DATA_HEADER + TAG || packet[0] != TYPE_DATA {
            return None;
        }
        let counter = u64::from_le_bytes(packet[8..16].try_into().ok()?);
        if !self.window.fresh(counter) {
            return None;
        }
        let end = packet.len() - TAG;
        let tag: [u8; TAG] = packet[end..].try_into().ok()?;
        if !crypto::open(
            &self.keys.receive,
            counter,
            &[],
            &mut packet[DATA_HEADER..end],
            &tag,
        ) {
            return None;
        }
        self.window.mark(counter);
        Some(DATA_HEADER..end)
    }
}

/// Sliding replay window of 1024 counters.
#[derive(Clone, Default)]
struct Replay {
    top: u64,
    bits: [u64; 16],
}

impl Replay {
    const SIZE: u64 = 1024;

    fn fresh(&self, n: u64) -> bool {
        if n > self.top || self.top == 0 && self.bits == [0; 16] {
            return true;
        }
        if self.top - n >= Self::SIZE {
            return false;
        }
        let i = (n % Self::SIZE) as usize;
        self.bits[i / 64] & (1 << (i % 64)) == 0
    }

    fn mark(&mut self, n: u64) {
        if n > self.top {
            let gap = n - self.top;
            if gap >= Self::SIZE {
                self.bits = [0; 16];
            } else {
                for k in 1..=gap {
                    let i = ((self.top + k) % Self::SIZE) as usize;
                    self.bits[i / 64] &= !(1 << (i % 64));
                }
            }
            self.top = n;
        }
        let i = (n % Self::SIZE) as usize;
        self.bits[i / 64] |= 1 << (i % 64);
    }
}

/// The receiver index of a response or data packet.
pub fn receiver_index(packet: &[u8]) -> Option<u32> {
    match packet.first()? {
        &TYPE_RESP => Some(u32::from_le_bytes(packet.get(8..12)?.try_into().ok()?)),
        &TYPE_DATA | &TYPE_COOKIE => Some(u32::from_le_bytes(packet.get(4..8)?.try_into().ok()?)),
        _ => None,
    }
}
