//! DERP: Tailscale's relays, for when no direct path works. An HTTP
//! upgrade over TLS on port 443, then frames: a type byte, a 4-byte
//! length, the body. Packets inside are WireGuard or disco, already
//! end-to-end encrypted; the relay only routes them by node key.
//!
//! The TLS under this is the caller's (it costs a 16 kB record buffer,
//! see `docs/tailscale-on-device.md`). This module reads frames from
//! the decrypted stream into one packet-sized buffer.

use crate::crypto::{self, Key, TAG};

/// The magic at the start of the server's key frame.
pub const MAGIC: [u8; 8] = [0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91];
const HEADER: usize = 5;

/// Frame types.
pub mod kind {
    /// The server's key.
    pub const SERVER_KEY: u8 = 0x01;
    /// The client's key and boxed details.
    pub const CLIENT_INFO: u8 = 0x02;
    /// The server's boxed details.
    pub const SERVER_INFO: u8 = 0x03;
    /// A packet to a peer.
    pub const SEND_PACKET: u8 = 0x04;
    /// A packet from a peer.
    pub const RECV_PACKET: u8 = 0x05;
    /// Nothing; keeps the connection open.
    pub const KEEP_ALIVE: u8 = 0x06;
    /// This is (or is not) the client's home relay.
    pub const NOTE_PREFERRED: u8 = 0x07;
    /// A peer left.
    pub const PEER_GONE: u8 = 0x08;
    /// Are you there?
    pub const PING: u8 = 0x12;
    /// Yes.
    pub const PONG: u8 = 0x13;
    /// The server's health, as text.
    pub const HEALTH: u8 = 0x14;
    /// The server is restarting.
    pub const RESTARTING: u8 = 0x15;
}

/// The HTTP request that turns a TLS connection into DERP. With fast
/// start the server sends no HTTP answer, only frames.
pub fn upgrade_request(host: &str, out: &mut [u8]) -> Option<usize> {
    let parts: [&[u8]; 3] = [
        b"GET /derp HTTP/1.1\r\nHost: ",
        host.as_bytes(),
        b"\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nDerp-Fast-Start: 1\r\n\r\n",
    ];
    let mut at = 0;
    for p in parts {
        out.get_mut(at..at + p.len())?.copy_from_slice(p);
        at += p.len();
    }
    Some(at)
}

const CLIENT_JSON: &[u8] = br#"{"version":2,"meshKey":"","canAckPings":true,"isProber":false}"#;

/// The client-info frame: this node's key, then its details boxed to the
/// server's key.
pub fn client_info(
    node_private: &Key,
    node_public: &Key,
    server: &Key,
    nonce: &[u8; 24],
    out: &mut [u8],
) -> Option<usize> {
    let body = 32 + 24 + TAG + CLIENT_JSON.len();
    let w = header(out, kind::CLIENT_INFO, body)?;
    let b = out.get_mut(w..w + body)?;
    b[..32].copy_from_slice(node_public);
    b[32..56].copy_from_slice(nonce);
    let text = &mut b[56 + TAG..];
    text.copy_from_slice(CLIENT_JSON);
    let tag = crypto::secretbox_seal(&crypto::box_key(node_private, server), nonce, text);
    b[56..56 + TAG].copy_from_slice(&tag);
    Some(w + body)
}

/// A send-packet frame header for a packet of `len` bytes to `peer`; the
/// packet follows it.
pub fn send_packet_header(peer: &Key, len: usize, out: &mut [u8]) -> Option<usize> {
    let w = header(out, kind::SEND_PACKET, 32 + len)?;
    out.get_mut(w..w + 32)?.copy_from_slice(peer);
    Some(w + 32)
}

/// Marks this relay as the node's home, or not.
pub fn note_preferred(preferred: bool, out: &mut [u8]) -> Option<usize> {
    let w = header(out, kind::NOTE_PREFERRED, 1)?;
    *out.get_mut(w)? = preferred as u8;
    Some(w + 1)
}

/// Answers a ping.
pub fn pong(data: &[u8; 8], out: &mut [u8]) -> Option<usize> {
    let w = header(out, kind::PONG, 8)?;
    out.get_mut(w..w + 8)?.copy_from_slice(data);
    Some(w + 8)
}

fn header(out: &mut [u8], kind: u8, len: usize) -> Option<usize> {
    let h = out.get_mut(..HEADER)?;
    h[0] = kind;
    h[1..5].copy_from_slice(&(len as u32).to_be_bytes());
    Some(HEADER)
}

/// A frame read.
#[derive(Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    /// The server's public key.
    ServerKey(Key),
    /// A packet from a peer.
    Packet {
        /// The sending peer's node key.
        from: Key,
        /// The packet: WireGuard or disco.
        data: &'a mut [u8],
    },
    /// A ping to answer with [`pong`].
    Ping([u8; 8]),
    /// Something this side does not act on, or a frame too big to keep.
    Other(u8),
}

/// Reads frames into a buffer of `N` bytes: enough for the largest
/// packet a peer sends plus its key.
pub struct Reader<const N: usize> {
    buf: [u8; N],
    have: usize,
    kind: u8,
    len: usize,
    skip: bool,
    /// The header is read; the body is being.
    in_body: bool,
}

impl<const N: usize> Default for Reader<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Reader<N> {
    /// Ready for the first frame.
    pub const fn new() -> Self {
        Self {
            buf: [0; N],
            have: 0,
            kind: 0,
            len: 0,
            skip: false,
            in_body: false,
        }
    }

    /// Feeds bytes; returns how many were used and, when a frame is
    /// complete, the frame. Call again with the rest.
    pub fn feed<'s>(&'s mut self, input: &[u8]) -> (usize, Option<Frame<'s>>) {
        let mut used = 0;
        if !self.in_body {
            let take = (HEADER - self.have).min(input.len());
            self.buf[self.have..self.have + take].copy_from_slice(&input[..take]);
            self.have += take;
            used += take;
            if self.have < HEADER {
                return (used, None);
            }
            self.kind = self.buf[0];
            self.len =
                u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
            self.skip = self.len > N;
            self.have = 0;
            self.in_body = true;
        }
        let input = &input[used..];
        let take = (self.len - self.have).min(input.len());
        if !self.skip {
            self.buf[self.have..self.have + take].copy_from_slice(&input[..take]);
        }
        self.have += take;
        used += take;
        if self.have < self.len {
            return (used, None);
        }
        let (kind, len, skip) = (self.kind, self.len, self.skip);
        self.in_body = false;
        self.have = 0;
        if skip {
            return (used, Some(Frame::Other(kind)));
        }
        let body = &mut self.buf[..len];
        let frame = match kind {
            kind::SERVER_KEY if len >= 40 && body[..8] == MAGIC => {
                Frame::ServerKey(body[8..40].try_into().unwrap_or([0; 32]))
            }
            kind::RECV_PACKET if len >= 32 => {
                let (from, data) = body.split_at_mut(32);
                Frame::Packet {
                    from: from.try_into().unwrap_or([0; 32]),
                    data,
                }
            }
            kind::PING if len >= 8 => Frame::Ping(body[..8].try_into().unwrap_or([0; 8])),
            other => Frame::Other(other),
        };
        (used, Some(frame))
    }
}
