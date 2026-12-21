//! Disco: how Tailscale peers find a direct path. Small messages sealed
//! with NaCl's box between the peers' disco keys, sent on the WireGuard
//! port and through DERP, told apart from WireGuard by a magic prefix.
//!
//! The box key for a peer costs an X25519 multiplication (24 ms on a C5),
//! so callers compute it once with [`crate::crypto::box_key`] and keep it.

use crate::crypto::{self, Key, TAG};

/// Every disco packet starts with these bytes: "TS" and a speech balloon.
pub const MAGIC: [u8; 6] = *b"TS\xf0\x9f\x92\xac";
/// Magic, the sender's disco key, the nonce.
pub const HEADER: usize = 6 + 32 + 24;

const PING: u8 = 1;
const PONG: u8 = 2;
const CALL_ME_MAYBE: u8 = 3;

/// A disco message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message<'a> {
    /// Is this path alive? Carries the sender's node key.
    Ping {
        /// Transaction id, echoed in the pong.
        tx: [u8; 12],
        /// The sender's WireGuard key.
        node_key: Key,
    },
    /// Yes, and this is the address your ping came from.
    Pong {
        /// The ping's transaction id.
        tx: [u8; 12],
        /// The address as an IPv6 (or IPv4-mapped) address.
        ip: [u8; 16],
        /// And port.
        port: u16,
    },
    /// Ping me at these addresses: 18-byte entries, IPv6 then port.
    CallMeMaybe(&'a [u8]),
    /// A type this side does not use.
    Other(u8),
}

/// Whether a packet on the WireGuard port is disco rather than WireGuard.
pub fn is_disco(packet: &[u8]) -> bool {
    packet.len() >= HEADER + TAG + 2 && packet[..6] == MAGIC
}

/// The sender's disco key, before opening: to look the box key up.
pub fn sender(packet: &[u8]) -> Option<Key> {
    is_disco(packet).then(|| packet[6..38].try_into().ok())?
}

/// Opens a disco packet in place with the box key shared with its sender.
pub fn open<'a>(box_key: &Key, packet: &'a mut [u8]) -> Option<Message<'a>> {
    if !is_disco(packet) {
        return None;
    }
    let nonce: [u8; 24] = packet[38..62].try_into().ok()?;
    let (head, body) = packet.split_at_mut(HEADER + TAG);
    let tag: [u8; TAG] = head[HEADER..].try_into().ok()?;
    if !crypto::secretbox_open(box_key, &nonce, body, &tag) {
        return None;
    }
    let (&kind, rest) = body.split_first()?;
    let rest = rest.get(1..)?; // version
    Some(match kind {
        PING if rest.len() >= 44 => Message::Ping {
            tx: rest[..12].try_into().ok()?,
            node_key: rest[12..44].try_into().ok()?,
        },
        PONG if rest.len() >= 30 => Message::Pong {
            tx: rest[..12].try_into().ok()?,
            ip: rest[12..28].try_into().ok()?,
            port: u16::from_be_bytes(rest[28..30].try_into().ok()?),
        },
        CALL_ME_MAYBE => Message::CallMeMaybe(rest),
        other => Message::Other(other),
    })
}

/// Seals `message` from `own_disco` (the sender's public disco key) into
/// `out`. Returns the length.
pub fn seal(
    box_key: &Key,
    own_disco: &Key,
    nonce: &[u8; 24],
    message: &Message<'_>,
    out: &mut [u8],
) -> Option<usize> {
    let body = &mut out.get_mut(HEADER + TAG..)?;
    let len = match message {
        Message::Ping { tx, node_key } => {
            let b = body.get_mut(..46)?;
            b[0] = PING;
            b[1] = 0;
            b[2..14].copy_from_slice(tx);
            b[14..46].copy_from_slice(node_key);
            46
        }
        Message::Pong { tx, ip, port } => {
            let b = body.get_mut(..32)?;
            b[0] = PONG;
            b[1] = 0;
            b[2..14].copy_from_slice(tx);
            b[14..30].copy_from_slice(ip);
            b[30..32].copy_from_slice(&port.to_be_bytes());
            32
        }
        Message::CallMeMaybe(endpoints) => {
            let b = body.get_mut(..2 + endpoints.len())?;
            b[0] = CALL_ME_MAYBE;
            b[1] = 0;
            b[2..].copy_from_slice(endpoints);
            2 + endpoints.len()
        }
        Message::Other(_) => return None,
    };
    let tag = crypto::secretbox_seal(box_key, nonce, &mut out[HEADER + TAG..HEADER + TAG + len]);
    out[..6].copy_from_slice(&MAGIC);
    out[6..38].copy_from_slice(own_disco);
    out[38..62].copy_from_slice(nonce);
    out[62..78].copy_from_slice(&tag);
    Some(HEADER + TAG + len)
}

/// An IPv4 address and port as disco writes it: IPv4-mapped IPv6.
pub fn mapped(ip: [u8; 4]) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[10] = 0xff;
    a[11] = 0xff;
    a[12..].copy_from_slice(&ip);
    a
}
