//! The control channel ("ts2021"): an HTTP/1.1 upgrade on plain TCP port
//! 80 carrying a Noise IK handshake, then Noise records carrying HTTP/2.
//! No TLS: the control server's key, fetched once over HTTPS and kept,
//! authenticates the channel.
//!
//! Records are at most 4096 bytes, so a 4 kB receive buffer holds any of
//! them whole.

use crate::crypto::{self, Key, TAG};
use crate::noise::{IK_INIT, IK_RESP, IkSent};

/// Largest record on the wire, header included.
pub const MAX_RECORD: usize = 4096;
/// The record header: type and length.
pub const RECORD_HEADER: usize = 3;
/// Most plaintext one record carries.
pub const MAX_PLAINTEXT: usize = MAX_RECORD - RECORD_HEADER - TAG;

const INITIATION: u8 = 1;
const RESPONSE: u8 = 2;
const ERROR: u8 = 3;
const RECORD: u8 = 4;

/// The initiation as sent: capability version, header, handshake.
pub const INITIATION_LEN: usize = 2 + RECORD_HEADER + IK_INIT;
/// Its base64 form in the upgrade request's header.
pub const INITIATION_B64: usize = INITIATION_LEN.div_ceil(3) * 4;

/// Starts the handshake: the initiation, base64, to put in the
/// `X-Tailscale-Handshake` header.
pub fn initiate(
    machine_private: &Key,
    ephemeral_private: &Key,
    control_public: &Key,
    capability_version: u16,
    out: &mut [u8; INITIATION_B64],
) -> IkSent {
    let mut prologue = [0u8; 40];
    let prologue = prologue_for(capability_version, &mut prologue);
    let mut init = [0u8; INITIATION_LEN];
    init[..2].copy_from_slice(&capability_version.to_be_bytes());
    init[2] = INITIATION;
    init[3..5].copy_from_slice(&(IK_INIT as u16).to_be_bytes());
    let mut handshake = [0u8; IK_INIT];
    let sent = IkSent::start(
        machine_private,
        ephemeral_private,
        control_public,
        prologue,
        &mut handshake,
    );
    init[5..].copy_from_slice(&handshake);
    base64(&init, out);
    sent
}

/// "Tailscale Control Protocol v" and the version in decimal.
pub fn prologue_for(capability_version: u16, buf: &mut [u8; 40]) -> &[u8] {
    const PREFIX: &[u8] = b"Tailscale Control Protocol v";
    buf[..PREFIX.len()].copy_from_slice(PREFIX);
    let mut n = PREFIX.len();
    let mut digits = [0u8; 5];
    let mut v = capability_version;
    let mut d = 0;
    loop {
        digits[d] = b'0' + (v % 10) as u8;
        d += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for i in (0..d).rev() {
        buf[n] = digits[i];
        n += 1;
    }
    &buf[..n]
}

/// Writes the upgrade request into `out`; returns its length.
pub fn upgrade_request(
    host: &str,
    handshake_b64: &[u8; INITIATION_B64],
    out: &mut [u8],
) -> Option<usize> {
    let mut w = Writer { buf: out, at: 0 };
    w.put(b"POST /ts2021 HTTP/1.1\r\nHost: ")?;
    w.put(host.as_bytes())?;
    w.put(b"\r\nUpgrade: tailscale-control-protocol\r\nConnection: Upgrade\r\nX-Tailscale-Handshake: ")?;
    w.put(handshake_b64)?;
    w.put(b"\r\n\r\n")?;
    Some(w.at)
}

struct Writer<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl Writer<'_> {
    fn put(&mut self, b: &[u8]) -> Option<()> {
        self.buf
            .get_mut(self.at..self.at + b.len())?
            .copy_from_slice(b);
        self.at += b.len();
        Some(())
    }
}

/// What the start of the server's answer says.
#[derive(Debug, PartialEq, Eq)]
pub enum Upgrade {
    /// More bytes needed.
    Partial,
    /// Switched protocols; the HTTP head was this many bytes.
    Switched(usize),
    /// Anything else.
    Refused,
}

/// Reads the HTTP answer to the upgrade request.
pub fn upgrade_answer(bytes: &[u8]) -> Upgrade {
    let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if bytes.len() > 1024 {
            Upgrade::Refused
        } else {
            Upgrade::Partial
        };
    };
    if bytes.starts_with(b"HTTP/1.1 101") {
        Upgrade::Switched(end + 4)
    } else {
        Upgrade::Refused
    }
}

/// Finishes the handshake with the server's response message (header and
/// 48 bytes). Gives the channel.
pub fn finish(sent: IkSent, machine_private: &Key, response: &[u8]) -> Option<Channel> {
    if response.len() != RECORD_HEADER + IK_RESP || response[0] != RESPONSE {
        return None;
    }
    if u16::from_be_bytes([response[1], response[2]]) as usize != IK_RESP {
        return None;
    }
    let (send, receive) =
        sent.finish(machine_private, response[RECORD_HEADER..].try_into().ok()?)?;
    Some(Channel {
        send,
        receive,
        sent: 0,
        received: 0,
    })
}

/// The encrypted channel after the handshake.
pub struct Channel {
    send: Key,
    receive: Key,
    sent: u64,
    received: u64,
}

/// What a received record held.
#[derive(Debug, PartialEq, Eq)]
pub enum Record {
    /// Not a whole record yet: this many bytes are needed in all.
    Partial(usize),
    /// Plaintext at this range of the buffer; the record was `used` bytes.
    Data {
        /// Where the plaintext is.
        plain: core::ops::Range<usize>,
        /// How many bytes of the buffer the record took.
        used: usize,
    },
    /// The server closed the channel with an error, or the record did not
    /// check.
    Broken,
}

impl Channel {
    /// For tests: a channel from already-agreed keys.
    pub fn from_keys(send: Key, receive: Key) -> Self {
        Self {
            send,
            receive,
            sent: 0,
            received: 0,
        }
    }

    /// Seals `buf[RECORD_HEADER..RECORD_HEADER + len]` in place into a
    /// record; `buf` must have room for the tag after it. Returns the
    /// record's length.
    pub fn seal(&mut self, buf: &mut [u8], len: usize) -> Option<usize> {
        if len > MAX_PLAINTEXT || buf.len() < RECORD_HEADER + len + TAG {
            return None;
        }
        let tag = crypto::seal_be(
            &self.send,
            self.sent,
            &[],
            &mut buf[RECORD_HEADER..RECORD_HEADER + len],
        );
        self.sent += 1;
        buf[0] = RECORD;
        buf[1..3].copy_from_slice(&((len + TAG) as u16).to_be_bytes());
        buf[RECORD_HEADER + len..RECORD_HEADER + len + TAG].copy_from_slice(&tag);
        Some(RECORD_HEADER + len + TAG)
    }

    /// Opens the record at the start of `buf` in place.
    pub fn open(&mut self, buf: &mut [u8]) -> Record {
        if buf.len() < RECORD_HEADER {
            return Record::Partial(RECORD_HEADER);
        }
        let len = u16::from_be_bytes([buf[1], buf[2]]) as usize;
        let total = RECORD_HEADER + len;
        if buf[0] == ERROR || buf[0] != RECORD || len < TAG || total > MAX_RECORD {
            return Record::Broken;
        }
        if buf.len() < total {
            return Record::Partial(total);
        }
        let end = total - TAG;
        let Ok(tag) = <[u8; TAG]>::try_from(&buf[end..total]) else {
            return Record::Broken;
        };
        if !crypto::open_be(
            &self.receive,
            self.received,
            &[],
            &mut buf[RECORD_HEADER..end],
            &tag,
        ) {
            return Record::Broken;
        }
        self.received += 1;
        Record::Data {
            plain: RECORD_HEADER..end,
            used: total,
        }
    }
}

/// Standard base64 with padding.
pub fn base64(input: &[u8], out: &mut [u8]) {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (i, chunk) in input.chunks(3).enumerate() {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        let o = &mut out[i * 4..i * 4 + 4];
        o[0] = A[(n >> 18) as usize & 63];
        o[1] = A[(n >> 12) as usize & 63];
        o[2] = if chunk.len() > 1 {
            A[(n >> 6) as usize & 63]
        } else {
            b'='
        };
        o[3] = if chunk.len() > 2 {
            A[n as usize & 63]
        } else {
            b'='
        };
    }
}
