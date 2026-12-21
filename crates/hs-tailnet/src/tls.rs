//! A TLS 1.3 client, sans-IO and without a heap, for what a device needs
//! TLS over TCP for: Tailscale's DERP relays.
//!
//! One of everything: X25519 for the key exchange and
//! TLS_CHACHA20_POLY1305_SHA256 for records, which every TLS 1.3 server
//! has. Certificates are checked with `hs_chain` (ECDSA and RSA chains,
//! ECDSA and RSA-PSS handshake signatures).
//!
//! **Memory.** A server may send records of 16 kB. Holding one whole to
//! check its tag would cost 16 kB a connection, so application data is
//! decrypted as it streams in and handed on before its record's tag is
//! checked; a bad tag then closes the connection. That is safe here only
//! because what DERP carries is authenticated end to end (WireGuard and
//! disco), so a forged byte can at worst be dropped further on. Records
//! of up to [`SMALL`] bytes are held whole and checked first (session
//! tickets come in those). The handshake is read into a scratch buffer
//! the caller lends while it lasts, so several connections can share one.

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use hmac::{KeyInit as _, Mac};
use poly1305::Poly1305;
use poly1305::universal_hash::UniversalHash;
use sha2::{Digest, Sha256};

/// Records up to this size are held whole before use.
pub const SMALL: usize = 1024;
/// The longest server name kept.
pub const HOST: usize = 64;
/// The longest leaf key kept between the Certificate and
/// CertificateVerify messages (a 4096-bit RSA key).
const SPKI: usize = 600;

const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
const CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT: u8 = 21;

const CHACHA20_POLY1305_SHA256: u16 = 0x1303;
const X25519: u16 = 0x001d;

/// Why a connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsError {
    /// The server broke the protocol, or offered nothing this side takes.
    Protocol,
    /// The server's certificate was refused.
    Certificate(hs_chain::Error),
    /// A handshake signature or Finished did not check.
    BadHandshake,
    /// A record's tag did not check.
    BadRecord,
    /// The server sent an alert (its description).
    Alert(u8),
    /// A handshake message did not fit the scratch buffer.
    TooLarge,
    /// The output buffer was too small.
    NoRoom,
}

/// What checks the server's certificate.
pub struct Trust<'a> {
    /// Root bundles; a chain to any of them is good.
    pub anchors: &'a [hs_chain::Anchors<'a>],
    /// Now, in Unix seconds.
    pub unix_seconds: u64,
}

#[derive(Clone)]
struct Direction {
    key: [u8; 32],
    iv: [u8; 12],
    seq: u64,
}

impl Direction {
    fn new(secret: &[u8; 32]) -> Self {
        let mut key = [0u8; 32];
        let mut iv = [0u8; 12];
        expand_label(secret, b"key", &[], &mut key);
        expand_label(secret, b"iv", &[], &mut iv);
        Self { key, iv, seq: 0 }
    }

    fn nonce(&self) -> [u8; 12] {
        let mut n = self.iv;
        for (a, b) in n[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *a ^= b;
        }
        n
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    /// ClientHello sent; waiting for the ServerHello.
    Hello,
    /// Reading the server's encrypted flight.
    Flight { next: u8 },
    /// Handshake done.
    Open,
    /// Over.
    Closed,
}

/// The record being read.
#[derive(Clone, Copy)]
enum Record {
    /// Reading the 5-byte header.
    Header { have: usize },
    /// A record held whole (plaintext, or small, or while handshaking in
    /// plaintext).
    Whole { kind: u8, len: usize, have: usize },
    /// An encrypted record decrypted as it streams.
    Streaming { len: usize, have: usize },
}

/// One TLS connection.
pub struct Client {
    stage: Stage,
    record: Record,
    header: [u8; 5],
    host: [u8; HOST],
    host_len: usize,
    ephemeral: [u8; 32],
    server_share: [u8; 32],
    transcript: Sha256,
    handshake_secret: [u8; 32],
    server_hs: [u8; 32],
    client_hs: [u8; 32],
    read: Option<Direction>,
    write: Option<Direction>,
    /// Streaming decryption of the current record.
    stream: Option<(ChaCha20, Poly1305, [u8; 16], usize)>,
    /// Plaintext held back while streaming: the last non-zero byte (the
    /// content type, if the record ends there) and the zeros after it
    /// (padding, if it does).
    held: Option<u8>,
    held_zeros: usize,
    /// A partial 16-byte block of ciphertext not yet given to the MAC.
    partial: [u8; 16],
    partial_len: usize,
    /// How much of the scratch buffer holds handshake bytes.
    scratch_len: usize,
    spki: [u8; SPKI],
    spki_len: usize,
    small: [u8; SMALL + 32],
    /// Bytes owed to the server (the client's Finished), sent on the next
    /// call that has room.
    owed: usize,
    owed_buf: [u8; 64],
}

/// The result of reading.
#[derive(Debug, PartialEq, Eq)]
pub struct Read {
    /// Bytes of input used. The rest is for the next call.
    pub used: usize,
    /// Bytes written to the output buffer, for the server.
    pub written: usize,
}

impl Client {
    /// Starts a connection to `host`: the ClientHello, written to `out`.
    /// `ephemeral` is a fresh X25519 private key, `random` 32 fresh bytes.
    pub fn start(
        host: &str,
        ephemeral: &[u8; 32],
        random: &[u8; 32],
        out: &mut [u8],
    ) -> Result<(Self, usize), TlsError> {
        if host.len() > HOST || host.is_empty() {
            return Err(TlsError::Protocol);
        }
        let mut this = Self {
            stage: Stage::Hello,
            record: Record::Header { have: 0 },
            header: [0; 5],
            host: [0; HOST],
            host_len: host.len(),
            ephemeral: *ephemeral,
            server_share: [0; 32],
            transcript: Sha256::new(),
            handshake_secret: [0; 32],
            server_hs: [0; 32],
            client_hs: [0; 32],
            read: None,
            write: None,
            stream: None,
            held: None,
            held_zeros: 0,
            partial: [0; 16],
            partial_len: 0,
            scratch_len: 0,
            spki: [0; SPKI],
            spki_len: 0,
            small: [0; SMALL + 32],
            owed: 0,
            owed_buf: [0; 64],
        };
        this.host[..host.len()].copy_from_slice(host.as_bytes());
        let public = crate::crypto::public(ephemeral);
        let mut w = Writer::new(out);
        // Record header, then the handshake header; lengths filled in after.
        w.bytes(&[HANDSHAKE, 3, 1, 0, 0])?;
        let hs_start = w.at;
        w.bytes(&[1, 0, 0, 0])?;
        w.bytes(&[3, 3])?;
        w.bytes(random)?;
        // A legacy session id makes middleboxes take this for TLS 1.2.
        w.u8(32)?;
        w.bytes(&random.map(|b| b ^ 0x5a))?;
        w.u16(2)?;
        w.u16(CHACHA20_POLY1305_SHA256)?;
        w.bytes(&[1, 0])?;
        let ext_len_at = w.at;
        w.u16(0)?;
        let ext_start = w.at;
        // server_name
        w.u16(0)?;
        w.u16((host.len() + 5) as u16)?;
        w.u16((host.len() + 3) as u16)?;
        w.u8(0)?;
        w.u16(host.len() as u16)?;
        w.bytes(host.as_bytes())?;
        // supported_groups
        w.u16(10)?;
        w.u16(4)?;
        w.u16(2)?;
        w.u16(X25519)?;
        // signature_algorithms
        w.u16(13)?;
        let schemes = hs_chain::Scheme::CODES;
        w.u16((2 + 2 * schemes.len()) as u16)?;
        w.u16((2 * schemes.len()) as u16)?;
        for s in schemes {
            w.u16(s)?;
        }
        // signature_algorithms_cert: what certificates may be signed with.
        w.u16(50)?;
        let cert_schemes: [u16; 5] = [0x0403, 0x0503, 0x0401, 0x0501, 0x0601];
        w.u16((2 + 2 * cert_schemes.len()) as u16)?;
        w.u16((2 * cert_schemes.len()) as u16)?;
        for s in cert_schemes {
            w.u16(s)?;
        }
        // supported_versions: TLS 1.3
        w.u16(43)?;
        w.u16(3)?;
        w.u8(2)?;
        w.u16(0x0304)?;
        // key_share
        w.u16(51)?;
        w.u16(2 + 4 + 32)?;
        w.u16(4 + 32)?;
        w.u16(X25519)?;
        w.u16(32)?;
        w.bytes(&public)?;
        let ext_len = w.at - ext_start;
        w.set_u16(ext_len_at, ext_len as u16);
        let hs_len = w.at - hs_start - 4;
        w.buf[hs_start + 1..hs_start + 4].copy_from_slice(&(hs_len as u32).to_be_bytes()[1..]);
        let rec_len = w.at - 5;
        w.set_u16(3, rec_len as u16);
        this.transcript.update(&w.buf[hs_start..w.at]);
        Ok((this, w.at))
    }

    /// Whether application data may flow.
    pub fn is_open(&self) -> bool {
        self.stage == Stage::Open
    }

    /// Reads bytes from the server. Application data goes to `data` as it
    /// is decrypted; anything owed the server is written to `out`.
    /// `scratch` holds handshake messages while the handshake lasts (5 to
    /// 8 kB covers the certificate chains servers send); afterwards it is
    /// not touched.
    pub fn read(
        &mut self,
        input: &[u8],
        scratch: &mut [u8],
        trust: &Trust<'_>,
        out: &mut [u8],
        data: &mut impl FnMut(&[u8]),
    ) -> Result<Read, TlsError> {
        let mut used = 0;
        while used < input.len() && self.stage != Stage::Closed {
            used += self.step(&input[used..], scratch, trust, data)?;
        }
        let mut written = 0;
        if self.owed > 0 {
            let o = out.get_mut(..self.owed).ok_or(TlsError::NoRoom)?;
            o.copy_from_slice(&self.owed_buf[..self.owed]);
            written = self.owed;
            self.owed = 0;
        }
        Ok(Read { used, written })
    }

    fn step(
        &mut self,
        input: &[u8],
        scratch: &mut [u8],
        trust: &Trust<'_>,
        data: &mut impl FnMut(&[u8]),
    ) -> Result<usize, TlsError> {
        match self.record {
            Record::Header { have } => {
                let take = (5 - have).min(input.len());
                self.header[have..have + take].copy_from_slice(&input[..take]);
                if have + take < 5 {
                    self.record = Record::Header { have: have + take };
                    return Ok(take);
                }
                let kind = self.header[0];
                let len = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                if len > 16384 + 256 || len == 0 {
                    return Err(TlsError::Protocol);
                }
                self.record = match (kind, self.read.is_some()) {
                    (APPLICATION_DATA, true) if self.stage == Stage::Open && len <= SMALL + 17 => {
                        Record::Whole { kind, len, have: 0 }
                    }
                    (APPLICATION_DATA, true) => {
                        self.begin_stream(len)?;
                        Record::Streaming { len, have: 0 }
                    }
                    (HANDSHAKE | CHANGE_CIPHER_SPEC | ALERT, false)
                    | (CHANGE_CIPHER_SPEC, true) => {
                        if len > SMALL {
                            return Err(TlsError::Protocol);
                        }
                        Record::Whole { kind, len, have: 0 }
                    }
                    _ => return Err(TlsError::Protocol),
                };
                Ok(take)
            }
            Record::Whole { kind, len, have } => {
                let take = (len - have).min(input.len());
                self.small[have..have + take].copy_from_slice(&input[..take]);
                if have + take < len {
                    self.record = Record::Whole {
                        kind,
                        len,
                        have: have + take,
                    };
                    return Ok(take);
                }
                self.record = Record::Header { have: 0 };
                self.whole(kind, len, scratch, trust, data)?;
                Ok(take)
            }
            Record::Streaming { len, have } => {
                let body = len - 16;
                let mut take = (len - have).min(input.len());
                // Ciphertext part.
                if have < body {
                    let n = take.min(body - have);
                    let mut chunk = [0u8; 256];
                    let mut done = 0;
                    while done < n {
                        let m = (n - done).min(chunk.len());
                        chunk[..m].copy_from_slice(&input[done..done + m]);
                        self.stream_ciphertext(&mut chunk[..m]);
                        self.plaintext(&chunk[..m], scratch, data)?;
                        done += m;
                    }
                    take = n;
                    if have + n < body {
                        self.record = Record::Streaming {
                            len,
                            have: have + n,
                        };
                        return Ok(take);
                    }
                    self.record = Record::Streaming {
                        len,
                        have: have + n,
                    };
                    return Ok(take);
                }
                // Tag.
                let t = have - body;
                let n = take.min(16 - t);
                if let Some((_, _, tag, got)) = self.stream.as_mut() {
                    tag[t..t + n].copy_from_slice(&input[..n]);
                    *got = t + n;
                }
                take = n;
                if t + n < 16 {
                    self.record = Record::Streaming {
                        len,
                        have: have + n,
                    };
                    return Ok(take);
                }
                self.record = Record::Header { have: 0 };
                self.end_stream(len - 16, scratch, trust)?;
                Ok(take)
            }
        }
    }

    fn begin_stream(&mut self, len: usize) -> Result<(), TlsError> {
        let dir = self.read.as_ref().ok_or(TlsError::Protocol)?;
        if len < 17 {
            return Err(TlsError::Protocol);
        }
        let mut cipher = ChaCha20::new(&dir.key.into(), &dir.nonce().into());
        let mut mac_key = [0u8; 32];
        cipher.apply_keystream(&mut mac_key);
        cipher.seek(64u64);
        let mut mac = Poly1305::new(&mac_key.into());
        // The additional data is the record header, padded to 16.
        let mut block = [0u8; 16];
        block[..5].copy_from_slice(&self.header);
        mac.update(&[block.into()]);
        self.stream = Some((cipher, mac, [0u8; 16], 0));
        self.held = None;
        self.held_zeros = 0;
        self.partial_len = 0;
        Ok(())
    }

    fn stream_ciphertext(&mut self, chunk: &mut [u8]) {
        let Some((cipher, mac, _, _)) = self.stream.as_mut() else {
            return;
        };
        // MAC the ciphertext in 16-byte blocks, keeping a partial block.
        let mut rest: &[u8] = chunk;
        while !rest.is_empty() {
            let n = (16 - self.partial_len).min(rest.len());
            self.partial[self.partial_len..self.partial_len + n].copy_from_slice(&rest[..n]);
            self.partial_len += n;
            rest = &rest[n..];
            if self.partial_len == 16 {
                mac.update(&[self.partial.into()]);
                self.partial_len = 0;
            }
        }
        cipher.apply_keystream(chunk);
    }

    /// Plaintext of a streamed record, holding back what might be the
    /// content type and padding.
    fn plaintext(
        &mut self,
        chunk: &[u8],
        scratch: &mut [u8],
        data: &mut impl FnMut(&[u8]),
    ) -> Result<(), TlsError> {
        for (i, &b) in chunk.iter().enumerate() {
            if b == 0 {
                self.held_zeros += 1;
                continue;
            }
            // A non-zero byte: what was held is content.
            if let Some(h) = self.held.take() {
                self.content(&[h], scratch, data)?;
                let mut zeros = self.held_zeros;
                while zeros > 0 {
                    let n = zeros.min(32);
                    self.content(&[0u8; 32][..n], scratch, data)?;
                    zeros -= n;
                }
            } else if self.held_zeros > 0 {
                let mut zeros = self.held_zeros;
                while zeros > 0 {
                    let n = zeros.min(32);
                    self.content(&[0u8; 32][..n], scratch, data)?;
                    zeros -= n;
                }
            }
            self.held_zeros = 0;
            let _ = i;
            self.held = Some(b);
        }
        Ok(())
    }

    /// Plaintext known to be content (not the type or padding). Which
    /// kind is only known at the record's end; while handshaking every
    /// encrypted record must be a handshake record, and afterwards every
    /// streamed one application data, which the end checks.
    fn content(
        &mut self,
        bytes: &[u8],
        scratch: &mut [u8],
        data: &mut impl FnMut(&[u8]),
    ) -> Result<(), TlsError> {
        match self.stage {
            Stage::Flight { .. } => {
                let end = self.scratch_len + bytes.len();
                scratch
                    .get_mut(self.scratch_len..end)
                    .ok_or(TlsError::TooLarge)?
                    .copy_from_slice(bytes);
                self.scratch_len = end;
                Ok(())
            }
            Stage::Open => {
                data(bytes);
                Ok(())
            }
            _ => Err(TlsError::Protocol),
        }
    }

    fn end_stream(
        &mut self,
        ciphertext_len: usize,
        scratch: &mut [u8],
        trust: &Trust<'_>,
    ) -> Result<(), TlsError> {
        let (_, mut mac, tag, _) = self.stream.take().ok_or(TlsError::Protocol)?;
        if self.partial_len > 0 {
            let mut block = [0u8; 16];
            block[..self.partial_len].copy_from_slice(&self.partial[..self.partial_len]);
            mac.update(&[block.into()]);
            self.partial_len = 0;
        }
        let mut lengths = [0u8; 16];
        lengths[..8].copy_from_slice(&5u64.to_le_bytes());
        lengths[8..].copy_from_slice(&(ciphertext_len as u64).to_le_bytes());
        mac.update(&[lengths.into()]);
        let expected: [u8; 16] = mac.finalize().into();
        if !bool::from(subtle::ConstantTimeEq::ct_eq(&expected[..], &tag[..])) {
            self.stage = Stage::Closed;
            return Err(TlsError::BadRecord);
        }
        if let Some(dir) = self.read.as_mut() {
            dir.seq += 1;
        }
        let kind = self.held.take().ok_or(TlsError::Protocol)?;
        self.held_zeros = 0;
        match (self.stage, kind) {
            (Stage::Flight { .. }, HANDSHAKE) => self.handshake_messages(scratch, trust),
            (Stage::Open, APPLICATION_DATA) => Ok(()),
            (_, ALERT) => {
                self.stage = Stage::Closed;
                Err(TlsError::Alert(0))
            }
            _ => {
                self.stage = Stage::Closed;
                Err(TlsError::Protocol)
            }
        }
    }

    /// A record held whole: plaintext before the keys, or a small
    /// encrypted one after the handshake.
    fn whole(
        &mut self,
        kind: u8,
        len: usize,
        scratch: &mut [u8],
        trust: &Trust<'_>,
        data: &mut impl FnMut(&[u8]),
    ) -> Result<(), TlsError> {
        match kind {
            CHANGE_CIPHER_SPEC => Ok(()),
            ALERT => {
                self.stage = Stage::Closed;
                Err(TlsError::Alert(self.small.get(1).copied().unwrap_or(0)))
            }
            HANDSHAKE => {
                // Only the ServerHello comes in plaintext.
                let end = self.scratch_len + len;
                scratch
                    .get_mut(self.scratch_len..end)
                    .ok_or(TlsError::TooLarge)?
                    .copy_from_slice(&self.small[..len]);
                self.scratch_len = end;
                self.handshake_messages(scratch, trust)
            }
            APPLICATION_DATA => {
                let dir = self.read.as_mut().ok_or(TlsError::Protocol)?;
                let body = len - 16;
                let tag: [u8; 16] = self.small[body..len]
                    .try_into()
                    .map_err(|_| TlsError::Protocol)?;
                if !crate::crypto::open_with_nonce(
                    &dir.key,
                    &dir.nonce(),
                    &self.header,
                    &mut self.small[..body],
                    &tag,
                ) {
                    self.stage = Stage::Closed;
                    return Err(TlsError::BadRecord);
                }
                dir.seq += 1;
                let inner = self.small[..body]
                    .iter()
                    .rposition(|&b| b != 0)
                    .ok_or(TlsError::Protocol)?;
                match self.small[inner] {
                    APPLICATION_DATA => {
                        data(&self.small[..inner]);
                        Ok(())
                    }
                    // Session tickets and key updates: tickets are not
                    // used; a key update is refused.
                    HANDSHAKE => match self.small[0] {
                        4 => Ok(()),
                        _ => Err(TlsError::Protocol),
                    },
                    ALERT => {
                        self.stage = Stage::Closed;
                        Err(TlsError::Alert(self.small.get(1).copied().unwrap_or(0)))
                    }
                    _ => Err(TlsError::Protocol),
                }
            }
            _ => Err(TlsError::Protocol),
        }
    }

    /// Processes the whole handshake messages in `scratch`.
    fn handshake_messages(
        &mut self,
        scratch: &mut [u8],
        trust: &Trust<'_>,
    ) -> Result<(), TlsError> {
        loop {
            if self.scratch_len < 4 {
                return Ok(());
            }
            let len = (usize::from(scratch[1]) << 16)
                | (usize::from(scratch[2]) << 8)
                | usize::from(scratch[3]);
            let total = 4 + len;
            if total > scratch.len() {
                return Err(TlsError::TooLarge);
            }
            if self.scratch_len < total {
                return Ok(());
            }
            let kind = scratch[0];
            self.message(kind, &scratch[..total], trust)?;
            scratch.copy_within(total..self.scratch_len, 0);
            self.scratch_len -= total;
            if self.stage == Stage::Open {
                if self.scratch_len != 0 {
                    return Err(TlsError::Protocol);
                }
                return Ok(());
            }
        }
    }

    fn message(&mut self, kind: u8, msg: &[u8], trust: &Trust<'_>) -> Result<(), TlsError> {
        let body = &msg[4..];
        match (self.stage, kind) {
            (Stage::Hello, 2) => {
                self.server_hello(body)?;
                self.transcript.update(msg);
                let hello_hash: [u8; 32] = self.transcript.clone().finalize().into();
                let shared = crate::crypto::dh(&self.ephemeral, &self.server_share);
                if shared == [0; 32] {
                    return Err(TlsError::Protocol);
                }
                let early = extract(&[0; 32], &[0; 32]);
                let empty: [u8; 32] = Sha256::digest([]).into();
                let mut derived = [0u8; 32];
                expand_label(&early, b"derived", &empty, &mut derived);
                self.handshake_secret = extract(&derived, &shared);
                expand_label(
                    &self.handshake_secret,
                    b"c hs traffic",
                    &hello_hash,
                    &mut self.client_hs,
                );
                expand_label(
                    &self.handshake_secret,
                    b"s hs traffic",
                    &hello_hash,
                    &mut self.server_hs,
                );
                self.read = Some(Direction::new(&self.server_hs));
                self.ephemeral = [0; 32];
                self.stage = Stage::Flight { next: 8 };
                Ok(())
            }
            (Stage::Flight { next: 8 }, 8) => {
                self.transcript.update(msg);
                self.stage = Stage::Flight { next: 11 };
                Ok(())
            }
            (Stage::Flight { next: 11 }, 13) => Err(TlsError::Protocol),
            (Stage::Flight { next: 11 }, 11) => {
                self.certificate(body, trust)?;
                self.transcript.update(msg);
                self.stage = Stage::Flight { next: 15 };
                Ok(())
            }
            (Stage::Flight { next: 15 }, 15) => {
                let hash: [u8; 32] = self.transcript.clone().finalize().into();
                let scheme = u16::from_be_bytes(
                    body.get(..2)
                        .ok_or(TlsError::Protocol)?
                        .try_into()
                        .map_err(|_| TlsError::Protocol)?,
                );
                let sig_len = usize::from(u16::from_be_bytes(
                    body.get(2..4)
                        .ok_or(TlsError::Protocol)?
                        .try_into()
                        .map_err(|_| TlsError::Protocol)?,
                ));
                let sig = body.get(4..4 + sig_len).ok_or(TlsError::Protocol)?;
                let scheme = hs_chain::Scheme::from_code(scheme).ok_or(TlsError::BadHandshake)?;
                let mut content = [0u8; 64 + 34 + 32];
                content[..64].fill(0x20);
                content[64..97].copy_from_slice(b"TLS 1.3, server CertificateVerify");
                content[97] = 0;
                content[98..].copy_from_slice(&hash);
                hs_chain::verify_signed(&self.spki[..self.spki_len], scheme, &content, sig)
                    .map_err(|_| TlsError::BadHandshake)?;
                self.transcript.update(msg);
                self.stage = Stage::Flight { next: 20 };
                Ok(())
            }
            (Stage::Flight { next: 20 }, 20) => {
                let hash: [u8; 32] = self.transcript.clone().finalize().into();
                let mut key = [0u8; 32];
                expand_label(&self.server_hs, b"finished", &[], &mut key);
                let expected = hmac_sha256(&key, &hash);
                if !bool::from(subtle::ConstantTimeEq::ct_eq(&expected[..], body)) {
                    return Err(TlsError::BadHandshake);
                }
                self.transcript.update(msg);
                let server_finished_hash: [u8; 32] = self.transcript.clone().finalize().into();
                // The client's Finished, under the handshake keys.
                let mut key = [0u8; 32];
                expand_label(&self.client_hs, b"finished", &[], &mut key);
                let verify = hmac_sha256(&key, &server_finished_hash);
                // Inner plaintext: the Finished message, then its type.
                self.owed_buf[5..9].copy_from_slice(&[20, 0, 0, 32]);
                self.owed_buf[9..41].copy_from_slice(&verify);
                self.owed_buf[41] = HANDSHAKE;
                let mut write = Direction::new(&self.client_hs);
                self.owed = seal_record(&mut write, &mut self.owed_buf, 37);
                // Application keys.
                let empty: [u8; 32] = Sha256::digest([]).into();
                let mut derived = [0u8; 32];
                expand_label(&self.handshake_secret, b"derived", &empty, &mut derived);
                let master = extract(&derived, &[0; 32]);
                let mut client_ap = [0u8; 32];
                let mut server_ap = [0u8; 32];
                expand_label(
                    &master,
                    b"c ap traffic",
                    &server_finished_hash,
                    &mut client_ap,
                );
                expand_label(
                    &master,
                    b"s ap traffic",
                    &server_finished_hash,
                    &mut server_ap,
                );
                self.read = Some(Direction::new(&server_ap));
                self.write = Some(Direction::new(&client_ap));
                self.handshake_secret = [0; 32];
                self.client_hs = [0; 32];
                self.server_hs = [0; 32];
                self.stage = Stage::Open;
                Ok(())
            }
            _ => Err(TlsError::Protocol),
        }
    }

    fn server_hello(&mut self, body: &[u8]) -> Result<(), TlsError> {
        let mut r = Reader { b: body, at: 0 };
        if r.u16()? != 0x0303 {
            return Err(TlsError::Protocol);
        }
        let random = r.take(32)?;
        // A HelloRetryRequest: this side offered one group and it was not
        // wanted.
        const HRR: [u8; 32] = [
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ];
        if random == HRR {
            return Err(TlsError::Protocol);
        }
        let sid = usize::from(r.u8()?);
        r.take(sid)?;
        if r.u16()? != CHACHA20_POLY1305_SHA256 || r.u8()? != 0 {
            return Err(TlsError::Protocol);
        }
        let ext_len = usize::from(r.u16()?);
        let mut ext = Reader {
            b: r.take(ext_len)?,
            at: 0,
        };
        let (mut version, mut share) = (false, false);
        while ext.at < ext.b.len() {
            let kind = ext.u16()?;
            let len = usize::from(ext.u16()?);
            let mut v = Reader {
                b: ext.take(len)?,
                at: 0,
            };
            match kind {
                43 => version = v.u16()? == 0x0304,
                51 => {
                    if v.u16()? != X25519 || v.u16()? != 32 {
                        return Err(TlsError::Protocol);
                    }
                    self.server_share.copy_from_slice(v.take(32)?);
                    share = true;
                }
                _ => {}
            }
        }
        if version && share {
            Ok(())
        } else {
            Err(TlsError::Protocol)
        }
    }

    fn certificate(&mut self, body: &[u8], trust: &Trust<'_>) -> Result<(), TlsError> {
        let mut r = Reader { b: body, at: 0 };
        let ctx = usize::from(r.u8()?);
        r.take(ctx)?;
        let list_len = r.u24()?;
        let mut list = Reader {
            b: r.take(list_len)?,
            at: 0,
        };
        let mut certs: [&[u8]; 6] = [&[]; 6];
        let mut n = 0;
        while list.at < list.b.len() {
            let len = list.u24()?;
            let cert = list.take(len)?;
            let ext = usize::from(list.u16()?);
            list.take(ext)?;
            if n < certs.len() {
                certs[n] = cert;
                n += 1;
            }
        }
        if n == 0 {
            return Err(TlsError::Certificate(hs_chain::Error::Malformed));
        }
        let host =
            core::str::from_utf8(&self.host[..self.host_len]).map_err(|_| TlsError::Protocol)?;
        let name = parse_ipv4(host)
            .map(hs_chain::Name::Ipv4)
            .unwrap_or(hs_chain::Name::Dns(host));
        let mut result = Err(hs_chain::Error::UnknownIssuer);
        for anchors in trust.anchors {
            result = hs_chain::verify(&certs[..n], anchors, name, trust.unix_seconds);
            if result.is_ok() {
                break;
            }
        }
        result.map_err(TlsError::Certificate)?;
        let spki = hs_chain::leaf_key(certs[0]).map_err(TlsError::Certificate)?;
        if spki.len() > SPKI {
            return Err(TlsError::Certificate(hs_chain::Error::Unsupported));
        }
        self.spki[..spki.len()].copy_from_slice(spki);
        self.spki_len = spki.len();
        Ok(())
    }

    /// Encrypts application data in place: `buf` holds 5 free bytes, the
    /// `len` bytes of data, and 17 free bytes after. Returns the record's
    /// length. At most 16 kB of data a record.
    pub fn seal(&mut self, buf: &mut [u8], len: usize) -> Result<usize, TlsError> {
        if self.stage != Stage::Open || len > 16384 {
            return Err(TlsError::Protocol);
        }
        let dir = self.write.as_mut().ok_or(TlsError::Protocol)?;
        let total = 5 + len + 1 + 16;
        if buf.len() < total {
            return Err(TlsError::NoRoom);
        }
        buf[5 + len] = APPLICATION_DATA;
        Ok(seal_record(dir, buf, len + 1))
    }

    /// Bytes [`Self::seal`] adds around `len` bytes of data.
    pub const OVERHEAD: usize = 5 + 1 + 16;
}

/// Seals `buf[5..5 + inner_len]` (inner plaintext, type included) as an
/// application-data record; returns its length.
fn seal_record(dir: &mut Direction, buf: &mut [u8], inner_len: usize) -> usize {
    let len = inner_len + 16;
    buf[..5].copy_from_slice(&[APPLICATION_DATA, 3, 3, (len >> 8) as u8, len as u8]);
    let header: [u8; 5] = buf[..5].try_into().unwrap_or([0; 5]);
    let tag =
        crate::crypto::seal_with_nonce(&dir.key, &dir.nonce(), &header, &mut buf[5..5 + inner_len]);
    buf[5 + inner_len..5 + len].copy_from_slice(&tag);
    dir.seq += 1;
    5 + len
}

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut ip = [0u8; 4];
    let mut parts = s.split('.');
    for slot in ip.iter_mut() {
        *slot = parts.next()?.parse().ok()?;
    }
    parts.next().is_none().then_some(ip)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <hmac::Hmac<Sha256>>::new_from_slice(key).expect("HMAC takes any key");
    m.update(data);
    m.finalize().into_bytes().into()
}

fn extract(salt: &[u8; 32], ikm: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, ikm)
}

/// HKDF-Expand-Label with SHA-256, for outputs up to 32 bytes.
fn expand_label(secret: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) {
    let mut info = [0u8; 2 + 1 + 6 + 32 + 1 + 64];
    let mut n = 0;
    info[..2].copy_from_slice(&(out.len() as u16).to_be_bytes());
    n += 2;
    info[n] = (6 + label.len()) as u8;
    n += 1;
    info[n..n + 6].copy_from_slice(b"tls13 ");
    n += 6;
    info[n..n + label.len()].copy_from_slice(label);
    n += label.len();
    info[n] = context.len() as u8;
    n += 1;
    info[n..n + context.len()].copy_from_slice(context);
    n += context.len();
    // One block of HKDF-Expand: T(1) = HMAC(PRK, info ‖ 0x01).
    let mut m = <hmac::Hmac<Sha256>>::new_from_slice(secret).expect("HMAC takes any key");
    m.update(&info[..n]);
    m.update(&[1]);
    let t: [u8; 32] = m.finalize().into_bytes().into();
    out.copy_from_slice(&t[..out.len()]);
}

struct Writer<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl<'a> Writer<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, at: 0 }
    }
    fn bytes(&mut self, b: &[u8]) -> Result<(), TlsError> {
        self.buf
            .get_mut(self.at..self.at + b.len())
            .ok_or(TlsError::NoRoom)?
            .copy_from_slice(b);
        self.at += b.len();
        Ok(())
    }
    fn u8(&mut self, v: u8) -> Result<(), TlsError> {
        self.bytes(&[v])
    }
    fn u16(&mut self, v: u16) -> Result<(), TlsError> {
        self.bytes(&v.to_be_bytes())
    }
    fn set_u16(&mut self, at: usize, v: u16) {
        self.buf[at..at + 2].copy_from_slice(&v.to_be_bytes());
    }
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TlsError> {
        let s = self.b.get(self.at..self.at + n).ok_or(TlsError::Protocol)?;
        self.at += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, TlsError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, TlsError> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }
    fn u24(&mut self) -> Result<usize, TlsError> {
        let s = self.take(3)?;
        Ok((usize::from(s[0]) << 16) | (usize::from(s[1]) << 8) | usize::from(s[2]))
    }
}
