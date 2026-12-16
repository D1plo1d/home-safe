//! Lookup records: where a device is, kept on a server that cannot read it.
//!
//! A phone that cannot look a device's name up, and whose idea of the
//! device's number is out of date, can ask a small server instead. The
//! device tells the server its addresses whenever they change; the phone
//! reads them back. Neither the server nor anyone watching can read them or
//! forge them.
//!
//! Everything comes from a 16-byte **token** that the browser makes and
//! gives the device in the provisioning song (or later, over a session).
//! From it, both sides derive:
//!
//! - the record's **id**, which is where it is kept and read (an
//!   unguessable name: knowing it is what lets one read the record);
//! - a **MAC key**, which the browser gives the server when it claims the
//!   record, so that the server takes updates from the device and nobody
//!   else;
//! - an **encryption key**, which the server never sees.
//!
//! The wire formats are in `docs/protocols/lookup.md`. The server is in
//! `services/lookup`. The server is optional: if it is gone, a device is
//! found by its name, by the address book, or by its light.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use hs_crypto::aead;
use hs_crypto::kdf::{Prk, SymmetricKey, hmac_sha256};

/// Length of a token.
pub const TOKEN_LEN: usize = 16;
/// Length of a record's id.
pub const ID_LEN: usize = 16;
/// Longest server name a device is given, with its port if it has one.
pub const MAX_HOST_LEN: usize = 64;
/// What a record says, padded to this length so that every record is the
/// same size: a length byte, then the addresses.
pub const PLAIN_LEN: usize = 96;
/// A record as the server keeps it and gives it out: counter, ciphertext,
/// tag.
pub const STORED_LEN: usize = 8 + PLAIN_LEN + aead::TAG_LEN;
/// A record as the device sends it: the stored form and a MAC for the
/// server.
pub const UPDATE_LEN: usize = STORED_LEN + 32;
/// The port a device sends updates to when its server name gives none.
pub const DEFAULT_PORT: u16 = 80;

const DERIVE: &[u8] = b"home-secure lookup v1";
const AAD: &[u8] = b"home-secure lookup record";
const MAC: &[u8] = b"home-secure lookup update";

/// Something that is not what it says it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invalid;

/// The server a device sends its updates to: a DNS name or an address,
/// perhaps with a port. Lower case letters, digits, dots and hyphens, and
/// one colon before the port.
#[derive(Clone, PartialEq, Eq)]
pub struct Host {
    bytes: [u8; MAX_HOST_LEN],
    len: u8,
}

impl Host {
    /// Checks a server name.
    pub fn new(name: &[u8]) -> Result<Self, Invalid> {
        if name.is_empty() || name.len() > MAX_HOST_LEN {
            return Err(Invalid);
        }
        let (host, port) = match name.iter().position(|&c| c == b':') {
            Some(at) => (&name[..at], Some(&name[at + 1..])),
            None => (name, None),
        };
        let fine =
            |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'.' || *c == b'-';
        if host.is_empty()
            || !host.iter().all(fine)
            || [host[0], host[host.len() - 1]]
                .iter()
                .any(|c| *c == b'.' || *c == b'-')
        {
            return Err(Invalid);
        }
        if let Some(port) = port {
            // Digits only, no leading zero, 1 to 65535.
            if port.is_empty()
                || port.len() > 5
                || port[0] == b'0'
                || !port.iter().all(u8::is_ascii_digit)
            {
                return Err(Invalid);
            }
            let number = port.iter().fold(0u32, |n, d| n * 10 + u32::from(d - b'0'));
            if number > u32::from(u16::MAX) {
                return Err(Invalid);
            }
        }
        let mut bytes = [0u8; MAX_HOST_LEN];
        bytes[..name.len()].copy_from_slice(name);
        Ok(Self {
            bytes,
            len: name.len() as u8,
        })
    }

    /// The whole name, as given: what goes in an HTTP `Host` header.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..usize::from(self.len)]).expect("checked ASCII")
    }

    /// The name without the port: what to look up.
    pub fn name(&self) -> &str {
        self.as_str().split(':').next().expect("not empty")
    }

    /// The port: the one given, or [`DEFAULT_PORT`].
    pub fn port(&self) -> u16 {
        match self.as_str().split_once(':') {
            Some((_, port)) => port
                .bytes()
                .fold(0, |n: u16, d| n * 10 + u16::from(d - b'0')),
            None => DEFAULT_PORT,
        }
    }
}

impl core::fmt::Debug for Host {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Host({:?})", self.as_str())
    }
}

/// What a device is given: its token and where to send updates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    /// The token. A secret: anyone who has it can read the record.
    pub token: [u8; TOKEN_LEN],
    /// The server.
    pub host: Host,
}

impl Lookup {
    /// The token and then the server's name: how a lookup travels in a
    /// provisioning request and in the device's app protocol.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TOKEN_LEN + self.host.as_str().len());
        out.extend_from_slice(&self.token);
        out.extend_from_slice(self.host.as_str().as_bytes());
        out
    }

    /// Reads what [`Lookup::to_bytes`] wrote.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Invalid> {
        let (token, host) = bytes.split_at_checked(TOKEN_LEN).ok_or(Invalid)?;
        Ok(Self {
            token: token.try_into().map_err(|_| Invalid)?,
            host: Host::new(host)?,
        })
    }
}

/// What a token gives: the record's id and its two keys.
pub struct Keys {
    /// Where the record is kept.
    pub id: [u8; ID_LEN],
    /// What the server checks updates with.
    pub mac: SymmetricKey,
    /// What the record is sealed with. Never leaves the device and the
    /// browsers that have the token.
    pub seal: SymmetricKey,
}

impl Keys {
    /// Derives the keys of the record a token names.
    pub fn new(token: &[u8; TOKEN_LEN]) -> Self {
        let prk = Prk::extract(DERIVE, &[token]);
        let mut id = [0u8; ID_LEN];
        prk.expand(b"id", &mut id)
            .expect("16 bytes is a valid length");
        Self {
            id,
            mac: prk.key(b"mac"),
            seal: prk.key(b"seal"),
        }
    }

    /// The id as the server's paths spell it: 32 lower-case hex digits.
    pub fn id_hex(&self) -> String {
        self.id.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn aad(&self, counter: u64) -> [u8; AAD.len() + ID_LEN + 8] {
        let mut aad = [0u8; AAD.len() + ID_LEN + 8];
        aad[..AAD.len()].copy_from_slice(AAD);
        aad[AAD.len()..AAD.len() + ID_LEN].copy_from_slice(&self.id);
        aad[AAD.len() + ID_LEN..].copy_from_slice(&counter.to_be_bytes());
        aad
    }

    /// Seals `addresses` (at most [`PLAIN_LEN`] - 1 bytes) as an update
    /// numbered `counter`, which must be higher than any this token has
    /// sealed before: it is the record's nonce as well as its version.
    pub fn update(&self, counter: u64, addresses: &[u8]) -> Result<Vec<u8>, Invalid> {
        if addresses.len() >= PLAIN_LEN {
            return Err(Invalid);
        }
        let mut out = Vec::with_capacity(UPDATE_LEN);
        out.extend_from_slice(&counter.to_be_bytes());
        let mut plain = [0u8; PLAIN_LEN];
        plain[0] = addresses.len() as u8;
        plain[1..=addresses.len()].copy_from_slice(addresses);
        let tag = aead::seal(&self.seal, counter, &self.aad(counter), &mut plain);
        out.extend_from_slice(&plain);
        out.extend_from_slice(&tag);
        let mac = hmac_sha256(self.mac.expose(), &[MAC, &self.id, &out]);
        out.extend_from_slice(&mac);
        Ok(out)
    }

    /// Whether `update` carries this record's MAC: what the server checks.
    pub fn verify(&self, update: &[u8]) -> bool {
        update.len() == UPDATE_LEN && {
            let (stored, mac) = update.split_at(STORED_LEN);
            hs_crypto::ct_eq(
                &hmac_sha256(self.mac.expose(), &[MAC, &self.id, stored]),
                mac,
            )
        }
    }

    /// Opens a record as the server gives it out. Returns its counter and
    /// the addresses, or nothing if it was not sealed with this token.
    pub fn open(&self, stored: &[u8]) -> Option<(u64, Vec<u8>)> {
        if stored.len() != STORED_LEN {
            return None;
        }
        let counter = u64::from_be_bytes(stored[..8].try_into().ok()?);
        let mut plain = [0u8; PLAIN_LEN];
        plain.copy_from_slice(&stored[8..8 + PLAIN_LEN]);
        let tag: [u8; aead::TAG_LEN] = stored[8 + PLAIN_LEN..].try_into().ok()?;
        aead::open(&self.seal, counter, &self.aad(counter), &mut plain, &tag).ok()?;
        let len = usize::from(plain[0]);
        (len < PLAIN_LEN && plain[1 + len..].iter().all(|&b| b == 0))
            .then(|| (counter, plain[1..=len].to_vec()))
    }
}

/// The HTTP request a device sends an update with.
pub fn put_request(lookup: &Lookup, keys: &Keys, update: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "PUT /r/{} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        keys.id_hex(),
        lookup.host.as_str(),
        update.len()
    )
    .into_bytes();
    out.extend_from_slice(update);
    out
}

/// The status code at the start of an HTTP response, once its first line
/// has arrived.
pub fn status(response: &[u8]) -> Option<u16> {
    let line = response.split(|&b| b == b'\n').next()?;
    if !response.contains(&b'\n') {
        return None;
    }
    let line = core::str::from_utf8(line).ok()?;
    let mut words = line.split(' ');
    words
        .next()
        .filter(|version| version.starts_with("HTTP/1."))?;
    words.next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup() -> Lookup {
        Lookup {
            token: [7; TOKEN_LEN],
            host: Host::new(b"lookup.example.net").unwrap(),
        }
    }

    #[test]
    fn hosts() {
        for good in ["a", "lookup.example.net", "127.0.0.1:8787", "x-y.z:80"] {
            assert!(Host::new(good.as_bytes()).is_ok(), "{good}");
        }
        for bad in [
            "",
            "Lookup.net",
            "a..b:",
            ":80",
            "a:",
            "a:0",
            "a:080",
            "a:65536",
            "-a",
            "a.",
            "a b",
            "a:1:2",
            "https://a",
        ] {
            assert!(Host::new(bad.as_bytes()).is_err(), "{bad}");
        }
        let host = Host::new(b"127.0.0.1:8787").unwrap();
        assert_eq!((host.name(), host.port()), ("127.0.0.1", 8787));
        let host = Host::new(b"lookup.example.net").unwrap();
        assert_eq!((host.name(), host.port()), ("lookup.example.net", 80));
        assert!(Host::new(&[b'a'; MAX_HOST_LEN]).is_ok());
        assert!(Host::new(&[b'a'; MAX_HOST_LEN + 1]).is_err());
    }

    #[test]
    fn a_lookup_round_trips() {
        let lookup = lookup();
        assert_eq!(Lookup::from_bytes(&lookup.to_bytes()), Ok(lookup));
        assert!(Lookup::from_bytes(&[0; TOKEN_LEN]).is_err());
        assert!(Lookup::from_bytes(&[0; 3]).is_err());
    }

    #[test]
    fn an_update_opens_with_its_token_and_nothing_else() {
        let keys = Keys::new(&lookup().token);
        let update = keys
            .update(1_765_000_000_000, &[2, 1, 187, 4, 192, 168, 1, 23])
            .unwrap();
        assert_eq!(update.len(), UPDATE_LEN);
        assert!(keys.verify(&update));
        assert_eq!(
            keys.open(&update[..STORED_LEN]),
            Some((
                1_765_000_000_000,
                alloc::vec![2, 1, 187, 4, 192, 168, 1, 23]
            ))
        );
        // Another token: another id, and neither its MAC nor its seal fit.
        let other = Keys::new(&[8; TOKEN_LEN]);
        assert_ne!(other.id, keys.id);
        assert!(!other.verify(&update));
        assert_eq!(other.open(&update[..STORED_LEN]), None);
        // Any change is noticed, the counter included.
        for at in [0, 7, 8, 50, STORED_LEN - 1, UPDATE_LEN - 1] {
            let mut changed = update.clone();
            changed[at] ^= 1;
            assert!(!keys.verify(&changed), "{at}");
            if at < STORED_LEN {
                assert_eq!(keys.open(&changed[..STORED_LEN]), None, "{at}");
            }
        }
        assert!(keys.update(1, &[0; PLAIN_LEN]).is_err());
        assert_eq!(keys.id_hex().len(), 32);
    }

    #[test]
    fn requests_and_responses() {
        let lookup = lookup();
        let keys = Keys::new(&lookup.token);
        let update = keys.update(5, &[]).unwrap();
        let request = put_request(&lookup, &keys, &update);
        let text = core::str::from_utf8(&request[..request.len() - UPDATE_LEN]).unwrap();
        assert!(text.starts_with(&format!(
            "PUT /r/{} HTTP/1.1\r\nHost: lookup.example.net\r\n",
            keys.id_hex()
        )));
        assert!(text.contains("Content-Length: 152\r\n") && text.ends_with("\r\n\r\n"));
        assert_eq!(status(b"HTTP/1.1 204 No Content\r\n"), Some(204));
        assert_eq!(status(b"HTTP/1.0 409 Conflict\r\nx"), Some(409));
        assert_eq!(status(b"HTTP/1.1 204"), None);
        assert_eq!(status(b"SSH-2.0\r\n"), None);
    }
}

#[cfg(test)]
mod vector {
    /// The record the server's tests use was made by this crate, and still
    /// would be (`examples/vector.rs` writes it).
    #[test]
    fn the_servers_vector_is_still_what_this_crate_makes() {
        let file = include_str!("../../../services/lookup/test/vector.json");
        let field = |name: &str| {
            let rest =
                &file[file.find(&alloc::format!("\"{name}\": \"")).unwrap() + name.len() + 5..];
            alloc::string::String::from(&rest[..rest.find('"').unwrap()])
        };
        let keys = super::Keys::new(&[1; super::TOKEN_LEN]);
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|b| alloc::format!("{b:02x}"))
                .collect::<alloc::string::String>()
        };
        assert_eq!(field("id"), keys.id_hex());
        assert_eq!(field("mac"), hex(keys.mac.expose()));
        let update = keys
            .update(1_797_000_000_000, &[2, 1, 187, 4, 192, 168, 1, 23])
            .unwrap();
        assert_eq!(field("update"), hex(&update));
    }
}
