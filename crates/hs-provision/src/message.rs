//! Provisioning messages and their plaintext encodings.

use hs_crypto::identity::Fingerprint;
pub use hs_lookup::Lookup;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error;

/// Maximum SSID length in bytes (IEEE 802.11).
pub const MAX_SSID_LEN: usize = 32;
/// Maximum Wi-Fi secret length: a 63-character passphrase or a 64-digit hex
/// pre-shared key.
pub const MAX_WIFI_SECRET_LEN: usize = 64;
/// Maximum mDNS host label length (RFC 1035).
pub const MAX_HOSTNAME_LEN: usize = 63;

const REQUEST_VERSION: u8 = 1;
const STATUS_VERSION: u8 = 1;

/// Request plaintexts are zero-padded to a multiple of this many bytes so the
/// ciphertext length reveals only a coarse bucket, not the passphrase length.
pub(crate) const REQUEST_PAD_BLOCK: usize = 32;
/// Largest request plaintext, after padding.
pub(crate) const MAX_REQUEST_PLAINTEXT_LEN: usize = (1
    + 8
    + 32
    + 1
    + MAX_SSID_LEN
    + 1
    + MAX_WIFI_SECRET_LEN
    + 1
    + MAX_HOSTNAME_LEN
    + 1
    + hs_lookup::TOKEN_LEN
    + hs_lookup::MAX_HOST_LEN)
    .next_multiple_of(REQUEST_PAD_BLOCK);
/// Status plaintexts are always exactly this long, so every outcome looks the
/// same on the wire.
pub(crate) const STATUS_PLAINTEXT_LEN: usize = 9;

/// A byte string of at most `N` bytes, stored inline.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Bounded<const N: usize> {
    len: u8,
    buf: [u8; N],
}

impl<const N: usize> Bounded<N> {
    fn new(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > N || N > u8::MAX as usize {
            return Err(Error::InvalidField);
        }
        let mut buf = [0u8; N];
        buf[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            len: bytes.len() as u8,
            buf,
        })
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }
}

/// A Wi-Fi network name: 1 to 32 arbitrary bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ssid(Bounded<MAX_SSID_LEN>);

impl Ssid {
    /// Validates and wraps an SSID.
    pub fn new(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() {
            return Err(Error::InvalidField);
        }
        Bounded::new(bytes).map(Self)
    }

    /// The raw SSID bytes (usually, but not necessarily, UTF-8).
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl core::fmt::Debug for Ssid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match core::str::from_utf8(self.as_bytes()) {
            Ok(s) => write!(f, "Ssid({s:?})"),
            Err(_) => write!(f, "Ssid({:02x?})", self.as_bytes()),
        }
    }
}

/// A Wi-Fi credential, wiped when dropped.
///
/// Empty for an open network; otherwise an 8 to 63 byte WPA passphrase or a
/// 64 hex digit pre-shared key.
#[derive(Clone, PartialEq, Eq)]
pub struct WifiSecret(Bounded<MAX_WIFI_SECRET_LEN>);

impl WifiSecret {
    /// Validates and wraps a credential.
    pub fn new(bytes: &[u8]) -> Result<Self, Error> {
        let ok = match bytes.len() {
            0 => true,
            8..=63 => true,
            64 => bytes.iter().all(u8::is_ascii_hexdigit),
            _ => false,
        };
        if !ok {
            return Err(Error::InvalidField);
        }
        Bounded::new(bytes).map(Self)
    }

    /// A credential for an open (unencrypted) network.
    pub fn open_network() -> Self {
        Self(Bounded::new(&[]).expect("empty fits"))
    }

    /// The credential bytes.
    pub fn expose(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl Zeroize for WifiSecret {
    fn zeroize(&mut self) {
        self.0.buf.zeroize();
        self.0.len = 0;
    }
}

impl Drop for WifiSecret {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for WifiSecret {}

impl core::fmt::Debug for WifiSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WifiSecret(..)")
    }
}

/// The device's mDNS host label, chosen by the user: `<hostname>.local`.
///
/// 1 to 63 characters from `a-z`, `0-9` and `-`, not starting or ending with a
/// hyphen. Stricter than DNS allows, so the name is always usable in a URL.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Hostname(Bounded<MAX_HOSTNAME_LEN>);

impl Hostname {
    /// Validates and wraps a host label.
    pub fn new(label: &str) -> Result<Self, Error> {
        let b = label.as_bytes();
        let chars_ok = b
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-');
        if b.is_empty() || !chars_ok || b[0] == b'-' || b[b.len() - 1] == b'-' {
            return Err(Error::InvalidField);
        }
        Bounded::new(b).map(Self)
    }

    /// The label, without the `.local` suffix.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.0.as_bytes()).expect("validated ASCII")
    }
}

impl core::fmt::Debug for Hostname {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Hostname({:?})", self.as_str())
    }
}

/// What the browser tells a device during provisioning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvisionRequest {
    /// Current time, seconds since the Unix epoch. A device has no clock
    /// until it is online, and it needs one to mint the short-lived TLS
    /// certificates WebTransport requires.
    pub unix_time: u64,
    /// Fingerprint of the identity to enrol as the device's owner.
    pub owner: Fingerprint,
    /// Network to join.
    pub ssid: Ssid,
    /// Credential for that network.
    pub wifi_secret: WifiSecret,
    /// mDNS name the device should announce.
    pub hostname: Hostname,
    /// Where the device is to say where it is, so that a phone that cannot
    /// find it otherwise can ask: a token and a server. Optional.
    pub lookup: Option<Lookup>,
}

impl ProvisionRequest {
    /// Encodes into `out`, returning the padded plaintext length.
    pub(crate) fn encode(&self, out: &mut [u8; MAX_REQUEST_PLAINTEXT_LEN]) -> usize {
        let mut w = 0;
        let mut put = |bytes: &[u8]| {
            out[w..w + bytes.len()].copy_from_slice(bytes);
            w += bytes.len();
        };
        put(&[REQUEST_VERSION]);
        put(&self.unix_time.to_le_bytes());
        put(&self.owner.0);
        for field in [
            self.ssid.as_bytes(),
            self.wifi_secret.expose(),
            self.hostname.as_str().as_bytes(),
        ] {
            put(&[field.len() as u8]);
            put(field);
        }
        // Optional, and last. It is never empty (a token alone is sixteen
        // bytes), so a zero here is padding: a request without it.
        if let Some(lookup) = &self.lookup {
            let field = lookup.to_bytes();
            put(&[field.len() as u8]);
            put(&field);
        }
        let padded = w.next_multiple_of(REQUEST_PAD_BLOCK);
        out[w..padded].fill(0);
        padded
    }

    /// Decodes a padded plaintext. Strict: every byte must be accounted for.
    pub(crate) fn decode(plain: &[u8]) -> Result<Self, Error> {
        if plain.is_empty() || !plain.len().is_multiple_of(REQUEST_PAD_BLOCK) {
            return Err(Error::Rejected);
        }
        let mut r = Reader(plain);
        if r.take(1)?[0] != REQUEST_VERSION {
            return Err(Error::Rejected);
        }
        let unix_time = u64::from_le_bytes(r.take(8)?.try_into().unwrap());
        let owner = Fingerprint(r.take(32)?.try_into().unwrap());
        let ssid = Ssid::new(r.field()?).map_err(|_| Error::Rejected)?;
        let wifi_secret = WifiSecret::new(r.field()?).map_err(|_| Error::Rejected)?;
        let hostname = core::str::from_utf8(r.field()?)
            .map_err(|_| Error::Rejected)
            .and_then(|s| Hostname::new(s).map_err(|_| Error::Rejected))?;
        let lookup = match r.0.first() {
            Some(&len) if len != 0 => {
                Some(Lookup::from_bytes(r.field()?).map_err(|_| Error::Rejected)?)
            }
            _ => None,
        };
        // Padding must be minimal and all zero, so encodings are canonical.
        if r.0.len() >= REQUEST_PAD_BLOCK || r.0.iter().any(|&b| b != 0) {
            return Err(Error::Rejected);
        }
        Ok(Self {
            unix_time,
            owner,
            ssid,
            wifi_secret,
            hostname,
            lookup,
        })
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::Rejected);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn field(&mut self) -> Result<&'a [u8], Error> {
        let len = self.take(1)?[0] as usize;
        self.take(len)
    }
}

/// What the device reports back after trying to join the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProvisionStatus {
    /// The device is online. The address is a hint for browsers that cannot
    /// resolve `.local` names; the mDNS name remains the stable identifier.
    Joined {
        /// The device's IPv4 address on the local network.
        ipv4: [u8; 4],
        /// UDP port of its WebTransport endpoint.
        port: u16,
    },
    /// No network with the requested SSID was found.
    NetworkNotFound,
    /// The network rejected the credential.
    AuthenticationFailed,
    /// Associated with the network but received no IP address.
    NoAddress,
    /// The device already has a different owner and must be factory reset
    /// before it can be provisioned again.
    AlreadyOwned,
}

impl ProvisionStatus {
    pub(crate) fn encode(&self, seq: u8) -> [u8; STATUS_PLAINTEXT_LEN] {
        let mut out = [0u8; STATUS_PLAINTEXT_LEN];
        out[0] = STATUS_VERSION;
        out[1] = seq;
        match *self {
            ProvisionStatus::Joined { ipv4, port } => {
                out[2] = 0;
                out[3..7].copy_from_slice(&ipv4);
                out[7..9].copy_from_slice(&port.to_le_bytes());
            }
            ProvisionStatus::NetworkNotFound => out[2] = 1,
            ProvisionStatus::AuthenticationFailed => out[2] = 2,
            ProvisionStatus::NoAddress => out[2] = 3,
            ProvisionStatus::AlreadyOwned => out[2] = 4,
        }
        out
    }

    /// Returns the sequence number and status.
    pub(crate) fn decode(plain: &[u8; STATUS_PLAINTEXT_LEN]) -> Result<(u8, Self), Error> {
        if plain[0] != STATUS_VERSION {
            return Err(Error::Rejected);
        }
        let body_is_zero = plain[3..].iter().all(|&b| b == 0);
        let status = match plain[2] {
            0 => ProvisionStatus::Joined {
                ipv4: plain[3..7].try_into().unwrap(),
                port: u16::from_le_bytes(plain[7..9].try_into().unwrap()),
            },
            1 if body_is_zero => ProvisionStatus::NetworkNotFound,
            2 if body_is_zero => ProvisionStatus::AuthenticationFailed,
            3 if body_is_zero => ProvisionStatus::NoAddress,
            4 if body_is_zero => ProvisionStatus::AlreadyOwned,
            _ => return Err(Error::Rejected),
        };
        Ok((plain[1], status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn sample_request() -> ProvisionRequest {
        ProvisionRequest {
            unix_time: 1_797_000_000,
            owner: Fingerprint([0xab; 32]),
            ssid: Ssid::new(b"Attic Network").unwrap(),
            wifi_secret: WifiSecret::new(b"correct horse battery staple").unwrap(),
            hostname: Hostname::new("greenhouse-1").unwrap(),
            lookup: None,
        }
    }

    #[test]
    fn request_round_trip_and_padding() {
        let req = sample_request();
        let mut buf = [0xeeu8; MAX_REQUEST_PLAINTEXT_LEN];
        let n = req.encode(&mut buf);
        assert_eq!(n % REQUEST_PAD_BLOCK, 0);
        assert_eq!(ProvisionRequest::decode(&buf[..n]).unwrap(), req);
    }

    #[test]
    fn largest_request_fits() {
        let req = ProvisionRequest {
            unix_time: u64::MAX,
            owner: Fingerprint([0xff; 32]),
            ssid: Ssid::new(&[0xff; 32]).unwrap(),
            wifi_secret: WifiSecret::new(&[b'f'; 64]).unwrap(),
            hostname: Hostname::new(core::str::from_utf8(&[b'a'; 63]).unwrap()).unwrap(),
            lookup: Some(Lookup {
                token: [0xff; hs_lookup::TOKEN_LEN],
                host: hs_lookup::Host::new(&[b'a'; hs_lookup::MAX_HOST_LEN]).unwrap(),
            }),
        };
        let mut buf = [0u8; MAX_REQUEST_PLAINTEXT_LEN];
        let n = req.encode(&mut buf);
        assert_eq!(n, MAX_REQUEST_PLAINTEXT_LEN);
        assert_eq!(ProvisionRequest::decode(&buf[..n]).unwrap(), req);
    }

    #[test]
    fn a_lookup_travels_and_is_optional() {
        let mut req = sample_request();
        let mut buf = [0u8; MAX_REQUEST_PLAINTEXT_LEN];
        let without = req.encode(&mut buf);
        assert_eq!(
            ProvisionRequest::decode(&buf[..without]).unwrap().lookup,
            None
        );
        req.lookup = Some(Lookup {
            token: [3; hs_lookup::TOKEN_LEN],
            host: hs_lookup::Host::new(b"lookup.example.net").unwrap(),
        });
        let with = req.encode(&mut buf);
        assert_eq!(ProvisionRequest::decode(&buf[..with]).unwrap(), req);
        // Thirty-five bytes more: one more block of padding here.
        assert_eq!(with, without + REQUEST_PAD_BLOCK);
        // A lookup that is not one is refused with the request.
        let mut bad = buf;
        let field = buf[..with]
            .windows(18)
            .position(|w| w[0] == 34 && w[1..17] == [3; 16])
            .expect("the field");
        bad[field + 17] = b'A';
        assert!(ProvisionRequest::decode(&bad[..with]).is_err());
    }

    #[test]
    fn open_network_round_trip() {
        let mut req = sample_request();
        req.wifi_secret = WifiSecret::open_network();
        let mut buf = [0u8; MAX_REQUEST_PLAINTEXT_LEN];
        let n = req.encode(&mut buf);
        assert_eq!(ProvisionRequest::decode(&buf[..n]).unwrap(), req);
    }

    #[test]
    fn decode_is_strict() {
        let req = sample_request();
        let mut buf = [0u8; MAX_REQUEST_PLAINTEXT_LEN];
        let n = req.encode(&mut buf);

        // Wrong version.
        let mut b = buf;
        b[0] = 9;
        assert_eq!(ProvisionRequest::decode(&b[..n]), Err(Error::Rejected));
        // Non-zero padding.
        let mut b = buf;
        b[n - 1] = 1;
        assert_eq!(ProvisionRequest::decode(&b[..n]), Err(Error::Rejected));
        // Extra padding block.
        assert_eq!(
            ProvisionRequest::decode(&buf[..n + REQUEST_PAD_BLOCK]),
            Err(Error::Rejected)
        );
        // Truncated, unaligned and empty inputs.
        assert_eq!(
            ProvisionRequest::decode(&buf[..n - REQUEST_PAD_BLOCK]),
            Err(Error::Rejected)
        );
        assert_eq!(
            ProvisionRequest::decode(&buf[..n - 1]),
            Err(Error::Rejected)
        );
        assert_eq!(ProvisionRequest::decode(&[]), Err(Error::Rejected));
        // A length prefix pointing past the end.
        let mut b = buf;
        b[41] = 0xff;
        assert_eq!(ProvisionRequest::decode(&b[..n]), Err(Error::Rejected));
        // Never panics on arbitrary input.
        for seed in 0u32..2000 {
            let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
            let mut b = [0u8; 64];
            for v in &mut b {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                *v = x as u8;
            }
            b[0] = REQUEST_VERSION;
            let _ = ProvisionRequest::decode(&b);
        }
    }

    #[test]
    fn field_validation() {
        assert!(Ssid::new(b"").is_err());
        assert!(Ssid::new(&[b'x'; 33]).is_err());
        assert!(WifiSecret::new(b"short").is_err());
        assert!(WifiSecret::new(&[b'x'; 63]).is_ok());
        assert!(WifiSecret::new(&[b'x'; 64]).is_err());
        assert!(WifiSecret::new(&[b'A'; 64]).is_ok());
        assert!(WifiSecret::new(&[b'A'; 65]).is_err());
        for bad in ["", "-a", "a-", "Upper", "under_score", "dot.ted", "ümlaut"] {
            assert!(Hostname::new(bad).is_err(), "{bad}");
        }
        assert!(Hostname::new(core::str::from_utf8(&[b'a'; 64]).unwrap()).is_err());
        assert!(Hostname::new("a").is_ok());
        assert!(Hostname::new("kitchen-2").is_ok());
    }

    #[test]
    fn debug_never_prints_the_wifi_secret() {
        extern crate std;
        let text = std::format!("{:?}", sample_request());
        assert!(!text.contains("horse"));
        assert!(text.contains("Attic Network"));
    }

    #[test]
    fn status_round_trip() {
        let all = [
            ProvisionStatus::Joined {
                ipv4: [192, 168, 4, 27],
                port: 4433,
            },
            ProvisionStatus::NetworkNotFound,
            ProvisionStatus::AuthenticationFailed,
            ProvisionStatus::NoAddress,
            ProvisionStatus::AlreadyOwned,
        ];
        for (i, s) in all.iter().enumerate() {
            let plain = s.encode(i as u8);
            assert_eq!(ProvisionStatus::decode(&plain).unwrap(), (i as u8, *s));
        }
        let mut bad = ProvisionStatus::NetworkNotFound.encode(0);
        bad[5] = 1;
        assert_eq!(ProvisionStatus::decode(&bad), Err(Error::Rejected));
        bad = ProvisionStatus::NetworkNotFound.encode(0);
        bad[2] = 200;
        assert_eq!(ProvisionStatus::decode(&bad), Err(Error::Rejected));
    }
}
