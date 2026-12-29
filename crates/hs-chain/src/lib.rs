//! Checking a server's certificate chain on a device.
//!
//! A device that sends its lookup server updates over HTTPS checks the
//! server the way a browser would, with much less: a chain of X.509
//! certificates signed with ECDSA (P-256 or P-384, SHA-256 or SHA-384) or
//! RSA (PKCS#1 v1.5 with SHA-256, -384 or -512, 2048 to 4096 bits), a leaf
//! for the server's name or address, and trust anchors that the device's
//! browsers give it (see `docs/protocols/lookup.md`) or that it is built
//! with. No revocation, no name constraints: a certificate that needs them
//! is refused. [`verify_signed`] checks a TLS 1.3 handshake signature with
//! the leaf's key ([`leaf_key`]).
//!
//! The anchors travel and are kept as a **bundle**:
//!
//! ```text
//! bundle = version[4, big endian] ‖ count[1] ‖ anchor * count
//! anchor = SHA-256(subject Name, DER)[32] ‖ len[1] ‖ SubjectPublicKeyInfo[len]
//!        | SHA-256(subject Name, DER)[32] ‖ 0 ‖ len[2, big endian] ‖ SubjectPublicKeyInfo[len]
//! ```
//!
//! The second form is for keys longer than 255 bytes (RSA); a device from
//! before it refuses such a bundle whole and keeps the one it has.
//!
//! An anchor is a root's name and key; nothing else of the root is used,
//! not even its dates, as browsers do.

#![no_std]
#![forbid(unsafe_code)]

mod der;
mod rsa;

use der::{Element, Reader};
use rsa::{RsaHash, RsaKey};
use sha2::{Digest, Sha256, Sha384};

/// The most anchors a bundle may have.
pub const MAX_ANCHORS: usize = 16;
/// The largest bundle: every anchor a 4096-bit RSA key.
pub const MAX_BUNDLE_LEN: usize = 5 + MAX_ANCHORS * (32 + 3 + 550);
/// The most certificates between the leaf and an anchor.
const MAX_INTERMEDIATES: usize = 4;

/// Why a chain, or a bundle, was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not DER, or not a certificate (or bundle) as this crate reads one.
    Malformed,
    /// A key or signature this crate does not handle.
    Unsupported,
    /// A critical extension this crate does not know.
    UnknownCritical,
    /// A certificate whose time has not come, or has gone.
    Expired,
    /// The leaf is not for this name or address.
    WrongName,
    /// The leaf may not be used by a server.
    NotForServers,
    /// A certificate that signed another but is not a CA.
    NotACa,
    /// A signature that does not verify.
    BadSignature,
    /// No way from the leaf to an anchor.
    UnknownIssuer,
}

/// What the server is called: what its certificate must name.
#[derive(Clone, Copy, Debug)]
pub enum Name<'a> {
    /// A DNS name.
    Dns(&'a str),
    /// An IPv4 address.
    Ipv4([u8; 4]),
    /// The subject's common name, to the letter. Only for what has nothing else, such as a
    /// machine whose maker gives it a certificate for its serial number: servers on the
    /// internet are named by the other two.
    Common(&'a str),
}

/// A checked bundle of trust anchors.
#[derive(Clone, Copy)]
pub struct Anchors<'a> {
    version: u32,
    anchors: &'a [u8],
}

impl<'a> Anchors<'a> {
    /// Reads and checks a bundle: every anchor's key must be usable.
    pub fn new(bundle: &'a [u8]) -> Result<Self, Error> {
        if bundle.len() > MAX_BUNDLE_LEN {
            return Err(Error::Malformed);
        }
        let (version, rest) = bundle.split_first_chunk::<4>().ok_or(Error::Malformed)?;
        let (&count, anchors) = rest.split_first().ok_or(Error::Malformed)?;
        let this = Self {
            version: u32::from_be_bytes(*version),
            anchors,
        };
        let mut seen = 0;
        let mut rest = anchors;
        while !rest.is_empty() {
            let (_, spki, after) = anchor(rest)?;
            Key::from_spki(spki)?;
            rest = after;
            seen += 1;
        }
        if seen != usize::from(count) || seen > MAX_ANCHORS {
            return Err(Error::Malformed);
        }
        Ok(this)
    }

    /// The bundle's version: a later bundle has a higher one.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The keys of the anchors with this subject.
    fn named(&self, subject_hash: [u8; 32]) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        let mut rest = self.anchors;
        core::iter::from_fn(move || {
            while !rest.is_empty() {
                let (name, spki, after) = anchor(rest).ok()?;
                rest = after;
                if *name == subject_hash {
                    return Some(spki);
                }
            }
            None
        })
    }
}

/// An anchor's subject hash and key, and what follows it.
type Anchor<'a> = (&'a [u8; 32], &'a [u8], &'a [u8]);

fn anchor(bytes: &[u8]) -> Result<Anchor<'_>, Error> {
    let (name, rest) = bytes.split_first_chunk::<32>().ok_or(Error::Malformed)?;
    let (&len, rest) = rest.split_first().ok_or(Error::Malformed)?;
    let (len, rest) = if len == 0 {
        let (long, rest) = rest.split_first_chunk::<2>().ok_or(Error::Malformed)?;
        (usize::from(u16::from_be_bytes(*long)), rest)
    } else {
        (usize::from(len), rest)
    };
    let (spki, rest) = rest.split_at_checked(len).ok_or(Error::Malformed)?;
    Ok((name, spki, rest))
}

/// An anchor as a bundle carries it, made from a root certificate. For
/// tools and tests: a device never makes one.
pub fn anchor_from_root(root: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let root = Certificate::parse(root)?;
    Key::from_spki(root.spki)?;
    let short = root.spki.len() <= 255;
    let head = if short { 33 } else { 35 };
    let len = head + root.spki.len();
    let out = out.get_mut(..len).ok_or(Error::Malformed)?;
    out[..32].copy_from_slice(&Sha256::digest(root.subject));
    if short {
        out[32] = root.spki.len() as u8;
    } else {
        out[32] = 0;
        out[33..35].copy_from_slice(&(root.spki.len() as u16).to_be_bytes());
    }
    out[head..].copy_from_slice(root.spki);
    Ok(len)
}

/// Checks that `chain` (the leaf first, then whatever the server sent with
/// it, in any order) leads from a certificate for `name`, valid at
/// `unix_seconds`, to one of `anchors`.
pub fn verify(
    chain: &[&[u8]],
    anchors: &Anchors<'_>,
    name: Name<'_>,
    unix_seconds: u64,
) -> Result<(), Error> {
    check(chain, anchors, name, Some(unix_seconds))
}

/// The same on a device that does not know what time it is, and may never: on a network
/// without internet, say. Whether a certificate has run out nobody can tell there.
pub fn verify_undated(chain: &[&[u8]], anchors: &Anchors<'_>, name: Name<'_>) -> Result<(), Error> {
    check(chain, anchors, name, None)
}

fn check(
    chain: &[&[u8]],
    anchors: &Anchors<'_>,
    name: Name<'_>,
    now: Option<u64>,
) -> Result<(), Error> {
    let (leaf, others) = chain.split_first().ok_or(Error::Malformed)?;
    let leaf = Certificate::parse(leaf)?;
    leaf.check_time(now)?;
    if !leaf.server_auth
        || leaf
            .key_usage
            .is_some_and(|usage| usage & DIGITAL_SIGNATURE == 0)
    {
        return Err(Error::NotForServers);
    }
    if !leaf.names(name) {
        return Err(Error::WrongName);
    }
    Key::from_spki(leaf.spki)?;
    let mut current = leaf;
    let mut used = 0u32;
    for depth in 0..=MAX_INTERMEDIATES {
        // Signed by an anchor: done.
        let issuer = Sha256::digest(current.issuer).into();
        if anchors
            .named(issuer)
            .any(|spki| current.signed_by(spki).is_ok())
        {
            return Ok(());
        }
        if depth == MAX_INTERMEDIATES {
            break;
        }
        // Signed by one of the others, which is a CA that may sign this
        // far down.
        let mut next = None;
        for (index, other) in others.iter().enumerate() {
            if used & (1 << index) != 0 {
                continue;
            }
            let Ok(other) = Certificate::parse(other) else {
                continue;
            };
            if other.subject != current.issuer || current.signed_by(other.spki).is_err() {
                continue;
            }
            other.check_time(now)?;
            if !other.ca
                || other
                    .key_usage
                    .is_some_and(|usage| usage & KEY_CERT_SIGN == 0)
                || other.path_len.is_some_and(|most| depth > most)
            {
                return Err(Error::NotACa);
            }
            used |= 1 << index;
            next = Some(other);
            break;
        }
        current = next.ok_or(Error::UnknownIssuer)?;
    }
    Err(Error::UnknownIssuer)
}

/// keyUsage bits, in the first byte of the BIT STRING.
const DIGITAL_SIGNATURE: u8 = 0x80;
const KEY_CERT_SIGN: u8 = 0x04;

const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_RSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_RSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const SET: u8 = 0x31;
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const OID_ANY_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25, 0x00];
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

/// A certificate's signature algorithm.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha256,
    Sha384,
    Rsa(RsaHash),
}

/// A TLS handshake signature scheme this crate checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// ecdsa_secp256r1_sha256 (0x0403)
    EcdsaP256Sha256,
    /// ecdsa_secp384r1_sha384 (0x0503)
    EcdsaP384Sha384,
    /// rsa_pss_rsae_sha256 (0x0804)
    RsaPssSha256,
    /// rsa_pss_rsae_sha384 (0x0805)
    RsaPssSha384,
    /// rsa_pss_rsae_sha512 (0x0806)
    RsaPssSha512,
    /// rsa_pkcs1_sha256 (0x0401), which TLS 1.3 has no more
    RsaPkcs1Sha256,
    /// rsa_pkcs1_sha384 (0x0501), the same
    RsaPkcs1Sha384,
    /// rsa_pkcs1_sha512 (0x0601), the same
    RsaPkcs1Sha512,
}

impl Scheme {
    /// From its TLS code point, in TLS 1.2: with those that 1.3 has no more.
    pub fn from_code_of_12(code: u16) -> Option<Self> {
        Some(match code {
            0x0401 => Self::RsaPkcs1Sha256,
            0x0501 => Self::RsaPkcs1Sha384,
            0x0601 => Self::RsaPkcs1Sha512,
            _ => return Self::from_code(code),
        })
    }

    /// From its TLS code point, in TLS 1.3.
    pub fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            0x0403 => Self::EcdsaP256Sha256,
            0x0503 => Self::EcdsaP384Sha384,
            0x0804 => Self::RsaPssSha256,
            0x0805 => Self::RsaPssSha384,
            0x0806 => Self::RsaPssSha512,
            _ => return None,
        })
    }

    /// Every scheme, by TLS code point, for a ClientHello of TLS 1.3.
    pub const CODES: [u16; 5] = [0x0403, 0x0503, 0x0804, 0x0805, 0x0806];
}

/// The SubjectPublicKeyInfo of a certificate (the leaf of a chain), to
/// check a handshake signature with.
pub fn leaf_key(certificate: &[u8]) -> Result<&[u8], Error> {
    Ok(Certificate::parse(certificate)?.spki)
}

/// Checks a TLS handshake signature (CertificateVerify, or a ServerKeyExchange of TLS 1.2)
/// over `message` with the key in `spki`.
pub fn verify_signed(
    spki: &[u8],
    scheme: Scheme,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let key = Key::from_spki(spki)?;
    match (scheme, &key) {
        (Scheme::EcdsaP256Sha256, Key::P256(_)) => key.verify(Hash::Sha256, message, signature),
        (Scheme::EcdsaP384Sha384, Key::P384(_)) => key.verify(Hash::Sha384, message, signature),
        (Scheme::RsaPssSha256, Key::Rsa(k)) => k.verify_pss(RsaHash::Sha256, message, signature),
        (Scheme::RsaPssSha384, Key::Rsa(k)) => k.verify_pss(RsaHash::Sha384, message, signature),
        (Scheme::RsaPssSha512, Key::Rsa(k)) => k.verify_pss(RsaHash::Sha512, message, signature),
        (Scheme::RsaPkcs1Sha256, Key::Rsa(k)) => {
            k.verify_pkcs1(RsaHash::Sha256, message, signature)
        }
        (Scheme::RsaPkcs1Sha384, Key::Rsa(k)) => {
            k.verify_pkcs1(RsaHash::Sha384, message, signature)
        }
        (Scheme::RsaPkcs1Sha512, Key::Rsa(k)) => {
            k.verify_pkcs1(RsaHash::Sha512, message, signature)
        }
        _ => Err(Error::Unsupported),
    }
}

/// What this crate reads of a certificate.
struct Certificate<'a> {
    tbs: &'a [u8],
    hash: Hash,
    signature: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    not_before: u64,
    not_after: u64,
    spki: &'a [u8],
    ca: bool,
    path_len: Option<usize>,
    key_usage: Option<u8>,
    /// No extendedKeyUsage, or one that allows serverAuth.
    server_auth: bool,
    /// The subjectAltName extension's names, if it has one.
    alt_names: Option<&'a [u8]>,
}

fn algorithm(element: Element<'_>) -> Result<Hash, Error> {
    if element.tag != der::SEQUENCE {
        return Err(Error::Malformed);
    }
    let mut algorithm = Reader::new(element.contents);
    let oid = algorithm.expect(der::OID)?.contents;
    let hash = match oid {
        OID_ECDSA_SHA256 => Hash::Sha256,
        OID_ECDSA_SHA384 => Hash::Sha384,
        OID_RSA_SHA256 => Hash::Rsa(RsaHash::Sha256),
        OID_RSA_SHA384 => Hash::Rsa(RsaHash::Sha384),
        OID_RSA_SHA512 => Hash::Rsa(RsaHash::Sha512),
        _ => return Err(Error::Unsupported),
    };
    // ECDSA's AlgorithmIdentifier has no parameters (RFC 5758 §3.2); RSA's
    // has NULL (RFC 4055 §5), which some leave out.
    if matches!(hash, Hash::Rsa(_))
        && let Some(null) = algorithm.optional(der::NULL)?
        && !null.contents.is_empty()
    {
        return Err(Error::Malformed);
    }
    algorithm.end()?;
    Ok(hash)
}

impl<'a> Certificate<'a> {
    fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let mut outer = Reader::new(der);
        let mut certificate = outer.sequence()?;
        outer.end()?;
        let tbs = certificate.expect(der::SEQUENCE)?;
        let outer_algorithm = certificate.any()?;
        let signature = der::whole_bits(certificate.expect(der::BIT_STRING)?)?;
        certificate.end()?;

        let mut fields = Reader::new(tbs.contents);
        // Version 3, the only one with extensions, or the first, which does not say so. One
        // of those is no CA's, and names no server but by its common name.
        if let Some(version) = fields.optional(0xa0)?
            && version.contents != [der::INTEGER, 1, 2]
        {
            return Err(Error::Malformed);
        }
        fields.expect(der::INTEGER)?;
        let inner_algorithm = fields.any()?;
        // The two must agree (RFC 5280 §4.1.1.2).
        if inner_algorithm.whole != outer_algorithm.whole {
            return Err(Error::Malformed);
        }
        let hash = algorithm(outer_algorithm)?;
        let issuer = fields.expect(der::SEQUENCE)?.whole;
        let mut validity = fields.sequence()?;
        let not_before = der::time(validity.any()?)?;
        let not_after = der::time(validity.any()?)?;
        validity.end()?;
        let subject = fields.expect(der::SEQUENCE)?.whole;
        let spki = fields.expect(der::SEQUENCE)?.whole;
        // Unique identifiers: allowed, ignored.
        fields.optional(0x81)?;
        fields.optional(0x82)?;
        let mut this = Self {
            tbs: tbs.whole,
            hash,
            signature,
            issuer,
            subject,
            not_before,
            not_after,
            spki,
            ca: false,
            path_len: None,
            key_usage: None,
            server_auth: true,
            alt_names: None,
        };
        if let Some(extensions) = fields.optional(0xa3)? {
            let mut wrapper = Reader::new(extensions.contents);
            let mut list = wrapper.sequence()?;
            wrapper.end()?;
            while !list.is_empty() {
                this.extension(list.sequence()?)?;
            }
        }
        fields.end()?;
        Ok(this)
    }

    fn extension(&mut self, mut extension: Reader<'a>) -> Result<(), Error> {
        let oid = extension.expect(der::OID)?.contents;
        let critical = match extension.optional(der::BOOLEAN)? {
            // DER leaves out FALSE, the default.
            Some(flag) if flag.contents == [0xff] => true,
            Some(_) => return Err(Error::Malformed),
            None => false,
        };
        let value = extension.expect(der::OCTET_STRING)?.contents;
        extension.end()?;
        let mut value = Reader::new(value);
        match oid {
            OID_BASIC_CONSTRAINTS => {
                let mut constraints = value.sequence()?;
                if let Some(ca) = constraints.optional(der::BOOLEAN)? {
                    self.ca = ca.contents == [0xff];
                }
                if let Some(len) = constraints.optional(der::INTEGER)? {
                    self.path_len = Some(match len.contents {
                        [n] if *n < 0x80 => usize::from(*n),
                        _ => return Err(Error::Malformed),
                    });
                }
                constraints.end()?;
            }
            OID_KEY_USAGE => {
                let bits = value.expect(der::BIT_STRING)?.contents;
                // Unused bits, then the bits; the ones wanted are in the
                // first byte.
                self.key_usage = Some(bits.get(1).copied().unwrap_or(0));
            }
            OID_EXT_KEY_USAGE => {
                let mut purposes = value.sequence()?;
                self.server_auth = false;
                while !purposes.is_empty() {
                    let purpose = purposes.expect(der::OID)?.contents;
                    self.server_auth |=
                        purpose == OID_SERVER_AUTH || purpose == OID_ANY_EXT_KEY_USAGE;
                }
            }
            OID_SUBJECT_ALT_NAME => self.alt_names = Some(value.expect(der::SEQUENCE)?.contents),
            _ if critical => return Err(Error::UnknownCritical),
            _ => return Ok(()),
        }
        value.end()
    }

    fn check_time(&self, now: Option<u64>) -> Result<(), Error> {
        if now.is_none_or(|now| (self.not_before..=self.not_after).contains(&now)) {
            Ok(())
        } else {
            Err(Error::Expired)
        }
    }

    /// Whether the certificate names the server, in its subjectAltName
    /// (the subject's common name is not looked at, as browsers do not).
    fn names(&self, name: Name<'_>) -> bool {
        if let Name::Common(name) = name {
            return self.common_name() == Some(name.as_bytes());
        }
        let Some(alt_names) = self.alt_names else {
            return false;
        };
        let mut names = Reader::new(alt_names);
        while let Ok(general) = names.any() {
            let matched = match (general.tag, name) {
                // dNSName [2]
                (0x82, Name::Dns(host)) => dns_matches(general.contents, host.as_bytes()),
                // iPAddress [7]
                (0x87, Name::Ipv4(ip)) => general.contents == ip,
                _ => false,
            };
            if matched {
                return true;
            }
        }
        false
    }

    /// The subject's common name, if it has exactly one.
    fn common_name(&self) -> Option<&'a [u8]> {
        let mut found = None;
        let mut names = Reader::new(self.subject).sequence().ok()?;
        while !names.is_empty() {
            let mut set = Reader::new(names.expect(SET).ok()?.contents);
            while !set.is_empty() {
                let mut pair = set.sequence().ok()?;
                let kind = pair.expect(der::OID).ok()?.contents;
                let value = pair.any().ok()?;
                // UTF8String or PrintableString.
                if kind == OID_COMMON_NAME
                    && (!matches!(value.tag, 0x0c | 0x13)
                        || found.replace(value.contents).is_some())
                {
                    return None;
                }
            }
        }
        found
    }

    /// Checks this certificate's signature with an issuer's key.
    fn signed_by(&self, issuer_spki: &[u8]) -> Result<(), Error> {
        Key::from_spki(issuer_spki)?.verify(self.hash, self.tbs, self.signature)
    }
}

/// A certificate's DNS name against the server's: equal ignoring case, or
/// a wildcard for exactly the leftmost label.
fn dns_matches(pattern: &[u8], host: &[u8]) -> bool {
    match pattern.strip_prefix(b"*.") {
        Some(base) => host.iter().position(|&c| c == b'.').is_some_and(|dot| {
            dot > 0 && host[dot + 1..].eq_ignore_ascii_case(base) && base.contains(&b'.')
        }),
        None => pattern.eq_ignore_ascii_case(host),
    }
}

enum Key<'a> {
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    Rsa(RsaKey<'a>),
}

impl<'a> Key<'a> {
    fn from_spki(spki: &'a [u8]) -> Result<Self, Error> {
        let mut outer = Reader::new(spki);
        let mut info = outer.sequence()?;
        outer.end()?;
        let mut algorithm = info.sequence()?;
        let point = der::whole_bits(info.expect(der::BIT_STRING)?)?;
        info.end()?;
        let kind = algorithm.expect(der::OID)?.contents;
        if kind == OID_RSA_ENCRYPTION {
            if let Some(null) = algorithm.optional(der::NULL)?
                && !null.contents.is_empty()
            {
                return Err(Error::Malformed);
            }
            algorithm.end()?;
            // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
            let mut wrapper = Reader::new(point);
            let mut key = wrapper.sequence()?;
            wrapper.end()?;
            let n = key.expect(der::INTEGER)?.contents;
            let e = key.expect(der::INTEGER)?.contents;
            key.end()?;
            return RsaKey::new(n, e).map(Self::Rsa);
        }
        if kind != OID_EC_PUBLIC_KEY {
            return Err(Error::Unsupported);
        }
        let curve = algorithm.expect(der::OID)?.contents;
        algorithm.end()?;
        match curve {
            OID_P256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .map(Self::P256)
                .map_err(|_| Error::Malformed),
            OID_P384 => p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .map(Self::P384)
                .map_err(|_| Error::Malformed),
            _ => Err(Error::Unsupported),
        }
    }

    fn verify(&self, hash: Hash, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        use p256::ecdsa::signature::hazmat::PrehashVerifier;

        match (self, hash) {
            (Self::Rsa(key), Hash::Rsa(h)) => return key.verify_pkcs1(h, message, signature),
            (Self::Rsa(_), _) | (_, Hash::Rsa(_)) => return Err(Error::BadSignature),
            _ => {}
        }
        let mut digest = [0u8; 48];
        let digest = match hash {
            Hash::Rsa(_) => return Err(Error::BadSignature),
            Hash::Sha256 => {
                digest[..32].copy_from_slice(&Sha256::digest(message));
                &digest[..32]
            }
            Hash::Sha384 => {
                digest.copy_from_slice(&Sha384::digest(message));
                &digest[..]
            }
        };
        // ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }
        let mut outer = Reader::new(signature);
        let mut pair = outer.sequence()?;
        outer.end()?;
        let (r, s) = (
            pair.expect(der::INTEGER)?.contents,
            pair.expect(der::INTEGER)?.contents,
        );
        pair.end()?;
        let width = match self {
            Self::P256(_) => 32,
            Self::P384(_) => 48,
            Self::Rsa(_) => return Err(Error::BadSignature),
        };
        let mut fixed = [0u8; 96];
        for (at, integer) in [(0, r), (width, s)] {
            // Positive, minimal: a leading zero only before a high bit.
            let integer = match integer {
                [0, rest @ ..] if rest.first().is_some_and(|b| b & 0x80 != 0) => rest,
                [first, ..] if first & 0x80 == 0 => integer,
                _ => return Err(Error::BadSignature),
            };
            if integer.len() > width {
                return Err(Error::BadSignature);
            }
            fixed[at + width - integer.len()..at + width].copy_from_slice(integer);
        }
        let fixed = &fixed[..2 * width];
        let verified = match self {
            Self::P256(key) => p256::ecdsa::Signature::from_slice(fixed)
                .ok()
                .map(|signature| key.verify_prehash(digest, &signature).is_ok()),
            Self::P384(key) => p384::ecdsa::Signature::from_slice(fixed)
                .ok()
                .map(|signature| key.verify_prehash(digest, &signature).is_ok()),
            Self::Rsa(_) => None,
        };
        if verified == Some(true) {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }
}

#[cfg(test)]
mod tests;
