//! Transport certificates for Home Secure devices.
//!
//! A browser may open a WebTransport session to a server no certificate
//! authority vouches for, if it is given the SHA-256 hash of the server's
//! certificate and that certificate is valid for at most two weeks. A device
//! therefore needs a new certificate every week or so, and every paired
//! browser needs to know its hash, including browsers that have not spoken
//! to the device for months.
//!
//! This crate makes the certificate for each [`Period`] a function of the
//! device's [`TransportPublic`] key and the date, and nothing else. A paired
//! browser, which has that key from the pairing code, computes the same
//! bytes as the device and so the same hash. Only the device holds the
//! private key, so only the device can complete a TLS handshake with it.
//!
//! Computing a certificate takes a few SHA-256 blocks and no elliptic-curve
//! arithmetic. The device's half, [`TransportSecret`], is behind the
//! `device` feature for that reason: the browser never needs it.
//!
//! The format is specified in `docs/protocols/certificates.md`.
//!
//! TLS is not what authenticates a Home Secure device. That is the job of the
//! session that runs inside the connection (`hs-session`). These certificates
//! only keep the outer layer from being weaker than it has to be.
#![no_std]
#![forbid(unsafe_code)]

mod der;
mod period;

use hs_crypto::kdf::sha256;

pub use period::Period;

const LABEL: &[u8] = b"home-safe/cert/v1";

/// Length of a [`TransportPublic`] key: the two coordinates of a P-256
/// point.
pub const TRANSPORT_PUBLIC_LEN: usize = 64;
/// No certificate made by this crate is longer than this.
pub const MAX_CERTIFICATE_LEN: usize = 352;

/// The device's long-term transport key, public half: the X and Y
/// coordinates of a P-256 point, 32 bytes each, big endian. Paired browsers
/// get it from the pairing code.
///
/// It is not checked to be a point on the curve, which would take the
/// arithmetic this crate keeps out of the browser. A value that is not one
/// yields certificates no device can present, so the connection fails.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TransportPublic(pub [u8; TRANSPORT_PUBLIC_LEN]);

impl core::fmt::Debug for TransportPublic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "TransportPublic(")?;
        for b in &self.0[..6] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "..)")
    }
}

/// The device's long-term transport key: the P-256 key its TLS handshakes
/// are signed with. Never leaves the device.
#[cfg(feature = "device")]
pub struct TransportSecret {
    scalar: zeroize::Zeroizing<[u8; 32]>,
    public: TransportPublic,
}

#[cfg(feature = "device")]
impl TransportSecret {
    /// Derives the key from 32 secret bytes.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        use p256::elliptic_curve::ops::ReduceNonZero;
        use p256::elliptic_curve::sec1::ToSec1Point;
        use p256::{FieldBytes, NonZeroScalar, PublicKey};

        let seed = zeroize::Zeroizing::new(*seed);
        // Into 1..n-1: `seed mod (n - 1) + 1`.
        let scalar = <NonZeroScalar as ReduceNonZero<FieldBytes>>::reduce_nonzero(
            <&FieldBytes>::try_from(&seed[..]).expect("32 bytes"),
        );
        let point = PublicKey::from_secret_scalar(&scalar).to_sec1_point(false);
        let mut public = [0u8; TRANSPORT_PUBLIC_LEN];
        public.copy_from_slice(&point.as_bytes()[1..]);
        let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
        bytes.copy_from_slice(&scalar.to_bytes());
        Self {
            scalar: bytes,
            public: TransportPublic(public),
        }
    }

    /// The public half.
    pub fn public(&self) -> TransportPublic {
        self.public
    }

    /// The private scalar, big endian, for the TLS stack.
    pub fn expose(&self) -> &[u8; 32] {
        &self.scalar
    }
}

/// A DER-encoded X.509 certificate.
#[derive(Clone)]
pub struct Certificate {
    der: [u8; MAX_CERTIFICATE_LEN],
    len: usize,
}

impl Certificate {
    /// The certificate, DER encoded, as sent in the TLS handshake.
    pub fn as_der(&self) -> &[u8] {
        &self.der[..self.len]
    }

    /// SHA-256 of the certificate: the value for WebTransport's
    /// `serverCertificateHashes`.
    pub fn hash(&self) -> [u8; 32] {
        sha256(&[self.as_der()])
    }
}

/// Fills one half of the certificate's signature field.
///
/// Nothing can check the signature on a certificate that is recognised by
/// its hash and names an issuer nobody has a key for, so no key signs these.
/// The field is filled with numbers derived from what would have been
/// signed, shaped like an ECDSA signature (each below 2^255, so below the
/// order of the curve).
fn filler(part: &[u8], to_be_signed: &[u8]) -> [u8; 32] {
    let mut out = sha256(&[LABEL, b"/unsigned/", part, to_be_signed]);
    out[0] &= 0x7f;
    out
}

/// Builds the device's certificate for `period`.
///
/// The device and every browser that holds its transport key get the same
/// bytes from this.
pub fn certificate(transport: &TransportPublic, period: Period) -> Certificate {
    let mut tbs = der::Writer::<MAX_CERTIFICATE_LEN>::new();
    der::to_be_signed(&mut tbs, period, &transport.0);
    let r = filler(b"r", tbs.bytes());
    let s = filler(b"s", tbs.bytes());

    let mut out = der::Writer::<MAX_CERTIFICATE_LEN>::new();
    der::certificate(&mut out, tbs.bytes(), &r, &s);
    let (der, len) = out.finish();
    Certificate { der, len }
}

/// The hashes a browser should offer at `unix_seconds`: the certificates of
/// the previous, current and next period. One of them is the device's
/// certificate unless the two clocks disagree by more than
/// [`Period::MARGIN_SECONDS`].
pub fn certificate_hashes(transport: &TransportPublic, unix_seconds: u64) -> [[u8; 32]; 3] {
    Period::around(unix_seconds).map(|period| certificate(transport, period).hash())
}
