//! Transport certificates for Home Secure devices.
//!
//! A browser may open a WebTransport session to a server no certificate
//! authority vouches for, if it is given the SHA-256 hash of the server's
//! certificate and that certificate is valid for at most two weeks. A device
//! therefore needs a new certificate every week or so, and every paired
//! browser needs to know its hash, including browsers that have not spoken
//! to the device for months.
//!
//! This crate makes the certificate for each [`Period`] something both sides
//! compute on their own:
//!
//! - [`certificate`] needs only what a paired browser holds (the device's
//!   [`TransportPublic`] key and the pairing secret) and returns the exact
//!   bytes of the certificate, and so its hash.
//! - [`TransportSecret::leaf_key`] needs the device's secret and returns the
//!   private key that certificate is for.
//!
//! So any paired browser can recognise the device's certificate, and none can
//! use it. The format is specified in `docs/protocols/certificates.md`.
//!
//! TLS is not what authenticates a Home Secure device. That is the job of the
//! session that runs inside the connection (`hs-session`). These certificates
//! only keep the outer layer from being weaker than it has to be.
#![no_std]
#![forbid(unsafe_code)]

mod der;
mod period;

use hs_crypto::kdf::{Prk, sha256};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::ops::{Reduce, ReduceNonZero};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{FieldBytes, NonZeroScalar, ProjectivePoint, PublicKey, Scalar};
use zeroize::Zeroizing;

pub use period::Period;

const LABEL: &[u8] = b"home-safe/cert/v1";

/// Length of a [`TransportPublic`] key: a compressed P-256 point.
pub const TRANSPORT_PUBLIC_LEN: usize = 33;
/// No certificate made by this crate is longer than this.
pub const MAX_CERTIFICATE_LEN: usize = 352;

/// Errors from this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The bytes are not a usable P-256 key.
    InvalidKey,
}

/// The device's long-term transport key, public half. Paired browsers hold
/// this; it travels in the pairing code.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TransportPublic([u8; TRANSPORT_PUBLIC_LEN]);

impl core::fmt::Debug for TransportPublic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "TransportPublic(")?;
        for b in &self.0[..6] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "..)")
    }
}

impl TransportPublic {
    /// Parses a compressed P-256 point, rejecting anything else.
    pub fn from_bytes(bytes: &[u8; TRANSPORT_PUBLIC_LEN]) -> Result<Self, Error> {
        if bytes[0] != 2 && bytes[0] != 3 {
            return Err(Error::InvalidKey);
        }
        PublicKey::from_sec1_bytes(bytes).map_err(|_| Error::InvalidKey)?;
        Ok(Self(*bytes))
    }

    /// The compressed point.
    pub fn to_bytes(&self) -> [u8; TRANSPORT_PUBLIC_LEN] {
        self.0
    }

    fn point(&self) -> ProjectivePoint {
        PublicKey::from_sec1_bytes(&self.0)
            .expect("checked when constructed")
            .to_projective()
    }

    /// The public tweak for a period: a number anyone holding this key can
    /// compute.
    fn tweak(&self, period: Period) -> Scalar {
        let mut info = [0u8; 12];
        info[..4].copy_from_slice(b"leaf");
        info[4..].copy_from_slice(&period.0.to_be_bytes());
        let mut wide = FieldBytes::default();
        Prk::extract(LABEL, &[&self.0])
            .expand(&info, &mut wide)
            .expect("32 bytes is a valid output length");
        <Scalar as Reduce<FieldBytes>>::reduce(&wide)
    }

    /// The public key inside the certificate for `period`, uncompressed.
    fn leaf_public(&self, period: Period) -> Result<[u8; 65], Error> {
        let point = self.point() + ProjectivePoint::GENERATOR * self.tweak(period);
        let public = PublicKey::from_affine(point.to_affine()).map_err(|_| Error::InvalidKey)?;
        let encoded = public.to_sec1_point(false);
        Ok(encoded
            .as_bytes()
            .try_into()
            .expect("uncompressed P-256 points are 65 bytes"))
    }
}

/// The device's long-term transport key. Never leaves the device.
///
/// Every period's certificate key is this key plus a public number, so
/// revealing any one of them reveals this one.
pub struct TransportSecret {
    scalar: NonZeroScalar,
    public: TransportPublic,
}

impl TransportSecret {
    /// Derives the key from 32 secret bytes.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let wide = Zeroizing::new(*seed);
        let scalar = <NonZeroScalar as ReduceNonZero<FieldBytes>>::reduce_nonzero(
            <&FieldBytes>::try_from(&wide[..]).expect("32 bytes"),
        );
        let encoded = PublicKey::from_secret_scalar(&scalar).to_sec1_point(true);
        let public = TransportPublic(
            encoded
                .as_bytes()
                .try_into()
                .expect("compressed P-256 points are 33 bytes"),
        );
        Self { scalar, public }
    }

    /// The public half.
    pub fn public(&self) -> TransportPublic {
        self.public
    }

    /// The private key for the certificate of `period`.
    pub fn leaf_key(&self, period: Period) -> Result<LeafKey, Error> {
        let sum = *self.scalar + self.public.tweak(period);
        let leaf =
            Option::<NonZeroScalar>::from(NonZeroScalar::new(sum)).ok_or(Error::InvalidKey)?;
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&leaf.to_bytes());
        Ok(LeafKey(out))
    }
}

/// The P-256 private key that goes with one period's certificate. Wiped when
/// dropped.
pub struct LeafKey(Zeroizing<[u8; 32]>);

impl LeafKey {
    /// The private scalar, big endian, for the TLS stack.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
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

/// The key that signs every certificate, known to everyone who holds the
/// pairing secret. It makes the certificate reproducible; it is not a
/// credential.
fn issuer(pairing_secret: &[u8; 32]) -> SigningKey {
    let mut wide = Zeroizing::new([0u8; 32]);
    Prk::extract(LABEL, &[pairing_secret])
        .expand(b"issuer", &mut wide[..])
        .expect("32 bytes is a valid output length");
    let scalar = <NonZeroScalar as ReduceNonZero<FieldBytes>>::reduce_nonzero(
        <&FieldBytes>::try_from(&wide[..]).expect("32 bytes"),
    );
    SigningKey::from(scalar)
}

/// Builds the device's certificate for `period`.
///
/// The device and every paired browser get the same bytes from this.
pub fn certificate(
    transport: &TransportPublic,
    pairing_secret: &[u8; 32],
    period: Period,
) -> Result<Certificate, Error> {
    let leaf = transport.leaf_public(period)?;

    let mut tbs = der::Writer::<MAX_CERTIFICATE_LEN>::new();
    der::to_be_signed(&mut tbs, period, &leaf);

    // ECDSA with SHA-256 and the deterministic nonce of RFC 6979, so that
    // everyone computes the same signature.
    let signature: Signature = issuer(pairing_secret).sign(tbs.bytes());
    let signature = signature.to_bytes();
    let (r, s) = signature.split_at(32);

    let mut out = der::Writer::<MAX_CERTIFICATE_LEN>::new();
    der::certificate(&mut out, tbs.bytes(), r, s);
    let (der, len) = out.finish();
    Ok(Certificate { der, len })
}

/// The hashes a browser should offer at `unix_seconds`: the certificates of
/// the previous, current and next period. One of them is the device's
/// certificate unless the two clocks disagree by more than
/// [`Period::MARGIN_SECONDS`].
pub fn certificate_hashes(
    transport: &TransportPublic,
    pairing_secret: &[u8; 32],
    unix_seconds: u64,
) -> Result<[[u8; 32]; 3], Error> {
    let mut hashes = [[0u8; 32]; 3];
    for (hash, period) in hashes.iter_mut().zip(Period::around(unix_seconds)) {
        *hash = certificate(transport, pairing_secret, period)?.hash();
    }
    Ok(hashes)
}
