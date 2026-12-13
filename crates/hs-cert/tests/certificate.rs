//! The derived certificate, checked with an independent X.509 parser.

use hs_cert::{
    Error, MAX_CERTIFICATE_LEN, Period, TransportPublic, TransportSecret, certificate,
    certificate_hashes,
};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use x509_parser::prelude::*;

const PAIRING: [u8; 32] = [9; 32];
const PERIOD: Period = Period(2924); // mid-January 2026

fn device() -> TransportSecret {
    TransportSecret::from_seed(&[7; 32])
}

/// Reads a DER `SEQUENCE { INTEGER r, INTEGER s }`.
fn ecdsa_signature(der: &[u8]) -> Signature {
    assert_eq!(der[0], 0x30);
    assert_eq!(der[1] as usize, der.len() - 2);
    let mut rest = &der[2..];
    let mut scalars = [[0u8; 32]; 2];
    for scalar in &mut scalars {
        assert_eq!(rest[0], 0x02);
        let n = rest[1] as usize;
        let digits = &rest[2..2 + n];
        let digits = digits.strip_prefix(&[0]).unwrap_or(digits);
        scalar[32 - digits.len()..].copy_from_slice(digits);
        rest = &rest[2 + n..];
    }
    assert!(rest.is_empty());
    Signature::from_scalars(scalars[0], scalars[1]).unwrap()
}

#[test]
fn only_the_device_holds_the_key_in_the_certificate() {
    let device = device();
    // What a browser computes from public values...
    let cert = certificate(&device.public(), &PAIRING, PERIOD).unwrap();
    let (_, parsed) = X509Certificate::from_der(cert.as_der()).unwrap();
    let in_certificate = &parsed.public_key().subject_public_key.data;

    // ...is the certificate for the key the device derives in private.
    let leaf = SigningKey::from_slice(device.leaf_key(PERIOD).unwrap().expose()).unwrap();
    let derived = leaf.verifying_key().to_sec1_point(false);
    assert_eq!(in_certificate.as_ref(), derived.as_bytes());
}

#[test]
fn a_standard_parser_reads_it() {
    let cert = certificate(&device().public(), &PAIRING, PERIOD).unwrap();
    let (rest, parsed) = X509Certificate::from_der(cert.as_der()).unwrap();
    assert!(rest.is_empty());

    assert_eq!(parsed.version(), X509Version::V3);
    assert_eq!(parsed.subject().to_string(), "CN=home-safe device");
    assert_eq!(parsed.issuer().to_string(), "CN=home-safe pairing");
    assert_eq!(
        parsed.raw_serial(),
        [&[1u8][..], &PERIOD.0.to_be_bytes()].concat()
    );
    let extensions = parsed.extensions();
    assert_eq!(extensions.len(), 1);
    assert!(extensions[0].critical);
    let usage = parsed.key_usage().unwrap().unwrap().value;
    assert!(usage.digital_signature());
    assert_eq!(usage.flags, 1, "nothing but signatures");
    assert_eq!(
        parsed.signature_algorithm.algorithm.to_id_string(),
        "1.2.840.10045.4.3.2"
    );
    let key = parsed.public_key();
    assert_eq!(key.algorithm.algorithm.to_id_string(), "1.2.840.10045.2.1");
    assert_eq!(key.subject_public_key.data.len(), 65);

    // Thirteen days: the week, and three days either side.
    let validity = parsed.validity();
    assert_eq!(validity.not_before.timestamp() as u64, PERIOD.not_before());
    assert_eq!(validity.not_after.timestamp() as u64, PERIOD.not_after());
    assert_eq!(
        validity.not_after.timestamp() - validity.not_before.timestamp(),
        13 * 86_400
    );
    assert!(cert.as_der().len() <= MAX_CERTIFICATE_LEN);
}

#[test]
fn the_signature_is_real_and_is_not_the_devices() {
    let device = device();
    let cert = certificate(&device.public(), &PAIRING, PERIOD).unwrap();
    let (_, parsed) = X509Certificate::from_der(cert.as_der()).unwrap();
    let signature = ecdsa_signature(&parsed.signature_value.data);
    let signed = parsed.tbs_certificate.as_ref();

    // Not self-signed: the key in the certificate did not sign it.
    let leaf = VerifyingKey::from_sec1_bytes(&parsed.public_key().subject_public_key.data).unwrap();
    assert!(leaf.verify(signed, &signature).is_err());

    // Exactly one of the two possible signers for this signature is the
    // pairing key; recover both candidates and check that one of them
    // also signed a different period's certificate.
    let other = certificate(&device.public(), &PAIRING, Period(PERIOD.0 + 1)).unwrap();
    let (_, other) = X509Certificate::from_der(other.as_der()).unwrap();
    let other_signature = ecdsa_signature(&other.signature_value.data);
    let signers: Vec<_> = (0..2)
        .filter_map(|id| {
            let id = p256::ecdsa::RecoveryId::from_byte(id).unwrap();
            VerifyingKey::recover_from_msg(signed, &signature, id).ok()
        })
        .filter(|key| {
            key.verify(other.tbs_certificate.as_ref(), &other_signature)
                .is_ok()
        })
        .collect();
    assert_eq!(signers.len(), 1);
    assert!(signers[0].verify(signed, &signature).is_ok());
}

#[test]
fn everyone_with_the_same_inputs_gets_the_same_bytes() {
    let device = device();
    let a = certificate(&device.public(), &PAIRING, PERIOD).unwrap();
    // A browser that only ever saw the 33 public bytes.
    let public = TransportPublic::from_bytes(&device.public().to_bytes()).unwrap();
    let b = certificate(&public, &PAIRING, PERIOD).unwrap();
    assert_eq!(a.as_der(), b.as_der());
    assert_eq!(a.hash(), b.hash());
}

#[test]
fn every_input_changes_the_certificate() {
    let device = device();
    let base = certificate(&device.public(), &PAIRING, PERIOD).unwrap();
    let key_of = |der: &[u8]| {
        let (_, parsed) = X509Certificate::from_der(der).unwrap();
        parsed.public_key().subject_public_key.data.to_vec()
    };

    // Another week: another key, so one week's certificate is no use in
    // the next.
    let next = certificate(&device.public(), &PAIRING, Period(PERIOD.0 + 1)).unwrap();
    assert_ne!(key_of(next.as_der()), key_of(base.as_der()));

    // Another pairing secret: the same key, but different bytes, so the
    // hash cannot be computed without the pairing secret.
    let repaired = certificate(&device.public(), &[10; 32], PERIOD).unwrap();
    assert_eq!(key_of(repaired.as_der()), key_of(base.as_der()));
    assert_ne!(repaired.hash(), base.hash());

    // Another device.
    let other = TransportSecret::from_seed(&[8; 32]);
    let theirs = certificate(&other.public(), &PAIRING, PERIOD).unwrap();
    assert_ne!(key_of(theirs.as_der()), key_of(base.as_der()));
}

#[test]
fn the_browser_offers_three_periods() {
    let device = device();
    let now = PERIOD.0 * Period::SECONDS + 12_345;
    let offered = certificate_hashes(&device.public(), &PAIRING, now).unwrap();
    for (hash, period) in offered.iter().zip([PERIOD.0 - 1, PERIOD.0, PERIOD.0 + 1]) {
        let cert = certificate(&device.public(), &PAIRING, Period(period)).unwrap();
        assert_eq!(*hash, cert.hash());
    }

    // A device whose clock is up to three days out presents a certificate
    // that is offered, and that is valid by the browser's clock.
    for skew in [-3 * 86_400i64, -86_400, 0, 86_400, 3 * 86_400] {
        for browser_now in (now..now + 2 * Period::SECONDS).step_by(3_571) {
            let device_now = browser_now.checked_add_signed(skew).unwrap();
            let period = Period::at(device_now);
            let presented = certificate(&device.public(), &PAIRING, period)
                .unwrap()
                .hash();
            let offered = certificate_hashes(&device.public(), &PAIRING, browser_now).unwrap();
            assert!(offered.contains(&presented), "skew {skew} at {browser_now}");
            assert!(period.not_before() <= browser_now && browser_now <= period.not_after());
        }
    }
}

#[test]
fn certificates_stay_inside_the_size_limit_and_parse_in_every_era() {
    let device = device();
    let mut longest = 0;
    // Through 2049 (short dates), across 2050, and far beyond.
    for period in
        (0..6000)
            .step_by(7)
            .chain(4170..4180)
            .chain([50_000, 400_000, u64::MAX / Period::SECONDS])
    {
        let cert = certificate(&device.public(), &PAIRING, Period(period)).unwrap();
        longest = longest.max(cert.as_der().len());
        if period < 400_000 {
            let (rest, parsed) = X509Certificate::from_der(cert.as_der()).unwrap();
            assert!(rest.is_empty(), "period {period}");
            assert_eq!(
                parsed.validity().not_after.timestamp() as u64,
                Period(period).not_after()
            );
        }
    }
    assert!(longest <= MAX_CERTIFICATE_LEN, "{longest}");
    println!("longest certificate: {longest} bytes");
}

#[test]
fn bad_transport_keys_are_refused() {
    let good = device().public().to_bytes();
    assert!(TransportPublic::from_bytes(&good).is_ok());

    let mut uncompressed_tag = good;
    uncompressed_tag[0] = 4;
    assert_eq!(
        TransportPublic::from_bytes(&uncompressed_tag),
        Err(Error::InvalidKey)
    );
    assert_eq!(
        TransportPublic::from_bytes(&[0; 33]),
        Err(Error::InvalidKey)
    );
    // An x coordinate that is not on the curve (about half are not).
    let off_curve = (0u8..=255)
        .map(|i| {
            let mut bytes = good;
            bytes[32] = i;
            bytes
        })
        .filter(|bytes| TransportPublic::from_bytes(bytes).is_err())
        .count();
    assert!((64..192).contains(&off_curve), "{off_curve}");
}

/// Pins the format: another implementation has to produce this hash.
#[test]
fn known_answer() {
    let device = device();
    let cert = certificate(&device.public(), &PAIRING, PERIOD).unwrap();
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    println!("transport public: {}", hex(&device.public().to_bytes()));
    println!(
        "certificate ({} bytes): {}",
        cert.as_der().len(),
        hex(cert.as_der())
    );
    println!("hash: {}", hex(&cert.hash()));
    assert_eq!(
        hex(&cert.hash()),
        "09f2a2ad6129b8208f72b8e7898a4e1bc99533e26e0d378efa665938b4694c76"
    );
}
