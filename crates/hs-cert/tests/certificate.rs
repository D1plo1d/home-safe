//! The derived certificate, checked with an independent X.509 parser.

use hs_cert::{
    MAX_CERTIFICATE_LEN, Period, TransportPublic, TransportSecret, certificate, certificate_hashes,
};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use x509_parser::prelude::*;

const PERIOD: Period = Period(2924); // mid-January 2026

fn device() -> TransportSecret {
    TransportSecret::from_seed(&[7; 32])
}

/// Reads a DER `SEQUENCE { INTEGER r, INTEGER s }`.
fn signature_field(der: &[u8]) -> [[u8; 32]; 2] {
    assert_eq!(der[0], 0x30);
    assert_eq!(der[1] as usize, der.len() - 2);
    let mut rest = &der[2..];
    let mut numbers = [[0u8; 32]; 2];
    for number in &mut numbers {
        assert_eq!(rest[0], 0x02);
        let n = rest[1] as usize;
        let digits = &rest[2..2 + n];
        assert!(digits[0] & 0x80 == 0, "positive");
        let digits = digits.strip_prefix(&[0]).unwrap_or(digits);
        number[32 - digits.len()..].copy_from_slice(digits);
        rest = &rest[2 + n..];
    }
    assert!(rest.is_empty());
    numbers
}

#[test]
fn only_the_device_holds_the_key_in_the_certificate() {
    let device = device();
    // What a browser builds from the public key...
    let cert = certificate(&device.public(), PERIOD);
    let (_, parsed) = X509Certificate::from_der(cert.as_der()).unwrap();
    let in_certificate = &parsed.public_key().subject_public_key.data;

    // ...is a certificate for the key the device keeps.
    let secret = SigningKey::from_slice(device.expose()).unwrap();
    let point = secret.verifying_key().to_sec1_point(false);
    assert_eq!(in_certificate.as_ref(), point.as_bytes());
    assert_eq!(point.as_bytes()[0], 4);
    assert_eq!(&point.as_bytes()[1..], &device.public().0);
}

#[test]
fn a_standard_parser_reads_it() {
    let cert = certificate(&device().public(), PERIOD);
    let (rest, parsed) = X509Certificate::from_der(cert.as_der()).unwrap();
    assert!(rest.is_empty());

    assert_eq!(parsed.version(), X509Version::V3);
    assert_eq!(parsed.subject().to_string(), "CN=home-safe device");
    assert_eq!(parsed.issuer().to_string(), "CN=home-safe pinned by hash");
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
fn the_signature_field_is_well_formed_filler() {
    let device = device();
    let cert = certificate(&device.public(), PERIOD);
    let (_, parsed) = X509Certificate::from_der(cert.as_der()).unwrap();
    let [r, s] = signature_field(&parsed.signature_value.data);

    // Shaped like an ECDSA signature: two numbers in range.
    assert!(r[0] < 0x80 && s[0] < 0x80);
    assert_ne!(r, s);
    let as_signature = Signature::from_scalars(r, s).unwrap();

    // It is not the device's signature: the certificate is not self-signed,
    // and the device's key has signed nothing to make it.
    let key = VerifyingKey::from_sec1_bytes(&parsed.public_key().subject_public_key.data).unwrap();
    assert!(
        key.verify(parsed.tbs_certificate.as_ref(), &as_signature)
            .is_err()
    );

    // It depends on the contents, so each period's differs.
    let next = certificate(&device.public(), Period(PERIOD.0 + 1));
    let (_, next) = X509Certificate::from_der(next.as_der()).unwrap();
    assert_ne!(signature_field(&next.signature_value.data), [r, s]);
}

#[test]
fn the_browser_gets_the_same_bytes_from_the_public_key_alone() {
    let device = device();
    let on_device = certificate(&device.public(), PERIOD);
    // A browser that only ever saw the 64 public bytes.
    let in_browser = certificate(&TransportPublic(device.public().0), PERIOD);
    assert_eq!(on_device.as_der(), in_browser.as_der());
    assert_eq!(on_device.hash(), in_browser.hash());
}

#[test]
fn every_input_changes_the_certificate() {
    let device = device();
    let base = certificate(&device.public(), PERIOD);
    let next = certificate(&device.public(), Period(PERIOD.0 + 1));
    assert_ne!(next.hash(), base.hash());
    let other = TransportSecret::from_seed(&[8; 32]);
    assert_ne!(certificate(&other.public(), PERIOD).hash(), base.hash());
}

#[test]
fn the_browser_offers_three_periods() {
    let device = device();
    let now = PERIOD.0 * Period::SECONDS + 12_345;
    let offered = certificate_hashes(&device.public(), now);
    for (hash, period) in offered.iter().zip([PERIOD.0 - 1, PERIOD.0, PERIOD.0 + 1]) {
        assert_eq!(*hash, certificate(&device.public(), Period(period)).hash());
    }

    // A device whose clock is up to three days out presents a certificate
    // that is offered, and that is valid by the browser's clock.
    for skew in [-3 * 86_400i64, -86_400, 0, 86_400, 3 * 86_400] {
        for browser_now in (now..now + 2 * Period::SECONDS).step_by(3_571) {
            let device_now = browser_now.checked_add_signed(skew).unwrap();
            let period = Period::at(device_now);
            let presented = certificate(&device.public(), period).hash();
            let offered = certificate_hashes(&device.public(), browser_now);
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
    let periods =
        (0..6000)
            .step_by(7)
            .chain(4170..4180)
            .chain([50_000, 400_000, u64::MAX / Period::SECONDS]);
    for period in periods {
        let cert = certificate(&device.public(), Period(period));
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
    // An all-ones key makes nothing longer, and the worst case is known:
    // long dates and two full-length numbers.
    let cert = certificate(&TransportPublic([0xff; 64]), Period(50_000));
    longest = longest.max(cert.as_der().len());
    assert_eq!(longest, 333);
    assert!(longest <= MAX_CERTIFICATE_LEN);
}

#[test]
fn the_transport_key_comes_from_the_seed_as_specified() {
    // seed mod (n - 1) + 1, for a seed far above n.
    let secret = TransportSecret::from_seed(&[0xff; 32]);
    let n_minus_1: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x50,
    ];
    // 2^256 - 1 - (n - 1) + 1, computed bytewise.
    let mut expected = [0u8; 32];
    let mut carry = 1u16;
    for i in (0..32).rev() {
        let v = u16::from(0xffu8 - n_minus_1[i]) + carry;
        expected[i] = v as u8;
        carry = v >> 8;
    }
    assert_eq!(secret.expose(), &expected);
}

/// Pins the format: another implementation has to produce this hash.
#[test]
fn known_answer() {
    let device = device();
    let cert = certificate(&device.public(), PERIOD);
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    println!("transport public: {}", hex(&device.public().0));
    println!(
        "certificate ({} bytes): {}",
        cert.as_der().len(),
        hex(cert.as_der())
    );
    println!("hash: {}", hex(&cert.hash()));
    assert_eq!(
        hex(&cert.hash()),
        "23cf344b595a437969f0ad81dffc1993aeaf5e8de784f771bee94d591856dba5"
    );
}
