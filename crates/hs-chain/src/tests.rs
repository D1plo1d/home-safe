extern crate std;

use std::vec::Vec;

use super::*;

const ROOT: &[u8] = include_bytes!("../../../tools/test-certs/root.der");
const INTERMEDIATE: &[u8] = include_bytes!("../../../tools/test-certs/intermediate.der");
const SERVER: &[u8] = include_bytes!("../../../tools/test-certs/server.der");
const DIRECT: &[u8] = include_bytes!("../../../tools/test-certs/direct.der");
const STRANGER: &[u8] = include_bytes!("../../../tools/test-certs/stranger.der");
const IMPOSTOR: &[u8] = include_bytes!("../../../tools/test-certs/impostor.der");

/// 2026-12-16.
const NOW: u64 = 1_797_422_400;
const HOST: Name<'static> = Name::Dns("lookup.test");

fn bundle(version: u32, roots: &[&[u8]]) -> Vec<u8> {
    let mut out = version.to_be_bytes().to_vec();
    out.push(roots.len() as u8);
    for root in roots {
        let mut anchor = [0u8; 256];
        let n = anchor_from_root(root, &mut anchor).unwrap();
        out.extend_from_slice(&anchor[..n]);
    }
    out
}

#[test]
fn a_chain_to_a_root_in_the_bundle_is_good() {
    let bytes = bundle(7, &[STRANGER, ROOT]);
    let anchors = Anchors::new(&bytes).unwrap();
    assert_eq!(anchors.version(), 7);
    assert_eq!(verify(&[SERVER, INTERMEDIATE], &anchors, HOST, NOW), Ok(()));
    // Any order after the leaf; extra certificates are ignored.
    assert_eq!(
        verify(&[SERVER, STRANGER, INTERMEDIATE], &anchors, HOST, NOW),
        Ok(())
    );
    // Signed by the root itself.
    assert_eq!(verify(&[DIRECT], &anchors, HOST, NOW), Ok(()));
    // By its other names, and by its address.
    assert_eq!(
        verify(&[DIRECT], &anchors, Name::Dns("LocalHost"), NOW),
        Ok(())
    );
    assert_eq!(
        verify(&[DIRECT], &anchors, Name::Ipv4([127, 0, 0, 1]), NOW),
        Ok(())
    );
}

#[test]
fn chains_that_do_not_lead_to_the_bundle_are_refused() {
    let bytes = bundle(1, &[ROOT]);
    let anchors = Anchors::new(&bytes).unwrap();
    // The intermediate missing.
    assert_eq!(
        verify(&[SERVER], &anchors, HOST, NOW),
        Err(Error::UnknownIssuer)
    );
    // Another root's.
    assert_eq!(
        verify(&[IMPOSTOR, STRANGER], &anchors, HOST, NOW),
        Err(Error::UnknownIssuer)
    );
    let strangers = bundle(1, &[STRANGER]);
    let strangers = Anchors::new(&strangers).unwrap();
    assert_eq!(
        verify(&[SERVER, INTERMEDIATE], &strangers, HOST, NOW),
        Err(Error::UnknownIssuer)
    );
    // The leaf presented as its own root.
    let leaf_as_root = bundle(1, &[SERVER]);
    let leaf_as_root = Anchors::new(&leaf_as_root).unwrap();
    assert_eq!(
        verify(&[IMPOSTOR], &leaf_as_root, HOST, NOW),
        Err(Error::UnknownIssuer)
    );
    // A changed signature.
    let mut forged = DIRECT.to_vec();
    let last = forged.len() - 3;
    forged[last] ^= 1;
    assert_eq!(
        verify(&[&forged], &anchors, HOST, NOW),
        Err(Error::UnknownIssuer)
    );
    // A changed name, under the same signature.
    let mut renamed = DIRECT.to_vec();
    let at = renamed
        .windows(11)
        .position(|w| w == b"lookup.test")
        .unwrap();
    renamed[at] = b'h';
    assert!(verify(&[&renamed], &anchors, Name::Dns("hookup.test"), NOW).is_err());
}

#[test]
fn names_and_times_are_checked() {
    let bytes = bundle(1, &[ROOT]);
    let anchors = Anchors::new(&bytes).unwrap();
    let chain: &[&[u8]] = &[SERVER, INTERMEDIATE];
    assert_eq!(
        verify(chain, &anchors, Name::Dns("lookup.example"), NOW),
        Err(Error::WrongName)
    );
    assert_eq!(
        verify(chain, &anchors, Name::Dns("a.lookup.test"), NOW),
        Err(Error::WrongName)
    );
    assert_eq!(
        verify(chain, &anchors, Name::Ipv4([127, 0, 0, 2]), NOW),
        Err(Error::WrongName)
    );
    // The server's certificate is good from 2025 to 2040.
    assert_eq!(
        verify(chain, &anchors, HOST, 1_735_689_599),
        Err(Error::Expired)
    );
    assert_eq!(verify(chain, &anchors, HOST, 1_735_689_600), Ok(()));
    assert_eq!(verify(chain, &anchors, HOST, 2_208_988_800), Ok(()));
    assert_eq!(
        verify(chain, &anchors, HOST, 2_208_988_801),
        Err(Error::Expired)
    );
}

#[test]
fn wildcards_cover_one_label() {
    assert!(dns_matches(b"*.example.com", b"a.example.com"));
    assert!(dns_matches(b"*.example.com", b"A.EXAMPLE.com"));
    assert!(!dns_matches(b"*.example.com", b"example.com"));
    assert!(!dns_matches(b"*.example.com", b"a.b.example.com"));
    assert!(!dns_matches(b"*.example.com", b".example.com"));
    assert!(!dns_matches(b"*.com", b"example.com"));
    assert!(!dns_matches(b"a*.example.com", b"ab.example.com"));
}

#[test]
fn bundles_are_checked() {
    let good = bundle(3, &[ROOT, STRANGER]);
    assert!(Anchors::new(&good).is_ok());
    // A count that does not match, a cut-short anchor, a bad key.
    let mut miscounted = good.clone();
    miscounted[4] = 3;
    assert_eq!(Anchors::new(&miscounted).err(), Some(Error::Malformed));
    assert!(Anchors::new(&good[..good.len() - 1]).is_err());
    let mut bad_key = good.clone();
    let point = 5 + 33 + 30;
    bad_key[point] ^= 0xff;
    assert!(Anchors::new(&bad_key).is_err());
    assert!(Anchors::new(&[0, 0, 0, 1]).is_err());
    assert!(Anchors::new(&[0, 0, 0, 1, 0]).is_ok());
}

/// The roots the app gives devices are ones this crate can use.
#[test]
fn the_apps_roots_are_usable() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/roots");
    let mut found = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "der") {
            let root = std::fs::read(&path).unwrap();
            let mut anchor = [0u8; 256];
            anchor_from_root(&root, &mut anchor).unwrap_or_else(|e| panic!("{path:?}: {e:?}"));
            found += 1;
        }
    }
    assert!(found >= 3, "{found}");
}

/// The bundle in the app is what tools/roots makes, and a good one.
#[test]
fn the_apps_bundle_is_current() {
    let js = include_str!("../../../web/bootstrap/www/roots.js");
    let hex = js
        .split("ROOTS = \"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let bundle: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect();
    let anchors = Anchors::new(&bundle).unwrap();
    let version: u32 = js
        .split("ROOTS_VERSION = ")
        .nth(1)
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(anchors.version(), version);
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/roots");
    let roots = std::fs::read_dir(&dir).unwrap().filter(|entry| {
        entry
            .as_ref()
            .unwrap()
            .path()
            .extension()
            .is_some_and(|ext| ext == "der")
    });
    assert_eq!(
        usize::from(bundle[4]),
        roots.count(),
        "run the bundle example again"
    );
}

/// The bundle test pages give devices is the test root's.
#[test]
fn the_test_bundle_is_the_test_root() {
    let hex = include_str!("../../../tools/test-certs/roots.hex").trim();
    let given: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect();
    assert_eq!(given, bundle(1, &[ROOT]));
}

const RSA_ROOT: &[u8] = include_bytes!("../../../tools/test-certs/rsa-root.der");
const RSA_INTERMEDIATE: &[u8] = include_bytes!("../../../tools/test-certs/rsa-intermediate.der");
const RSA_SERVER: &[u8] = include_bytes!("../../../tools/test-certs/rsa-server.der");

fn long_bundle(roots: &[&[u8]]) -> Vec<u8> {
    let mut out = 1u32.to_be_bytes().to_vec();
    out.push(roots.len() as u8);
    for root in roots {
        let mut anchor = [0u8; 1024];
        let n = anchor_from_root(root, &mut anchor).unwrap();
        out.extend_from_slice(&anchor[..n]);
    }
    out
}

#[test]
fn an_rsa_chain_to_an_rsa_root_is_good() {
    // A 4096-bit root (SHA-384) over a 2048-bit intermediate (SHA-256):
    // the root's anchor needs the long form.
    let bytes = long_bundle(&[ROOT, RSA_ROOT]);
    let anchors = Anchors::new(&bytes).unwrap();
    let relay = Name::Dns("relay.test");
    assert_eq!(
        verify(&[RSA_SERVER, RSA_INTERMEDIATE], &anchors, relay, NOW),
        Ok(())
    );
    assert_eq!(
        verify(&[RSA_SERVER], &anchors, relay, NOW),
        Err(Error::UnknownIssuer)
    );
    let mut tampered = RSA_SERVER.to_vec();
    let at = tampered.len() - 10;
    tampered[at] ^= 1;
    assert_eq!(
        verify(&[&tampered, RSA_INTERMEDIATE], &anchors, relay, NOW),
        Err(Error::UnknownIssuer)
    );
    // A bundle without the RSA root.
    let ecdsa_only = bundle(1, &[ROOT]);
    let anchors = Anchors::new(&ecdsa_only).unwrap();
    assert_eq!(
        verify(&[RSA_SERVER, RSA_INTERMEDIATE], &anchors, relay, NOW),
        Err(Error::UnknownIssuer)
    );
}

/// Real roots of each kind sign themselves: SHA-256 and SHA-384 with RSA
/// keys of 2048 and 4096 bits, and ECDSA on P-256 and P-384.
#[test]
fn the_tailscale_roots_sign_themselves() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/roots/tailscale");
    let mut count = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "der") {
            continue;
        }
        let der = std::fs::read(&path).unwrap();
        let root = Certificate::parse(&der).unwrap_or_else(|e| panic!("{path:?}: {e:?}"));
        assert_eq!(root.signed_by(root.spki), Ok(()), "{path:?}");
        let mut bad = der.clone();
        let at = bad.len() - 5;
        bad[at] ^= 0x10;
        let bad = Certificate::parse(&bad).unwrap();
        assert!(bad.signed_by(bad.spki).is_err(), "{path:?}");
        count += 1;
    }
    assert_eq!(count, 13);
}

/// The bundle hs-tailnet is built with is what tools/roots/tailscale makes.
#[test]
fn the_tailscale_bundle_is_current() {
    let built = include_bytes!("../../hs-tailnet/roots.bin");
    let anchors = Anchors::new(built).unwrap();
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/roots/tailscale");
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "der"))
        .collect();
    names.sort();
    let roots: Vec<Vec<u8>> = names.iter().map(|p| std::fs::read(p).unwrap()).collect();
    let refs: Vec<&[u8]> = roots.iter().map(|r| r.as_slice()).collect();
    let mut expected = long_bundle(&refs);
    expected[..4].copy_from_slice(&anchors.version().to_be_bytes());
    assert_eq!(
        &built[..],
        &expected[..],
        "run the tailscale_roots example again"
    );
}

#[test]
fn pss_and_pkcs1_signatures_check_against_the_rsa_crate() {
    use rsa_ref::pkcs8::EncodePublicKey;
    use rsa_ref::signature::{RandomizedSigner, SignatureEncoding, Signer};
    let mut rng = rand_ref::thread_rng();
    for bits in [2048, 3072, 4096] {
        let private = rsa_ref::RsaPrivateKey::new(&mut rng, bits).unwrap();
        let spki = private.to_public_key().to_public_key_der().unwrap();
        let spki = spki.as_bytes();
        let message = b"TLS 1.3, server CertificateVerify";
        for (scheme, signature) in [
            (
                Scheme::RsaPssSha256,
                rsa_ref::pss::SigningKey::<sha2_ref::Sha256>::new(private.clone())
                    .sign_with_rng(&mut rng, message)
                    .to_vec(),
            ),
            (
                Scheme::RsaPssSha384,
                rsa_ref::pss::SigningKey::<sha2_ref::Sha384>::new(private.clone())
                    .sign_with_rng(&mut rng, message)
                    .to_vec(),
            ),
            (
                Scheme::RsaPssSha512,
                rsa_ref::pss::SigningKey::<sha2_ref::Sha512>::new(private.clone())
                    .sign_with_rng(&mut rng, message)
                    .to_vec(),
            ),
        ] {
            assert_eq!(
                verify_signed(spki, scheme, message, &signature),
                Ok(()),
                "{bits} {scheme:?}"
            );
            assert!(verify_signed(spki, scheme, b"something else", &signature).is_err());
            let mut bad = signature.clone();
            bad[7] ^= 1;
            assert!(verify_signed(spki, scheme, message, &bad).is_err());
        }
        // ECDSA schemes refuse an RSA key.
        assert_eq!(
            verify_signed(spki, Scheme::EcdsaP256Sha256, message, &[0; 8]),
            Err(Error::Unsupported)
        );
        // PKCS#1 v1.5, as certificates are signed.
        let pkcs1 = rsa_ref::pkcs1v15::SigningKey::<sha2_ref::Sha256>::new(private.clone())
            .sign(message)
            .to_vec();
        let key = Key::from_spki(spki).unwrap();
        assert_eq!(
            key.verify(Hash::Rsa(rsa::RsaHash::Sha256), message, &pkcs1),
            Ok(())
        );
        assert!(
            key.verify(Hash::Rsa(rsa::RsaHash::Sha384), message, &pkcs1)
                .is_err()
        );
    }
}

const MAKER: &[u8] = include_bytes!("../../../tools/test-certs/maker-root.der");
const MACHINE: &[u8] = include_bytes!("../../../tools/test-certs/maker-machine-v3.der");
const OLD_MACHINE: &[u8] = include_bytes!("../../../tools/test-certs/maker-machine-v1.der");

#[test]
fn a_machine_is_known_by_the_serial_number_its_maker_signed() {
    let serial = Name::Common("01P00A000000001");
    // They were made at the end of that December.
    let bytes = long_bundle(&[MAKER]);
    let anchors = Anchors::new(&bytes).unwrap();
    for machine in [MACHINE, OLD_MACHINE] {
        assert_eq!(
            verify(&[machine], &anchors, serial, NOW + 2_592_000),
            Ok(())
        );
        assert_eq!(verify_undated(&[machine, MAKER], &anchors, serial), Ok(()));
        // To the letter, and only for who asks for that.
        for other in [
            Name::Common("01P00A000000002"),
            Name::Common("01p00a000000001"),
            Name::Common(""),
            Name::Dns("01P00A000000001"),
        ] {
            assert_eq!(
                verify(&[machine], &anchors, other, NOW + 2_592_000),
                Err(Error::WrongName)
            );
        }
        // By somebody else, whoever that says it is.
        let others = long_bundle(&[STRANGER]);
        let others = Anchors::new(&others).unwrap();
        assert_eq!(
            verify_undated(&[machine, MAKER], &others, serial),
            Err(Error::UnknownIssuer)
        );
        // Its time only counts for who knows the time.
        assert_eq!(verify(&[machine], &anchors, serial, 0), Err(Error::Expired));
    }
    // One without extensions is nobody's CA.
    assert_eq!(
        verify_undated(&[MACHINE, OLD_MACHINE], &anchors, Name::Common("Maker CA")),
        Err(Error::WrongName)
    );
}

#[test]
fn schemes_of_the_older_tls_are_not_for_the_newer() {
    for code in [0x0401, 0x0501, 0x0601] {
        assert!(Scheme::from_code(code).is_none());
        assert!(Scheme::from_code_of_12(code).is_some());
    }
    for code in Scheme::CODES {
        assert_eq!(Scheme::from_code(code), Scheme::from_code_of_12(code));
    }
}
