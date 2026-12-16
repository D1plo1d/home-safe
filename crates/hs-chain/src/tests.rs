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
