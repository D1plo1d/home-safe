//! The TLS 1.3 client against rustls, with ECDSA and RSA chains, records
//! of every size, session tickets, and the ways it must refuse.

// Ring without post-quantum key exchange is fine for a test server.
#![allow(deprecated)]

use std::io::{Read, Write};
use std::sync::Arc;

use hs_tailnet::tls::{Client, TlsError, Trust};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

const CERTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/test-certs");
/// 2026-12-21.
const NOW: u64 = 1_797_811_200;

fn server(chain: &str, key: &str) -> rustls::ServerConnection {
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(format!("{CERTS}/{chain}"))
            .unwrap()
            .map(|c| c.unwrap())
            .collect();
    let key = PrivateKeyDer::from_pem_file(format!("{CERTS}/{key}")).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .unwrap();
    rustls::ServerConnection::new(Arc::new(config)).unwrap()
}

fn bundle(roots: &[&str]) -> Vec<u8> {
    let mut out = 1u32.to_be_bytes().to_vec();
    out.push(roots.len() as u8);
    for r in roots {
        let der = std::fs::read(format!("{CERTS}/{r}")).unwrap();
        let mut a = [0u8; 1024];
        let n = hs_chain::anchor_from_root(&der, &mut a).unwrap();
        out.extend_from_slice(&a[..n]);
    }
    out
}

/// Moves bytes both ways until neither side has more, feeding the client
/// in pieces of `piece` bytes. Returns the application data received.
fn pump(
    client: &mut Client,
    server: &mut rustls::ServerConnection,
    trust: &Trust<'_>,
    scratch: &mut [u8],
    piece: usize,
) -> Result<Vec<u8>, TlsError> {
    let mut got = vec![];
    for _ in 0..50 {
        let mut wire = vec![];
        while server.wants_write() {
            server.write_tls(&mut wire).unwrap();
        }
        if wire.is_empty() {
            break;
        }
        let mut out = vec![0u8; 256];
        for chunk in wire.chunks(piece) {
            let mut at = 0;
            while at < chunk.len() {
                let r = client.read(&chunk[at..], scratch, trust, &mut out, &mut |d| {
                    got.extend_from_slice(d)
                })?;
                at += r.used;
                if r.written > 0 {
                    server.read_tls(&mut &out[..r.written]).unwrap();
                    server.process_new_packets().unwrap();
                }
            }
        }
    }
    Ok(got)
}

fn connect(
    host: &str,
    chain: &str,
    key: &str,
    roots: &[u8],
    piece: usize,
) -> Result<(Client, rustls::ServerConnection, Vec<u8>), TlsError> {
    let mut server = server(chain, key);
    let mut hello = vec![0u8; 512];
    let (mut client, n) = Client::start(host, &[7; 32], &[9; 32], &mut hello)?;
    server.read_tls(&mut &hello[..n]).unwrap();
    server.process_new_packets().unwrap();
    let anchors = [hs_chain::Anchors::new(roots).unwrap()];
    let trust = Trust {
        anchors: &anchors,
        unix_seconds: NOW,
    };
    let mut scratch = vec![0u8; 6144];
    let got = pump(&mut client, &mut server, &trust, &mut scratch, piece)?;
    Ok((client, server, got))
}

#[test]
fn ecdsa_and_rsa_servers_in_pieces_of_every_size() {
    let ecdsa = bundle(&["root.der"]);
    let rsa = bundle(&["rsa-root.der"]);
    for piece in [1, 3, 17, 300, 1460, 100_000] {
        for (host, chain, key, roots) in [
            ("lookup.test", "server-chain.pem", "server-key.pem", &ecdsa),
            (
                "relay.test",
                "rsa-server-chain.pem",
                "rsa-server-key.pem",
                &rsa,
            ),
        ] {
            let (mut client, mut server, _) = connect(host, chain, key, roots, piece)
                .unwrap_or_else(|e| panic!("{host} {piece}: {e:?}"));
            assert!(client.is_open());
            assert!(!server.is_handshaking());

            // Server to client: one small record and one large burst
            // (records of 16 kB, decrypted as they stream).
            server.set_buffer_limit(None);
            let big: Vec<u8> = (0..70_000u32).map(|i| (i * 7) as u8).collect();
            server.writer().write_all(b"DERP").unwrap();
            server.writer().write_all(&big).unwrap();
            let anchors = [hs_chain::Anchors::new(roots).unwrap()];
            let trust = Trust {
                anchors: &anchors,
                unix_seconds: NOW,
            };
            let got = pump(&mut client, &mut server, &trust, &mut [], piece).unwrap();
            assert_eq!(&got[..4], b"DERP");
            assert_eq!(&got[4..], &big[..]);

            // Client to server.
            let mut buf = vec![0u8; 2000];
            buf[5..5 + 11].copy_from_slice(b"hello relay");
            let n = client.seal(&mut buf, 11).unwrap();
            server.read_tls(&mut &buf[..n]).unwrap();
            server.process_new_packets().unwrap();
            let mut plain = [0u8; 32];
            let m = server.reader().read(&mut plain).unwrap();
            assert_eq!(&plain[..m], b"hello relay");
        }
    }
}

#[test]
fn refuses_wrong_names_strange_roots_and_tampering() {
    let ecdsa = bundle(&["root.der"]);
    let rsa = bundle(&["rsa-root.der"]);
    assert!(matches!(
        connect(
            "other.test",
            "server-chain.pem",
            "server-key.pem",
            &ecdsa,
            1000
        ),
        Err(TlsError::Certificate(hs_chain::Error::WrongName))
    ));
    assert!(matches!(
        connect(
            "lookup.test",
            "server-chain.pem",
            "server-key.pem",
            &rsa,
            1000
        ),
        Err(TlsError::Certificate(_))
    ));
    // A flipped bit in application data closes the connection.
    let (mut client, mut server, _) = connect(
        "lookup.test",
        "server-chain.pem",
        "server-key.pem",
        &ecdsa,
        1000,
    )
    .unwrap();
    server.writer().write_all(&vec![1u8; 5000]).unwrap();
    let mut wire = vec![];
    while server.wants_write() {
        server.write_tls(&mut wire).unwrap();
    }
    let at = wire.len() / 2;
    wire[at] ^= 0x40;
    let anchors = [hs_chain::Anchors::new(&ecdsa).unwrap()];
    let trust = Trust {
        anchors: &anchors,
        unix_seconds: NOW,
    };
    let mut out = [0u8; 64];
    let mut result = Ok(());
    let mut at = 0;
    while at < wire.len() {
        match client.read(&wire[at..], &mut [], &trust, &mut out, &mut |_| {}) {
            Ok(r) => at += r.used,
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    assert_eq!(result, Err(TlsError::BadRecord));
}
