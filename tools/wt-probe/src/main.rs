//! Starts one WebTransport echo server per certificate variant and prints,
//! as one JSON line, where each listens and the SHA-256 hash of its
//! certificate. `chrome_probe.mjs` then asks a real browser to connect to
//! each with that hash pinned.
//!
//! This is a development probe, built on an off-the-shelf server so that
//! the only thing under test is what the browser accepts.

use std::net::SocketAddr;
use std::time::Duration;

use rcgen::{
    CertificateParams, DistinguishedName, DnType, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384, PKCS_ED25519, PKCS_ML_DSA_44, SignatureAlgorithm,
};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use wtransport::tls::{Certificate, CertificateChain, PrivateKey};
use wtransport::{Endpoint, Identity, ServerConfig};

struct Case {
    name: &'static str,
    about: &'static str,
    /// Algorithm of the key inside the certificate.
    leaf: &'static SignatureAlgorithm,
    /// Signed by a separate key of this algorithm, or self-signed if `None`.
    issuer: Option<&'static SignatureAlgorithm>,
    valid_days: i64,
}

const CASES: &[Case] = &[
    Case {
        name: "p256-self-signed",
        about: "ECDSA P-256, self-signed, 10 days (the documented baseline)",
        leaf: &PKCS_ECDSA_P256_SHA256,
        issuer: None,
        valid_days: 10,
    },
    Case {
        name: "p256-other-p256-issuer",
        about: "ECDSA P-256 leaf signed by a different P-256 key, 10 days",
        leaf: &PKCS_ECDSA_P256_SHA256,
        issuer: Some(&PKCS_ECDSA_P256_SHA256),
        valid_days: 10,
    },
    Case {
        name: "p256-ed25519-issuer",
        about: "ECDSA P-256 leaf signed by an Ed25519 key, 10 days",
        leaf: &PKCS_ECDSA_P256_SHA256,
        issuer: Some(&PKCS_ED25519),
        valid_days: 10,
    },
    Case {
        name: "p256-20-days",
        about: "ECDSA P-256, self-signed, 20 days (over the two-week limit)",
        leaf: &PKCS_ECDSA_P256_SHA256,
        issuer: None,
        valid_days: 20,
    },
    Case {
        name: "p384-self-signed",
        about: "ECDSA P-384, self-signed, 10 days",
        leaf: &PKCS_ECDSA_P384_SHA384,
        issuer: None,
        valid_days: 10,
    },
    Case {
        name: "ed25519-self-signed",
        about: "Ed25519, self-signed, 10 days",
        leaf: &PKCS_ED25519,
        issuer: None,
        valid_days: 10,
    },
    Case {
        name: "p256-mldsa44-issuer",
        about: "ECDSA P-256 leaf signed by an ML-DSA-44 key, 10 days",
        leaf: &PKCS_ECDSA_P256_SHA256,
        issuer: Some(&PKCS_ML_DSA_44),
        valid_days: 10,
    },
    Case {
        name: "mldsa44-self-signed",
        about: "ML-DSA-44, self-signed, 10 days",
        leaf: &PKCS_ML_DSA_44,
        issuer: None,
        valid_days: 10,
    },
];

fn params(common_name: &str, valid_days: i64) -> CertificateParams {
    let mut p = CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
        .expect("valid names");
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    p.distinguished_name = dn;
    let now = OffsetDateTime::now_utc();
    p.not_before = now - time::Duration::hours(1);
    p.not_after = now + time::Duration::days(valid_days) - time::Duration::hours(1);
    p
}

fn identity(case: &Case) -> Result<(Identity, [u8; 32]), String> {
    let leaf_key = KeyPair::generate_for(case.leaf).map_err(|e| format!("leaf key: {e}"))?;
    let leaf_params = params("home-safe device", case.valid_days);
    let cert = match case.issuer {
        None => leaf_params.self_signed(&leaf_key),
        Some(alg) => {
            let issuer_key = KeyPair::generate_for(alg).map_err(|e| format!("issuer key: {e}"))?;
            let issuer = Issuer::new(params("home-safe pairing", case.valid_days), issuer_key);
            leaf_params.signed_by(&leaf_key, &issuer)
        }
    }
    .map_err(|e| format!("certificate: {e}"))?;
    let der = cert.der().to_vec();
    let hash: [u8; 32] = Sha256::digest(&der).into();
    let chain = CertificateChain::single(
        Certificate::from_der(der).map_err(|e| format!("certificate rejected: {e}"))?,
    );
    let key = PrivateKey::from_der_pkcs8(leaf_key.serialize_der());
    Ok((Identity::new(chain, key), hash))
}

async fn serve(endpoint: Endpoint<wtransport::endpoint::endpoint_side::Server>) {
    loop {
        let incoming = endpoint.accept().await;
        tokio::spawn(async move {
            let Ok(request) = incoming.await else { return };
            let Ok(connection) = request.accept().await else {
                return;
            };
            loop {
                tokio::select! {
                    stream = connection.accept_bi() => {
                        let Ok((mut tx, mut rx)) = stream else { return };
                        tokio::spawn(async move {
                            let mut buf = [0u8; 4096];
                            while let Ok(Some(n)) = rx.read(&mut buf).await {
                                if tx.write_all(&buf[..n]).await.is_err() {
                                    return;
                                }
                            }
                            let _ = tx.finish().await;
                        });
                    }
                    datagram = connection.receive_datagram() => {
                        let Ok(datagram) = datagram else { return };
                        let _ = connection.send_datagram(datagram.payload());
                    }
                }
            }
        });
    }
}

#[tokio::main]
async fn main() {
    let mut manifest = Vec::new();
    for case in CASES {
        // A variant this toolchain cannot even serve is reported, not fatal.
        let started = identity(case).and_then(|(identity, hash)| {
            std::panic::catch_unwind(move || {
                let config = ServerConfig::builder()
                    .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
                    .with_identity(identity)
                    .keep_alive_interval(Some(Duration::from_secs(3)))
                    .build();
                Endpoint::server(config).map(|endpoint| (endpoint, hash))
            })
            .map_err(|_| "TLS stack cannot use this key".to_string())?
            .map_err(|e| format!("bind: {e}"))
        });
        let (port, detail) = match started {
            Ok((endpoint, hash)) => {
                let port = endpoint.local_addr().expect("address").port();
                tokio::spawn(serve(endpoint));
                (
                    port,
                    hash.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                )
            }
            Err(reason) => (0, reason.replace('"', "'")),
        };
        let field = if port == 0 { "unavailable" } else { "sha256" };
        manifest.push(format!(
            r#"{{"name":"{}","about":"{}","port":{},"{}":"{}"}}"#,
            case.name, case.about, port, field, detail
        ));
    }
    println!("[{}]", manifest.join(","));
    // Serve until the probe script kills us.
    tokio::time::sleep(Duration::from_secs(3600)).await;
}
