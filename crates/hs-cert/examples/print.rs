//! Writes one certificate to standard output as DER, for inspection with
//! other tools:
//!
//! ```sh
//! cargo run -p hs-cert --example print | openssl x509 -inform der -noout -text
//! ```

use std::io::Write;

use hs_cert::{Period, TransportSecret, certificate};

fn main() {
    let device = TransportSecret::from_seed(&[7; 32]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock is after 1970")
        .as_secs();
    let cert = certificate(&device.public(), &[9; 32], Period::at(now)).expect("valid key");
    std::io::stdout().write_all(cert.as_der()).expect("stdout");
}
