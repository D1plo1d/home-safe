//! Makes the bundle of roots the app gives devices, from the roots in
//! tools/roots, and writes it to web/bootstrap/www/roots.js:
//!
//!     cargo run -p hs-chain --example bundle -- VERSION
//!
//! VERSION is the date as YYYYMMDD; it must be higher than the last.

use std::fmt::Write;

fn main() {
    let version: u32 = std::env::args()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .expect("usage: bundle VERSION");
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let mut names: Vec<_> = std::fs::read_dir(format!("{root}/tools/roots"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "der"))
        .collect();
    names.sort();
    let mut bundle = version.to_be_bytes().to_vec();
    bundle.push(names.len() as u8);
    for path in &names {
        let mut anchor = [0u8; 256];
        let n = hs_chain::anchor_from_root(&std::fs::read(path).unwrap(), &mut anchor)
            .unwrap_or_else(|e| panic!("{path:?}: {e:?}"));
        bundle.extend_from_slice(&anchor[..n]);
    }
    hs_chain::Anchors::new(&bundle).expect("a good bundle");
    let mut out = String::from(
        "// The roots a device checks its lookup server's certificate against,\n\
         // given to every device a browser connects to. Made by\n\
         // `cargo run -p hs-chain --example bundle -- VERSION` from tools/roots:\n",
    );
    for path in &names {
        writeln!(out, "//   {}", path.file_name().unwrap().to_string_lossy()).unwrap();
    }
    let hex: String = bundle.iter().map(|b| format!("{b:02x}")).collect();
    writeln!(out, "export const ROOTS_VERSION = {version};").unwrap();
    writeln!(out, "export const ROOTS = \"{hex}\";").unwrap();
    std::fs::write(format!("{root}/web/bootstrap/www/roots.js"), out).unwrap();
    println!("{} bytes, {} roots", bundle.len(), names.len());
}
