//! Makes the bundle of roots the device is built with for Tailscale's
//! servers, from tools/roots/tailscale, and writes it to
//! crates/hs-tailnet/roots.bin:
//!
//!     cargo run -p hs-chain --example tailscale_roots -- VERSION

fn main() {
    let version: u32 = std::env::args()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .expect("usage: tailscale_roots VERSION");
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let mut names: Vec<_> = std::fs::read_dir(format!("{root}/tools/roots/tailscale"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "der"))
        .collect();
    names.sort();
    let mut bundle = version.to_be_bytes().to_vec();
    bundle.push(names.len() as u8);
    for path in &names {
        let mut anchor = [0u8; 1024];
        let n = hs_chain::anchor_from_root(&std::fs::read(path).unwrap(), &mut anchor)
            .unwrap_or_else(|e| panic!("{path:?}: {e:?}"));
        bundle.extend_from_slice(&anchor[..n]);
    }
    hs_chain::Anchors::new(&bundle).expect("a good bundle");
    std::fs::write(format!("{root}/crates/hs-tailnet/roots.bin"), &bundle).unwrap();
    println!("{} bytes, {} roots", bundle.len(), names.len());
}
