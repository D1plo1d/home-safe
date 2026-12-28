//! Says with `cfg(vaults)` whether the logs of people's vaults are in the device core
//! (`src/vaults.rs`, `docs/protocols/vault.md`): in every device without anybody naming it, but
//! for those that have no room for them, or no use.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(vaults)");
    let has = |feature: &str| std::env::var_os(format!("CARGO_FEATURE_{feature}")).is_some();
    let no_room = has("FLASH_4MB") && has("SD_CARD");
    if !(no_room || has("NO_FLEET")) {
        println!("cargo::rustc-cfg=vaults");
    }
}
