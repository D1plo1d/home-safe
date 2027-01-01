//! Says with `cfg(vaults)` whether the logs of people's vaults are in the device core
//! (`src/vaults.rs`, `docs/protocols/vault.md`): in every device without anybody naming it, but
//! for those that have no room for them, or no use. And with `cfg(recovery)` that it keeps
//! what brings somebody back who has lost all their phones (`src/recovery.rs`): every device
//! does. To leave it out is for measuring what it takes.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(vaults, recovery)");
    let has = |feature: &str| std::env::var_os(format!("CARGO_FEATURE_{feature}")).is_some();
    let no_room = has("FLASH_4MB") && has("SD_CARD");
    println!("cargo::rustc-cfg=recovery");
    if !(no_room || has("NO_FLEET")) {
        println!("cargo::rustc-cfg=vaults");
    }
}
