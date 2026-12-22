use std::{env, fs, path::Path};

fn main() {
    // The chip's memory layout and startup code come from esp-hal.
    println!("cargo:rustc-link-arg=-Tlinkall.x");
    // The classic ESP32 is linked by Espressif's GCC, which would add a C
    // program's start-up code.
    if env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("xtensa") {
        println!("cargo:rustc-link-arg=-nostartfiles");
    }

    // The release key the firmware trusts, as raw bytes: the project's, from
    // HS_RELEASE_KEY (hex), or else the development key, whose seed is
    // public (development-release-key.hex). Firmware built with the
    // development key must never reach a device in someone's home.
    println!("cargo:rerun-if-env-changed=HS_RELEASE_KEY");
    println!("cargo:rerun-if-env-changed=HS_VERSION");
    println!("cargo:rerun-if-changed=development-release-key.hex");
    let hex = match env::var("HS_RELEASE_KEY") {
        Ok(key) => key,
        Err(_) => fs::read_to_string("development-release-key.hex").expect("the development key"),
    };
    let hex = hex.trim();
    assert!(hex.len() == 2 * 1312, "HS_RELEASE_KEY: 1312 bytes of hex");
    let key: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("HS_RELEASE_KEY: hex"))
        .collect();
    let out = Path::new(&env::var("OUT_DIR").unwrap()).join("release-key.bin");
    fs::write(out, key).unwrap();
    // The firmware's version, as its release will say (0 when built by hand).
    let version: u32 =
        env::var("HS_VERSION").map_or(0, |v| v.parse().expect("HS_VERSION: a number"));
    println!("cargo:rustc-env=HS_FIRMWARE_VERSION={version}");
}
