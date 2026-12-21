# Roots for Tailscale's servers

Built into the device (`crates/hs-tailnet/roots.bin`) for checking the
certificates of Tailscale's DERP relays, which have come from Let's
Encrypt, Google Trust Services, Amazon, DigiCert, Microsoft, GoDaddy and
Sectigo. Taken from Mozilla's store as packaged by `certifi`. Remake the
bundle with `cargo run -p hs-chain --example bundle -- --bin YYYYMMDD
tools/roots/tailscale > crates/hs-tailnet/roots.bin`.
