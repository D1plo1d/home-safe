#!/bin/sh
# Runs a Home Secure device on this computer, and the app for it.
#
#   ./try-it.sh          start the device (it remembers being set up)
#   ./try-it.sh fresh    start a brand-new device
#
# Needs Rust with the WebAssembly target (rustup target add
# wasm32-unknown-unknown) and Chrome. It prints the address to open.
set -eu
cd "$(dirname "$0")"
state="${HS_STATE:-target/try-it-device.txt}"
if [ "${1:-}" = fresh ]; then
  rm -f "$state"
fi
mkdir -p "$(dirname "$state")"
echo "Building the app and the device (the first time takes a few minutes)..."
web/bootstrap/build.sh >/dev/null
cargo build --quiet --release --locked --manifest-path tools/device-sim/Cargo.toml
exec tools/device-sim/target/release/device-sim \
  --site web/bootstrap/dist --state "$state" --http-port "${PORT:-8080}"
