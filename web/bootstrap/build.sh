#!/bin/sh
# Builds the single-page app into web/bootstrap/dist: the page, its script,
# the roots it gives devices, and the WebAssembly module, and two more scripts that are fetched only when
# needed: to read a device's address from its light, and to set a device up
# over Bluetooth or its own Wi-Fi. Static files; host them
# anywhere.
#
# Needs the wasm32-unknown-unknown target (rustup target add ...). Where
# that cannot be installed, set HS_BUILD_STD=1 to compile the standard
# library from source instead (needs the rust-src component).
set -eu
cd "$(dirname "$0")/../.."
if [ "${HS_BUILD_STD:-}" = 1 ]; then
  RUSTC_BOOTSTRAP=1 cargo build --release --locked -Zbuild-std=core,alloc \
    --target wasm32-unknown-unknown -p hs-bootstrap
else
  cargo build --release --locked --target wasm32-unknown-unknown -p hs-bootstrap
fi
rm -rf web/bootstrap/dist
mkdir -p web/bootstrap/dist
cp web/bootstrap/www/index.html web/bootstrap/www/boot.js web/bootstrap/www/roots.js web/bootstrap/www/changes.js web/bootstrap/www/rows.js web/bootstrap/www/tailscale.js web/bootstrap/www/sw.js web/bootstrap/www/blink.js web/bootstrap/www/nearby.js \
  web/bootstrap/dist/
cp target/wasm32-unknown-unknown/release/hs_bootstrap.wasm web/bootstrap/dist/
ls -l web/bootstrap/dist
