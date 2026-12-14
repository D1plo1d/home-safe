#!/bin/sh
# Builds the single-page app into web/bootstrap/dist: the page, its script
# and the WebAssembly module. Three static files; host them anywhere.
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
cp web/bootstrap/www/index.html web/bootstrap/www/boot.js web/bootstrap/dist/
cp target/wasm32-unknown-unknown/release/hs_bootstrap.wasm web/bootstrap/dist/
ls -l web/bootstrap/dist
