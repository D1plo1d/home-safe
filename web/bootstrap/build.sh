#!/bin/sh
# Builds the single-page app into web/bootstrap/dist: the page, its script,
# the roots it gives devices, and the WebAssembly module, and two more scripts that are fetched only when
# needed: to share the vault through devices, to read a device's address from its light, to set a device up
# over Bluetooth or its own Wi-Fi, to have devices work together, and to let
# another phone or computer in (each of these two with a WebAssembly module of its own,
# web/fleet and web/join, and web/scan for a code held up to the camera). Static files; host them
# anywhere.
#
# Needs the wasm32-unknown-unknown target (rustup target add ...). Where
# that cannot be installed, set HS_BUILD_STD=1 to compile the standard
# library from source instead (needs the rust-src component).
set -eu
cd "$(dirname "$0")/../.."
if [ "${HS_BUILD_STD:-}" = 1 ]; then
  RUSTC_BOOTSTRAP=1 cargo build --release --locked -Zbuild-std=core,alloc \
    --target wasm32-unknown-unknown -p hs-bootstrap -p hs-fleet -p hs-join
  # This one needs all of it, as the library that reads the codes does.
  RUSTC_BOOTSTRAP=1 cargo build --release --locked -Zbuild-std=std,panic_abort \
    --target wasm32-unknown-unknown -p hs-scan
else
  cargo build --release --locked --target wasm32-unknown-unknown -p hs-bootstrap -p hs-fleet -p hs-join
  # On its own: its library brings the standard library, which the others do without, and crates built
  # together share what they ask of a dependency.
  cargo build --release --locked --target wasm32-unknown-unknown -p hs-scan
fi
rm -rf web/bootstrap/dist
mkdir -p web/bootstrap/dist
cp web/bootstrap/www/index.html web/bootstrap/www/boot.js web/bootstrap/www/roots.js web/bootstrap/www/changes.js web/bootstrap/www/rows.js web/bootstrap/www/tailscale.js web/bootstrap/www/sw.js web/bootstrap/www/blink.js web/bootstrap/www/nearby.js web/bootstrap/www/groups.js web/bootstrap/www/lend.js web/bootstrap/www/watch.js web/bootstrap/www/join.js web/bootstrap/www/names.js web/bootstrap/www/tongue.js web/words/units.js web/words/words.js web/bootstrap/www/log.js web/bootstrap/www/phones.js web/bootstrap/www/recovery.js web/bootstrap/www/scan.js web/bootstrap/www/where.js web/bootstrap/www/fleets.js web/bootstrap/www/places.js web/bootstrap/www/proto.js web/bootstrap/www/messages.js web/bootstrap/www/older.js web/bootstrap/www/people.js web/bootstrap/www/passes.js web/bootstrap/www/access-messages.js \
  web/bootstrap/dist/
# Other languages, each fetched only where it is chosen, or offered.
for tongue in web/words/*.tsv; do cp "$tongue" "web/bootstrap/dist/tongue-$(basename "$tongue")"; done
cp target/wasm32-unknown-unknown/release/hs_bootstrap.wasm target/wasm32-unknown-unknown/release/hs_fleet.wasm target/wasm32-unknown-unknown/release/hs_join.wasm target/wasm32-unknown-unknown/release/hs_scan.wasm web/bootstrap/dist/
ls -l web/bootstrap/dist
