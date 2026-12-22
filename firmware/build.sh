#!/bin/sh
# Builds the firmware for one chip:  firmware/build.sh c5 | s31
#
# HS_FEATURES is passed to cargo as it is, for other features; for a board
# with 4 MB of flash: HS_FEATURES="--no-default-features --features flash-4mb"
#
# Needs the chip's Rust target (rustup target add ...). Where that cannot be
# installed, set HS_BUILD_STD=1 to compile the standard library from source.
set -eu
cd "$(dirname "$0")"
case "${1:-}" in
  c5) feature=esp32c5; target=riscv32imac-unknown-none-elf ;;
  s31) feature=esp32s31; target=riscv32imafc-unknown-none-elf ;;
  *) echo "usage: build.sh c5|s31" >&2; exit 2 ;;
esac
if [ "${HS_BUILD_STD:-}" = 1 ]; then
  # For a toolchain a little older than Espressif's crates ask for (1.100):
  # switch on the few library features they use that were not yet stable.
  # shellcheck disable=SC2086 # several words
  RUSTC_BOOTSTRAP=1 \
  RUSTFLAGS="-Zcrate-attr=feature(unsafe_cell_access) -Zcrate-attr=feature(bool_to_result) -Zcrate-attr=feature(drop_guard)" \
    cargo build --release --ignore-rust-version -Zbuild-std=core,alloc ${HS_FEATURES:-} --features "$feature" --target "$target"
else
  # shellcheck disable=SC2086
  cargo build --release ${HS_FEATURES:-} --features "$feature" --target "$target"
fi
ls -l "target/$target/release/hs-firmware"
