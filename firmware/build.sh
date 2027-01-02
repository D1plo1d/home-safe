#!/bin/sh
# Builds the firmware for one chip:  firmware/build.sh c5 | s31 | p4 | esp32
#
# HS_FEATURES is passed to cargo as it is, for other features; for a board
# with 4 MB of flash: HS_FEATURES="--no-default-features --features flash-4mb"
#
# Needs the chip's Rust target (rustup target add ...). Where that cannot be
# installed, set HS_BUILD_STD=1 to compile the standard library from source.
# The classic ESP32 needs Espressif's toolchain instead (espup install, then
# source the file it names); README.md says how.
set -eu
cd "$(dirname "$0")"
case "${1:-}" in
  c5) feature=esp32c5; target=riscv32imac-unknown-none-elf ;;
  s31) feature=esp32s31; target=riscv32imafc-unknown-none-elf ;;
  # It has no radio: on the network by a cable. And it is made with external RAM in it.
  p4) feature=esp32p4; target=riscv32imafc-unknown-none-elf
    HS_FEATURES="--no-default-features --features access --features data --features psram ${HS_FEATURES:-}" ;;
  esp32) feature=esp32; target=xtensa-esp32-none-elf ;;
  *) echo "usage: build.sh c5|s31|p4|esp32" >&2; exit 2 ;;
esac
# 4 MB of flash and an SD card is the tightest build there is. SHA-2 written as loops takes some 40 kB less, and
# there is little of it: what is long is encrypted, not hashed, and SHA-384 is for the lookup server's certificate only.
case "${HS_FEATURES:-}" in
  *flash-4mb*sd-card*|*sd-card*flash-4mb*) RUSTFLAGS="${RUSTFLAGS:-} --cfg sha2_backend_soft=\"compact\""; export RUSTFLAGS ;;
esac
if [ "$feature" = esp32 ]; then
  # No Rust toolchain ships a standard library built for this chip.
  # And it has no RAM for Bluetooth, which is on by default.
  # shellcheck disable=SC2086 # several words
  cargo +esp build --release -Zbuild-std=core,alloc --no-default-features ${HS_FEATURES:-} \
    --features "$feature" --target "$target"
elif [ "${HS_BUILD_STD:-}" = 1 ]; then
  # For a toolchain a little older than Espressif's crates ask for (1.100):
  # switch on the few library features they use that were not yet stable.
  # shellcheck disable=SC2086 # several words
  RUSTC_BOOTSTRAP=1 \
  RUSTFLAGS="${RUSTFLAGS:-} -Zcrate-attr=feature(unsafe_cell_access) -Zcrate-attr=feature(bool_to_result) -Zcrate-attr=feature(drop_guard)" \
    cargo build --release --ignore-rust-version -Zbuild-std=core,alloc ${HS_FEATURES:-} --features "$feature" --target "$target"
else
  # shellcheck disable=SC2086
  cargo build --release ${HS_FEATURES:-} --features "$feature" --target "$target"
fi
ls -l "target/$target/release/hs-firmware"
