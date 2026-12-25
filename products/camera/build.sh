#!/bin/sh
# Builds the camera's firmware:  products/camera/build.sh p4 | s31
#
# HS_BUILD_STD=1 builds with a toolchain a little older than Espressif's crates ask for, as
# in firmware/build.sh.
set -eu
cd "$(dirname "$0")"
case "${1:-}" in
  p4|s31) ;;
  *) echo "usage: build.sh p4|s31" >&2; exit 2 ;;
esac
target=riscv32imafc-unknown-none-elf
if [ "${HS_BUILD_STD:-}" = 1 ]; then
  RUSTC_BOOTSTRAP=1 \
  RUSTFLAGS="-Zcrate-attr=feature(unsafe_cell_access) -Zcrate-attr=feature(bool_to_result) -Zcrate-attr=feature(drop_guard)" \
    cargo build --release --ignore-rust-version -Zbuild-std=core,alloc --features "$1" --target "$target"
else
  cargo build --release --features "$1" --target "$target"
fi
ls -l "target/$target/release/hs-camera-firmware"
