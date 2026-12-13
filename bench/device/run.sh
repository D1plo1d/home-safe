#!/usr/bin/env bash
# Builds the benchmark for one RISC-V target and profile and runs it under
# QEMU with exact instruction counting. Prints `BENCH,<name>,<instructions>`.
#
#   ./run.sh riscv32imac-unknown-none-elf release
#   ./run.sh riscv32imafc-unknown-none-elf release
#   ./run.sh riscv32imac-unknown-none-elf size
#
# Needs: rustup target add <target>, and qemu-system-riscv32.
set -euo pipefail
cd "$(dirname "$0")"

target="${1:?target triple}"
profile="${2:-release}"

cargo build --locked --target "$target" --profile "$profile" >&2

# -icount shift=0 makes QEMU count every instruction, which is what the
# guest reads back from the minstret counter.
timeout 1800 qemu-system-riscv32 \
  -machine virt -cpu rv32 -m 128M -bios none \
  -display none -monitor none -serial stdio \
  -icount shift=0 \
  -kernel "target/$target/$profile/hs-device-bench" | tr -d '\r'
