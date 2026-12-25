//! What an ESP32-P4 (silicon v3.0 and later) sees with a camera and makes H.264 of: the parts
//! that `esp-hal` has no driver for yet.
//!
//! ```text
//! OV5647 ── 2 lanes ──> CSI receiver ──> picture processor ──> bridge ── DMA ──> a picture
//!  sensor                    csi              isp               csi               in PSRAM
//!                                                                                    │
//!                          a film  <── H.264 encoder (h264) <────────────────────────┘
//! ```
//!
//! `nal`, `rate` and `ov5647` know nothing of the chip and are tested on a computer. The rest
//! is a translation of Espressif's drivers (README.md says of which) that nobody has run yet:
//! where they wait for hardware, this waits only for so long and then gives up.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod nal;
pub mod ov5647;
pub mod rate;

#[cfg(target_arch = "riscv32")]
pub mod csi;
#[cfg(target_arch = "riscv32")]
pub mod h264;
#[cfg(target_arch = "riscv32")]
mod isp;
#[cfg(target_arch = "riscv32")]
mod memory;
