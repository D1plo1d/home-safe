//! A Tailscale node small enough for a device without external RAM.
//!
//! Everything here is sans-IO and allocation-free: the caller owns the
//! sockets, the clock and the randomness, and every table has a fixed size
//! chosen at compile time. See `docs/tailscale-on-device.md`.

#![no_std]
#![allow(clippy::needless_range_loop)]

pub mod control;
pub mod crypto;
pub mod derp;
pub mod disco;
pub mod h2;
pub mod json;
pub mod netmap;
pub mod node;
pub mod noise;
pub mod stun;
pub mod tls;
pub mod wg;
