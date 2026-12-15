//! Devices working as a cluster.
//!
//! Two building blocks, both with no I/O of their own:
//!
//! - [`store`]: shared data that every device can change at any time, even
//!   when it cannot reach the others, and that converges to the same thing
//!   everywhere once they talk again. No waiting for anyone.
//! - [`election`]: agreeing on one leader, for the few things that cannot
//!   be expressed as data that merges. Devices may drop off the network at
//!   any time; a majority that can still reach one another always ends up
//!   with exactly one leader.
//!
//! The device core (`hs-device`) carries them between devices; [`wire`]
//! is how the store's changes look as bytes.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod election;
pub mod store;
pub mod wire;

/// The name of a device within a cluster. Any eight bytes that differ
/// between devices, such as the start of its identity fingerprint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Replica(pub [u8; 8]);
