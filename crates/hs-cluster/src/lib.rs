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
//! For clusters too large for every device to link with every other:
//!
//! - [`membership`]: each device keeps a handful of links, chosen so that
//!   all the links together connect the whole cluster, and mended when a
//!   device drops off.
//! - [`broadcast`]: a message reaches every device over those links, each
//!   device receiving it about once.
//! - [`dht`]: finding any key, kept by the few devices nearest it, in a few
//!   steps, without any device holding everything.
//! - [`shards`]: each device's data kept in shards across the fleet, read
//!   one item at a time from anyone's copy and checked against the
//!   writer's signed root.
//!
//! The device core (`hs-device`) carries all of these between devices;
//! [`wire`] is how the store's changes look as bytes.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod broadcast;
pub mod dht;
pub mod election;
pub mod ledger;
pub mod membership;
pub mod pipe;
pub mod shards;
pub mod small;
pub mod store;
pub mod wire;

/// The name of a device within a cluster. Any eight bytes that differ
/// between devices, such as the start of its identity fingerprint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Replica(pub [u8; 8]);
