//! A USB stick where other devices have an SD card.
//!
//! Sticks speak "bulk-only transport": a command of 31 bytes goes out, what it is about goes either
//! way, and 13 bytes come back that say how it went. The commands are SCSI's, of which six are
//! enough. [`Stick`] says them over a [`Link`]; [`port`] is that on a USB port by
//! `embassy-usb-driver`, and [`Disk`] makes blocks of it for the FAT library, so that everything
//! above it (`hs-shelf`) is as on a card.
//!
//! Sticks are less well behaved than cards. What is seen to here:
//!
//! - After being plugged in, many say "not ready" or "something has changed" for a while.
//! - One that does not like a command stalls, and has to be told to go on.
//! - Some have no partition table, but begin with the file system. They get one: [`Disk`].
//! - One that says that something is written may still have it in its memory only. [`Stick::settle`]
//!   has it written down, and is called after every write.
//!
//! **Never tried with a real stick.**
#![no_std]
#![forbid(unsafe_code)]

mod disk;
pub mod port;
mod scsi;
mod stick;

pub use disk::{Disk, Lost};
pub use stick::{BLOCK, Fault, Link, Stick, Way};
