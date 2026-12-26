//! USB webcams that make H.264 or JPEGs themselves, for a chip with a USB host.
//!
//! [`offer`] reads what a camera can do, [`talk`] sets it up and agrees with it on one of
//! those ways, and [`Assembler`] makes pictures of the packets that then come. All of that
//! is what the USB Video Class says (UVC 1.1 and 1.5), and how cameras differ from it.
//!
//! What a camera says is never trusted: it is a computer of its own, with somebody else's
//! program in it. Nothing it sends can make this read or write where it should not, take
//! more memory than it is given, or not come to an end.
//!
//! The feature `webcam` is the other side: a chip with a camera of its own that is plugged in as one.
//!
//! Not here: pictures that are not compressed, which no small chip could send on, and
//! cameras behind a hub.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod jpeg;
pub mod offer;
mod packets;
pub mod talk;
#[cfg(feature = "webcam")]
pub mod webcam;

pub use packets::{Assembler, Taken};

use alloc::vec::Vec;

use hs_film::Kind;
use hs_film::h264::Sorter;

use offer::Coding;

/// The pictures of a camera, from its packets to what a [`hs_film::Reel`] takes.
#[derive(Debug)]
pub struct Film {
    coding: Coding,
    packets: Assembler,
    sorter: Sorter,
}

/// What [`Film::take`] has.
#[derive(Debug, PartialEq, Eq)]
pub enum Got {
    /// Nothing yet.
    Nothing,
    /// A picture.
    Picture(Kind, Vec<u8>),
    /// One or more got lost.
    Lost,
}

impl Film {
    /// Of pictures of at most so many bytes.
    pub const fn new(coding: Coding, most: usize) -> Self {
        Self {
            coding,
            packets: Assembler::new(most),
            sorter: Sorter::new(),
        }
    }

    /// Packets did not arrive.
    pub const fn lost(&mut self) {
        self.packets.lost();
    }

    /// Takes a packet: the first of a time slot or transfer, with its head, or one that goes
    /// on with the last.
    pub fn take(&mut self, packet: &[u8], is_first: bool) -> Got {
        if !is_first {
            self.packets.more(packet);
            return Got::Nothing;
        }
        let taken = self.packets.take(packet);
        self.sort(taken)
    }

    /// Nothing more came for a while, so what there is of the last payload is all of it.
    pub fn rest(&mut self) -> Got {
        let taken = self.packets.rest();
        self.sort(taken)
    }

    fn sort(&mut self, taken: Taken) -> Got {
        match taken {
            Taken::Nothing => Got::Nothing,
            Taken::Lost => Got::Lost,
            Taken::Picture(bytes) => {
                let sorted = match self.coding {
                    Coding::H264 => self.sorter.sort(bytes),
                    Coding::Jpeg => jpeg::whole(bytes).map(|bytes| (Kind::Jpeg, bytes)),
                };
                sorted.map_or(Got::Lost, |(kind, bytes)| Got::Picture(kind, bytes))
            }
        }
    }
}
