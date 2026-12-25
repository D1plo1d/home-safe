//! What a camera says it can do: its configuration descriptor (USB 2.0, 9.6; UVC 1.5,
//! 3.6 to 3.10; "Frame Based Payload" 1.1; "MJPEG Payload" 1.1).

use alloc::vec::Vec;

/// How the pictures are compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coding {
    /// Every picture by itself.
    Jpeg,
    /// H.264 with start codes.
    H264,
}

/// One size that a camera makes in one coding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Size {
    /// What it is called when it is asked for.
    pub index: u8,
    /// Dots across.
    pub width: u16,
    /// Dots down.
    pub height: u16,
    /// How long a picture may take, each in units of 100 ns.
    pub intervals: Vec<u32>,
}

/// One coding, in the sizes there are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Format {
    /// What it is called when it is asked for.
    pub index: u8,
    /// How it is compressed.
    pub coding: Coding,
    /// What there is.
    pub sizes: Vec<Size>,
}

/// One way for the pictures to come, which an interface can be set to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setting {
    /// What it is set to.
    pub alternate: u8,
    /// The endpoint that sends.
    pub endpoint: u8,
    /// In time slots of its own, or whenever there is room.
    pub isochronous: bool,
    /// The most bytes in a packet.
    pub packet: u16,
    /// How many packets more in each time slot.
    pub more: u8,
    /// A time slot in 2^(this - 1).
    pub interval: u8,
}

/// A part of a camera that sends pictures. Some have one for each coding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stream {
    /// Its interface.
    pub interface: u8,
    /// What it can send.
    pub formats: Vec<Format>,
    /// How that can come.
    pub settings: Vec<Setting>,
}

/// A camera.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Camera {
    /// What it has to be configured with.
    pub configuration: u8,
    /// The version of the class that it was made for, as `0x0110`.
    pub version: u16,
    /// Where the pictures come from.
    pub streams: Vec<Stream>,
}

/// The GUID of H.264 in a "frame based" format.
const H264: [u8; 16] = *b"H264\x00\x00\x10\x00\x80\x00\x00\xaa\x00\x38\x9b\x71";

/// More than any camera has, and little enough to keep.
const MOST_SIZES: usize = 40;
const MOST_INTERVALS: usize = 16;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let four = bytes.get(at..at + 4)?;
    Some(u32::from_le_bytes([four[0], four[1], four[2], four[3]]))
}

/// The descriptors in a configuration, one after the other.
fn descriptors(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = bytes;
    core::iter::from_fn(move || {
        let len = usize::from(*rest.first()?);
        if len < 2 {
            return None;
        }
        let (one, after) = rest.split_at_checked(len)?;
        rest = after;
        Some(one)
    })
}

/// The intervals of a size: either so many, or everything between two.
fn intervals(one: &[u8], count_at: usize) -> Vec<u32> {
    let mut all = Vec::new();
    match one.get(count_at).copied() {
        Some(0) => {
            let from = u32_at(one, count_at + 1);
            let to = u32_at(one, count_at + 5);
            if let (Some(shortest), Some(longest)) = (from, to) {
                // Only the usual ones, as any would do.
                all.push(shortest);
                for usual in [333_333, 400_000, 500_000, 666_666, 1_000_000] {
                    if usual > shortest && usual < longest {
                        all.push(usual);
                    }
                }
            }
        }
        Some(count) => {
            let each = (0..usize::from(count).min(MOST_INTERVALS)).map(|i| count_at + 1 + 4 * i);
            all.extend(each.filter_map(|at| u32_at(one, at)));
        }
        None => {}
    }
    all.retain(|interval| *interval > 0);
    all
}

/// Reads a configuration. `None` if it is no camera with anything that is of use here.
pub fn read(configuration: &[u8]) -> Option<Camera> {
    let head = configuration.get(..9).filter(|head| head[1] == 2)?;
    let mut camera = Camera {
        configuration: head[5],
        version: 0,
        streams: Vec::new(),
    };
    // The interface that the descriptors are about: its number, alternate setting, subclass.
    let mut about = (0, 0, 0);
    let mut sizes = 0;
    for one in descriptors(configuration) {
        match (one[1], about.2) {
            // An interface, of a camera or not.
            (4, _) if one.len() >= 9 => {
                let is_video = one[5] == 14;
                about = (one[2], one[3], if is_video { one[6] } else { 0 });
                let is_new = camera.streams.last().is_none_or(|s| s.interface != one[2]);
                if about.2 == 2 && is_new {
                    camera.streams.push(Stream {
                        interface: one[2],
                        formats: Vec::new(),
                        settings: Vec::new(),
                    });
                }
            }
            // The header of the part that controls.
            (0x24, 1) if one.get(2) == Some(&1) => {
                camera.version = u16_at(one, 3).unwrap_or(0);
            }
            (0x24, 2) => {
                let Some(stream) = camera.streams.last_mut() else {
                    continue;
                };
                let kind = one.get(2).copied().unwrap_or(0);
                let coding = match kind {
                    0x06 => Some(Coding::Jpeg),
                    0x10 if one.get(5..21) == Some(&H264[..]) => Some(Coding::H264),
                    _ => None,
                };
                // Where a size says which intervals there are.
                let count_at = match kind {
                    0x07 => 25,
                    0x11 => 21,
                    // A format of any other kind: the sizes behind it are not for here.
                    0x04 | 0x06 | 0x0a | 0x0c | 0x10 | 0x12 | 0x13 | 0x15 | 0x16 => {
                        stream.formats.push(Format {
                            index: one.get(3).copied().unwrap_or(0),
                            coding: coding.unwrap_or(Coding::Jpeg),
                            sizes: Vec::new(),
                        });
                        if coding.is_none() {
                            // Marked, and taken out at the end.
                            if let Some(last) = stream.formats.last_mut() {
                                last.index = 0;
                            }
                        }
                        continue;
                    }
                    _ => continue,
                };
                let Some(format) = stream.formats.last_mut() else {
                    continue;
                };
                let (Some(width), Some(height)) = (u16_at(one, 5), u16_at(one, 7)) else {
                    continue;
                };
                let size = Size {
                    index: one[3],
                    width,
                    height,
                    intervals: intervals(one, count_at),
                };
                if !size.intervals.is_empty() && width > 0 && height > 0 && sizes < MOST_SIZES {
                    sizes += 1;
                    format.sizes.push(size);
                }
            }
            // An endpoint that sends to the host.
            (5, 2) if one.len() >= 7 && one[2] & 0x80 != 0 => {
                let isochronous = match one[3] & 3 {
                    1 => true,
                    2 => false,
                    _ => continue,
                };
                let size = u16::from_le_bytes([one[4], one[5]]);
                let stream = camera.streams.last_mut()?;
                if stream.settings.len() < MOST_SIZES && size & 0x7ff > 0 {
                    stream.settings.push(Setting {
                        alternate: about.1,
                        endpoint: one[2],
                        isochronous,
                        packet: size & 0x7ff,
                        more: ((size >> 11) & 3) as u8,
                        interval: one[6].clamp(1, 16),
                    });
                }
            }
            _ => {}
        }
    }
    for stream in &mut camera.streams {
        let is_of_use = |f: &Format| f.index > 0 && !f.sizes.is_empty();
        stream.formats.retain(is_of_use);
    }
    camera
        .streams
        .retain(|stream| !stream.formats.is_empty() && !stream.settings.is_empty());
    (!camera.streams.is_empty()).then_some(camera)
}

/// What somebody would like to have of a camera.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Want {
    /// At most so wide and high as H.264.
    pub film: (u16, u16),
    /// At most so wide and high as JPEGs, which take many times the bytes.
    pub jpeg: (u16, u16),
    /// Pictures a second.
    pub rate: u32,
}

/// One of the things that a camera can do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Way {
    /// Which of its streams, counted from 0.
    pub stream: usize,
    /// The format and the size, as the camera calls them.
    pub format: u8,
    /// See `format`.
    pub size: u8,
    /// How it is compressed.
    pub coding: Coding,
    /// Dots across.
    pub width: u16,
    /// Dots down.
    pub height: u16,
    /// How long each picture takes, in units of 100 ns.
    pub interval: u32,
}

/// All that a camera can do and somebody would like, the best first: H.264, then the largest
/// pictures, then as many a second as they would like.
pub fn ways(camera: &Camera, want: &Want) -> Vec<Way> {
    let mut all = Vec::new();
    for (stream, of) in camera.streams.iter().enumerate() {
        for format in &of.formats {
            let most = match format.coding {
                Coding::H264 => want.film,
                Coding::Jpeg => want.jpeg,
            };
            for size in &format.sizes {
                if size.width > most.0 || size.height > most.1 {
                    continue;
                }
                // As many pictures as are wanted, or the next fewer.
                let wanted = 10_000_000 / want.rate.max(1);
                let fits = |interval: &&u32| **interval + 1000 >= wanted;
                let fewer = size.intervals.iter().filter(fits).min();
                let Some(interval) = fewer.or(size.intervals.iter().max()) else {
                    continue;
                };
                all.push(Way {
                    stream,
                    format: format.index,
                    size: size.index,
                    coding: format.coding,
                    width: size.width,
                    height: size.height,
                    interval: *interval,
                });
            }
        }
    }
    all.sort_by_key(|way| {
        let dots = u32::from(way.width) * u32::from(way.height);
        // Large pictures that hardly move are worse than smaller ones that do.
        let slow = way.interval > 2_000_000;
        let is_jpeg = way.coding == Coding::Jpeg;
        (is_jpeg, slow, core::cmp::Reverse(dots), way.interval)
    });
    all
}

impl Setting {
    /// How many bytes can come in each time slot.
    pub fn room(&self) -> u32 {
        u32::from(self.packet) * (u32::from(self.more) + 1)
    }
}

/// The setting for a camera that sends so many bytes at a time: the smallest that will do.
/// Some send nothing at all if they are given more than they said.
pub fn setting(stream: &Stream, payload: u32) -> Option<Setting> {
    let settings = stream.settings.iter();
    let bulk = settings.clone().find(|s| !s.isochronous);
    let mut slots: Vec<_> = settings
        .filter(|s| s.isochronous && s.more < 3 && s.interval == 1)
        .collect();
    slots.sort_by_key(|s| s.room());
    let enough = |s: &&&Setting| payload > 0 && s.room() >= payload;
    bulk.or_else(|| slots.iter().find(enough).copied())
        // A camera that does not say how many sends what there is room for.
        .or_else(|| slots.last().copied().filter(|_| payload == 0))
        .copied()
}
