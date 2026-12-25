//! Made from proto/look.proto by `cargo run -p hs-proto-gen`: change that, not this.

#![allow(missing_docs, clippy::all, unused_imports, unused_variables, unused_mut)]

use alloc::string::String;
use alloc::vec::Vec;

use hs_proto::{Number, Owned, To, put_bytes, put_fixed32, put_fixed64, put_i32, put_length, put_message, put_u64, some_bytes, some_u64, unsigned};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Eye(pub u32);

impl Eye {
    /// It sees nothing: there is no camera, or it does not work.
    pub const NONE: Self = Self(0);
    pub const BEGINS: Self = Self(1);
    pub const WORKS: Self = Self(2);
    /// Its owner has switched it off.
    pub const OFF: Self = Self(3);
}

/// What `Said::what` is one of.
#[derive(Clone, Debug, PartialEq)]
pub enum SaidWhat {
    /// To the camera: how do you stand? Whoever wants pictures soon says so every few
    /// seconds, so that the camera is awake.
    Stay(Stay),
    /// To the camera: a picture that is taken from now on.
    Look(Look),
    /// To the camera: these pieces of it are missing.
    Missing(Missing),
    /// To the camera: I have it, or no longer want it.
    Enough(Look),
    /// From the camera.
    Stands(Stands),
    /// From the camera: a piece of a picture.
    Piece(Piece),
}

impl SaidWhat {
    pub const STAY: u32 = 1;
    pub const LOOK: u32 = 2;
    pub const MISSING: u32 = 3;
    pub const ENOUGH: u32 = 4;
    pub const STANDS: u32 = 5;
    pub const PIECE: u32 = 6;
}

/// Each is a message from one device's machine to the other's, and may get lost.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Said {
    /// `None`: nothing, or something that is not known.
    pub what: Option<SaidWhat>,
}

impl Said {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 6;
}

impl Owned for Said {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            10 => {
                if !matches!(self.what, Some(SaidWhat::Stay(_))) { self.what = Some(SaidWhat::Stay(Default::default())); }
                let Some(SaidWhat::Stay(v)) = &mut self.what else { return None };
                To::Message(v)
            }
            18 => {
                if !matches!(self.what, Some(SaidWhat::Look(_))) { self.what = Some(SaidWhat::Look(Default::default())); }
                let Some(SaidWhat::Look(v)) = &mut self.what else { return None };
                To::Message(v)
            }
            26 => {
                if !matches!(self.what, Some(SaidWhat::Missing(_))) { self.what = Some(SaidWhat::Missing(Default::default())); }
                let Some(SaidWhat::Missing(v)) = &mut self.what else { return None };
                To::Message(v)
            }
            34 => {
                if !matches!(self.what, Some(SaidWhat::Enough(_))) { self.what = Some(SaidWhat::Enough(Default::default())); }
                let Some(SaidWhat::Enough(v)) = &mut self.what else { return None };
                To::Message(v)
            }
            42 => {
                if !matches!(self.what, Some(SaidWhat::Stands(_))) { self.what = Some(SaidWhat::Stands(Default::default())); }
                let Some(SaidWhat::Stands(v)) = &mut self.what else { return None };
                To::Message(v)
            }
            50 => {
                if !matches!(self.what, Some(SaidWhat::Piece(_))) { self.what = Some(SaidWhat::Piece(Default::default())); }
                let Some(SaidWhat::Piece(v)) = &mut self.what else { return None };
                To::Message(v)
            }
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        match &self.what {
            None => {}
            Some(SaidWhat::Stay(v)) => { put_message(out, 1, v); }
            Some(SaidWhat::Look(v)) => { put_message(out, 2, v); }
            Some(SaidWhat::Missing(v)) => { put_message(out, 3, v); }
            Some(SaidWhat::Enough(v)) => { put_message(out, 4, v); }
            Some(SaidWhat::Stands(v)) => { put_message(out, 5, v); }
            Some(SaidWhat::Piece(v)) => { put_message(out, 6, v); }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Stay {
    /// Pictures are wanted at any moment now, not only later.
    pub awake: bool,
}

impl Stay {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 1;
}

impl Owned for Stay {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            8 => To::Bool(&mut self.awake),
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.awake));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Look {
    /// Which one, as the one who wants it counts them. Never 0.
    pub number: u32,
}

impl Look {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 1;
}

impl Owned for Look {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            8 => To::U32(&mut self.number),
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.number));
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Missing {
    pub number: u32,
    /// From each of these pieces on `count` of them, one count for each.
    pub from: Vec<u32>,
    pub count: Vec<u32>,
}

impl Missing {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 3;
}

impl Owned for Missing {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            8 => To::U32(&mut self.number),
            16 | 18 => To::U32s(&mut self.from),
            24 | 26 => To::U32s(&mut self.count),
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.number));
        u32::put_all(out, 2, &self.from);
        u32::put_all(out, 3, &self.count);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Stands {
    pub eye: Eye,
    pub width: u32,
    pub height: u32,
    /// Whether its pictures are H.264, or else JPEGs.
    pub film: bool,
}

impl Stands {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 4;
}

impl Owned for Stands {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            8 => To::U32(&mut self.eye.0),
            16 => To::U32(&mut self.width),
            24 => To::U32(&mut self.height),
            32 => To::Bool(&mut self.film),
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.eye.0));
        some_u64(out, 2, u64::from(self.width));
        some_u64(out, 3, u64::from(self.height));
        some_u64(out, 4, u64::from(self.film));
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Piece {
    pub number: u32,
    /// 0: a JPEG. 1: H.264 that needs no other picture.
    pub kind: u32,
    /// How many bytes the picture has. Each piece but the last has 1024.
    pub length: u32,
    pub index: u32,
    pub bytes: Vec<u8>,
}

impl Piece {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 5;
}

impl Owned for Piece {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            8 => To::U32(&mut self.number),
            16 => To::U32(&mut self.kind),
            24 => To::U32(&mut self.length),
            32 => To::U32(&mut self.index),
            42 => To::Bytes(&mut self.bytes),
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.number));
        some_u64(out, 2, u64::from(self.kind));
        some_u64(out, 3, u64::from(self.length));
        some_u64(out, 4, u64::from(self.index));
        some_bytes(out, 5, &self.bytes);
    }
}
