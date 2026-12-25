//! Made from proto/every.proto by `cargo run -p hs-proto-gen`: change that, not this.

#![allow(missing_docs, clippy::all, unused_imports, unused_variables, unused_mut)]

use alloc::string::String;
use alloc::vec::Vec;

use hs_proto::{Number, Owned, To, put_bytes, put_fixed32, put_fixed64, put_i32, put_length, put_message, put_u64, some_bytes, some_u64, unsigned};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Colour(pub u32);

impl Colour {
    pub const RED: Self = Self(0);
    /// As grass.
    pub const GREEN: Self = Self(1);
    pub const BLUE: Self = Self(7);
}

/// A few numbers and nothing else.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Place {
    pub x: f32,
    pub y: i32,
}

impl Place {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 2;
}

impl Owned for Place {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            13 => To::F32(&mut self.x),
            16 => To::I32(&mut self.y),
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        if self.x.to_bits() != 0 { put_fixed32(out, 1, self.x.to_bits()); }
        some_u64(out, 2, unsigned(self.y));
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Inner {
    pub name: String,
    pub place: Option<Place>,
    pub numbers: Vec<u32>,
}

impl Inner {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 3;
}

impl Owned for Inner {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            10 => To::Text(&mut self.name),
            18 => To::Message(self.place.get_or_insert_with(Default::default)),
            24 | 26 => To::U32s(&mut self.numbers),
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.name.as_bytes());
        if let Some(v) = &self.place { put_message(out, 2, v); }
        u32::put_all(out, 3, &self.numbers);
    }
}

/// What `Every::one` is one of.
#[derive(Clone, Debug, PartialEq)]
pub enum EveryOne {
    OneNumber(u32),
    OneSigned(i32),
    OneFraction(f32),
    OneFour(u32),
    OneFlag(bool),
    OneText(String),
    OneData(Vec<u8>),
    OneColour(Colour),
    OneInner(Inner),
    OneNothing,
    OneLong(u64),
}

impl EveryOne {
    pub const ONE_NUMBER: u32 = 11;
    pub const ONE_SIGNED: u32 = 12;
    pub const ONE_FRACTION: u32 = 13;
    pub const ONE_FOUR: u32 = 14;
    pub const ONE_FLAG: u32 = 15;
    pub const ONE_TEXT: u32 = 16;
    pub const ONE_DATA: u32 = 17;
    pub const ONE_COLOUR: u32 = 18;
    pub const ONE_INNER: u32 = 19;
    pub const ONE_NOTHING: u32 = 20;
    pub const ONE_LONG: u32 = 21;
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Every {
    pub number: u32,
    pub long: u64,
    /// Below zero, too.
    pub signed: i32,
    pub fraction: f32,
    pub four: u32,
    pub flag: bool,
    pub text: String,
    pub data: Vec<u8>,
    pub colour: Colour,
    pub inner: Option<Inner>,
    pub perhaps_number: Option<u32>,
    pub perhaps_signed: Option<i32>,
    pub perhaps_fraction: Option<f32>,
    pub perhaps_four: Option<u32>,
    pub perhaps_flag: Option<bool>,
    pub perhaps_text: Option<String>,
    pub perhaps_data: Option<Vec<u8>>,
    pub perhaps_colour: Option<Colour>,
    pub numbers: Vec<u32>,
    pub longs: Vec<u64>,
    pub signeds: Vec<i32>,
    pub fractions: Vec<f32>,
    pub inners: Vec<Inner>,
    /// `None`: nothing, or something that is not known.
    pub one: Option<EveryOne>,
}

impl Every {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 105;
}

impl Owned for Every {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            8 => To::U32(&mut self.number),
            16 => To::U64(&mut self.long),
            24 => To::I32(&mut self.signed),
            37 => To::F32(&mut self.fraction),
            45 => To::U32(&mut self.four),
            48 => To::Bool(&mut self.flag),
            58 => To::Text(&mut self.text),
            66 => To::Bytes(&mut self.data),
            72 => To::U32(&mut self.colour.0),
            82 => To::Message(self.inner.get_or_insert_with(Default::default)),
            248 => To::U32(self.perhaps_number.get_or_insert_with(Default::default)),
            256 => To::I32(self.perhaps_signed.get_or_insert_with(Default::default)),
            269 => To::F32(self.perhaps_fraction.get_or_insert_with(Default::default)),
            277 => To::U32(self.perhaps_four.get_or_insert_with(Default::default)),
            280 => To::Bool(self.perhaps_flag.get_or_insert_with(Default::default)),
            290 => To::Text(self.perhaps_text.get_or_insert_with(Default::default)),
            298 => To::Bytes(self.perhaps_data.get_or_insert_with(Default::default)),
            304 => To::U32(&mut self.perhaps_colour.get_or_insert_with(Default::default).0),
            808 | 810 => To::U32s(&mut self.numbers),
            816 | 818 => To::U64s(&mut self.longs),
            824 | 826 => To::I32s(&mut self.signeds),
            837 | 834 => To::F32s(&mut self.fractions),
            842 => { self.inners.push(Default::default()); To::Message(self.inners.last_mut()?) }
            88 => {
                if !matches!(self.one, Some(EveryOne::OneNumber(_))) { self.one = Some(EveryOne::OneNumber(Default::default())); }
                let Some(EveryOne::OneNumber(v)) = &mut self.one else { return None };
                To::U32(v)
            }
            96 => {
                if !matches!(self.one, Some(EveryOne::OneSigned(_))) { self.one = Some(EveryOne::OneSigned(Default::default())); }
                let Some(EveryOne::OneSigned(v)) = &mut self.one else { return None };
                To::I32(v)
            }
            109 => {
                if !matches!(self.one, Some(EveryOne::OneFraction(_))) { self.one = Some(EveryOne::OneFraction(Default::default())); }
                let Some(EveryOne::OneFraction(v)) = &mut self.one else { return None };
                To::F32(v)
            }
            117 => {
                if !matches!(self.one, Some(EveryOne::OneFour(_))) { self.one = Some(EveryOne::OneFour(Default::default())); }
                let Some(EveryOne::OneFour(v)) = &mut self.one else { return None };
                To::U32(v)
            }
            120 => {
                if !matches!(self.one, Some(EveryOne::OneFlag(_))) { self.one = Some(EveryOne::OneFlag(Default::default())); }
                let Some(EveryOne::OneFlag(v)) = &mut self.one else { return None };
                To::Bool(v)
            }
            130 => {
                if !matches!(self.one, Some(EveryOne::OneText(_))) { self.one = Some(EveryOne::OneText(Default::default())); }
                let Some(EveryOne::OneText(v)) = &mut self.one else { return None };
                To::Text(v)
            }
            138 => {
                if !matches!(self.one, Some(EveryOne::OneData(_))) { self.one = Some(EveryOne::OneData(Default::default())); }
                let Some(EveryOne::OneData(v)) = &mut self.one else { return None };
                To::Bytes(v)
            }
            144 => {
                if !matches!(self.one, Some(EveryOne::OneColour(_))) { self.one = Some(EveryOne::OneColour(Default::default())); }
                let Some(EveryOne::OneColour(v)) = &mut self.one else { return None };
                To::U32(&mut v.0)
            }
            154 => {
                if !matches!(self.one, Some(EveryOne::OneInner(_))) { self.one = Some(EveryOne::OneInner(Default::default())); }
                let Some(EveryOne::OneInner(v)) = &mut self.one else { return None };
                To::Message(v)
            }
            162 => { self.one = Some(EveryOne::OneNothing); return None }
            168 => {
                if !matches!(self.one, Some(EveryOne::OneLong(_))) { self.one = Some(EveryOne::OneLong(Default::default())); }
                let Some(EveryOne::OneLong(v)) = &mut self.one else { return None };
                To::U64(v)
            }
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.number));
        some_u64(out, 2, self.long);
        some_u64(out, 3, unsigned(self.signed));
        if self.fraction.to_bits() != 0 { put_fixed32(out, 4, self.fraction.to_bits()); }
        if self.four != 0 { put_fixed32(out, 5, self.four); }
        some_u64(out, 6, u64::from(self.flag));
        some_bytes(out, 7, self.text.as_bytes());
        some_bytes(out, 8, &self.data);
        some_u64(out, 9, u64::from(self.colour.0));
        if let Some(v) = &self.inner { put_message(out, 10, v); }
        match &self.one {
            None => {}
            Some(EveryOne::OneNumber(v)) => { put_u64(out, 11, u64::from(*v)); }
            Some(EveryOne::OneSigned(v)) => { put_i32(out, 12, *v); }
            Some(EveryOne::OneFraction(v)) => { put_fixed32(out, 13, v.to_bits()); }
            Some(EveryOne::OneFour(v)) => { put_fixed32(out, 14, *v); }
            Some(EveryOne::OneFlag(v)) => { put_u64(out, 15, u64::from(*v)); }
            Some(EveryOne::OneText(v)) => { put_bytes(out, 16, v.as_bytes()); }
            Some(EveryOne::OneData(v)) => { put_bytes(out, 17, v); }
            Some(EveryOne::OneColour(v)) => { put_u64(out, 18, u64::from(v.0)); }
            Some(EveryOne::OneInner(v)) => { put_message(out, 19, v); }
            Some(EveryOne::OneNothing) => put_length(out, 20, 0),
            Some(EveryOne::OneLong(v)) => { put_u64(out, 21, *v); }
        }
        if let Some(v) = &self.perhaps_number { put_u64(out, 31, u64::from(*v)); }
        if let Some(v) = &self.perhaps_signed { put_i32(out, 32, *v); }
        if let Some(v) = &self.perhaps_fraction { put_fixed32(out, 33, v.to_bits()); }
        if let Some(v) = &self.perhaps_four { put_fixed32(out, 34, *v); }
        if let Some(v) = &self.perhaps_flag { put_u64(out, 35, u64::from(*v)); }
        if let Some(v) = &self.perhaps_text { put_bytes(out, 36, v.as_bytes()); }
        if let Some(v) = &self.perhaps_data { put_bytes(out, 37, v); }
        if let Some(v) = &self.perhaps_colour { put_u64(out, 38, u64::from(v.0)); }
        u32::put_all(out, 101, &self.numbers);
        u64::put_all(out, 102, &self.longs);
        i32::put_all(out, 103, &self.signeds);
        f32::put_all(out, 104, &self.fractions);
        for v in &self.inners { put_message(out, 105, v); }
    }
}

/// What `Eight::one` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum EightOne {
    This(u64),
    That(u32),
}

impl EightOne {
    pub const THIS: u32 = 3;
    pub const THAT: u32 = 4;
}

/// Not in JavaScript, which has no such numbers.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Eight {
    pub eight: u64,
    pub perhaps: Option<u64>,
    /// `None`: nothing, or something that is not known.
    pub one: Option<EightOne>,
}

impl Eight {
    /// The highest number of a field, for `hs_proto::unknown`.
    pub const LAST: u32 = 4;
}

impl Owned for Eight {
    fn field(&mut self, tag: u32) -> Option<To<'_>> {
        Some(match tag {
            9 => To::U64(&mut self.eight),
            17 => To::U64(self.perhaps.get_or_insert_with(Default::default)),
            25 => {
                if !matches!(self.one, Some(EightOne::This(_))) { self.one = Some(EightOne::This(Default::default())); }
                let Some(EightOne::This(v)) = &mut self.one else { return None };
                To::U64(v)
            }
            32 => {
                if !matches!(self.one, Some(EightOne::That(_))) { self.one = Some(EightOne::That(Default::default())); }
                let Some(EightOne::That(v)) = &mut self.one else { return None };
                To::U32(v)
            }
            _ => return None,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        if self.eight != 0 { put_fixed64(out, 1, self.eight); }
        if let Some(v) = &self.perhaps { put_fixed64(out, 2, *v); }
        match &self.one {
            None => {}
            Some(EightOne::This(v)) => { put_fixed64(out, 3, *v); }
            Some(EightOne::That(v)) => { put_u64(out, 4, u64::from(*v)); }
        }
    }
}
