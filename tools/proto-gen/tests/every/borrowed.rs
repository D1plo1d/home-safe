//! Made from proto/every.proto by `cargo run -p hs-proto-gen`: change that, not this.

#![allow(missing_docs, clippy::all, unused_imports, unused_variables, unused_mut)]

use alloc::vec::Vec;

use hs_proto::{Message, Numbers, Repeated, Slot, all, all_numbers, begin, bytes, eight, end, find, four, number, put_bytes, put_fixed32, put_fixed64, put_i32, put_length, put_u64, signed, some_bytes, some_u64, unsigned};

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

impl<'a> Message<'a> for Place {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[four(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            x: f32::from_bits(found[0].number as u32),
            y: signed(found[1].number),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.x.to_bits() != 0 { put_fixed32(out, 1, self.x.to_bits()); }
        some_u64(out, 2, unsigned(self.y));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Inner<'a> {
    pub name: &'a str,
    pub place: Option<Place>,
    pub numbers: Numbers<'a, u32>,
}

impl<'a> Message<'a> for Inner<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        all_numbers::<u32>(message, 3)?;
        Some(Self {
            name: hs_proto::text(found[0].bytes)?,
            place: if found[1].there { Some(Place::decode(found[1].bytes)?) } else { None },
            numbers: Numbers::In(message, 3),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.name.as_bytes());
        if let Some(v) = self.place { let at = begin(out, 2); v.encode(out); end(out, at); }
        self.numbers.encode(out, 3);
    }
}

/// What `Every::one` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum EveryOne<'a> {
    OneNumber(u32),
    OneSigned(i32),
    OneFraction(f32),
    OneFour(u32),
    OneFlag(bool),
    OneText(&'a str),
    OneData(&'a [u8]),
    OneColour(Colour),
    OneInner(Inner<'a>),
    OneNothing,
    OneLong(u64),
}

impl EveryOne<'_> {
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

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Every<'a> {
    pub number: u32,
    pub long: u64,
    /// Below zero, too.
    pub signed: i32,
    pub fraction: f32,
    pub four: u32,
    pub flag: bool,
    pub text: &'a str,
    pub data: &'a [u8],
    pub colour: Colour,
    pub inner: Option<Inner<'a>>,
    pub perhaps_number: Option<u32>,
    pub perhaps_signed: Option<i32>,
    pub perhaps_fraction: Option<f32>,
    pub perhaps_four: Option<u32>,
    pub perhaps_flag: Option<bool>,
    pub perhaps_text: Option<&'a str>,
    pub perhaps_data: Option<&'a [u8]>,
    pub perhaps_colour: Option<Colour>,
    pub numbers: Numbers<'a, u32>,
    pub longs: Numbers<'a, u64>,
    pub signeds: Numbers<'a, i32>,
    pub fractions: Numbers<'a, f32>,
    pub inners: Repeated<'a, Inner<'a>>,
    /// `None`: nothing, or something that is not known.
    pub one: Option<EveryOne<'a>>,
}

impl<'a> Message<'a> for Every<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), number(2, false), number(3, false), four(4, false), four(5, false), number(6, false), bytes(7, false), bytes(8, false), number(9, false), bytes(10, false), number(31, false), number(32, false), four(33, false), four(34, false), number(35, false), bytes(36, false), bytes(37, false), number(38, false), number(11, true), number(12, true), four(13, true), four(14, true), number(15, true), bytes(16, true), bytes(17, true), number(18, true), bytes(19, true), bytes(20, true), number(21, true)];
        let mut found = [Slot::default(); 19];
        let which = find(message, FIELDS, &mut found)?;
        all_numbers::<u32>(message, 101)?;
        all_numbers::<u64>(message, 102)?;
        all_numbers::<i32>(message, 103)?;
        all_numbers::<f32>(message, 104)?;
        all(message, 105, |v| Inner::decode(v).is_some())?;
        Some(Self {
            number: found[0].number as u32,
            long: found[1].number,
            signed: signed(found[2].number),
            fraction: f32::from_bits(found[3].number as u32),
            four: found[4].number as u32,
            flag: found[5].number != 0,
            text: hs_proto::text(found[6].bytes)?,
            data: found[7].bytes,
            colour: Colour(found[8].number as u32),
            inner: if found[9].there { Some(Inner::decode(found[9].bytes)?) } else { None },
            perhaps_number: if found[10].there { Some(found[10].number as u32) } else { None },
            perhaps_signed: if found[11].there { Some(signed(found[11].number)) } else { None },
            perhaps_fraction: if found[12].there { Some(f32::from_bits(found[12].number as u32)) } else { None },
            perhaps_four: if found[13].there { Some(found[13].number as u32) } else { None },
            perhaps_flag: if found[14].there { Some(found[14].number != 0) } else { None },
            perhaps_text: if found[15].there { Some(hs_proto::text(found[15].bytes)?) } else { None },
            perhaps_data: found[16].some(),
            perhaps_colour: if found[17].there { Some(Colour(found[17].number as u32)) } else { None },
            numbers: Numbers::In(message, 101),
            longs: Numbers::In(message, 102),
            signeds: Numbers::In(message, 103),
            fractions: Numbers::In(message, 104),
            inners: Repeated::In(message, 105),
            one: match which {
                11 => Some(EveryOne::OneNumber(found[18].number as u32)),
                12 => Some(EveryOne::OneSigned(signed(found[18].number))),
                13 => Some(EveryOne::OneFraction(f32::from_bits(found[18].number as u32))),
                14 => Some(EveryOne::OneFour(found[18].number as u32)),
                15 => Some(EveryOne::OneFlag(found[18].number != 0)),
                16 => Some(EveryOne::OneText(hs_proto::text(found[18].bytes)?)),
                17 => Some(EveryOne::OneData(found[18].bytes)),
                18 => Some(EveryOne::OneColour(Colour(found[18].number as u32))),
                19 => Some(EveryOne::OneInner(Inner::decode(found[18].bytes)?)),
                20 => Some(EveryOne::OneNothing),
                21 => Some(EveryOne::OneLong(found[18].number)),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.number));
        some_u64(out, 2, self.long);
        some_u64(out, 3, unsigned(self.signed));
        if self.fraction.to_bits() != 0 { put_fixed32(out, 4, self.fraction.to_bits()); }
        if self.four != 0 { put_fixed32(out, 5, self.four); }
        some_u64(out, 6, u64::from(self.flag));
        some_bytes(out, 7, self.text.as_bytes());
        some_bytes(out, 8, self.data);
        some_u64(out, 9, u64::from(self.colour.0));
        if let Some(v) = self.inner { let at = begin(out, 10); v.encode(out); end(out, at); }
        match self.one {
            None => {}
            Some(EveryOne::OneNumber(v)) => { put_u64(out, 11, u64::from(v)); }
            Some(EveryOne::OneSigned(v)) => { put_i32(out, 12, v); }
            Some(EveryOne::OneFraction(v)) => { put_fixed32(out, 13, v.to_bits()); }
            Some(EveryOne::OneFour(v)) => { put_fixed32(out, 14, v); }
            Some(EveryOne::OneFlag(v)) => { put_u64(out, 15, u64::from(v)); }
            Some(EveryOne::OneText(v)) => { put_bytes(out, 16, v.as_bytes()); }
            Some(EveryOne::OneData(v)) => { put_bytes(out, 17, v); }
            Some(EveryOne::OneColour(v)) => { put_u64(out, 18, u64::from(v.0)); }
            Some(EveryOne::OneInner(v)) => { let at = begin(out, 19); v.encode(out); end(out, at); }
            Some(EveryOne::OneNothing) => put_length(out, 20, 0),
            Some(EveryOne::OneLong(v)) => { put_u64(out, 21, v); }
        }
        if let Some(v) = self.perhaps_number { put_u64(out, 31, u64::from(v)); }
        if let Some(v) = self.perhaps_signed { put_i32(out, 32, v); }
        if let Some(v) = self.perhaps_fraction { put_fixed32(out, 33, v.to_bits()); }
        if let Some(v) = self.perhaps_four { put_fixed32(out, 34, v); }
        if let Some(v) = self.perhaps_flag { put_u64(out, 35, u64::from(v)); }
        if let Some(v) = self.perhaps_text { put_bytes(out, 36, v.as_bytes()); }
        if let Some(v) = self.perhaps_data { put_bytes(out, 37, v); }
        if let Some(v) = self.perhaps_colour { put_u64(out, 38, u64::from(v.0)); }
        self.numbers.encode(out, 101);
        self.longs.encode(out, 102);
        self.signeds.encode(out, 103);
        self.fractions.encode(out, 104);
        self.inners.encode(out, 105);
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

impl<'a> Message<'a> for Eight {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[eight(1, false), eight(2, false), eight(3, true), number(4, true)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            eight: found[0].number,
            perhaps: if found[1].there { Some(found[1].number) } else { None },
            one: match which {
                3 => Some(EightOne::This(found[2].number)),
                4 => Some(EightOne::That(found[2].number as u32)),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.eight != 0 { put_fixed64(out, 1, self.eight); }
        if let Some(v) = self.perhaps { put_fixed64(out, 2, v); }
        match self.one {
            None => {}
            Some(EightOne::This(v)) => { put_fixed64(out, 3, v); }
            Some(EightOne::That(v)) => { put_u64(out, 4, u64::from(v)); }
        }
    }
}
