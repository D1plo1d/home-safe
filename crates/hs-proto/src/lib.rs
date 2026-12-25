//! Home Secure's messages as [Protocol Buffers], for devices with little room.
//!
//! The messages are described in `proto/`, and the types here are made from that
//! ([`app`], [`cluster`]; `cargo run -p hs-proto-gen` makes them again). This file is all that
//! they share.
//!
//! What is read borrows from the bytes it was read from: nothing is copied and
//! nothing is allocated, repeated fields included, which are read again each time
//! they are gone through. The usual libraries make a function of their own for each
//! field of each message; here all messages share the ones below, which is most of
//! why this takes a fraction of their flash.
//!
//! It is the whole proto3 wire format but groups and packed repeated numbers, which
//! no message here has. Fields that are not known are skipped. An enumeration keeps
//! a value it does not know. Encoding is always the same for the same message, but
//! nothing relies on that: what is signed or hashed is bytes of its own.
//!
//! [Protocol Buffers]: https://protobuf.dev/programming-guides/encoding/

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

#[rustfmt::skip]
pub mod app;
#[rustfmt::skip]
pub mod cluster;

/// A message: something that can be read from bytes and written as bytes.
pub trait Message<'a>: Sized {
    /// Reads a message. `None` if it is not one: cut short, say, or with text that
    /// is not UTF-8.
    fn decode(bytes: &'a [u8]) -> Option<Self>;

    /// Appends the message.
    fn encode(&self, out: &mut Vec<u8>);

    /// The message on its own.
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
}

/// The value of a field, as far as its bytes say what it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value<'a> {
    /// A number, a truth value or one of an enumeration.
    Number(u64),
    /// Text, bytes or a message.
    Bytes(&'a [u8]),
    /// A number of four or eight bytes.
    Fixed(u64),
}

/// The fields of a message, one after the other.
#[derive(Clone, Copy, Debug)]
pub struct Fields<'a> {
    rest: &'a [u8],
    broken: bool,
}

impl<'a> Fields<'a> {
    /// The fields of the message in `bytes`.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self {
            rest: bytes,
            broken: false,
        }
    }

    /// Whether there was nothing but fields. Ask at the end.
    pub fn whole(&self) -> bool {
        !self.broken
    }

    fn number(&mut self) -> Option<u64> {
        let mut number = 0;
        for at in 0..10 {
            let (&byte, rest) = self.rest.split_first()?;
            self.rest = rest;
            // The tenth byte has room for one more bit.
            if at == 9 && byte > 1 {
                return None;
            }
            number |= u64::from(byte & 0x7f) << (7 * at);
            if byte < 0x80 {
                return Some(number);
            }
        }
        None
    }

    /// The next of the fields with this number that has bytes in it.
    #[inline(never)]
    fn next_bytes(&mut self, wanted: u32) -> Option<&'a [u8]> {
        loop {
            if let (number, Value::Bytes(bytes)) = self.next()?
                && number == wanted
            {
                return Some(bytes);
            }
        }
    }

    fn take(&mut self, count: u64) -> Option<&'a [u8]> {
        let (taken, rest) = self.rest.split_at_checked(usize::try_from(count).ok()?)?;
        self.rest = rest;
        Some(taken)
    }

    fn fixed(&mut self, count: usize) -> Option<u64> {
        let bytes = self.take(count as u64)?.iter().rev();
        Some(bytes.fold(0, |number, byte| number << 8 | u64::from(*byte)))
    }

    fn field(&mut self) -> Option<(u32, Value<'a>)> {
        let tag = u32::try_from(self.number()?).ok()?;
        let value = match tag & 7 {
            0 => Value::Number(self.number()?),
            1 => Value::Fixed(self.fixed(8)?),
            2 => {
                let length = self.number()?;
                Value::Bytes(self.take(length)?)
            }
            5 => Value::Fixed(self.fixed(4)?),
            _ => return None,
        };
        (tag >= 8).then_some((tag >> 3, value))
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = (u32, Value<'a>);

    #[inline(never)]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() || self.broken {
            return None;
        }
        let field = self.field();
        self.broken = field.is_none();
        field
    }
}

/// Text, if it is.
pub fn text(bytes: &[u8]) -> Option<&str> {
    core::str::from_utf8(bytes).ok()
}

/// Appends a number as it is in a message: seven bits a byte, the lowest first.
#[inline(never)]
pub fn put_number(out: &mut Vec<u8>, mut number: u64) {
    while number >= 0x80 {
        out.push(number as u8 | 0x80);
        number >>= 7;
    }
    out.push(number as u8);
}

/// Appends a field with a number in it, also if it is zero.
#[inline(never)]
pub fn put_u64(out: &mut Vec<u8>, field: u32, value: u64) {
    put_number(out, u64::from(field) << 3);
    put_number(out, value);
}

/// The same, but not if it is zero.
#[inline(never)]
pub fn some_u64(out: &mut Vec<u8>, field: u32, value: u64) {
    if value != 0 {
        put_u64(out, field, value);
    }
}

/// Appends a field with a number of four bytes in it, also if it is zero.
#[inline(never)]
pub fn put_fixed32(out: &mut Vec<u8>, field: u32, value: u32) {
    put_number(out, u64::from(field) << 3 | 5);
    out.extend_from_slice(&value.to_le_bytes());
}

/// Appends a field with a number of eight bytes in it, also if it is zero.
#[inline(never)]
pub fn put_fixed64(out: &mut Vec<u8>, field: u32, value: u64) {
    put_number(out, u64::from(field) << 3 | 1);
    out.extend_from_slice(&value.to_le_bytes());
}

/// Appends what comes before `length` bytes of a field.
#[inline(never)]
pub fn put_length(out: &mut Vec<u8>, field: u32, length: usize) {
    put_number(out, u64::from(field) << 3 | 2);
    put_number(out, length as u64);
}

/// Appends a field with bytes or text in it, also if there are none.
#[inline(never)]
pub fn put_bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    put_length(out, field, value.len());
    out.extend_from_slice(value);
}

/// The same, but not if there are none.
#[inline(never)]
pub fn some_bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    if !value.is_empty() {
        put_bytes(out, field, value);
    }
}

/// Begins a field with a message in it, for [`end`].
#[inline(never)]
pub fn begin(out: &mut Vec<u8>, field: u32) -> usize {
    put_length(out, field, 0);
    out.len()
}

/// Ends the field that began `at`: puts the length in front of what was appended
/// since. There is room for a short one; for the others the message moves up.
#[inline(never)]
pub fn end(out: &mut Vec<u8>, at: usize) {
    let mut length = out.len() - at;
    let mut at = at - 1;
    while length >= 0x80 {
        out[at] = length as u8 | 0x80;
        length >>= 7;
        at += 1;
        out.insert(at, 0);
    }
    out[at] = length as u8;
}

/// What was found of a field: the last one, if there were several. Without any it is
/// zero, false or nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct Slot<'a> {
    /// There was one.
    pub there: bool,
    /// The number in it.
    pub number: u64,
    /// What was in it.
    pub bytes: &'a [u8],
}

impl<'a> Slot<'a> {
    /// The bytes, if there was one.
    pub fn some(&self) -> Option<&'a [u8]> {
        self.there.then_some(self.bytes)
    }
}

/// A field to find: its number, what its value has to be, and whether it is of the
/// message's oneof.
const fn field(number: u16, kind: u16, oneof: bool) -> u16 {
    number << 3 | kind << 1 | oneof as u16
}

/// A field with a number in it.
pub const fn number(field_number: u16, oneof: bool) -> u16 {
    field(field_number, 0, oneof)
}

/// A field with text, bytes or a message in it.
pub const fn bytes(field_number: u16, oneof: bool) -> u16 {
    field(field_number, 1, oneof)
}

/// A field with a number of four or eight bytes in it.
pub const fn fixed(field_number: u16, oneof: bool) -> u16 {
    field(field_number, 2, oneof)
}

/// Goes through a message for these fields. Those of its oneof are one: `found` has
/// it last, and which it was is returned, or zero. `None`: it is no message.
///
/// This is the one loop that all messages are read by.
#[inline(never)]
pub fn find<'a>(message: &'a [u8], fields: &[u16], found: &mut [Slot<'a>]) -> Option<u32> {
    let mut which = 0;
    let mut all = Fields::new(message);
    for (number, value) in &mut all {
        let (kind, number_in, bytes) = match value {
            Value::Number(number) => (0, number, &[][..]),
            Value::Bytes(bytes) => (1, 0, bytes),
            Value::Fixed(number) => (2, number, &[][..]),
        };
        let wanted = |field: &u16| u32::from(field >> 3) == number && field >> 1 & 3 == kind;
        let Some(mut at) = fields.iter().position(wanted) else {
            continue;
        };
        if fields[at] & 1 != 0 {
            which = number;
            at = found.len() - 1;
        }
        found[at] = Slot {
            there: true,
            number: number_in,
            bytes,
        };
    }
    all.whole().then_some(which)
}

/// Whether each of a repeated field's messages is one.
#[inline(never)]
pub fn all<'a>(message: &'a [u8], field: u32, is: fn(&'a [u8]) -> bool) -> Option<()> {
    let mut fields = Fields::new(message);
    let all = fields.all(|(number, value)| match value {
        Value::Bytes(bytes) if number == field => is(bytes),
        _ => true,
    });
    all.then_some(())
}

/// A repeated field of messages.
#[derive(Clone, Copy, Debug)]
pub enum Repeated<'a, T> {
    /// To write.
    Of(&'a [T]),
    /// As read: the message that the field is in, and its number. Each one has been
    /// read once already.
    In(&'a [u8], u32),
}

/// A message on its own as a field of another, which has nothing else in it.
pub fn within<'a>(field: u32, message: &impl Message<'a>) -> Vec<u8> {
    let mut out = Vec::new();
    let at = begin(&mut out, field);
    message.encode(&mut out);
    end(&mut out, at);
    out
}

impl<T> Default for Repeated<'_, T> {
    fn default() -> Self {
        Self::Of(&[])
    }
}

/// The messages of a repeated field.
#[derive(Clone, Debug)]
pub struct Iter<'a, T> {
    of: core::slice::Iter<'a, T>,
    fields: Fields<'a>,
    number: u32,
}

impl<'a, T: Message<'a> + Copy> Iterator for Iter<'a, T> {
    type Item = T;

    #[inline(never)]
    fn next(&mut self) -> Option<T> {
        match self.of.next() {
            Some(one) => Some(*one),
            None => T::decode(self.fields.next_bytes(self.number)?),
        }
    }
}

impl<'a, T: Message<'a> + Copy> Repeated<'a, T> {
    /// One after the other.
    pub fn iter(&self) -> Iter<'a, T> {
        let (of, bytes, number) = match *self {
            Self::Of(all) => (all, &[][..], 0),
            Self::In(bytes, number) => (&[][..], bytes, number),
        };
        Iter {
            of: of.iter(),
            fields: Fields::new(bytes),
            number,
        }
    }

    /// What `make` makes of each, or nothing if it makes nothing of one. `collect`
    /// does the same with three times the code.
    pub fn each<U>(&self, make: impl Fn(T) -> Option<U>) -> Option<Vec<U>> {
        let mut all = Vec::new();
        for one in self.iter() {
            all.push(make(one)?);
        }
        Some(all)
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Appends them, as fields with this number.
    pub fn encode(&self, out: &mut Vec<u8>, field: u32) {
        for one in self.iter() {
            let at = begin(out, field);
            one.encode(out);
            end(out, at);
        }
    }
}

impl<'a, T: Message<'a> + Copy + PartialEq> PartialEq for Repeated<'a, T> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}
