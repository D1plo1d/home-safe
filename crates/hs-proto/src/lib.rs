//! Home Secure's messages as [Protocol Buffers], for devices with little room.
//!
//! The messages are described in `proto/`, and the types here are made from that
//! ([`app`]; `cargo run -p hs-proto-gen` makes them again). This file is all that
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
    /// Of a type that no message here has.
    Other,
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

    fn take(&mut self, count: u64) -> Option<&'a [u8]> {
        let (taken, rest) = self.rest.split_at_checked(usize::try_from(count).ok()?)?;
        self.rest = rest;
        Some(taken)
    }

    fn field(&mut self) -> Option<(u32, Value<'a>)> {
        let tag = u32::try_from(self.number()?).ok()?;
        let value = match tag & 7 {
            0 => Value::Number(self.number()?),
            1 => self.take(8).map(|_| Value::Other)?,
            2 => {
                let length = self.number()?;
                Value::Bytes(self.take(length)?)
            }
            5 => self.take(4).map(|_| Value::Other)?,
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

/// A repeated field of messages.
#[derive(Clone, Copy, Debug)]
pub enum Repeated<'a, T> {
    /// To write.
    Of(&'a [T]),
    /// As read: the message that the field is in, and its number. Each one has been
    /// read once already.
    In(&'a [u8], u32),
}

impl<T> Default for Repeated<'_, T> {
    fn default() -> Self {
        Self::Of(&[])
    }
}

impl<'a, T: Message<'a> + Copy> Repeated<'a, T> {
    /// One after the other.
    pub fn iter(&self) -> impl Iterator<Item = T> + use<'a, T> {
        let (of, bytes, number) = match *self {
            Self::Of(all) => (all, &[][..], 0),
            Self::In(bytes, number) => (&[][..], bytes, number),
        };
        let read = Fields::new(bytes).filter_map(move |(field, value)| match value {
            Value::Bytes(bytes) if field == number => T::decode(bytes),
            _ => None,
        });
        of.iter().copied().chain(read)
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
