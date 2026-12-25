//! Numbers below zero, and many numbers in one field.

use alloc::vec::Vec;

use crate::{Fields, Value, put_length, put_number};

/// A number that may be below zero, from how `sint32` has it: 0, -1, 1, -2 and so on, so
/// that small ones are short on either side.
pub const fn signed(number: u64) -> i32 {
    (number as u32 >> 1) as i32 ^ -((number & 1) as i32)
}

/// The other way round.
pub const fn unsigned(number: i32) -> u64 {
    (number << 1 ^ number >> 31) as u32 as u64
}

/// What there can be many of in one field: `uint32`, `uint64`, `sint32` and `float`.
pub trait Number: Copy {
    /// From a value of its own.
    fn of(value: Value<'_>) -> Option<Self>;
    /// Takes the next from a field that has them all.
    fn next(fields: &mut Fields<'_>) -> Option<Self>;
    /// Appends it, without anything in front.
    fn put(self, out: &mut Vec<u8>);

    /// Appends a field with all of them in it, or nothing if there are none.
    fn put_all(out: &mut Vec<u8>, field: u32, them: &[Self]) {
        if !them.is_empty() {
            let mut all = Vec::new();
            them.iter().for_each(|it| it.put(&mut all));
            put_length(out, field, all.len());
            out.extend_from_slice(&all);
        }
    }
}

macro_rules! number {
    ($type:ty, $read:expr, $write:expr) => {
        impl Number for $type {
            fn of(value: Value<'_>) -> Option<Self> {
                match value {
                    Value::Number(number) => Some($read(number)),
                    _ => None,
                }
            }
            fn next(fields: &mut Fields<'_>) -> Option<Self> {
                fields.number().map($read)
            }
            fn put(self, out: &mut Vec<u8>) {
                put_number(out, $write(self));
            }
        }
    };
}
number!(u32, |number| number as u32, u64::from);
number!(u64, |number| number, |number| number);
number!(i32, signed, unsigned);

impl Number for f32 {
    fn of(value: Value<'_>) -> Option<Self> {
        match value {
            Value::Four(four) => Some(Self::from_bits(four)),
            _ => None,
        }
    }
    fn next(fields: &mut Fields<'_>) -> Option<Self> {
        Some(Self::from_bits(fields.fixed(4)? as u32))
    }
    fn put(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}

/// A repeated field of numbers, of a borrowed message.
#[derive(Clone, Copy, Debug)]
pub enum Numbers<'a, T> {
    /// To write.
    Of(&'a [T]),
    /// As read: the message that the field is in, and its number. They have been read
    /// once already.
    In(&'a [u8], u32),
}

impl<T> Default for Numbers<'_, T> {
    fn default() -> Self {
        Self::Of(&[])
    }
}

/// The numbers of a repeated field.
#[derive(Clone, Debug)]
pub struct Iter<'a, T> {
    of: core::slice::Iter<'a, T>,
    fields: Fields<'a>,
    number: u32,
    /// The rest of a field that has several in it.
    several: Fields<'a>,
}

impl<T: Number> Iterator for Iter<'_, T> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        if let Some(one) = self.of.next() {
            return Some(*one);
        }
        loop {
            if !self.several.rest().is_empty() {
                return T::next(&mut self.several);
            }
            match self.fields.next()? {
                (number, _) if number != self.number => {}
                (_, Value::Bytes(several)) => self.several = Fields::new(several),
                (_, one) => {
                    if let Some(one) = T::of(one) {
                        return Some(one);
                    }
                }
            }
        }
    }
}

impl<'a, T: Number> Numbers<'a, T> {
    /// One after the other.
    pub fn iter(&self) -> Iter<'a, T> {
        let (of, message, number) = match *self {
            Self::Of(all) => (all, &[][..], 0),
            Self::In(message, number) => (&[][..], message, number),
        };
        Iter {
            of: of.iter(),
            fields: Fields::new(message),
            number,
            several: Fields::new(&[]),
        }
    }

    /// Appends them as a field with this number.
    pub fn encode(&self, out: &mut Vec<u8>, field: u32) {
        match self {
            Self::Of(all) => T::put_all(out, field, all),
            Self::In(..) => T::put_all(out, field, &self.iter().collect::<Vec<_>>()),
        }
    }
}

impl<T: Number + PartialEq> PartialEq for Numbers<'_, T> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

/// Whether a repeated field of numbers has nothing else in it.
pub fn all_numbers<T: Number>(message: &[u8], field: u32) -> Option<()> {
    for (number, value) in Fields::new(message) {
        if let Value::Bytes(several) = value
            && number == field
        {
            several_of::<T>(several, |_| {})?;
        }
    }
    Some(())
}

/// Reads a field that has several numbers in it.
pub(crate) fn several_of<T: Number>(several: &[u8], mut each: impl FnMut(T)) -> Option<()> {
    let mut fields = Fields::new(several);
    while !fields.rest().is_empty() {
        each(T::next(&mut fields)?);
    }
    Some(())
}
