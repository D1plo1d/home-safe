//! Messages that own what is in them.

use alloc::string::String;
use alloc::vec::Vec;

use crate::numbers::several_of;
use crate::{Fields, Message, Number, Value, begin, end, signed, text};

/// Where what is read of a field goes.
pub enum To<'a> {
    /// `uint32`, `fixed32` or an enumeration.
    U32(&'a mut u32),
    /// `uint64` or `fixed64`.
    U64(&'a mut u64),
    /// `sint32`.
    I32(&'a mut i32),
    /// `float`.
    F32(&'a mut f32),
    /// `bool`.
    Bool(&'a mut bool),
    /// `string`.
    Text(&'a mut String),
    /// `bytes`.
    Bytes(&'a mut Vec<u8>),
    /// Many of them.
    U32s(&'a mut Vec<u32>),
    /// Many of them.
    U64s(&'a mut Vec<u64>),
    /// Many of them.
    I32s(&'a mut Vec<i32>),
    /// Many of them.
    F32s(&'a mut Vec<f32>),
    /// Another message.
    Message(&'a mut dyn Owned),
}

/// A message that owns what is in it: `hs-proto-gen` writes this for each. It is a
/// [`Message`] by that.
///
/// It does not ask for `Debug`: then a chip would have the code to print every message,
/// as what is used by way of a `dyn Owned` is all there.
pub trait Owned {
    /// Where that field goes. `tag` is its number and how it is written, as in the message:
    /// `number << 3 | Value::wire`. `None` for one that is not known, or that should be
    /// written otherwise.
    fn field(&mut self, tag: u32) -> Option<To<'_>>;

    /// Appends the fields that say something.
    fn write(&self, out: &mut Vec<u8>);
}

impl<'a, T: Owned + Default> Message<'a> for T {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut message = Self::default();
        read(&mut message, bytes)?;
        Some(message)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        Owned::write(self, out);
    }
}

fn many<T: Number>(to: &mut Vec<T>, value: Value<'_>) -> Option<()> {
    match value {
        Value::Bytes(several) => several_of(several, |one| to.push(one))?,
        one => to.extend(T::of(one)),
    }
    Some(())
}

/// Reads a message into another. This is the one loop that all owned ones are read by.
#[inline(never)]
fn read(message: &mut dyn Owned, bytes: &[u8]) -> Option<()> {
    let mut fields = Fields::new(bytes);
    for (number, value) in &mut fields {
        let Some(to) = message.field(number << 3 | value.wire()) else {
            continue;
        };
        match (to, value) {
            (To::U32(to), Value::Number(it)) => *to = it as u32,
            (To::U32(to), Value::Four(it)) => *to = it,
            (To::U64(to), Value::Number(it) | Value::Eight(it)) => *to = it,
            (To::I32(to), Value::Number(it)) => *to = signed(it),
            (To::F32(to), Value::Four(it)) => *to = f32::from_bits(it),
            (To::Bool(to), Value::Number(it)) => *to = it != 0,
            (To::Text(to), Value::Bytes(it)) => *to = text(it)?.into(),
            (To::Bytes(to), Value::Bytes(it)) => *to = it.into(),
            (To::Message(to), Value::Bytes(it)) => read(to, it)?,
            (To::U32s(to), value) => many(to, value)?,
            (To::U64s(to), value) => many(to, value)?,
            (To::I32s(to), value) => many(to, value)?,
            (To::F32s(to), value) => many(to, value)?,
            // `field` was asked for how it is written.
            _ => {}
        }
    }
    fields.whole().then_some(())
}

/// Appends a field with an owned message in it.
#[inline(never)]
pub fn put_message(out: &mut Vec<u8>, field: u32, message: &dyn Owned) {
    let at = begin(out, field);
    message.write(out);
    end(out, at);
}
