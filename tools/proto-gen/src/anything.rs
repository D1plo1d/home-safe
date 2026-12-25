//! For tests: messages with anything in them, made by another library (`prost-reflect`).

use prost_reflect::{Cardinality, DynamicMessage, Kind, MessageDescriptor, Value};

/// Numbers that look random, and are the same every time.
pub struct Dice(pub u64);

impl Dice {
    /// One from zero up to this, which is not one of them.
    pub fn roll(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) % below
    }

    fn number(&mut self, bits: u64) -> u64 {
        // As often small as large.
        let bits = self.roll(bits);
        self.roll(1 << bits)
    }

    fn bytes(&mut self) -> Vec<u8> {
        // Short, or long enough for a length of two or three bytes.
        let most = [4, 200, 20_000][[0, 0, 0, 1, 1, 1, 1, 2][self.roll(8) as usize]];
        (0..self.roll(most)).map(|_| self.roll(256) as u8).collect()
    }
}

/// Numbers up to 2^53, as JavaScript has no larger ones that are exact.
fn value(kind: &Kind, dice: &mut Dice) -> Value {
    match kind {
        Kind::Bool => Value::Bool(dice.roll(2) == 1),
        Kind::Uint32 => Value::U32(dice.number(33) as u32),
        Kind::Uint64 => Value::U64(dice.number(53)),
        Kind::Fixed32 => Value::U32(dice.number(33) as u32),
        Kind::Sint32 => Value::I32(dice.number(33) as i32 * [1, -1][dice.roll(2) as usize]),
        // One that JSON has exactly.
        Kind::Float => Value::F32(dice.roll(20_000) as f32 / 8.0 - 100.0),
        Kind::Fixed64 => Value::U64(dice.number(63)),
        Kind::Enum(of) => {
            // One that nobody has thought of yet, too.
            Value::EnumNumber(dice.roll(of.values().len() as u64 + 2) as i32)
        }
        Kind::Bytes => Value::Bytes(dice.bytes().into()),
        Kind::String => {
            let letters = ["a", "7", "-", "é", "灯", "💡"];
            let text = (0..dice.roll(90)).map(|_| letters[dice.roll(6) as usize]);
            Value::String(text.collect())
        }
        Kind::Message(message) => Value::Message(random(message, dice)),
        other => panic!("{other:?}"),
    }
}

/// A message with some of its fields.
///
/// # Panics
///
/// If it has fields that `hs-proto` does not have either.
pub fn random(of: &MessageDescriptor, dice: &mut Dice) -> DynamicMessage {
    let mut message = DynamicMessage::new(of.clone());
    for field in of.fields() {
        // One of a oneof, below.
        if field.containing_oneof().is_some() && !field.field_descriptor_proto().proto3_optional() {
            continue;
        }
        if dice.roll(4) == 0 {
            continue;
        }
        let one = if field.cardinality() == Cardinality::Repeated {
            let count = dice.roll(4);
            Value::List((0..count).map(|_| value(&field.kind(), dice)).collect())
        } else {
            value(&field.kind(), dice)
        };
        message.set_field(&field, one);
    }
    for oneof in of.oneofs() {
        let fields: Vec<_> = oneof.fields().collect();
        if let Some(field) = fields.get(dice.roll(fields.len() as u64) as usize)
            && !field.field_descriptor_proto().proto3_optional()
        {
            message.set_field(field, value(&field.kind(), dice));
        }
    }
    message
}
