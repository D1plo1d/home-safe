//! Makes the message types of Rust and JavaScript from descriptions in Protocol Buffers:
//! Home Secure's own in `proto/` (`cargo run -p hs-proto-gen`), and those of a product
//! that has messages of its own ([`Schema`], [`write()`], [`check()`]).
//!
//! They are small on purpose: what the messages share is written by hand
//! (`crates/hs-proto`, and `web/bootstrap/www/proto.js`), and what is made here says no
//! more than which field is what.

pub mod anything;
mod schema;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use prost_reflect::{
    Cardinality, EnumDescriptor, FieldDescriptor, FileDescriptor, Kind, MessageDescriptor,
    OneofDescriptor,
};

pub use schema::Schema;

/// Which of the two kinds of Rust types to make: see `hs-proto`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// They borrow from the bytes that they were read from, and are `Copy`.
    Borrowed,
    /// They have `String` and `Vec` in them.
    Owned,
}

/// The top of the repository.
pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Reads one of Home Secure's own descriptions.
///
/// # Panics
///
/// If it is not one.
pub fn read(name: &str) -> Schema {
    Schema::read(&root().join("proto"), name)
}

fn doc(out: &mut String, indent: &str, about: &[String]) {
    for line in about {
        let space = if line.is_empty() { "" } else { " " };
        writeln!(out, "{indent}///{space}{line}").unwrap();
    }
}

fn camel(snake: &str) -> String {
    let words = snake.split('_');
    words
        .map(|word| word[..1].to_uppercase() + &word[1..].to_lowercase())
        .collect()
}

/// A type's name with those that it is in: `StandingState`.
fn flat(full_name: &str, file: &FileDescriptor) -> String {
    let name = full_name.strip_prefix(file.package_name()).unwrap();
    name.replace('.', "")
}

fn message_name(message: &MessageDescriptor) -> String {
    flat(message.full_name(), &message.parent_file())
}

fn enum_name(of: &EnumDescriptor) -> String {
    flat(of.full_name(), &of.parent_file())
}

fn oneof_name(oneof: &OneofDescriptor) -> String {
    message_name(oneof.parent_message()) + &camel(oneof.name())
}

/// The oneofs that somebody wrote, not those that stand for `optional`.
fn oneofs(message: &MessageDescriptor) -> Vec<OneofDescriptor> {
    let real = |oneof: &OneofDescriptor| {
        !oneof
            .fields()
            .any(|field| field.field_descriptor_proto().proto3_optional())
    };
    message.oneofs().filter(real).collect()
}

fn in_oneof(field: &FieldDescriptor) -> bool {
    field.containing_oneof().is_some() && !field.field_descriptor_proto().proto3_optional()
}

fn is_empty(kind: &Kind) -> bool {
    matches!(kind, Kind::Message(message) if message.fields().len() == 0)
}

/// Whether a type borrows from the bytes that it was read from.
fn borrows(message: &MessageDescriptor) -> bool {
    message.fields().any(|field| {
        field.is_list()
            || match kind_of(&field) {
                Kind::Bytes | Kind::String => true,
                Kind::Message(message) => borrows(&message),
                _ => false,
            }
    })
}

/// What a field is in Rust: a lazy message stays bytes, for whoever it is for.
fn kind_of(field: &FieldDescriptor) -> Kind {
    let options = field.field_descriptor_proto().options.as_ref();
    if options.is_some_and(|options| options.lazy()) {
        Kind::Bytes
    } else {
        field.kind()
    }
}

fn rust_type(shape: Shape, kind: &Kind) -> String {
    let owned = shape == Shape::Owned;
    match kind {
        Kind::Bool => "bool".into(),
        Kind::Uint32 | Kind::Fixed32 => "u32".into(),
        Kind::Uint64 | Kind::Fixed64 => "u64".into(),
        Kind::Sint32 => "i32".into(),
        Kind::Float => "f32".into(),
        Kind::Bytes if owned => "Vec<u8>".into(),
        Kind::Bytes => "&'a [u8]".into(),
        Kind::String if owned => "String".into(),
        Kind::String => "&'a str".into(),
        Kind::Enum(of) => enum_name(of),
        Kind::Message(message) => {
            let life = if !owned && borrows(message) {
                "<'a>"
            } else {
                ""
            };
            message_name(message) + life
        }
        other => panic!("{other:?} is not in crates/hs-proto: add it there first"),
    }
}

/// Reads a value of this type from what was found, `v`, and what it has to be.
fn read_value(kind: &Kind, v: &str) -> (&'static str, String) {
    match kind {
        Kind::Bool => ("number", format!("{v}.number != 0")),
        Kind::Uint32 => ("number", format!("{v}.number as u32")),
        Kind::Uint64 => ("number", format!("{v}.number")),
        Kind::Sint32 => ("number", format!("signed({v}.number)")),
        Kind::Fixed32 => ("four", format!("{v}.number as u32")),
        Kind::Float => ("four", format!("f32::from_bits({v}.number as u32)")),
        Kind::Fixed64 => ("eight", format!("{v}.number")),
        Kind::Enum(of) => ("number", format!("{}({v}.number as u32)", enum_name(of))),
        Kind::Bytes => ("bytes", format!("{v}.bytes")),
        Kind::String => ("bytes", format!("hs_proto::text({v}.bytes)?")),
        Kind::Message(message) => {
            let name = message_name(message);
            ("bytes", format!("{name}::decode({v}.bytes)?"))
        }
        _ => unreachable!(),
    }
}

/// How `Value::wire` has it.
fn wire(kind: &Kind) -> u32 {
    match kind {
        Kind::Fixed64 => 1,
        Kind::Bytes | Kind::String | Kind::Message(_) => 2,
        Kind::Fixed32 | Kind::Float => 5,
        _ => 0,
    }
}

/// Writes `value`, whatever it is.
fn put_value(shape: Shape, kind: &Kind, number: u32, value: &str) -> String {
    match kind {
        Kind::Bool | Kind::Uint32 => format!("put_u64(out, {number}, u64::from({value}));"),
        Kind::Uint64 => format!("put_u64(out, {number}, {value});"),
        Kind::Sint32 => format!("put_i32(out, {number}, {value});"),
        Kind::Fixed32 => format!("put_fixed32(out, {number}, {value});"),
        Kind::Float => format!("put_fixed32(out, {number}, {value}.to_bits());"),
        Kind::Fixed64 => format!("put_fixed64(out, {number}, {value});"),
        Kind::Enum(_) => format!("put_u64(out, {number}, u64::from({value}.0));"),
        Kind::Bytes => format!("put_bytes(out, {number}, {value});"),
        Kind::String => format!("put_bytes(out, {number}, {value}.as_bytes());"),
        Kind::Message(_) if shape == Shape::Owned => {
            format!("put_message(out, {number}, {value});")
        }
        Kind::Message(_) => {
            format!("let at = begin(out, {number}); {value}.encode(out); end(out, at);")
        }
        _ => unreachable!(),
    }
}

/// Writes a field without presence: not if it is zero or empty.
fn put_unless_zero(kind: &Kind, number: u32, value: &str) -> String {
    let put = put_value(Shape::Borrowed, kind, number, value);
    match kind {
        Kind::Bytes | Kind::String => put.replace("put_bytes(", "some_bytes("),
        Kind::Fixed32 | Kind::Fixed64 => format!("if {value} != 0 {{ {put} }}"),
        Kind::Float => format!("if {value}.to_bits() != 0 {{ {put} }}"),
        Kind::Sint32 => format!("some_u64(out, {number}, unsigned({value}));"),
        _ => put.replace("put_u64(", "some_u64("),
    }
}

fn rust_enum(out: &mut String, schema: &Schema, of: &EnumDescriptor) {
    let (name, short) = (enum_name(of), schema.short(of.full_name()));
    writeln!(out).unwrap();
    doc(out, "", schema.about(short));
    writeln!(out, "#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]").unwrap();
    writeln!(out, "pub struct {name}(pub u32);\n\nimpl {name} {{").unwrap();
    for value in of.values() {
        doc(
            out,
            "    ",
            schema.about(&format!("{short}.{}", value.name())),
        );
        let (value, number) = (value.name(), value.number());
        writeln!(out, "    pub const {value}: Self = Self({number});").unwrap();
    }
    writeln!(out, "}}").unwrap();
}

/// Whether an owned type is a few numbers and nothing else, which can be copied.
fn is_plain(message: &MessageDescriptor) -> bool {
    message.fields().all(|field| {
        !field.is_list()
            && match field.kind() {
                Kind::Bytes | Kind::String => false,
                Kind::Message(inner) => is_plain(&inner),
                _ => true,
            }
    })
}

/// A message as it is being made.
struct Making<'a> {
    schema: &'a Schema,
    shape: Shape,
    message: &'a MessageDescriptor,
    /// `#[derive(...)]` of it, and of what it is one of.
    derive: &'static str,
}

impl Making<'_> {
    fn about(&self, field: &FieldDescriptor) -> &[String] {
        self.schema.about(self.schema.short(field.full_name()))
    }

    fn rust(&self, kind: &Kind) -> String {
        rust_type(self.shape, kind)
    }

    /// The oneof as an enumeration, and the numbers of its fields.
    fn oneof(&self, out: &mut String, oneof: &OneofDescriptor) {
        let ty = oneof_name(oneof);
        let life = self.life(oneof);
        let name = message_name(self.message);
        writeln!(out, "\n/// What `{name}::{}` is one of.", oneof.name()).unwrap();
        writeln!(out, "#[derive({}PartialEq)]", self.derive).unwrap();
        writeln!(out, "pub enum {ty}{life} {{").unwrap();
        let mut numbers = String::new();
        for field in oneof.fields() {
            doc(out, "    ", self.about(&field));
            let (variant, kind) = (camel(field.name()), kind_of(&field));
            let (name, number) = (field.name().to_uppercase(), field.number());
            writeln!(numbers, "    pub const {name}: u32 = {number};").unwrap();
            if is_empty(&kind) {
                writeln!(out, "    {variant},").unwrap();
            } else {
                writeln!(out, "    {variant}({}),", self.rust(&kind)).unwrap();
            }
        }
        writeln!(out, "}}").unwrap();
        // For what is written without being there as a whole.
        let any = if life.is_empty() { "" } else { "<'_>" };
        writeln!(out, "\nimpl {ty}{any} {{\n{numbers}}}").unwrap();
    }

    fn life(&self, oneof: &OneofDescriptor) -> &'static str {
        let borrowed = |field: FieldDescriptor| self.rust(&kind_of(&field)).contains("'a");
        if oneof.fields().any(borrowed) {
            "<'a>"
        } else {
            ""
        }
    }

    /// The type of a field that is not of the oneof.
    fn field_type(&self, field: &FieldDescriptor) -> String {
        let kind = kind_of(field);
        let ty = self.rust(&kind);
        match (self.shape, field.is_list()) {
            (Shape::Owned, true) => format!("Vec<{ty}>"),
            (Shape::Borrowed, true) if matches!(kind, Kind::Message(_)) => {
                format!("Repeated<'a, {ty}>")
            }
            (Shape::Borrowed, true) => format!("Numbers<'a, {ty}>"),
            (_, false) if field.supports_presence() => format!("Option<{ty}>"),
            (_, false) => ty,
        }
    }
}

fn rust_message(out: &mut String, schema: &Schema, shape: Shape, message: &MessageDescriptor) {
    let owned = shape == Shape::Owned;
    let making = Making {
        schema,
        shape,
        message,
        derive: if owned && !is_plain(message) {
            "Clone, Debug, "
        } else {
            "Clone, Copy, Debug, "
        },
    };
    let name = message_name(message);
    let oneofs = oneofs(message);
    assert!(
        oneofs.len() < 2,
        "hs-proto has room for one oneof in a message"
    );
    for oneof in &oneofs {
        making.oneof(out, oneof);
    }
    let life = if !owned && borrows(message) {
        "<'a>"
    } else {
        ""
    };
    writeln!(out).unwrap();
    doc(out, "", schema.about(schema.short(message.full_name())));
    writeln!(out, "#[derive({}Default, PartialEq)]", making.derive).unwrap();
    writeln!(out, "pub struct {name}{life} {{").unwrap();
    let mut plain: Vec<_> = message.fields().filter(|field| !in_oneof(field)).collect();
    plain.sort_by_key(FieldDescriptor::number);
    for field in &plain {
        let numbers = !matches!(
            kind_of(field),
            Kind::Message(_) | Kind::Uint32 | Kind::Uint64 | Kind::Sint32 | Kind::Float
        );
        assert!(
            field.cardinality() != Cardinality::Repeated || !numbers,
            "a repeated {:?} is not in hs-proto",
            field.kind()
        );
        doc(out, "    ", making.about(field));
        writeln!(
            out,
            "    pub {}: {},",
            field.name(),
            making.field_type(field)
        )
        .unwrap();
    }
    for oneof in &oneofs {
        let (of, ty, life) = (oneof.name(), oneof_name(oneof), making.life(oneof));
        writeln!(
            out,
            "    /// `None`: nothing, or something that is not known."
        )
        .unwrap();
        writeln!(out, "    pub {of}: Option<{ty}{life}>,").unwrap();
    }
    writeln!(out, "}}").unwrap();
    match shape {
        Shape::Borrowed => borrowed_message(out, &making, &plain, oneofs.first()),
        Shape::Owned => owned_message(out, &making, &plain, oneofs.first()),
    }
}

/// How a borrowed message is read and written.
fn borrowed_message(
    out: &mut String,
    making: &Making<'_>,
    plain: &[FieldDescriptor],
    oneof: Option<&OneofDescriptor>,
) {
    let shape = making.shape;
    // What to look for, what is made of what was found, and how it is written.
    let (mut fields, mut set, mut put) = (Vec::new(), String::new(), Vec::new());
    let mut check = String::new();
    let mut slots = 0;
    for field in plain {
        let (of, number, kind) = (field.name(), field.number(), kind_of(field));
        let ty = making.rust(&kind);
        if field.is_list() {
            // Looked at now, so that a broken one is noticed.
            let list = if matches!(kind, Kind::Message(_)) {
                let is = ty.replace("<'a>", "");
                let is = format!("|v| {is}::decode(v).is_some()");
                writeln!(check, "        all(message, {number}, {is})?;").unwrap();
                "Repeated"
            } else {
                writeln!(check, "        all_numbers::<{ty}>(message, {number})?;").unwrap();
                "Numbers"
            };
            writeln!(set, "            {of}: {list}::In(message, {number}),").unwrap();
            put.push((number, format!("        self.{of}.encode(out, {number});")));
            continue;
        }
        let found = format!("found[{slots}]");
        slots += 1;
        let (value, reads) = read_value(&kind, &found);
        fields.push(format!("{value}({number}, false)"));
        if field.supports_presence() {
            let some = match kind {
                Kind::Bytes => format!("{found}.some()"),
                _ => format!("if {found}.there {{ Some({reads}) }} else {{ None }}"),
            };
            writeln!(set, "            {of}: {some},").unwrap();
            let put_it = put_value(shape, &kind, number, "v");
            put.push((
                number,
                format!("        if let Some(v) = self.{of} {{ {put_it} }}"),
            ));
        } else {
            writeln!(set, "            {of}: {reads},").unwrap();
            let put_it = put_unless_zero(&kind, number, &format!("self.{of}"));
            put.push((number, format!("        {put_it}")));
        }
    }
    if let Some(oneof) = oneof {
        let (of, ty) = (oneof.name(), oneof_name(oneof));
        let (mut arms, mut reads_it) = (String::new(), String::new());
        let first = oneof.fields().map(|field| field.number()).min().unwrap();
        let found = format!("found[{slots}]");
        slots += 1;
        for field in oneof.fields() {
            let (number, kind, variant) = (field.number(), kind_of(&field), camel(field.name()));
            let (value, reads) = read_value(&kind, &found);
            fields.push(format!("{value}({number}, true)"));
            let (reads, writes) = if is_empty(&kind) {
                (String::new(), format!(") => put_length(out, {number}, 0),"))
            } else {
                let put_it = put_value(shape, &kind, number, "v");
                (format!("({reads})"), format!("(v)) => {{ {put_it} }}"))
            };
            writeln!(
                reads_it,
                "                {number} => Some({ty}::{variant}{reads}),"
            )
            .unwrap();
            write!(arms, "\n            Some({ty}::{variant}{writes}").unwrap();
        }
        writeln!(
            set,
            "            {of}: match which {{\n{reads_it}                _ => None,\n            }},"
        )
        .unwrap();
        put.push((
            first,
            format!("        match self.{of} {{\n            None => {{}}{arms}\n        }}"),
        ));
    }

    let name = message_name(making.message);
    let life = if borrows(making.message) { "<'a>" } else { "" };
    writeln!(out, "\nimpl<'a> Message<'a> for {name}{life} {{").unwrap();
    writeln!(
        out,
        "    fn decode(message: &'a [u8]) -> Option<Self> {{\n        \
         const FIELDS: &[u16] = &[{}];\n        \
         let mut found = [Slot::default(); {slots}];\n        \
         let which = find(message, FIELDS, &mut found)?;\n{check}        \
         Some(Self {{\n{set}        }})\n    }}\n",
        fields.join(", ")
    )
    .unwrap();
    let put = in_order(put);
    writeln!(
        out,
        "    fn encode(&self, out: &mut Vec<u8>) {{\n{put}    }}\n}}"
    )
    .unwrap();
}

/// Fields in the order of their numbers, as other libraries write them.
fn in_order(mut put: Vec<(u32, String)>) -> String {
    put.sort();
    put.into_iter().map(|(_, line)| line + "\n").collect()
}

/// How an owned message is read and written: where each field goes, by its number and how
/// it is written, and what of it says something.
fn owned_message(
    out: &mut String,
    making: &Making<'_>,
    plain: &[FieldDescriptor],
    oneof: Option<&OneofDescriptor>,
) {
    let shape = making.shape;
    // `it` is a place for a value of this kind.
    let to = |kind: &Kind, it: &str| match kind {
        Kind::Enum(_) => format!("To::U32(&mut {it}.0)"),
        Kind::Message(_) => format!("To::Message({it})"),
        Kind::Bytes => format!("To::Bytes({it})"),
        Kind::String => format!("To::Text({it})"),
        Kind::Bool => format!("To::Bool({it})"),
        _ => format!("To::{}({it})", making.rust(kind).to_uppercase()),
    };
    // What `put_value` wants of a value that `v` refers to.
    let by = |kind: &Kind| match kind {
        Kind::Bytes | Kind::String | Kind::Message(_) | Kind::Enum(_) | Kind::Float => "v",
        _ => "*v",
    };
    let (mut places, mut put) = (String::new(), Vec::new());
    for field in plain {
        let (of, number, kind) = (field.name(), field.number(), kind_of(field));
        let (tag, place) = (number << 3 | wire(&kind), format!("self.{of}"));
        let is_message = matches!(kind, Kind::Message(_));
        if field.is_list() && is_message {
            let push = format!("{place}.push(Default::default())");
            writeln!(
                places,
                "            {tag} => {{ {push}; To::Message({place}.last_mut()?) }}"
            )
            .unwrap();
            let put_it = put_value(shape, &kind, number, "v");
            put.push((number, format!("        for v in &{place} {{ {put_it} }}")));
        } else if field.is_list() {
            // One by one, or all in one.
            let (all, ty) = (number << 3 | 2, making.rust(&kind));
            let many = format!("To::{}s(&mut {place})", ty.to_uppercase());
            writeln!(places, "            {tag} | {all} => {many},").unwrap();
            put.push((
                number,
                format!("        {ty}::put_all(out, {number}, &{place});"),
            ));
        } else if field.supports_presence() {
            let there = format!("{place}.get_or_insert_with(Default::default)");
            writeln!(places, "            {tag} => {},", to(&kind, &there)).unwrap();
            let put_it = put_value(shape, &kind, number, by(&kind));
            put.push((
                number,
                format!("        if let Some(v) = &{place} {{ {put_it} }}"),
            ));
        } else {
            let there = match kind {
                Kind::Enum(_) => place.clone(),
                _ => format!("&mut {place}"),
            };
            writeln!(places, "            {tag} => {},", to(&kind, &there)).unwrap();
            let value = match kind {
                Kind::Bytes => format!("&{place}"),
                _ => place,
            };
            let put_it = put_unless_zero(&kind, number, &value);
            put.push((number, format!("        {put_it}")));
        }
    }
    if let Some(oneof) = oneof {
        let place = format!("self.{}", oneof.name());
        let first = oneof.fields().map(|field| field.number()).min().unwrap();
        let mut arms = String::new();
        for field in oneof.fields() {
            let (number, kind) = (field.number(), kind_of(&field));
            let tag = number << 3 | wire(&kind);
            let variant = format!("{}::{}", oneof_name(oneof), camel(field.name()));
            if is_empty(&kind) {
                writeln!(
                    places,
                    "            {tag} => {{ {place} = Some({variant}); return None }}"
                )
                .unwrap();
                let nothing = format!("put_length(out, {number}, 0)");
                write!(arms, "\n            Some({variant}) => {nothing},").unwrap();
                continue;
            }
            writeln!(
                places,
                "            {tag} => {{\n                \
                 if !matches!({place}, Some({variant}(_))) {{ {place} = Some({variant}(Default::default())); }}\n                \
                 let Some({variant}(v)) = &mut {place} else {{ return None }};\n                \
                 {}\n            }}",
                to(&kind, "v")
            )
            .unwrap();
            let put_it = put_value(shape, &kind, number, by(&kind));
            write!(arms, "\n            Some({variant}(v)) => {{ {put_it} }}").unwrap();
        }
        put.push((
            first,
            format!("        match &{place} {{\n            None => {{}}{arms}\n        }}"),
        ));
    }
    let name = message_name(making.message);
    let last = making.message.fields().map(|field| field.number()).max();
    let (last, put) = (last.unwrap_or(0), in_order(put));
    writeln!(
        out,
        "\nimpl {name} {{\n    /// The highest number of a field, for `hs_proto::unknown`.\n    \
         pub const LAST: u32 = {last};\n}}\n\n\
         impl Owned for {name} {{\n    fn field(&mut self, tag: u32) -> Option<To<'_>> {{\n        \
         Some(match tag {{\n{places}            _ => return None,\n        }})\n    }}\n\n    \
         fn write(&self, out: &mut Vec<u8>) {{\n{put}    }}\n}}"
    )
    .unwrap();
}

fn all(file: &FileDescriptor) -> (Vec<MessageDescriptor>, Vec<EnumDescriptor>) {
    let pool = file.parent_pool();
    let here = |other: FileDescriptor| other.name() == file.name();
    let messages = pool
        .all_messages()
        .filter(|m| here(m.parent_file()))
        .collect();
    let enums = pool.all_enums().filter(|e| here(e.parent_file())).collect();
    (messages, enums)
}

fn header(slashes: &str, schema: &Schema, by: &str) -> String {
    let name = schema.file.name();
    format!("{slashes} Made from proto/{name} by `{by}`: change that, not this.\n")
}

/// The types for Rust. `by` is the command that makes them, for whoever opens the file.
pub fn rust(schema: &Schema, shape: Shape, by: &str) -> String {
    let mut out = header("//!", schema, by);
    let uses = match shape {
        Shape::Borrowed => {
            "use alloc::vec::Vec;\n\n\
             use hs_proto::{Message, Numbers, Repeated, Slot, all, all_numbers, begin, bytes, eight, end, find, four, number, put_bytes, put_fixed32, put_fixed64, put_i32, put_length, put_u64, signed, some_bytes, some_u64, unsigned};\n"
        }
        Shape::Owned => {
            "use alloc::string::String;\nuse alloc::vec::Vec;\n\n\
             use hs_proto::{Number, Owned, To, put_bytes, put_fixed32, put_fixed64, put_i32, put_length, put_message, put_u64, some_bytes, some_u64, unsigned};\n"
        }
    };
    write!(
        out,
        "\n#![allow(missing_docs, clippy::all, unused_imports, unused_variables, unused_mut)]\n\n{uses}"
    )
    .unwrap();
    let (messages, enums) = all(&schema.file);
    enums.iter().for_each(|of| rust_enum(&mut out, schema, of));
    for message in messages.iter().filter(|m| m.fields().len() > 0) {
        rust_message(&mut out, schema, shape, message);
    }
    out
}

fn lower_camel(snake: &str) -> String {
    let name = camel(snake);
    name[..1].to_lowercase() + &name[1..]
}

/// The same for JavaScript: for each message its fields by number, as
/// `[name, type]`, with `[]` around the type of a repeated one, and for each
/// enumeration its values by name. Only these messages and what is in them, or all if
/// there are none here.
pub fn javascript(schema: &Schema, only: &[&str], by: &str) -> String {
    let mut out = header("//", schema, by);
    out += "// proto.js reads and writes messages with it.\n";
    let (messages, enums) = all(&schema.file);
    let wanted: Vec<_> = messages
        .iter()
        .filter(|message| only.is_empty() || only.contains(&message.name()))
        .collect();
    let used = |of: &EnumDescriptor| only.is_empty() || wanted.iter().any(|m| has(m, of));
    for of in enums.into_iter().filter(used) {
        let values = of.values().map(|v| format!("{}: {}", v.name(), v.number()));
        let values = values.collect::<Vec<_>>().join(", ");
        writeln!(out, "export const {} = {{ {values} }};", enum_name(&of)).unwrap();
    }
    // Those that others are made of come first.
    let mut done: Vec<String> = Vec::new();
    fn put(out: &mut String, done: &mut Vec<String>, message: &MessageDescriptor) {
        let name = message_name(message);
        if done.contains(&name) {
            return;
        }
        done.push(name.clone());
        let mut fields = Vec::new();
        for field in message.fields() {
            let ty = match field.kind() {
                Kind::Message(inner) => {
                    put(out, done, &inner);
                    message_name(&inner)
                }
                Kind::Bytes => "\"bytes\"".into(),
                Kind::String => "\"text\"".into(),
                Kind::Bool => "\"bool\"".into(),
                Kind::Sint32 => "\"signed\"".into(),
                Kind::Float => "\"float\"".into(),
                Kind::Fixed32 => "\"fixed\"".into(),
                Kind::Uint32 | Kind::Uint64 | Kind::Enum(_) => "\"number\"".into(),
                other => panic!("{other:?} is not in proto.js: add it there first"),
            };
            let ty = if field.is_list() {
                format!("[{ty}]")
            } else {
                ty
            };
            // Written also if it is zero: whoever reads can tell it from none.
            let kept = if field.supports_presence() { ", 1" } else { "" };
            fields.push(format!(
                "{}: [\"{}\", {ty}{kept}]",
                field.number(),
                lower_camel(field.name())
            ));
        }
        let fields = if fields.is_empty() {
            "{}".into()
        } else {
            format!("{{ {} }}", fields.join(", "))
        };
        writeln!(out, "export const {name} = {fields};").unwrap();
    }
    wanted
        .iter()
        .for_each(|message| put(&mut out, &mut done, message));
    out
}

/// Whether an enumeration is in a message, or in one that is in it.
fn has(message: &MessageDescriptor, of: &EnumDescriptor) -> bool {
    message.fields().any(|field| match field.kind() {
        Kind::Enum(this) => this == *of,
        Kind::Message(inner) => has(&inner, of),
        _ => false,
    })
}

/// Every file that is made here, and what is in it.
pub fn made() -> Vec<(PathBuf, String)> {
    let by = "cargo run -p hs-proto-gen";
    let (app, cluster) = (read("app.proto"), read("cluster.proto"));
    let access = read("access.proto");
    let camera = read("camera.proto");
    let look = read("look.proto");
    // One with everything in it that there can be, for the tests.
    let every = Schema::read(&root().join("tools/proto-gen/tests"), "every.proto");
    let to = |path: &str| root().join(path);
    let borrowed = |schema: &Schema| rust(schema, Shape::Borrowed, by);
    vec![
        (to("crates/hs-proto/src/app.rs"), borrowed(&app)),
        (to("crates/hs-proto/src/cluster.rs"), borrowed(&cluster)),
        (to("crates/hs-proto/src/access.rs"), borrowed(&access)),
        (
            to("crates/hs-camera/src/messages.rs"),
            rust(&camera, Shape::Owned, by),
        ),
        (
            to("crates/hs-look/src/messages.rs"),
            rust(&look, Shape::Owned, by),
        ),
        (
            to("web/camera-app/messages.js"),
            javascript(&camera, &["Request", "Answer"], by),
        ),
        (
            to("web/bootstrap/www/messages.js"),
            javascript(&app, &[], by),
        ),
        (
            to("web/bootstrap/www/access-messages.js"),
            javascript(&access, &["Signed", "Admins", "Access", "Pass"], by),
        ),
        (
            to("tools/proto-gen/tests/every/borrowed.rs"),
            borrowed(&every),
        ),
        (
            to("tools/proto-gen/tests/every/owned.rs"),
            rust(&every, Shape::Owned, by),
        ),
        (
            to("web/bootstrap/tests/every.js"),
            javascript(&every, &["Every"], by),
        ),
    ]
}

/// Writes the files.
///
/// # Panics
///
/// If one cannot be written.
pub fn write(made: Vec<(PathBuf, String)>) {
    for (path, content) in made {
        std::fs::write(&path, content).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        println!("{}", path.canonicalize().unwrap_or(path).display());
    }
}

/// For a test: that the files are what would be written now.
///
/// # Panics
///
/// If one is not.
pub fn check(made: Vec<(PathBuf, String)>) {
    for (path, content) in made {
        let there = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            there == content,
            "{} is not what its description says: make it again, by the command in its first line",
            path.display()
        );
    }
}
