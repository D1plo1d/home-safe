//! Makes the message types of Rust (`hs-proto`) and JavaScript (the bootstrap page)
//! from the descriptions in `proto/`.
//!
//! Both are small on purpose: what the messages share is written by hand
//! (`crates/hs-proto/src/lib.rs`, and `web/bootstrap/www/proto.js`), and what is
//! made here says no more than which field is what.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use prost_reflect::{
    Cardinality, DescriptorPool, EnumDescriptor, FieldDescriptor, FileDescriptor, Kind,
    MessageDescriptor, OneofDescriptor,
};

/// The top of the repository.
pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Reads a description in `proto/`.
///
/// # Panics
///
/// If it is not one.
pub fn read(name: &str) -> FileDescriptor {
    let mut compiler = protox::Compiler::new([root().join("proto")]).expect("proto/ is there");
    compiler.include_source_info(true);
    compiler.open_file(name).unwrap_or_else(|e| panic!("{e}"));
    let pool = DescriptorPool::from_file_descriptor_set(compiler.file_descriptor_set());
    let pool = pool.expect("a description that was compiled");
    pool.get_file_by_name(name).expect("the file just read")
}

const FROM: &str = "Made from proto/";

/// What stands in front of something in its file.
fn comment(file: &FileDescriptor, path: &[i32]) -> Vec<String> {
    let info = file.file_descriptor_proto().source_code_info.as_ref();
    let mut places = info.iter().flat_map(|info| &info.location);
    let place = places.find(|place| place.path == path);
    let text = place.map_or("", |place| place.leading_comments());
    text.lines().map(|line| line.trim().to_owned()).collect()
}

fn doc(out: &mut String, indent: &str, file: &FileDescriptor, path: &[i32]) {
    for line in comment(file, path) {
        writeln!(
            out,
            "{indent}///{}{line}",
            if line.is_empty() { "" } else { " " }
        )
        .unwrap();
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
            || match field.kind() {
                Kind::Bytes | Kind::String => true,
                Kind::Message(message) => borrows(&message),
                _ => false,
            }
    })
}

fn rust_type(kind: &Kind) -> String {
    match kind {
        Kind::Bool => "bool".into(),
        Kind::Uint32 => "u32".into(),
        Kind::Uint64 => "u64".into(),
        Kind::Bytes => "&'a [u8]".into(),
        Kind::String => "&'a str".into(),
        Kind::Enum(of) => enum_name(of),
        Kind::Message(message) => {
            message_name(message) + if borrows(message) { "<'a>" } else { "" }
        }
        other => panic!("{other:?} is not in crates/hs-proto: add it there first"),
    }
}

/// Reads a value of this type from `v`, and what `Value` it has to be.
fn read_value(kind: &Kind) -> (&'static str, String) {
    match kind {
        Kind::Bool => ("Number", "v != 0".into()),
        Kind::Uint32 => ("Number", "v as u32".into()),
        Kind::Uint64 => ("Number", "v".into()),
        Kind::Enum(of) => ("Number", format!("{}(v as u32)", enum_name(of))),
        Kind::Bytes => ("Bytes", "v".into()),
        Kind::String => ("Bytes", "crate::text(v)?".into()),
        Kind::Message(message) => ("Bytes", format!("{}::decode(v)?", message_name(message))),
        _ => unreachable!(),
    }
}

/// Writes `value`, whatever it is.
fn put_value(kind: &Kind, number: u32, value: &str) -> String {
    match kind {
        Kind::Bool | Kind::Uint32 => format!("put_u64(out, {number}, u64::from({value}));"),
        Kind::Uint64 => format!("put_u64(out, {number}, {value});"),
        Kind::Enum(_) => format!("put_u64(out, {number}, u64::from({value}.0));"),
        Kind::Bytes => format!("put_bytes(out, {number}, {value});"),
        Kind::String => format!("put_bytes(out, {number}, {value}.as_bytes());"),
        Kind::Message(_) => {
            format!("let at = begin(out, {number}); {value}.encode(out); end(out, at);")
        }
        _ => unreachable!(),
    }
}

/// Writes a field without presence: not if it is zero or empty.
fn put_unless_zero(kind: &Kind, number: u32, value: &str) -> String {
    let put = put_value(kind, number, value);
    match kind {
        Kind::Bytes | Kind::String => put.replace("put_bytes(", "some_bytes("),
        _ => put.replace("put_u64(", "some_u64("),
    }
}

fn rust_enum(out: &mut String, of: &EnumDescriptor) {
    let (file, name) = (of.parent_file(), enum_name(of));
    writeln!(out).unwrap();
    doc(out, "", &file, of.path());
    writeln!(out, "#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]").unwrap();
    writeln!(out, "pub struct {name}(pub u32);\n\nimpl {name} {{").unwrap();
    for value in of.values() {
        doc(out, "    ", &file, value.path());
        let (value, number) = (value.name(), value.number());
        writeln!(out, "    pub const {value}: Self = Self({number});").unwrap();
    }
    writeln!(out, "}}").unwrap();
}

fn rust_message(out: &mut String, message: &MessageDescriptor) {
    let (file, name) = (message.parent_file(), message_name(message));
    let life = if borrows(message) { "<'a>" } else { "" };
    for oneof in oneofs(message) {
        let fields: Vec<_> = oneof.fields().collect();
        let borrowed = fields
            .iter()
            .any(|field| rust_type(&field.kind()).contains("'a"));
        let life = if borrowed { "<'a>" } else { "" };
        writeln!(out, "\n/// What `{name}::{}` is one of.", oneof.name()).unwrap();
        writeln!(out, "#[derive(Clone, Copy, Debug, PartialEq)]").unwrap();
        writeln!(out, "pub enum {}{life} {{", oneof_name(&oneof)).unwrap();
        for field in fields {
            doc(out, "    ", &file, field.path());
            let (variant, kind) = (camel(field.name()), field.kind());
            if is_empty(&kind) {
                writeln!(out, "    {variant},").unwrap();
            } else {
                writeln!(out, "    {variant}({}),", rust_type(&kind)).unwrap();
            }
        }
        writeln!(out, "}}").unwrap();
    }

    writeln!(out).unwrap();
    doc(out, "", &file, message.path());
    writeln!(out, "#[derive(Clone, Copy, Debug, Default, PartialEq)]").unwrap();
    writeln!(out, "pub struct {name}{life} {{").unwrap();
    let (mut read, mut put, mut lists) = (String::new(), Vec::new(), String::new());
    let mut plain: Vec<_> = message.fields().filter(|field| !in_oneof(field)).collect();
    plain.sort_by_key(FieldDescriptor::number);
    for field in plain {
        doc(out, "    ", &file, field.path());
        let (of, number, kind) = (field.name(), field.number(), field.kind());
        let ty = rust_type(&kind);
        let (value, reads) = read_value(&kind);
        let has_presence = field.supports_presence();
        if field.cardinality() == Cardinality::Repeated {
            assert!(
                matches!(kind, Kind::Message(_)),
                "repeated {ty} is not in hs-proto"
            );
            writeln!(out, "    pub {of}: Repeated<'a, {ty}>,").unwrap();
            writeln!(lists, "            {of}: Repeated::In(bytes, {number}),").unwrap();
            // Looked at now, so that a broken one is noticed.
            writeln!(
                read,
                "                ({number}, Value::Bytes(v)) => {{ {reads}; }}"
            )
            .unwrap();
            put.push((number, format!("        self.{of}.encode(out, {number});")));
        } else if has_presence {
            writeln!(out, "    pub {of}: Option<{ty}>,").unwrap();
            writeln!(
                read,
                "                ({number}, Value::{value}(v)) => m.{of} = Some({reads}),"
            )
            .unwrap();
            let put_it = put_value(&kind, number, "v");
            put.push((
                number,
                format!("        if let Some(v) = self.{of} {{ {put_it} }}"),
            ));
        } else {
            writeln!(out, "    pub {of}: {ty},").unwrap();
            writeln!(
                read,
                "                ({number}, Value::{value}(v)) => m.{of} = {reads},"
            )
            .unwrap();
            let put_it = put_unless_zero(&kind, number, &format!("self.{of}"));
            put.push((number, format!("        {put_it}")));
        }
    }
    for oneof in oneofs(message) {
        let (of, ty) = (oneof.name(), oneof_name(&oneof));
        let life = if oneof.fields().any(|f| rust_type(&f.kind()).contains("'a")) {
            "<'a>"
        } else {
            ""
        };
        writeln!(
            out,
            "    /// `None`: nothing, or something that is not known."
        )
        .unwrap();
        writeln!(out, "    pub {of}: Option<{ty}{life}>,").unwrap();
        let mut arms = String::new();
        let first = oneof.fields().map(|field| field.number()).min().unwrap();
        for field in oneof.fields() {
            let (number, kind, variant) = (field.number(), field.kind(), camel(field.name()));
            if is_empty(&kind) {
                writeln!(
                    read,
                    "                ({number}, Value::Bytes(_)) => m.{of} = Some({ty}::{variant}),"
                )
                .unwrap();
                write!(
                    arms,
                    "\n            Some({ty}::{variant}) => put_length(out, {number}, 0),"
                )
                .unwrap();
            } else {
                let (value, reads) = read_value(&kind);
                writeln!(read, "                ({number}, Value::{value}(v)) => m.{of} = Some({ty}::{variant}({reads})),").unwrap();
                write!(
                    arms,
                    "\n            Some({ty}::{variant}(v)) => {{ {} }}",
                    put_value(&kind, number, "v")
                )
                .unwrap();
            }
        }
        put.push((
            first,
            format!("        match self.{of} {{\n            None => {{}}{arms}\n        }}"),
        ));
    }
    writeln!(out, "}}").unwrap();
    // In the order of their numbers, as other libraries do.
    put.sort();
    let put: String = put.into_iter().map(|(_, line)| line + "\n").collect();

    writeln!(out, "\nimpl<'a> Message<'a> for {name}{life} {{").unwrap();
    writeln!(out, "    fn decode(bytes: &'a [u8]) -> Option<Self> {{").unwrap();
    let mutable = if read.is_empty() { "" } else { "mut " };
    if lists.is_empty() {
        writeln!(out, "        let {mutable}m = Self::default();").unwrap();
    } else {
        writeln!(
            out,
            "        let {mutable}m = Self {{\n{lists}            ..Self::default()\n        }};"
        )
        .unwrap();
    }
    writeln!(out, "        let mut fields = Fields::new(bytes);").unwrap();
    writeln!(out, "        for field in &mut fields {{\n            match field {{\n{read}                _ => {{}}\n            }}\n        }}").unwrap();
    writeln!(out, "        fields.whole().then_some(m)\n    }}\n").unwrap();
    writeln!(
        out,
        "    fn encode(&self, out: &mut Vec<u8>) {{\n{put}    }}\n}}"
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

/// The types for Rust.
pub fn rust(file: &FileDescriptor) -> String {
    let name = file.name();
    let mut out = format!(
        "//! {FROM}{name} by `cargo run -p hs-proto-gen`: change that, not this.\n\n\
         #![allow(missing_docs, clippy::all, unused_imports, unused_mut)]\n\n\
         use alloc::vec::Vec;\n\n\
         use crate::{{Fields, Message, Repeated, Value, begin, end, put_bytes, put_length, put_u64, some_bytes, some_u64}};\n"
    );
    let (messages, enums) = all(file);
    enums.iter().for_each(|of| rust_enum(&mut out, of));
    let messages = messages.iter().filter(|message| message.fields().len() > 0);
    messages.for_each(|message| rust_message(&mut out, message));
    out
}

fn lower_camel(snake: &str) -> String {
    let name = camel(snake);
    name[..1].to_lowercase() + &name[1..]
}

/// The same for JavaScript: for each message its fields by number, as
/// `[name, type]`, with `[]` around the type of a repeated one, and for each
/// enumeration its values by name.
pub fn javascript(file: &FileDescriptor) -> String {
    let mut out = format!(
        "// {FROM}{} by `cargo run -p hs-proto-gen`: change that, not this.\n\
         // proto.js reads and writes messages with it.\n",
        file.name()
    );
    let (messages, enums) = all(file);
    for of in enums {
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
                _ => "\"number\"".into(),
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
    messages
        .iter()
        .for_each(|message| put(&mut out, &mut done, message));
    out
}

/// Every file that is made, and what is in it.
pub fn made() -> Vec<(PathBuf, String)> {
    let app = read("app.proto");
    vec![
        (root().join("crates/hs-proto/src/app.rs"), rust(&app)),
        (
            root().join("web/bootstrap/www/messages.js"),
            javascript(&app),
        ),
    ]
}
