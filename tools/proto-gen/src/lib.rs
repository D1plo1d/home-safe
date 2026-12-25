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

fn rust_type(kind: &Kind) -> String {
    match kind {
        Kind::Bool => "bool".into(),
        Kind::Uint32 | Kind::Fixed32 => "u32".into(),
        Kind::Uint64 | Kind::Fixed64 => "u64".into(),
        Kind::Bytes => "&'a [u8]".into(),
        Kind::String => "&'a str".into(),
        Kind::Enum(of) => enum_name(of),
        Kind::Message(message) => {
            message_name(message) + if borrows(message) { "<'a>" } else { "" }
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
        Kind::Fixed32 => ("fixed", format!("{v}.number as u32")),
        Kind::Fixed64 => ("fixed", format!("{v}.number")),
        Kind::Enum(of) => ("number", format!("{}({v}.number as u32)", enum_name(of))),
        Kind::Bytes => ("bytes", format!("{v}.bytes")),
        Kind::String => ("bytes", format!("crate::text({v}.bytes)?")),
        Kind::Message(message) => {
            let name = message_name(message);
            ("bytes", format!("{name}::decode({v}.bytes)?"))
        }
        _ => unreachable!(),
    }
}

/// Writes `value`, whatever it is.
fn put_value(kind: &Kind, number: u32, value: &str) -> String {
    match kind {
        Kind::Bool | Kind::Uint32 => format!("put_u64(out, {number}, u64::from({value}));"),
        Kind::Uint64 => format!("put_u64(out, {number}, {value});"),
        Kind::Fixed32 => format!("put_fixed32(out, {number}, {value});"),
        Kind::Fixed64 => format!("put_fixed64(out, {number}, {value});"),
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
        Kind::Fixed32 | Kind::Fixed64 => format!("if {value} != 0 {{ {put} }}"),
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
            .any(|field| rust_type(&kind_of(field)).contains("'a"));
        let life = if borrowed { "<'a>" } else { "" };
        writeln!(out, "\n/// What `{name}::{}` is one of.", oneof.name()).unwrap();
        writeln!(out, "#[derive(Clone, Copy, Debug, PartialEq)]").unwrap();
        writeln!(out, "pub enum {}{life} {{", oneof_name(&oneof)).unwrap();
        let mut numbers = String::new();
        for field in fields {
            doc(out, "    ", &file, field.path());
            let (variant, kind) = (camel(field.name()), kind_of(&field));
            let (name, number) = (field.name().to_uppercase(), field.number());
            writeln!(numbers, "    pub const {name}: u32 = {number};").unwrap();
            if is_empty(&kind) {
                writeln!(out, "    {variant},").unwrap();
            } else {
                writeln!(out, "    {variant}({}),", rust_type(&kind)).unwrap();
            }
        }
        writeln!(out, "}}").unwrap();
        // For what is written without being there as a whole.
        let ty = oneof_name(&oneof);
        let any = if life.is_empty() { "" } else { "<'_>" };
        writeln!(out, "\nimpl {ty}{any} {{\n{numbers}}}").unwrap();
    }

    writeln!(out).unwrap();
    doc(out, "", &file, message.path());
    writeln!(out, "#[derive(Clone, Copy, Debug, Default, PartialEq)]").unwrap();
    writeln!(out, "pub struct {name}{life} {{").unwrap();
    // What to look for, what is made of what was found, and how it is written.
    let (mut fields, mut set, mut put) = (Vec::new(), String::new(), Vec::new());
    let mut check = String::new();
    let mut plain: Vec<_> = message.fields().filter(|field| !in_oneof(field)).collect();
    plain.sort_by_key(FieldDescriptor::number);
    let mut slots = 0;
    for field in plain {
        doc(out, "    ", &file, field.path());
        let (of, number, kind) = (field.name(), field.number(), kind_of(&field));
        let ty = rust_type(&kind);
        if field.cardinality() == Cardinality::Repeated {
            assert!(
                matches!(kind, Kind::Message(_)),
                "repeated {ty} is not in hs-proto"
            );
            writeln!(out, "    pub {of}: Repeated<'a, {ty}>,").unwrap();
            // Looked at now, so that a broken one is noticed.
            let is = ty.replace("<'a>", "");
            let is = format!("|v| {is}::decode(v).is_some()");
            writeln!(check, "        all(message, {number}, {is})?;").unwrap();
            writeln!(set, "            {of}: Repeated::In(message, {number}),").unwrap();
            put.push((number, format!("        self.{of}.encode(out, {number});")));
            continue;
        }
        let found = format!("found[{slots}]");
        slots += 1;
        let (value, reads) = read_value(&kind, &found);
        fields.push(format!("{value}({number}, false)"));
        if field.supports_presence() {
            writeln!(out, "    pub {of}: Option<{ty}>,").unwrap();
            let some = match kind {
                Kind::Bytes => format!("{found}.some()"),
                _ => format!("if {found}.there {{ Some({reads}) }} else {{ None }}"),
            };
            writeln!(set, "            {of}: {some},").unwrap();
            let put_it = put_value(&kind, number, "v");
            put.push((
                number,
                format!("        if let Some(v) = self.{of} {{ {put_it} }}"),
            ));
        } else {
            writeln!(out, "    pub {of}: {ty},").unwrap();
            writeln!(set, "            {of}: {reads},").unwrap();
            let put_it = put_unless_zero(&kind, number, &format!("self.{of}"));
            put.push((number, format!("        {put_it}")));
        }
    }
    let oneofs = oneofs(message);
    assert!(
        oneofs.len() < 2,
        "hs-proto has room for one oneof in a message"
    );
    for oneof in oneofs {
        let (of, ty) = (oneof.name(), oneof_name(&oneof));
        let life = if oneof
            .fields()
            .any(|f| rust_type(&kind_of(&f)).contains("'a"))
        {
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
                let put_it = put_value(&kind, number, "v");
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
    writeln!(out, "}}").unwrap();
    // In the order of their numbers, as other libraries do.
    put.sort();
    let put: String = put.into_iter().map(|(_, line)| line + "\n").collect();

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
         #![allow(missing_docs, clippy::all, unused_imports, unused_variables, unused_mut)]\n\n\
         use alloc::vec::Vec;\n\n\
         use crate::{{Slot, Message, Repeated, all, begin, bytes, end, find, fixed, number, put_bytes, put_fixed32, put_fixed64, put_length, put_u64, some_bytes, some_u64}};\n"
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
    let (app, cluster) = (read("app.proto"), read("cluster.proto"));
    let to = |path: &str| root().join(path);
    vec![
        (to("crates/hs-proto/src/app.rs"), rust(&app)),
        (to("crates/hs-proto/src/cluster.rs"), rust(&cluster)),
        (to("web/bootstrap/www/messages.js"), javascript(&app)),
    ]
}
