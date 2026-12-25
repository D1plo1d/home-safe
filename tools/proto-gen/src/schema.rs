//! Reads a description, with what is said in it about each thing.

use std::collections::HashMap;
use std::path::Path;

use prost_reflect::{DescriptorPool, FileDescriptor, MessageDescriptor};
use protobuf::Message as _;

/// A file in `proto/`.
#[derive(Clone, Debug)]
pub struct Schema {
    /// What is in it.
    pub file: FileDescriptor,
    /// What stands in front of something: of `Standing.State.ALONE`, say.
    comments: HashMap<String, Vec<String>>,
}

impl Schema {
    /// Reads the file with this name.
    ///
    /// # Panics
    ///
    /// If it is not a description, or one of messages that `hs-proto` cannot have.
    pub fn read(directory: &Path, name: &str) -> Self {
        let path = directory.join(name);
        let text = std::fs::read_to_string(&path);
        let text = text.unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let mut parser = protobuf_parse::Parser::new();
        parser.pure().include(directory).input(&path);
        let files = parser.file_descriptor_set();
        let files = files.unwrap_or_else(|e| panic!("{}: {e:?}", path.display()));
        let files = files.write_to_bytes().expect("room for it");
        let pool = DescriptorPool::decode(&files[..]).expect("a description that was read");
        let file = pool.get_file_by_name(name).expect("the file just read");
        for message in file.messages() {
            not_in_itself(&message, &mut Vec::new());
        }
        let comments = comments(&text);
        Self { file, comments }
    }

    /// What is said about something, by its name without the package.
    pub(crate) fn about(&self, name: &str) -> &[String] {
        self.comments.get(name).map_or(&[], Vec::as_slice)
    }

    /// A name without the package.
    pub(crate) fn short<'a>(&self, full_name: &'a str) -> &'a str {
        let name = full_name.strip_prefix(self.file.package_name());
        name.expect("a name of this file").trim_start_matches('.')
    }
}

/// A message in itself could be so deep that reading it takes all of a chip's stack.
fn not_in_itself(message: &MessageDescriptor, within: &mut Vec<String>) {
    let name = message.full_name().to_owned();
    assert!(!within.contains(&name), "{name} is in itself");
    within.push(name);
    for field in message.fields() {
        if let Some(inner) = field.kind().as_message() {
            not_in_itself(inner, within);
        }
    }
    within.pop();
}

/// The lines right above each message, field, enumeration and value. (The parser passes
/// over them.) A declaration has to be on one line, up to its `{` if it has one.
fn comments(text: &str) -> HashMap<String, Vec<String>> {
    let mut all = HashMap::new();
    // The names of what we are in. A oneof has none: its fields are the message's.
    let mut within: Vec<Option<&str>> = Vec::new();
    let mut above: Vec<String> = Vec::new();
    for line in text.lines().map(str::trim) {
        if let Some(comment) = line.strip_prefix("//") {
            above.push(comment.trim().to_owned());
            continue;
        }
        let line = line.split("//").next().unwrap_or("");
        let mut words = line.split(|c: char| !c.is_alphanumeric() && c != '_');
        let opens = match (words.next(), words.next()) {
            (Some("message" | "enum"), name) if line.contains('{') => Some(name),
            (Some("oneof"), _) if line.contains('{') => Some(None),
            _ => None,
        };
        let name = match (opens, line.split_once('=')) {
            (Some(name), _) => name,
            (None, Some((before, _))) => before.split_whitespace().last(),
            (None, None) => None,
        };
        let above = std::mem::take(&mut above);
        if let Some(name) = name
            && !above.is_empty()
        {
            let names: Vec<_> = within.iter().flatten().copied().chain([name]).collect();
            all.insert(names.join("."), above);
        }
        if let Some(name) = opens {
            within.push(name);
        }
        if line.contains('}') {
            within.pop();
        }
    }
    all
}
