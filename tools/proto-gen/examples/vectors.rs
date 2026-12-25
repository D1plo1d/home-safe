//! Prints messages with anything in them, each as its bytes in hexadecimal and in
//! JSON, for `web/bootstrap/tests/proto.mjs`.

#[path = "../tests/common/mod.rs"]
mod common;

use prost_reflect::SerializeOptions;
use prost_reflect::prost::Message as _;

fn main() {
    let file = hs_proto_gen::read("app.proto");
    let mut dice = common::Dice(0x1234_5678_9abc_def1);
    // Every field, and enumerations as numbers: as proto.js has them.
    let options = SerializeOptions::new()
        .use_enum_numbers(true)
        .stringify_64_bit_integers(false);
    for name in ["Request", "Answer"] {
        let of = file.messages().find(|m| m.name() == name).expect("there");
        for _ in 0..2_000 {
            let message = common::random(&of, &mut dice);
            let bytes = message.encode_to_vec();
            let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            let mut json = Vec::new();
            let mut to = serde_json::Serializer::new(&mut json);
            message
                .serialize_with_options(&mut to, &options)
                .expect("JSON");
            println!("{name} {hex} {}", String::from_utf8(json).expect("text"));
        }
    }
}
