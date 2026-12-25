//! Prints messages with anything in them, each as its bytes in hexadecimal and in
//! JSON, for `web/bootstrap/tests/proto.mjs`.

use hs_proto_gen::anything::{Dice, random};
use hs_proto_gen::{Schema, root};
use prost_reflect::SerializeOptions;
use prost_reflect::prost::Message as _;

fn main() {
    let every = Schema::read(&root().join("tools/proto-gen/tests"), "every.proto");
    let files = [hs_proto_gen::read("app.proto"), every];
    let mut dice = Dice(0x1234_5678_9abc_def1);
    // Every field, and enumerations as numbers: as proto.js has them.
    let options = SerializeOptions::new()
        .use_enum_numbers(true)
        .stringify_64_bit_integers(false);
    for name in ["Request", "Answer", "Every"] {
        let mut all = files.iter().flat_map(|of| of.file.messages());
        let of = all.find(|m| m.name() == name).expect("there");
        for _ in 0..2_000 {
            let message = random(&of, &mut dice);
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
