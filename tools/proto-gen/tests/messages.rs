//! What is made is what the descriptions say, and Rust reads and writes messages as
//! another library does.

mod common;

use common::{Dice, random};
use hs_proto::app::{Answer, Request, RequestAsk};
use hs_proto::cluster::{
    File, Hello, Kept, Keys, LedgerMessage, Packet, PeerMessage, RecordsMessage, ShardMessage,
    Update,
};
use hs_proto::{Fields, Message};
use prost_reflect::MessageDescriptor;
use prost_reflect::prost::Message as _;

fn message(name: &str) -> MessageDescriptor {
    let files = ["app.proto", "cluster.proto"].map(hs_proto_gen::read);
    let mut all = files.iter().flat_map(|file| file.messages());
    all.find(|message| message.name() == name).expect("there")
}

#[test]
fn the_files_made_are_the_newest() {
    for (path, content) in hs_proto_gen::made() {
        let there = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            there == content,
            "{} is not what proto/ says: run `cargo run -p hs-proto-gen`",
            path.display()
        );
    }
}

/// Reads what the other library wrote, writes it, and has the other read that.
macro_rules! same {
    ($type:ident, $times:expr) => {{
        let of = message(stringify!($type));
        let mut dice = Dice(0x9e37_79b9_7f4a_7c15);
        for _ in 0..$times {
            let theirs = random(&of, &mut dice);
            let bytes = theirs.encode_to_vec();
            let ours = $type::decode(&bytes).expect("a message");
            let again = ours.to_bytes();
            // They write it as we do. So they read in it what they wrote.
            assert!(again == bytes, "{again:02x?}\n{bytes:02x?}");
            assert_eq!($type::decode(&again), Some(ours));
        }
    }};
}

#[test]
fn rust_agrees_with_another_library() {
    same!(Request, 20_000);
    same!(Answer, 20_000);
}

/// What devices say to each other, and what is in the messages in them that are only
/// read by whoever they are for.
#[test]
fn so_it_does_for_what_devices_say() {
    same!(PeerMessage, 20_000);
    same!(Hello, 1_000);
    same!(Update, 2_000);
    same!(Kept, 2_000);
    same!(ShardMessage, 10_000);
    same!(File, 5_000);
    same!(Keys, 2_000);
    same!(Packet, 2_000);
    same!(RecordsMessage, 2_000);
    same!(LedgerMessage, 10_000);
}

#[test]
fn fields_that_are_not_known_are_skipped() {
    let mut bytes = vec![];
    // Of each kind there is: a number, eight bytes, some bytes, four bytes.
    bytes.extend_from_slice(&[0xf8, 0x7f, 0x05, 0xf9, 0x7f, 1, 2, 3, 4, 5, 6, 7, 8]);
    bytes.extend_from_slice(&[0xfa, 0x7f, 2, 9, 9, 0xfd, 0x7f, 1, 2, 3, 4]);
    assert_eq!(Request::decode(&bytes), Some(Request::default()));
    bytes.extend_from_slice(&[0x90, 1, 3]);
    let ask = Request::decode(&bytes).and_then(|request| request.ask);
    assert_eq!(ask, Some(RequestAsk::Switch(hs_proto::app::How::TOGGLE)));
}

#[test]
fn nonsense_is_refused_and_never_panics() {
    // A field that ends too early, a length of more than there is, a number that
    // does not end or is too large, a group, field zero, text that is none.
    let of = |bytes: &[u8]| Request::decode(bytes).is_some();
    assert!(!of(&[0x90]) && !of(&[0x90, 1]) && !of(&[0x82, 1, 1]));
    assert!(!of(&[0xba, 1, 0xff, 0xff, 0xff, 0xff, 0x0f, 0]));
    assert!(!of(&[
        0x90, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2
    ]));
    assert!(!of(&[0x83, 1]) && !of(&[0x02, 0]));
    assert!(!of(&[0xaa, 1, 4, 0x12, 2, 0xc3, 0x28]));

    let (request, answer) = (message("Request"), message("Answer"));
    let mut dice = Dice(7);
    for i in 0..40_000 {
        let of = if i % 2 == 0 { &request } else { &answer };
        let mut bytes = random(of, &mut dice).encode_to_vec();
        for _ in 0..dice.roll(3) {
            if !bytes.is_empty() {
                let at = dice.roll(bytes.len() as u64) as usize;
                bytes[at] = dice.roll(256) as u8;
            }
        }
        bytes.truncate(dice.roll(bytes.len() as u64 + 1) as usize);
        // Whatever is taken for a message can be written and read again.
        if let Some(read) = Request::decode(&bytes) {
            assert_eq!(Request::decode(&read.to_bytes()), Some(read));
        }
        if let Some(read) = Answer::decode(&bytes) {
            assert_eq!(Answer::decode(&read.to_bytes()), Some(read));
        }
    }
}

/// What tells messages from what is not one (docs/protocols/app.md).
#[test]
fn a_request_begins_with_80_or_more() {
    let mut dice = Dice(11);
    for _ in 0..2_000 {
        let bytes = random(&message("Request"), &mut dice).encode_to_vec();
        assert!(bytes.first().is_none_or(|&first| first >= 0x80));
    }
    // And one byte 01, which older devices answer with, is no message.
    let mut fields = Fields::new(&[1]);
    assert!(fields.next().is_none() && !fields.whole());
}
