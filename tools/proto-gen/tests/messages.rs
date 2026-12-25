//! What is made is what the descriptions say, and Rust reads and writes messages as
//! another library does.

extern crate alloc;

/// `every.proto` as both kinds of types.
#[allow(dead_code)]
mod every {
    #[rustfmt::skip]
    pub mod borrowed;
    #[rustfmt::skip]
    pub mod owned;
}

use every::{borrowed, owned};
use hs_proto::app::{Answer, Request, RequestAsk};
use hs_proto::cluster::{
    File, Hello, Kept, Keys, LedgerMessage, Packet, PeerMessage, RecordsMessage, ShardMessage,
    Update,
};
use hs_proto::{Fields, Message, Numbers, unknown};
use hs_proto_gen::anything::{Dice, random};
use hs_proto_gen::{Schema, root};
use prost_reflect::MessageDescriptor;
use prost_reflect::prost::Message as _;

fn message(name: &str) -> MessageDescriptor {
    let every = Schema::read(&root().join("tools/proto-gen/tests"), "every.proto");
    let [app, cluster] = ["app.proto", "cluster.proto"].map(hs_proto_gen::read);
    let files = [app, cluster, every];
    let mut all = files.iter().flat_map(|schema| schema.file.messages());
    all.find(|message| message.name() == name).expect("there")
}

#[test]
fn the_files_made_are_the_newest() {
    hs_proto_gen::check(hs_proto_gen::made());
}

/// Reads what the other library wrote, writes it, and has the other read that.
macro_rules! same {
    ($type:ident, $times:expr) => {
        same!($type, stringify!($type), $times)
    };
    ($type:ty, $name:expr, $times:expr) => {{
        let of = message($name);
        let mut dice = Dice(0x9e37_79b9_7f4a_7c15);
        for _ in 0..$times {
            let theirs = random(&of, &mut dice);
            let bytes = theirs.encode_to_vec();
            let ours = <$type>::decode(&bytes).expect("a message");
            let again = ours.to_bytes();
            // They write it as we do. So they read in it what they wrote.
            assert!(again == bytes, "{again:02x?}\n{bytes:02x?}");
            assert_eq!(<$type>::decode(&again), Some(ours));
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

/// And both kinds of types, for everything that a product may have in its own.
#[test]
fn both_kinds_of_types_have_everything() {
    same!(borrowed::Every, "Every", 20_000);
    same!(owned::Every, "Every", 20_000);
    same!(borrowed::Eight, "Eight", 5_000);
    same!(owned::Eight, "Eight", 5_000);
}

/// Of bytes with anything wrong in them, both kinds of types say the same: whether it is a
/// message, and what is in it.
#[test]
fn both_kinds_take_the_same_for_a_message() {
    let (every, eight) = (message("Every"), message("Eight"));
    let mut dice = Dice(5);
    let mut read = 0;
    for i in 0..60_000 {
        let of = if i % 4 == 0 { &eight } else { &every };
        let mut bytes = random(of, &mut dice).encode_to_vec();
        for _ in 0..dice.roll(4) {
            if !bytes.is_empty() {
                let at = dice.roll(bytes.len() as u64) as usize;
                bytes[at] = dice.roll(256) as u8;
            }
        }
        if dice.roll(3) == 0 {
            bytes.truncate(dice.roll(bytes.len() as u64 + 1) as usize);
        }
        let one = borrowed::Every::decode(&bytes).map(|it| it.to_bytes());
        let other = owned::Every::decode(&bytes).map(|it| it.to_bytes());
        // One of a oneof that comes twice is put together by the one and replaced by the
        // other; so is a message. The library does the first.
        if one != other {
            let mut fields = Fields::new(&bytes);
            let mut numbers: Vec<_> = (&mut fields).map(|(number, _)| number).collect();
            numbers.sort_unstable();
            let twice = |pair: &[u32]| {
                let one = |number| (11..=21).contains(&number);
                pair[0] == pair[1] || one(pair[0]) && one(pair[1])
            };
            assert!(numbers.windows(2).any(twice), "{bytes:02x?}");
        }
        read += usize::from(one.is_some());
        let one = borrowed::Eight::decode(&bytes).map(|it| it.to_bytes());
        let other = owned::Eight::decode(&bytes).map(|it| it.to_bytes());
        assert_eq!(one, other, "{bytes:02x?}");
    }
    assert!(read > 20_000, "{read}");
}

/// Numbers one by one, as older libraries write them, in one, and in several.
#[test]
fn many_numbers_can_be_written_in_two_ways() {
    // 5, then 1 and 300, then 7; and one that is no number, which is passed over.
    let bytes = [
        0x18, 5, 0x1a, 3, 1, 0xac, 2, 0x18, 7, 0x1d, 0, 0, 0, 0, 0x1a, 0,
    ];
    let numbers = [5, 1, 300, 7];
    let one = borrowed::Inner::decode(&bytes).unwrap();
    assert!(one.numbers.iter().eq(numbers));
    assert_eq!(one.numbers, Numbers::Of(&numbers));
    let other = owned::Inner::decode(&bytes).unwrap();
    assert_eq!(other.numbers, numbers);
    let again = [0x1a, 5, 5, 1, 0xac, 2, 7];
    assert_eq!(
        (&one.to_bytes(), &other.to_bytes()),
        (&again.into(), &again.into())
    );
    // One that does not end.
    assert_eq!(borrowed::Inner::decode(&[0x1a, 1, 0x80]), None);
    assert_eq!(owned::Inner::decode(&[0x1a, 1, 0x80]), None);
}

/// A field of another type than it should be is passed over: so none of a list comes of it,
/// and nothing that was there is lost.
#[test]
fn what_is_of_another_type_is_not_known() {
    // `text` and an inner message as numbers, `number` as text; `one_text` and then a
    // number where `one_inner` should be.
    let bytes = [
        0x38, 1, 0xc8, 6, 1, 0x0a, 1, b'x', 0x82, 1, 1, b'a', 0x98, 1, 1,
    ];
    let one = borrowed::Every::decode(&bytes).unwrap();
    let other = owned::Every::decode(&bytes).unwrap();
    assert!(one.inners.is_empty() && other.inners.is_empty());
    assert_eq!((one.number, one.text), (0, ""));
    assert_eq!(one.one, Some(borrowed::EveryOne::OneText("a")));
    assert_eq!(other.one, Some(owned::EveryOne::OneText("a".into())));
    assert_eq!(one.to_bytes(), other.to_bytes());
}

#[test]
fn with_its_length_in_front_it_is_whole_or_nothing() {
    let name = "x".repeat(300);
    let one = owned::Inner {
        name: name.clone(),
        ..Default::default()
    };
    let mut bytes = one.to_delimited();
    for cut in 0..bytes.len() {
        assert_eq!(owned::Inner::decode_delimited(&bytes[..cut]), None);
        assert_eq!(borrowed::Inner::decode_delimited(&bytes[..cut]), None);
    }
    // What is behind it does not matter.
    bytes.push(0xff);
    let other = borrowed::Inner::decode_delimited(&bytes).unwrap();
    assert_eq!(other.name, name);
    assert_eq!(owned::Inner::decode_delimited(&bytes), Some(one));
}

#[test]
fn what_a_newer_device_has_said_is_not_lost() {
    let place = owned::Place { x: 1.5, y: -3 };
    let last = owned::Place::LAST;
    let mut newer = place.to_bytes();
    assert_eq!(last, 2);
    assert!(unknown(&newer, last).is_empty());
    // A number, a text and four bytes, by numbers that are not used yet.
    let more = [
        0x48, 0x96, 0x01, 0x52, 2, b'h', b'i', 0xfd, 0x01, 1, 2, 3, 4,
    ];
    newer.splice(0..0, more[..3].iter().copied());
    newer.extend_from_slice(&more[3..]);
    assert_eq!(owned::Place::decode(&newer), Some(place));
    assert_eq!(unknown(&newer, last), more);
    // What makes no sense is not passed on.
    assert_eq!(unknown(&newer[..newer.len() - 1], last), more[..7]);
    assert!(unknown(&[0x0b, 0xff, 0xff], last).is_empty());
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
