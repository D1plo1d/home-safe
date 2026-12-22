//! What a product adds to a device answers its own requests and nothing
//! else. That what it says reaches a browser is tested where there is one:
//! in `rave-secure`, with Chrome.

use hs_crypto::identity::Fingerprint;
use hs_device::app::{OP_EXTENSION, OP_INFO, STATUS_BAD_REQUEST, STATUS_OK};
use hs_device::extension::{Asker, Extension};
use hs_device::{Device, State};

fn device(users: Vec<Fingerprint>) -> Device<u8> {
    let state = State {
        users,
        ..State::default()
    };
    Device::new(&[3; 32], Some(&state.to_bytes()), b"", |b| b.fill(7), 1)
}

/// Says who asked, and gives back what was asked.
struct Echo;

impl Extension for Echo {
    fn request(&mut self, asker: Asker, request: &[u8]) -> Vec<u8> {
        let mut out = vec![
            STATUS_OK,
            asker.user.map_or(0, |user| user.0[0]),
            u8::from(asker.owner),
        ];
        out.extend_from_slice(request);
        out
    }
}

#[test]
fn an_extension_answers_and_knows_who_asks() {
    let (owner, guest) = (Fingerprint([1; 32]), Fingerprint([2; 32]));
    let mut device = device(vec![owner, guest]);
    assert_eq!(device.request(&[OP_EXTENSION, 9]), [STATUS_BAD_REQUEST]);

    device.set_extension(Box::new(Echo));
    let mut ask = |user: Option<&Fingerprint>| device.request_from(user, &[OP_EXTENSION, 9, 8]);
    assert_eq!(ask(Some(&owner)), [STATUS_OK, 1, 1, 9, 8]);
    assert_eq!(ask(Some(&guest)), [STATUS_OK, 2, 0, 9, 8]);
    assert_eq!(ask(None), [STATUS_OK, 0, 0, 9, 8]);
    // The device's own requests are still its own.
    assert_eq!(device.request(&[OP_INFO])[0], STATUS_OK);
}
