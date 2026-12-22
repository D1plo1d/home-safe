//! What a product adds to a device.
//!
//! The device core does what every device does: being set up, letting its
//! users in, keeping its fleet's data. What a particular product does (light
//! an LED strip, move a printer) is an [`Extension`]: a piece of code that
//! answers requests of its own from the device's app and tells connected
//! browsers when something happens.
//!
//! An extension is reached only through the session, so whoever asks has
//! been authenticated end to end, and it is told who they are.
//!
//! ```text
//! request:  60 ‖ whatever the extension understands
//! response: whatever the extension answers
//! event:    'X' ‖ whatever the extension says   (a datagram, best effort)
//! ```

use alloc::vec::Vec;

use hs_crypto::identity::Fingerprint;

/// Who is asking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asker {
    /// The user, by the fingerprint of their identity. `None` when the
    /// platform asks by other means before the device has an owner.
    pub user: Option<Fingerprint>,
    /// Whether they are the device's owner.
    pub owner: bool,
}

/// What a product adds to a device. Give it to
/// [`Device::set_extension`](crate::Device::set_extension).
pub trait Extension {
    /// Answers a request: what followed the byte
    /// [`OP_EXTENSION`](crate::app::OP_EXTENSION), at most 4095 bytes. By
    /// convention an answer starts with a status, as the core's do
    /// ([`STATUS_OK`](crate::app::STATUS_OK)).
    ///
    /// Everything else the device does waits meanwhile, so it should not
    /// take long.
    fn request(&mut self, asker: Asker, request: &[u8]) -> Vec<u8>;

    /// The next thing connected browsers should hear, if there is one: at
    /// most about a kilobyte. Asked whenever the platform sends packets.
    fn event(&mut self) -> Option<Vec<u8>> {
        None
    }
}
