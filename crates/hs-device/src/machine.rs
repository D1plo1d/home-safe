//! What a device is, beyond a switched output.
//!
//! The device core gets a browser safely to the device. What the device then
//! does (print, heat water, open blinds) is a [`Machine`]'s, which a product
//! brings along with the web app that drives it. See `docs/protocols/app.md`,
//! "The machine".

use alloc::vec::Vec;

use crate::own::{NotWritten, Write};

/// The longest request a machine is sent, after the operation byte: room for
/// sending it a file in pieces.
pub const MAX_MACHINE_REQUEST: usize = 16 * 1024;

/// The most bytes of an event: it has to fit a datagram.
pub const MAX_MACHINE_EVENT: usize = 1000;

/// What a device is, beyond a switched output.
///
/// Every request comes from a user the device has let in, over the session.
/// Nothing here may take long: the device does nothing else meanwhile.
pub trait Machine {
    /// Answers a request of the device's web app. `owner` says whether it
    /// comes from the device's owner. The answer is the machine's own, status
    /// and all.
    fn request(&mut self, owner: bool, request: &[u8]) -> Vec<u8>;

    /// Something every browser connected should hear of now, if anything, in at
    /// most [`MAX_MACHINE_EVENT`] bytes. Asked often. Events can be lost, as
    /// datagrams can.
    fn event(&mut self) -> Option<Vec<u8>> {
        None
    }

    /// What to keep across restarts, if it has changed since this was last
    /// asked. Asked every few seconds. It has to be all of it: it replaces what
    /// was kept before. The firmware has room for 16,000 bytes.
    fn keep(&mut self) -> Option<Vec<u8>> {
        None
    }

    /// Takes back what [`Machine::keep`] gave last. Called once, before
    /// anything else.
    fn restore(&mut self, _kept: &[u8]) {}

    /// Something to write to the device's own data, which every device of its
    /// fleet can read (`docs/protocols/proofs.md`), if anything. Asked often;
    /// what came of it is told to [`Machine::written`]. Each write wears the
    /// flash a little, so one every few seconds at most, for a day's work.
    fn write(&mut self) -> Option<Write> {
        None
    }

    /// What came of the last [`Machine::write`].
    fn written(&mut self, _outcome: Result<(), NotWritten>) {}

    /// Whether a restart now would do harm. The device puts off restarting into
    /// new firmware until it would not.
    fn busy(&self) -> bool {
        false
    }
}
