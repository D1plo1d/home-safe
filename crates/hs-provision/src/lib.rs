//! First-contact provisioning for Home Secure devices.
//!
//! A factory-fresh device has no network. The user scans the QR code on it,
//! the browser plays an audio burst, and the device joins Wi-Fi. This crate is
//! everything about that exchange except the sound itself (see `hs-modem`):
//!
//! 1. [`PairingCode`] — what the QR code carries.
//! 2. [`seal_request`] — browser encrypts a [`ProvisionRequest`] to the device.
//! 3. [`DeviceSecrets::open_request`] — device decrypts it.
//! 4. [`ReplySealer`] / [`ReplyOpener`] — device reports a [`ProvisionStatus`]
//!    back, also over audio, so a wrong Wi-Fi password is reported in seconds
//!    instead of timing out silently.
//!
//! The wire format and security argument are specified in
//! `docs/protocols/provisioning.md`. The crate is `no_std`, allocation-free
//! and compiled unchanged for the device and the browser.

#![no_std]

mod code;
mod device;
mod message;
mod seal;

pub use code::{PAIRING_CODE_LEN, PAIRING_TEXT_LEN, PairingCode, PairingText};
pub use device::DeviceSecrets;
pub use message::{
    Hostname, Lookup, MAX_HOSTNAME_LEN, MAX_SSID_LEN, MAX_WIFI_SECRET_LEN, ProvisionRequest,
    ProvisionStatus, Ssid, WifiSecret,
};
pub use seal::{MAX_REQUEST_FRAME_LEN, REPLY_FRAME_LEN, ReplyOpener, ReplySealer, seal_request};

/// Errors from building or parsing provisioning messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A field was empty, too long, or contained characters that are not
    /// allowed there.
    InvalidField,
    /// The pairing code is malformed or from an unsupported version.
    InvalidCode,
    /// A frame failed authentication, was truncated, replayed, or otherwise
    /// not a valid message for this session. Deliberately unspecific.
    Rejected,
    /// The output buffer is too small.
    BufferTooSmall,
    /// This session has sent as many replies as the protocol allows.
    Exhausted,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::InvalidField => "invalid field",
            Error::InvalidCode => "invalid pairing code",
            Error::Rejected => "message rejected",
            Error::BufferTooSmall => "output buffer too small",
            Error::Exhausted => "reply limit reached",
        })
    }
}

impl core::error::Error for Error {}

impl From<hs_crypto::Error> for Error {
    fn from(_: hs_crypto::Error) -> Self {
        Error::Rejected
    }
}
