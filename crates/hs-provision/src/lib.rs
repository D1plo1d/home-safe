//! First-contact provisioning for Home Secure devices.
//!
//! A factory-fresh device has no network. The user scans the QR code on it,
//! the browser sends it a sealed request (over Bluetooth, as sound, or over
//! a Wi-Fi network the device makes for the purpose), and the device joins
//! Wi-Fi. This crate is everything about that exchange except the sound
//! itself (see `hs-modem`) and the radios:
//!
//! 1. [`PairingCode`] — what the QR code carries.
//! 2. [`seal_request`] — browser encrypts a [`ProvisionRequest`] to the device.
//! 3. [`DeviceSecrets::open_request`] — device decrypts it.
//! 4. [`ReplySealer`] / [`ReplyOpener`] — device reports a [`ProvisionStatus`]
//!    back the same way, so a wrong Wi-Fi password is reported in seconds
//!    instead of timing out silently.
//! 5. [`nearby`] — which ways a device can be set up, and what Bluetooth and
//!    the device's own Wi-Fi need agreed.
//!
//! The wire format and security argument are specified in
//! `docs/protocols/provisioning.md`. The crate is `no_std`, allocation-free
//! and compiled unchanged for the device and the browser.

#![no_std]

mod code;
mod device;
mod message;
pub mod nearby;
mod seal;

pub use code::{
    MAX_PAIRING_CODE_LEN, MAX_PAIRING_TEXT_LEN, PAIRING_CODE_LEN, PairingCode, PairingText,
};
pub use device::{BACKUP_PASSWORD_LEN, DeviceSecrets, backup_password};
pub use message::{
    Hostname, Lookup, MAX_HOSTNAME_LEN, MAX_SSID_LEN, MAX_WIFI_SECRET_LEN, ProvisionRequest,
    ProvisionStatus, Ssid, WifiSecret,
};
pub use nearby::Onboarding;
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
