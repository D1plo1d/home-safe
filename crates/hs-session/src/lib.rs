//! The end-to-end session between a user's browser and a device.
//!
//! This is the layer Home Secure actually trusts. It runs *inside* the
//! WebTransport connection, whose certificate only exists to satisfy the
//! browser, and it is what authenticates both ends:
//!
//! * the **device**, against the identity fingerprint from its QR code;
//! * the **user**, against the fingerprints the device has enrolled.
//!
//! Authentication uses only key encapsulation (ML-KEM-768), as in KEMTLS: a
//! party proves who it is by being able to open a ciphertext addressed to
//! its identity key. Forward secrecy comes from a one-time key the client
//! generates for each handshake.
//!
//! ```text
//! client                                                      device
//!   hello:  eph key, ct -> device identity, {client identity}   -->
//!   <--   reply:  ct -> eph key, ct -> client identity, confirmation
//!   finish: confirmation                                         -->
//! ```
//!
//! After that both hold a [`Session`], from which each stream and the
//! datagram flow get their own keys ([`Session::stream`],
//! [`Session::datagrams`]).
//!
//! The protocol is specified in `docs/protocols/session.md`. It is new and
//! has not been reviewed by anyone else.

#![no_std]

mod handshake;
mod record;

pub use handshake::{
    CLIENT_FINISH_LEN, CLIENT_HELLO_LEN, ClientHandshake, DEVICE_REPLY_LEN, DeviceHandshake,
    client_start, device_accept,
};
pub use record::{DatagramOpener, DatagramSealer, Opener, Sealer, Session, TAG_LEN};

/// Session errors. Deliberately uninformative: a peer learns only that the
/// handshake or a record was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The handshake message was malformed, came from someone who is not
    /// who they claim to be, or from a user the device has not enrolled.
    Rejected,
    /// A record failed authentication, was replayed, or is too old.
    BadRecord,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::Rejected => "handshake rejected",
            Error::BadRecord => "record rejected",
        })
    }
}

impl core::error::Error for Error {}
