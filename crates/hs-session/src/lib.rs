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
//! After that both hold a [`Session`]. Every stream either side opens gets
//! keys of its own ([`Streams`]) and carries a sequence of sealed records;
//! datagrams are sealed one by one. This crate also fixes how all of that is
//! laid out on the transport, so the two ends only have to move bytes.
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
pub use record::{
    DATAGRAM_OVERHEAD, DatagramOpener, DatagramSealer, MAX_RECORD_LEN, Opener, RECORD_OVERHEAD,
    Record, STREAM_HEADER_LEN, Sealer, Session, StreamKind, Streams, TAG_LEN,
};

/// Session errors. Deliberately uninformative: a peer learns only that the
/// handshake or a record was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The handshake message was malformed, came from someone who is not
    /// who they claim to be, or from a user the device has not enrolled.
    Rejected,
    /// A record, datagram or stream header was malformed, failed
    /// authentication, was replayed, or is too old.
    BadRecord,
    /// A stream ended before its final record.
    Truncated,
    /// The content is too long for one record, or the output buffer is too
    /// short for the result.
    TooLong,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::Rejected => "handshake rejected",
            Error::BadRecord => "record rejected",
            Error::Truncated => "stream cut short",
            Error::TooLong => "too long",
        })
    }
}

impl core::error::Error for Error {}
