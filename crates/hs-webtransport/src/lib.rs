//! The HTTP/3 and WebTransport a device needs to speak, and no more.
//!
//! A browser opening a WebTransport session expects an HTTP/3 server on the
//! other end of the QUIC connection. A device does not need a general one.
//! It needs to:
//!
//! 1. announce WebTransport support in a SETTINGS frame ([`h3`]),
//! 2. recognise the handful of streams a browser opens ([`h3`]),
//! 3. read one extended CONNECT request and answer 200 ([`qpack`]),
//! 4. frame streams and datagrams for the session ([`session`]).
//!
//! This crate is those codecs: pure functions over byte slices, `no_std`,
//! no allocation, no `unsafe`, and no opinion about which QUIC stack carries
//! them. QPACK is decoded without the dynamic table, which a peer may not
//! use unless we advertise room for one, and we never do.

#![no_std]

pub mod h3;
pub mod qpack;
pub mod session;
pub mod varint;

mod huffman;
mod huffman_table;

/// Errors from decoding what a peer sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The bytes are not valid for where they appeared.
    Malformed,
    /// Valid, but uses something this implementation does not support
    /// (for example the QPACK dynamic table).
    Unsupported,
    /// A caller-provided buffer is too small.
    BufferTooSmall,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::Malformed => "malformed HTTP/3 data",
            Error::Unsupported => "unsupported HTTP/3 feature",
            Error::BufferTooSmall => "buffer too small",
        })
    }
}

impl core::error::Error for Error {}
