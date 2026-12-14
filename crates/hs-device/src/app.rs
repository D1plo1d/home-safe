//! The requests a device answers once a session is up.
//!
//! A request is the content of a stream the client opens; the response is
//! what comes back on it. Specified in `docs/protocols/app.md`.

use alloc::vec::Vec;

use crate::Shared;

/// Describe the device and the web app it serves.
pub const OP_INFO: u8 = 1;
/// Send the device's web app.
pub const OP_APP: u8 = 2;
/// Read or change the switched output.
pub const OP_SWITCH: u8 = 3;

/// The response starts with this when the request was carried out.
pub const STATUS_OK: u8 = 0;
/// The response is this byte alone when the request was not understood.
pub const STATUS_BAD_REQUEST: u8 = 1;

/// Leave the output as it is and report it.
pub const SWITCH_GET: u8 = 0;
/// Turn the output on.
pub const SWITCH_ON: u8 = 1;
/// Turn the output off.
pub const SWITCH_OFF: u8 = 2;
/// Flip the output.
pub const SWITCH_TOGGLE: u8 = 3;

/// First byte of the datagram a device sends when its output changes,
/// followed by the new state.
pub const EVENT_OUTPUT: u8 = b'E';
/// First byte of a datagram the device answers with the same content
/// behind [`DATAGRAM_PONG`].
pub const DATAGRAM_PING: u8 = b'P';
/// First byte of the answer to a ping.
pub const DATAGRAM_PONG: u8 = b'p';

/// What to send back.
pub(crate) enum Reply {
    /// These bytes.
    Bytes(Vec<u8>),
    /// A success status followed by the device's web app.
    App,
}

pub(crate) fn handle(shared: &mut Shared, request: &[u8]) -> Reply {
    let bad = || Reply::Bytes(alloc::vec![STATUS_BAD_REQUEST]);
    match request {
        [OP_INFO] => {
            let mut out = alloc::vec![STATUS_OK, u8::from(shared.state.output)];
            out.extend_from_slice(&(shared.app.len() as u32).to_be_bytes());
            out.extend_from_slice(&shared.app_hash);
            if let Some(network) = &shared.state.network {
                out.extend_from_slice(network.hostname.as_str().as_bytes());
            }
            Reply::Bytes(out)
        }
        [OP_APP] => Reply::App,
        [OP_SWITCH, how] => {
            let on = match *how {
                SWITCH_GET => shared.state.output,
                SWITCH_ON => true,
                SWITCH_OFF => false,
                SWITCH_TOGGLE => !shared.state.output,
                _ => return bad(),
            };
            shared.set_output(on);
            Reply::Bytes(alloc::vec![STATUS_OK, u8::from(on)])
        }
        _ => bad(),
    }
}
