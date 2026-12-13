//! Record protection: keys for each stream and for datagrams.

use hs_crypto::aead;
use hs_crypto::kdf::{Prk, SymmetricKey};

use crate::Error;

/// Length of the authentication tag on every record.
pub const TAG_LEN: usize = aead::TAG_LEN;

/// How far behind the newest datagram an older one may arrive.
const REPLAY_WINDOW: u64 = 64;

/// An established session: the root from which per-stream and datagram
/// keys are derived. Each side gets sealers for its own direction and
/// openers for the other's.
pub struct Session {
    prk: Prk,
    is_client: bool,
}

impl Session {
    pub(crate) fn new(prk: Prk, is_client: bool) -> Self {
        Self { prk, is_client }
    }

    fn key(&self, kind: &[u8; 1], id: u64, from_client: bool) -> SymmetricKey {
        let mut label = [0u8; 10];
        label[0] = kind[0];
        label[1] = u8::from(from_client);
        label[2..].copy_from_slice(&id.to_le_bytes());
        self.prk.key(&label)
    }

    /// Keys for one stream, named by any number both sides agree on (the
    /// transport's stream id). Every stream has independent keys, so
    /// streams cannot be spliced into one another.
    pub fn stream(&self, id: u64) -> (Sealer, Opener) {
        (
            Sealer {
                key: self.key(b"s", id, self.is_client),
                counter: 0,
            },
            Opener {
                key: self.key(b"s", id, !self.is_client),
                counter: 0,
            },
        )
    }

    /// Keys for the session's datagrams.
    pub fn datagrams(&self) -> (DatagramSealer, DatagramOpener) {
        (
            DatagramSealer {
                key: self.key(b"d", 0, self.is_client),
                counter: 0,
            },
            DatagramOpener {
                key: self.key(b"d", 0, !self.is_client),
                newest: None,
                seen: 0,
            },
        )
    }
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Session(..)")
    }
}

/// Encrypts the records of one direction of one stream, in order.
pub struct Sealer {
    key: SymmetricKey,
    counter: u64,
}

impl Sealer {
    /// Encrypts `record` in place and returns its tag. Records must be
    /// delivered in the order they were sealed, which a stream guarantees.
    pub fn seal(&mut self, record: &mut [u8]) -> [u8; TAG_LEN] {
        let tag = aead::seal(&self.key, self.counter, &[], record);
        self.counter += 1;
        tag
    }
}

/// Decrypts the records of one direction of one stream, in order.
pub struct Opener {
    key: SymmetricKey,
    counter: u64,
}

impl Opener {
    /// Verifies and decrypts `record` in place. A record that is forged,
    /// altered, repeated, dropped or reordered fails, and the stream must
    /// then be abandoned.
    pub fn open(&mut self, record: &mut [u8], tag: &[u8; TAG_LEN]) -> Result<(), Error> {
        aead::open(&self.key, self.counter, &[], record, tag).map_err(|_| Error::BadRecord)?;
        self.counter += 1;
        Ok(())
    }
}

/// Encrypts datagrams. Each carries its own number, because datagrams may
/// be lost or arrive out of order.
pub struct DatagramSealer {
    key: SymmetricKey,
    counter: u64,
}

impl DatagramSealer {
    /// Encrypts `datagram` in place. Returns the number to send with it and
    /// its tag.
    pub fn seal(&mut self, datagram: &mut [u8]) -> (u64, [u8; TAG_LEN]) {
        let number = self.counter;
        self.counter += 1;
        (number, aead::seal(&self.key, number, &[], datagram))
    }
}

/// Decrypts datagrams and refuses any it has already accepted.
pub struct DatagramOpener {
    key: SymmetricKey,
    newest: Option<u64>,
    /// Bit `i` set: datagram `newest - i` has been accepted.
    seen: u64,
}

impl DatagramOpener {
    /// Verifies and decrypts `datagram` in place. Fails if it is forged,
    /// altered, a repeat, or more than 64 behind the newest one accepted.
    pub fn open(
        &mut self,
        number: u64,
        datagram: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), Error> {
        // Decide whether the number is acceptable before decrypting, but
        // only record it once the datagram is known to be authentic.
        let behind = match self.newest {
            Some(newest) if number <= newest => {
                let behind = newest - number;
                if behind >= REPLAY_WINDOW || self.seen & (1 << behind) != 0 {
                    return Err(Error::BadRecord);
                }
                Some(behind)
            }
            _ => None,
        };
        aead::open(&self.key, number, &[], datagram, tag).map_err(|_| Error::BadRecord)?;
        match behind {
            Some(behind) => self.seen |= 1 << behind,
            None => {
                let advance = self.newest.map_or(REPLAY_WINDOW, |newest| number - newest);
                self.seen = if advance >= REPLAY_WINDOW {
                    0
                } else {
                    self.seen << advance
                };
                self.seen |= 1;
                self.newest = Some(number);
            }
        }
        Ok(())
    }
}
