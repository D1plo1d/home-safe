//! Record protection and its wire format: keys for each stream and for
//! datagrams, and how sealed data is laid out on the transport.

use hs_crypto::aead;
use hs_crypto::kdf::{Prk, SymmetricKey};

use crate::Error;

/// Length of the authentication tag on every record.
pub const TAG_LEN: usize = aead::TAG_LEN;

/// The most content one stream record may carry. A receiver has to hold a
/// whole record before it can check it, so this bounds the memory a stream
/// costs a device.
pub const MAX_RECORD_LEN: usize = 4096;
/// Bytes a stream record adds to its content: a two-byte header and the tag.
pub const RECORD_OVERHEAD: usize = RECORD_HEADER_LEN + TAG_LEN;
/// Bytes a datagram adds to its content: its number and the tag.
pub const DATAGRAM_OVERHEAD: usize = 8 + TAG_LEN;
/// Length of the header that starts a stream of records.
pub const STREAM_HEADER_LEN: usize = 9;

const RECORD_HEADER_LEN: usize = 2;
/// Set in a record header when the record is the last of its stream.
const LAST: u16 = 0x8000;

/// First byte of the stream that carries the handshake.
const KIND_HANDSHAKE: u8 = 0;
/// First byte of a stream of records, followed by the stream's number.
const KIND_RECORDS: u8 = 1;
/// First byte of the stream on which the device sends its identity key.
const KIND_IDENTITY: u8 = 2;
const KIND_PROVISION: u8 = 3;

/// How far behind the newest number an older one may arrive.
const REPLAY_WINDOW: u64 = 64;

/// What a stream is for, read from its first bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamKind {
    /// The stream carries the handshake: hello, reply, finish.
    Handshake,
    /// A stream of records, with the number its opener gave it.
    Records(u64),
    /// The client asks for the device's identity public key, to check
    /// against the fingerprint it holds. The device answers with the key
    /// and closes the stream.
    Identity,
    /// The client sets the device up: a sealed provisioning request
    /// follows, and the device answers with a sealed status. Only a device
    /// listening for one accepts it; the session plays no part.
    Provision,
}

impl StreamKind {
    /// The one-byte header of the handshake stream.
    pub const HANDSHAKE_HEADER: [u8; 1] = [KIND_HANDSHAKE];
    /// The one-byte header of the identity stream.
    pub const IDENTITY_HEADER: [u8; 1] = [KIND_IDENTITY];
    /// The one-byte header of the provisioning stream.
    pub const PROVISION_HEADER: [u8; 1] = [KIND_PROVISION];

    /// Reads a stream's kind from the bytes received so far. Returns the
    /// kind and how many bytes the header took, or `None` if more bytes are
    /// needed.
    pub fn parse(received: &[u8]) -> Result<Option<(Self, usize)>, Error> {
        match received {
            [] => Ok(None),
            [KIND_HANDSHAKE, ..] => Ok(Some((Self::Handshake, 1))),
            [KIND_IDENTITY, ..] => Ok(Some((Self::Identity, 1))),
            [KIND_PROVISION, ..] => Ok(Some((Self::Provision, 1))),
            [KIND_RECORDS, rest @ ..] => Ok(rest.first_chunk::<8>().map(|number| {
                (
                    Self::Records(u64::from_be_bytes(*number)),
                    STREAM_HEADER_LEN,
                )
            })),
            _ => Err(Error::BadRecord),
        }
    }
}

/// Numbers that may each be accepted once, with some reordering.
struct Window {
    newest: Option<u64>,
    /// Bit `i` set: `newest - i` has been accepted.
    seen: u64,
}

impl Window {
    const fn new() -> Self {
        Self {
            newest: None,
            seen: 0,
        }
    }

    /// Whether `number` could still be accepted.
    fn permits(&self, number: u64) -> bool {
        match self.newest {
            Some(newest) if number <= newest => {
                let behind = newest - number;
                behind < REPLAY_WINDOW && self.seen & (1 << behind) == 0
            }
            _ => true,
        }
    }

    /// Records `number` as accepted. Only for numbers that are permitted.
    fn accept(&mut self, number: u64) {
        match self.newest {
            Some(newest) if number <= newest => self.seen |= 1 << (newest - number),
            _ => {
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
    }
}

fn key(
    prk: &Prk,
    kind: u8,
    opened_by_client: bool,
    from_client: bool,
    number: u64,
) -> SymmetricKey {
    let mut label = [0u8; 11];
    label[0] = kind;
    label[1] = u8::from(opened_by_client);
    label[2] = u8::from(from_client);
    label[3..].copy_from_slice(&number.to_be_bytes());
    prk.key(&label)
}

/// An established session.
///
/// There is exactly one of each part, and each key is used by exactly one
/// sealer, so no key can be made to encrypt two different things with the
/// same counter.
pub struct Session {
    /// Opens streams and accepts the peer's.
    pub streams: Streams,
    /// Encrypts the datagrams this side sends.
    pub datagrams_out: DatagramSealer,
    /// Decrypts the datagrams the peer sends.
    pub datagrams_in: DatagramOpener,
}

impl Session {
    pub(crate) fn new(prk: Prk, is_client: bool) -> Self {
        Self {
            datagrams_out: DatagramSealer {
                key: key(&prk, b'd', is_client, is_client, 0),
                counter: 0,
            },
            datagrams_in: DatagramOpener {
                key: key(&prk, b'd', !is_client, !is_client, 0),
                window: Window::new(),
            },
            streams: Streams {
                prk,
                is_client,
                next: 0,
                accepted: Window::new(),
            },
        }
    }
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Session(..)")
    }
}

/// The streams of a session.
///
/// A browser cannot see the transport's own stream numbers, so each side
/// numbers the streams it opens, from zero, and says the number in the
/// stream's header. Every stream gets keys of its own, one per direction,
/// so streams cannot be spliced into one another.
pub struct Streams {
    prk: Prk,
    is_client: bool,
    next: u64,
    accepted: Window,
}

impl Streams {
    fn keys(&self, opened_by_client: bool, number: u64) -> (Sealer, Opener) {
        let key = |from_client| key(&self.prk, b's', opened_by_client, from_client, number);
        (
            Sealer {
                key: key(self.is_client),
                counter: 0,
            },
            Opener {
                key: key(!self.is_client),
                counter: 0,
                ended: false,
            },
        )
    }

    /// Starts a stream. Returns the header to send first, the sealer for
    /// what this side sends and the opener for what comes back (unused on a
    /// one-way stream).
    pub fn open(&mut self) -> ([u8; STREAM_HEADER_LEN], Sealer, Opener) {
        let number = self.next;
        self.next += 1;
        let mut header = [KIND_RECORDS; STREAM_HEADER_LEN];
        header[1..].copy_from_slice(&number.to_be_bytes());
        let (sealer, opener) = self.keys(self.is_client, number);
        (header, sealer, opener)
    }

    /// Accepts a stream the peer opened with the given number. Returns the
    /// opener for what the peer sends and the sealer for answering (unused
    /// on a one-way stream).
    ///
    /// A number is accepted once, so a recorded stream cannot be played
    /// back within the session. Streams may arrive out of order, but one
    /// that arrives more than 64 behind the newest is refused; the peer
    /// then has to open another.
    pub fn accept(&mut self, number: u64) -> Result<(Sealer, Opener), Error> {
        if !self.accepted.permits(number) {
            return Err(Error::BadRecord);
        }
        self.accepted.accept(number);
        Ok(self.keys(!self.is_client, number))
    }
}

/// Encrypts the records of one direction of one stream, in order.
pub struct Sealer {
    key: SymmetricKey,
    counter: u64,
}

impl Sealer {
    /// Seals `content` as one record into `out` and returns the number of
    /// bytes written, [`RECORD_OVERHEAD`] more than the content. `last`
    /// marks the final record of the stream; a stream that ends without one
    /// is treated by the receiver as cut short.
    ///
    /// Fails with [`Error::TooLong`] if the content is longer than
    /// [`MAX_RECORD_LEN`] or `out` cannot hold the record.
    pub fn seal_record(
        &mut self,
        content: &[u8],
        last: bool,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let total = content.len() + RECORD_OVERHEAD;
        if content.len() > MAX_RECORD_LEN || out.len() < total {
            return Err(Error::TooLong);
        }
        let header = (content.len() as u16 | if last { LAST } else { 0 }).to_be_bytes();
        let (head, rest) = out[..total].split_at_mut(RECORD_HEADER_LEN);
        let (body, tag) = rest.split_at_mut(content.len());
        head.copy_from_slice(&header);
        body.copy_from_slice(content);
        tag.copy_from_slice(&aead::seal(&self.key, self.counter, &header, body));
        self.counter += 1;
        Ok(total)
    }
}

/// One record taken off a stream.
#[derive(Debug, PartialEq, Eq)]
pub struct Record<'a> {
    /// The decrypted content.
    pub content: &'a [u8],
    /// Whether this is the stream's final record.
    pub last: bool,
    /// How many bytes of the input the record occupied.
    pub consumed: usize,
}

/// Decrypts the records of one direction of one stream, in order.
pub struct Opener {
    key: SymmetricKey,
    counter: u64,
    ended: bool,
}

impl Opener {
    /// Takes the next record from the front of `received`, the bytes that
    /// have arrived on the stream and not yet been consumed. Returns `None`
    /// if the record is not all there yet.
    ///
    /// A record that is forged, altered, repeated, dropped or reordered
    /// fails, as does anything after the final record. The stream must then
    /// be abandoned.
    pub fn open_record<'a>(&mut self, received: &'a mut [u8]) -> Result<Option<Record<'a>>, Error> {
        let Some(header) = received.first_chunk::<RECORD_HEADER_LEN>().copied() else {
            return Ok(None);
        };
        let word = u16::from_be_bytes(header);
        let len = usize::from(word & !LAST);
        if self.ended || len > MAX_RECORD_LEN {
            return Err(Error::BadRecord);
        }
        let consumed = len + RECORD_OVERHEAD;
        if received.len() < consumed {
            return Ok(None);
        }
        let (body, tag) = received[RECORD_HEADER_LEN..consumed].split_at_mut(len);
        let tag: &[u8; TAG_LEN] = (&*tag).try_into().expect("tag length");
        aead::open(&self.key, self.counter, &header, body, tag).map_err(|_| Error::BadRecord)?;
        self.counter += 1;
        let last = word & LAST != 0;
        self.ended = last;
        Ok(Some(Record {
            content: body,
            last,
            consumed,
        }))
    }

    /// To be called when the transport reports the end of the stream.
    /// Fails with [`Error::Truncated`] unless the final record was
    /// received: someone between the two ends cut the stream short.
    pub fn end_of_stream(&self) -> Result<(), Error> {
        if self.ended {
            Ok(())
        } else {
            Err(Error::Truncated)
        }
    }
}

/// Encrypts datagrams. Each carries its own number, because datagrams may
/// be lost or arrive out of order.
pub struct DatagramSealer {
    key: SymmetricKey,
    counter: u64,
}

impl DatagramSealer {
    /// Seals `content` as one datagram into `out` and returns the number of
    /// bytes written, [`DATAGRAM_OVERHEAD`] more than the content.
    ///
    /// Fails with [`Error::TooLong`] if `out` cannot hold it.
    pub fn seal_datagram(&mut self, content: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        let total = content.len() + DATAGRAM_OVERHEAD;
        if out.len() < total {
            return Err(Error::TooLong);
        }
        let number = self.counter;
        self.counter += 1;
        let (head, rest) = out[..total].split_at_mut(8);
        let (body, tag) = rest.split_at_mut(content.len());
        head.copy_from_slice(&number.to_be_bytes());
        body.copy_from_slice(content);
        tag.copy_from_slice(&aead::seal(&self.key, number, &[], body));
        Ok(total)
    }
}

/// Decrypts datagrams and refuses any it has already accepted.
pub struct DatagramOpener {
    key: SymmetricKey,
    window: Window,
}

impl DatagramOpener {
    /// Verifies and decrypts a received datagram in place and returns its
    /// content. Fails if it is forged, altered, a repeat, or more than 64
    /// behind the newest one accepted.
    pub fn open_datagram<'a>(&mut self, datagram: &'a mut [u8]) -> Result<&'a [u8], Error> {
        if datagram.len() < DATAGRAM_OVERHEAD {
            return Err(Error::BadRecord);
        }
        let (head, rest) = datagram.split_at_mut(8);
        let (body, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
        let number = u64::from_be_bytes((&*head).try_into().expect("eight bytes"));
        let tag: &[u8; TAG_LEN] = (&*tag).try_into().expect("tag length");
        // Decide whether the number is acceptable before decrypting, but
        // only record it once the datagram is known to be authentic, so
        // that a forgery cannot block the real one.
        if !self.window.permits(number) {
            return Err(Error::BadRecord);
        }
        aead::open(&self.key, number, &[], body, tag).map_err(|_| Error::BadRecord)?;
        self.window.accept(number);
        Ok(body)
    }
}
