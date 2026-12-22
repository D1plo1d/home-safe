//! What the bootstrap page asks of its WebAssembly module.
//!
//! The page's script owns everything a browser provides: the passkey, the
//! microphone and speaker, the WebTransport connection, storage. Everything
//! Home Secure defines is here: pairing codes, certificates, the request
//! sent by sound, the session and its records. The two meet at
//! [`Core::call`]: an operation number and some bytes in, bytes out.
//!
//! Numbers are big endian. A "field" is a two-byte length and that many
//! bytes.

use alloc::vec::Vec;

use hs_crypto::Entropy;
use hs_crypto::identity::{IdentityPublic, IdentitySecret, PUBLIC_LEN, SEED_LEN};
use hs_crypto::kdf::Prk;
use hs_lookup::{Keys, Lookup};
use hs_modem::Demodulator;
use hs_provision::nearby::local_name;
use hs_provision::{
    Hostname, MAX_REQUEST_FRAME_LEN, PairingCode, ProvisionRequest, ProvisionStatus, ReplyOpener,
    Ssid, WifiSecret, seal_request,
};
use hs_session::{
    CLIENT_HELLO_LEN, ClientHandshake, DATAGRAM_OVERHEAD, DEVICE_REPLY_LEN, Opener,
    RECORD_OVERHEAD, Sealer, Session, client_start,
};

/// Checks a pairing code. In: the code's text. Out: the ways the device can
/// be set up (1; `hs_provision::Onboarding`), then what it calls itself
/// while it waits to be (16).
pub const OP_PAIRING_CHECK: u32 = 1;
/// The fingerprint of a user identity. In: its 64-byte seed. Out: 32 bytes.
pub const OP_IDENTITY: u32 = 2;
/// The certificate hashes to pin. In: Unix time (8), the pairing text.
/// Out: three 32-byte hashes.
pub const OP_CERTIFICATE_HASHES: u32 = 3;
/// Seals a provisioning request and turns it into sound, or, for a sample
/// rate of zero, leaves it as the sealed frame, to go some other way.
/// In: sample rate (4), Unix time (8), 32 fresh random bytes, the user's
/// identity seed (64), then four fields: pairing text, network name,
/// network password, device name. Out: 16-bit little-endian samples.
pub const OP_PROVISION: u32 = 4;
/// Listens for the device's answer. In: 16-bit little-endian samples at
/// the rate given to [`OP_PROVISION`]. Out: nothing yet, or one status byte
/// (0 joined, 1 network not found, 2 wrong password, 3 no address,
/// 4 already owned) followed, when joined, by the device's IPv4 address (4)
/// and UDP port (2). For a rate of zero, the answer is taken as the sealed
/// frame itself, and one that is not the device's is refused.
pub const OP_PROVISION_HEAR: u32 = 5;
/// Checks the device's identity key against its pairing code.
/// In: the key (1184), the pairing text. Out: nothing.
pub const OP_IDENTITY_CHECK: u32 = 6;
/// Starts the session handshake. In: 32 fresh random bytes, the user's
/// identity seed (64), the device's identity key (1184). Out: the hello.
pub const OP_HELLO: u32 = 7;
/// Completes the handshake. In: the device's reply. Out: the finish.
pub const OP_FINISH: u32 = 8;
/// Opens a stream. Out: a handle (4) and the stream's header.
pub const OP_STREAM_OPEN: u32 = 9;
/// Seals one record. In: handle (4), last (1), content. Out: the record.
pub const OP_STREAM_SEAL: u32 = 10;
/// Takes bytes received on a stream. In: handle (4), the bytes. Out: for
/// each record now complete: last (1), length (4), content.
pub const OP_STREAM_RECEIVE: u32 = 11;
/// Ends a stream. In: handle (4). Fails if the device's final record never
/// arrived, which means the stream was cut short.
pub const OP_STREAM_END: u32 = 12;
/// Seals a datagram. In: content. Out: the datagram.
pub const OP_DATAGRAM_SEAL: u32 = 13;
/// Opens a datagram. In: the datagram. Out: content.
pub const OP_DATAGRAM_OPEN: u32 = 14;
/// Forgets the session and its streams, as when the connection is lost.
pub const OP_RESET: u32 = 15;
/// What a lookup token gives the server. In: token (16). Out: the record's
/// id (16) and its MAC key (32).
pub const OP_LOOKUP_KEYS: u32 = 16;
/// Opens a lookup record. In: token (16), the record as the server gave
/// it. Out: its counter (8), then the addresses it holds, as the device's
/// Addresses request lists them.
pub const OP_LOOKUP_OPEN: u32 = 17;

/// The operation was refused. Deliberately without detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

/// Randomness for one operation, stretched from 32 bytes the browser
/// supplied.
struct Stretched {
    prk: Prk,
    block: u64,
}

impl Stretched {
    fn new(seed: &[u8]) -> Self {
        Self {
            prk: Prk::extract(b"home-safe/bootstrap/randomness", &[seed]),
            block: 0,
        }
    }
}

impl Entropy for Stretched {
    fn fill(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(32) {
            let block = *self.prk.key(&self.block.to_be_bytes()).expose();
            self.block += 1;
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }
}

/// Reads operation input.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Refused> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(Refused)?;
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Refused> {
        Ok(self.take(N)?.try_into().expect("length just checked"))
    }

    fn u32(&mut self) -> Result<u32, Refused> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, Refused> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn field(&mut self) -> Result<&'a [u8], Refused> {
        let len = u16::from_be_bytes(self.array()?);
        self.take(usize::from(len))
    }

    fn rest(self) -> &'a [u8] {
        self.0
    }
}

fn pairing(text: &[u8]) -> Result<PairingCode, Refused> {
    let text = core::str::from_utf8(text).map_err(|_| Refused)?;
    PairingCode::from_text(text).map_err(|_| Refused)
}

fn samples(bytes: &[u8]) -> impl Iterator<Item = i16> + '_ {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| i16::from_le_bytes(*pair))
}

/// A status as [`OP_PROVISION_HEAR`] gives it.
fn write_status(out: &mut Vec<u8>, status: ProvisionStatus) {
    out.push(match status {
        ProvisionStatus::Joined { .. } => 0,
        ProvisionStatus::NetworkNotFound => 1,
        ProvisionStatus::AuthenticationFailed => 2,
        ProvisionStatus::NoAddress => 3,
        ProvisionStatus::AlreadyOwned => 4,
    });
    if let ProvisionStatus::Joined { ipv4, port } = status {
        out.extend_from_slice(&ipv4);
        out.extend_from_slice(&port.to_be_bytes());
    }
}

struct Listening {
    /// None when the request did not go as sound.
    demodulator: Option<Demodulator>,
    opener: ReplyOpener,
}

struct Stream {
    sealer: Sealer,
    opener: Opener,
    received: Vec<u8>,
}

/// The module's state between calls.
#[derive(Default)]
pub struct Core {
    listening: Option<Listening>,
    handshake: Option<(ClientHandshake, IdentitySecret)>,
    session: Option<Session>,
    /// Open streams by handle. A handful at most, so a list.
    streams: Vec<(u32, Stream)>,
    next_handle: u32,
}

impl Core {
    /// A fresh state.
    pub const fn new() -> Self {
        Self {
            listening: None,
            handshake: None,
            session: None,
            streams: Vec::new(),
            next_handle: 0,
        }
    }

    /// Carries out one operation.
    pub fn call(&mut self, op: u32, input: &[u8]) -> Result<Vec<u8>, Refused> {
        let mut input = Input(input);
        match op {
            OP_PAIRING_CHECK => {
                let code = pairing(input.rest())?;
                let mut out = alloc::vec![code.onboarding.bits()];
                out.extend_from_slice(&local_name(&code.identity));
                Ok(out)
            }
            OP_IDENTITY => {
                let seed: [u8; SEED_LEN] = input.array()?;
                Ok(IdentitySecret::from_seed(seed)
                    .public()
                    .fingerprint()
                    .0
                    .to_vec())
            }
            OP_CERTIFICATE_HASHES => {
                let unix = input.u64()?;
                let code = pairing(input.rest())?;
                Ok(hs_cert::certificate_hashes(&code.transport, unix).concat())
            }
            OP_PROVISION => {
                let rate = input.u32()?;
                let unix_time = input.u64()?;
                let mut entropy = Stretched::new(input.take(32)?);
                let owner = IdentitySecret::from_seed(input.array()?)
                    .public()
                    .fingerprint();
                let code = pairing(input.field()?)?;
                let request = ProvisionRequest {
                    unix_time,
                    owner,
                    ssid: Ssid::new(input.field()?).map_err(|_| Refused)?,
                    wifi_secret: WifiSecret::new(input.field()?).map_err(|_| Refused)?,
                    hostname: core::str::from_utf8(input.field()?)
                        .ok()
                        .and_then(|name| Hostname::new(name).ok())
                        .ok_or(Refused)?,
                    // Optional: a token and a server, or an empty field.
                    lookup: match input.0.is_empty() {
                        true => None,
                        false => match input.field()? {
                            [] => None,
                            field => Some(Lookup::from_bytes(field).map_err(|_| Refused)?),
                        },
                    },
                };
                let mut frame = [0u8; MAX_REQUEST_FRAME_LEN];
                let (len, opener) =
                    seal_request(&code, &request, &mut entropy, &mut frame).map_err(|_| Refused)?;
                if rate == 0 {
                    self.listening = Some(Listening {
                        demodulator: None,
                        opener,
                    });
                    return Ok(frame[..len].to_vec());
                }
                // The request is the hi-hat of a short piece of music; the
                // rest of the piece is there for whoever is in the room.
                let piece = hs_song::render(rate, &frame[..len]).map_err(|_| Refused)?;
                self.listening = Some(Listening {
                    demodulator: Some(Demodulator::new(rate).map_err(|_| Refused)?),
                    opener,
                });
                // How many samples the hi-hat lasts, then the samples. Once
                // the hi-hat is over the device may answer.
                let mut sound = Vec::with_capacity(4 + piece.samples.len() * 2);
                sound.extend_from_slice(&(piece.hi_hat_samples as u32).to_be_bytes());
                for sample in piece.samples {
                    sound.extend_from_slice(&sample.to_le_bytes());
                }
                Ok(sound)
            }
            OP_PROVISION_HEAR => {
                let listening = self.listening.as_mut().ok_or(Refused)?;
                let mut out = Vec::new();
                let Some(demodulator) = &mut listening.demodulator else {
                    let status = listening.opener.open(input.rest()).map_err(|_| Refused)?;
                    write_status(&mut out, status);
                    return Ok(out);
                };
                // In pieces, so that a long recording does not need one
                // large buffer of samples.
                for piece in input.rest().chunks(2 * 960) {
                    let piece: Vec<i16> = samples(piece).collect();
                    demodulator.push_i16(&piece);
                    while let Some(frame) = demodulator.poll() {
                        let Ok(status) = frame
                            .map_err(|_| Refused)
                            .and_then(|frame| listening.opener.open(&frame).map_err(|_| Refused))
                        else {
                            continue;
                        };
                        out.clear();
                        write_status(&mut out, status);
                    }
                }
                Ok(out)
            }
            OP_IDENTITY_CHECK => {
                let key: [u8; PUBLIC_LEN] = input.array()?;
                let code = pairing(input.rest())?;
                IdentityPublic::from_bytes_pinned(&key, &code.identity)
                    .map(|_| Vec::new())
                    .map_err(|_| Refused)
            }
            OP_HELLO => {
                let mut entropy = Stretched::new(input.take(32)?);
                let user = IdentitySecret::from_seed(input.array()?);
                let key: [u8; PUBLIC_LEN] = input.array()?;
                let device = IdentityPublic::from_bytes(&key).map_err(|_| Refused)?;
                let mut hello = alloc::vec![0u8; CLIENT_HELLO_LEN];
                let pending = client_start(
                    &device,
                    &user,
                    &mut entropy,
                    (&mut hello[..]).try_into().expect("hello length"),
                );
                self.reset();
                self.handshake = Some((pending, user));
                Ok(hello)
            }
            OP_FINISH => {
                let reply: [u8; DEVICE_REPLY_LEN] = input.array()?;
                let (pending, user) = self.handshake.take().ok_or(Refused)?;
                let (session, finish) = pending.finish(&user, &reply).map_err(|_| Refused)?;
                self.session = Some(session);
                Ok(finish.to_vec())
            }
            OP_STREAM_OPEN => {
                let session = self.session.as_mut().ok_or(Refused)?;
                let (header, sealer, opener) = session.streams.open();
                let handle = self.next_handle;
                self.next_handle += 1;
                self.streams.push((
                    handle,
                    Stream {
                        sealer,
                        opener,
                        received: Vec::new(),
                    },
                ));
                let mut out = handle.to_be_bytes().to_vec();
                out.extend_from_slice(&header);
                Ok(out)
            }
            OP_STREAM_SEAL => {
                let stream = self.stream(input.u32()?)?;
                let last = input.take(1)?[0] != 0;
                let content = input.rest();
                let mut out = alloc::vec![0u8; content.len() + RECORD_OVERHEAD];
                stream
                    .sealer
                    .seal_record(content, last, &mut out)
                    .map_err(|_| Refused)?;
                Ok(out)
            }
            OP_STREAM_RECEIVE => {
                let stream = self.stream(input.u32()?)?;
                stream.received.extend_from_slice(input.rest());
                let mut out = Vec::new();
                loop {
                    let consumed = {
                        let record = stream
                            .opener
                            .open_record(&mut stream.received)
                            .map_err(|_| Refused)?;
                        let Some(record) = record else { break };
                        out.push(u8::from(record.last));
                        out.extend_from_slice(&(record.content.len() as u32).to_be_bytes());
                        out.extend_from_slice(record.content);
                        record.consumed
                    };
                    stream.received.drain(..consumed);
                }
                Ok(out)
            }
            OP_STREAM_END => {
                let handle = input.u32()?;
                let at = self
                    .streams
                    .iter()
                    .position(|(h, _)| *h == handle)
                    .ok_or(Refused)?;
                let (_, stream) = self.streams.swap_remove(at);
                stream
                    .opener
                    .end_of_stream()
                    .map(|()| Vec::new())
                    .map_err(|_| Refused)
            }
            OP_DATAGRAM_SEAL => {
                let session = self.session.as_mut().ok_or(Refused)?;
                let content = input.rest();
                let mut out = alloc::vec![0u8; content.len() + DATAGRAM_OVERHEAD];
                session
                    .datagrams_out
                    .seal_datagram(content, &mut out)
                    .map_err(|_| Refused)?;
                Ok(out)
            }
            OP_DATAGRAM_OPEN => {
                let session = self.session.as_mut().ok_or(Refused)?;
                let mut datagram = input.rest().to_vec();
                let content = session
                    .datagrams_in
                    .open_datagram(&mut datagram)
                    .map_err(|_| Refused)?;
                Ok(content.to_vec())
            }
            OP_RESET => {
                self.reset();
                Ok(Vec::new())
            }
            OP_LOOKUP_KEYS => {
                let keys = Keys::new(&input.array()?);
                Ok([&keys.id[..], keys.mac.expose()].concat())
            }
            OP_LOOKUP_OPEN => {
                let keys = Keys::new(&input.array()?);
                let (counter, addresses) = keys.open(input.rest()).ok_or(Refused)?;
                Ok([&counter.to_be_bytes()[..], &addresses].concat())
            }
            _ => Err(Refused),
        }
    }

    fn stream(&mut self, handle: u32) -> Result<&mut Stream, Refused> {
        self.streams
            .iter_mut()
            .find(|(h, _)| *h == handle)
            .map(|(_, stream)| stream)
            .ok_or(Refused)
    }

    fn reset(&mut self) {
        self.handshake = None;
        self.session = None;
        self.streams.clear();
    }
}
