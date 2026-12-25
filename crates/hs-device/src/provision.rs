//! First contact: a sealed request arriving by sound, over Bluetooth or on
//! a stream, and answering it the way it came.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use hs_modem::{Demodulator, Modulator, Progress};
use hs_provision::nearby::{self, Assembler};
use hs_provision::{DeviceSecrets, ProvisionRequest, ProvisionStatus, ReplySealer};

/// Sample rate of the device's microphone and speaker.
pub const AUDIO_RATE: u32 = 16_000;
/// Time allowed for a room to stop ringing after the asker has, before the
/// device answers: a tenth of a second.
const ROOM_SAMPLES: usize = AUDIO_RATE as usize / 10;

/// What the device's ear is doing, for showing to a person: a light on a
/// product, a line in the simulator's terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hearing {
    /// Not listening for a request: the device is set up and nobody has
    /// held its button.
    Off,
    /// Listening for the opening notes of a request.
    Listening {
        /// How much the sound of the last moments resembled them, in
        /// percent. Noise, speech and other music stay in single figures; a
        /// request starts at `needed`.
        resemblance: u8,
        /// The resemblance at which a request is taken to have started.
        needed: u8,
    },
    /// The opening notes were heard and a message is arriving.
    Receiving {
        /// Bytes so far.
        received: usize,
        /// Bytes in all, once that is known.
        expected: Option<usize>,
    },
}

/// What has been heard since the device started. Each count only goes up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Heard {
    /// The opening notes were heard, but what followed could not be read:
    /// too faint, too noisy or cut off, or something else that happened to
    /// resemble them.
    pub false_starts: u32,
    /// A whole message arrived, damaged beyond repair.
    pub damaged: u32,
    /// A message arrived intact but was not sealed for this device: made
    /// from another device's QR code, or not a request at all.
    pub not_for_this_device: u32,
    /// Requests sealed for this device.
    pub requests: u32,
}

/// How a request reached the device, and so where its answer goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Via {
    Sound,
    Bluetooth,
    /// The WebTransport stream given this ticket.
    Stream(u32),
    /// By radio, from a device near it (`introduce`).
    #[cfg(feature = "nearby")]
    Radio,
}

pub(crate) struct Provisioning {
    demodulator: Demodulator,
    /// The request being acted on, until the network join is settled.
    pub(crate) pending: Option<(ProvisionRequest, ReplySealer, Via)>,
    /// The answer being played. Made a sample at a time as it is played:
    /// held whole it would be a hundred kilobytes.
    speaking: Option<Modulator>,
    /// Samples of silence to play before the answer: the rest of the
    /// asker's ending, which an answer must not be played over.
    waiting: usize,
    /// Whether the device has a speaker to answer through.
    pub(crate) speaker: bool,
    /// The request arriving over Bluetooth.
    assembler: Assembler,
    /// Notifications waiting to go out over Bluetooth.
    pub(crate) notifications: VecDeque<Vec<u8>>,
    /// The answer to a request that came on a stream, and its ticket.
    pub(crate) stream_answer: Option<(u32, Vec<u8>)>,
    /// The answer to one that came by radio.
    #[cfg(feature = "nearby")]
    pub(crate) radio_answer: Option<Vec<u8>>,
    damaged: u32,
    not_for_this_device: u32,
    requests: u32,
}

impl Provisioning {
    /// On the heap, and a function of its own that is never merged into
    /// [`crate::Device::new`]: this is about 5 kB, which would otherwise lie
    /// under the key generation.
    #[inline(never)]
    pub(crate) fn new() -> Box<Self> {
        Box::new(Self {
            demodulator: Demodulator::new(AUDIO_RATE).expect("a supported sample rate"),
            pending: None,
            speaking: None,
            waiting: 0,
            speaker: true,
            assembler: Assembler::new(),
            notifications: VecDeque::new(),
            stream_answer: None,
            #[cfg(feature = "nearby")]
            radio_answer: None,
            damaged: 0,
            not_for_this_device: 0,
            requests: 0,
        })
    }

    /// Feeds microphone samples. Returns a request if one has just been
    /// heard and it was sealed for this device.
    pub(crate) fn hear(
        &mut self,
        secrets: &DeviceSecrets,
        samples: &[i16],
    ) -> Option<(ProvisionRequest, ReplySealer)> {
        self.demodulator.push_i16(samples);
        let mut heard = None;
        while let Some(frame) = self.demodulator.poll() {
            let Ok(frame) = frame else {
                self.damaged = self.damaged.wrapping_add(1);
                continue;
            };
            match secrets.open_request(&frame) {
                Ok(request) => {
                    self.requests = self.requests.wrapping_add(1);
                    heard = Some(request);
                }
                Err(_) => self.not_for_this_device = self.not_for_this_device.wrapping_add(1),
            }
        }
        heard
    }

    /// Opens a request that arrived whole, not as sound.
    pub(crate) fn open(
        &mut self,
        secrets: &DeviceSecrets,
        frame: &[u8],
    ) -> Option<(ProvisionRequest, ReplySealer)> {
        let opened = secrets.open_request(frame).ok();
        match opened {
            Some(_) => self.requests = self.requests.wrapping_add(1),
            None => self.not_for_this_device = self.not_for_this_device.wrapping_add(1),
        }
        opened
    }

    /// Takes a chunk written over Bluetooth: the whole request, once it has
    /// all arrived.
    pub(crate) fn assemble(
        &mut self,
        chunk: &[u8],
    ) -> Result<Option<Vec<u8>>, hs_provision::Error> {
        Ok(self.assembler.push(chunk)?.map(<[u8]>::to_vec))
    }

    /// Whether the music of a request that has arrived is still playing its ending.
    pub(crate) fn asker_is_finishing(&self) -> bool {
        self.demodulator.sender_finishes_in() > 0
    }

    /// What the ear is doing, while it is listening.
    pub(crate) fn hearing(&self) -> Hearing {
        match self.demodulator.progress() {
            Progress::Searching { resemblance } => Hearing::Listening {
                resemblance,
                needed: Demodulator::RESEMBLANCE_NEEDED,
            },
            Progress::Receiving { received, expected } => Hearing::Receiving { received, expected },
        }
    }

    pub(crate) fn heard(&self) -> Heard {
        Heard {
            false_starts: self.demodulator.false_starts(),
            damaged: self.damaged,
            not_for_this_device: self.not_for_this_device,
            requests: self.requests,
        }
    }

    /// Sends a sealed status back the way the request came.
    pub(crate) fn answer(
        &mut self,
        sealer: &mut ReplySealer,
        via: Via,
        status: &ProvisionStatus,
        entropy: fn(&mut [u8]),
    ) {
        let mut entropy = |dest: &mut [u8]| entropy(dest);
        let Ok(frame) = sealer.seal(status, &mut entropy) else {
            return;
        };
        match via {
            Via::Sound => {}
            Via::Bluetooth => {
                self.notifications = nearby::chunks(&frame)
                    .map(|(chunk, used)| chunk[..used].to_vec())
                    .collect();
                return;
            }
            Via::Stream(ticket) => {
                self.stream_answer = Some((ticket, frame.to_vec()));
                return;
            }
            #[cfg(feature = "nearby")]
            Via::Radio => {
                self.radio_answer = Some(frame.to_vec());
                return;
            }
        }
        // A device with no speaker answers with its light alone.
        if !self.speaker {
            return;
        }
        // The asker's piece has an ending, in the same band as the answer.
        // Joining the network usually outlasts it; when it does not, wait.
        self.waiting = self.demodulator.sender_finishes_in() + ROOM_SAMPLES;
        self.speaking = Some(Modulator::reply(AUDIO_RATE, &frame).expect("a status frame fits"));
    }

    /// True while there is more of an answer to play.
    /// Samples since the first hit of the request now arriving.
    pub(crate) fn frame_position(&self) -> Option<usize> {
        self.demodulator.frame_position()
    }

    pub(crate) fn speaking(&self) -> bool {
        self.speaking.is_some()
    }

    /// Takes sound to play. Returns how many samples were written.
    pub(crate) fn play(&mut self, out: &mut [i16]) -> usize {
        let Some(modulator) = &mut self.speaking else {
            return 0;
        };
        let mut written = 0;
        for slot in out.iter_mut() {
            if self.waiting > 0 {
                self.waiting -= 1;
                *slot = 0;
                written += 1;
                continue;
            }
            match modulator.next_i16() {
                Some(sample) => {
                    *slot = sample;
                    written += 1;
                }
                None => {
                    self.speaking = None;
                    break;
                }
            }
        }
        written
    }
}
