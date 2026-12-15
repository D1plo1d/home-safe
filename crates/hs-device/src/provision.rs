//! First contact over sound: hearing a sealed request, answering it.

use hs_modem::{Demodulator, Modulator, Progress};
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

pub(crate) struct Provisioning {
    demodulator: Demodulator,
    /// The request being acted on, until the network join is settled.
    pub(crate) pending: Option<(ProvisionRequest, ReplySealer)>,
    /// The answer being played. Made a sample at a time as it is played:
    /// held whole it would be a hundred kilobytes.
    speaking: Option<Modulator>,
    /// Samples of silence to play before the answer: the rest of the
    /// asker's ending, which an answer must not be played over.
    waiting: usize,
    /// Whether the device has a speaker to answer through.
    pub(crate) speaker: bool,
    damaged: u32,
    not_for_this_device: u32,
    requests: u32,
}

impl Provisioning {
    pub(crate) fn new() -> Self {
        Self {
            demodulator: Demodulator::new(AUDIO_RATE).expect("a supported sample rate"),
            pending: None,
            speaking: None,
            waiting: 0,
            speaker: true,
            damaged: 0,
            not_for_this_device: 0,
            requests: 0,
        }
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

    /// Starts playing a sealed status.
    pub(crate) fn answer(
        &mut self,
        sealer: &mut ReplySealer,
        status: &ProvisionStatus,
        entropy: fn(&mut [u8]),
    ) {
        let mut entropy = |dest: &mut [u8]| entropy(dest);
        let Ok(frame) = sealer.seal(status, &mut entropy) else {
            return;
        };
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

    /// Samples of the asker's ending still to come.
    pub(crate) fn ending_left(&self) -> usize {
        self.demodulator.sender_finishes_in()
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
