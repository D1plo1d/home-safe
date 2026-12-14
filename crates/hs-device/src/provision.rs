//! First contact over sound: hearing a sealed request, answering it.

use alloc::collections::VecDeque;

use hs_modem::{Demodulator, Modulator};
use hs_provision::{DeviceSecrets, ProvisionRequest, ProvisionStatus, ReplySealer};

/// Sample rate of the device's microphone and speaker.
pub const AUDIO_RATE: u32 = 16_000;

pub(crate) struct Provisioning {
    demodulator: Demodulator,
    /// The request being acted on, until the network join is settled.
    pub(crate) pending: Option<(ProvisionRequest, ReplySealer)>,
    /// Sound waiting to be played.
    speaker: VecDeque<i16>,
}

impl Provisioning {
    pub(crate) fn new() -> Self {
        Self {
            demodulator: Demodulator::new(AUDIO_RATE).expect("a supported sample rate"),
            pending: None,
            speaker: VecDeque::new(),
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
            if let Ok(frame) = frame
                && let Ok(request) = secrets.open_request(&frame)
            {
                heard = Some(request);
            }
        }
        heard
    }

    /// Queues a sealed status to be played.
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
        let mut modulator = Modulator::new(AUDIO_RATE, &frame).expect("a status frame fits");
        self.speaker
            .extend(core::iter::from_fn(|| modulator.next_i16()));
    }

    /// Takes sound to play. Returns how many samples were written.
    pub(crate) fn play(&mut self, out: &mut [i16]) -> usize {
        let n = out.len().min(self.speaker.len());
        for (slot, sample) in out.iter_mut().zip(self.speaker.drain(..n)) {
            *slot = sample;
        }
        n
    }
}
