//! Audio to bytes.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::f32::consts::PI;

use crate::Error;
use crate::frame::{self, HEADER_LEN, HEADER_SYMBOLS};
use crate::profile::{
    GUARD_S, INTEGRATION_S, MIN_SAMPLE_RATE, SUB_BANDS, SYNC, Symbol, TONES_PER_BAND,
    period_samples, tone_omega,
};

/// Minimum sync score to consider a frame present: about 0.01 for noise, 1.0
/// for a clean frame. See [`Demodulator::sync_score`].
const SYNC_THRESHOLD: f32 = 0.15;
/// Candidates within this factor of the best score count as the plateau.
const PLATEAU_FRACTION: f32 = 0.9;
/// Scores remembered from before the threshold was crossed.
const PRE_TRIGGER: usize = 8;
/// Timing candidates evaluated per guard interval.
const HOPS_PER_GUARD: f32 = 4.0;
/// Corner frequency of the input high-pass, below the lowest tone. Removes
/// mains hum, handling noise and room rumble before energy is measured.
const HIGH_PASS_HZ: f32 = 1200.0;

/// Second-order Butterworth high-pass (RBJ biquad, transposed direct form II).
struct HighPass {
    b: [f32; 3],
    a: [f32; 2],
    z: [f32; 2],
}

impl HighPass {
    fn new(sample_rate: f32) -> Self {
        let w0 = 2.0 * PI * HIGH_PASS_HZ / sample_rate;
        let (sin, cos) = (libm::sinf(w0), libm::cosf(w0));
        let alpha = sin / (2.0 * core::f32::consts::FRAC_1_SQRT_2);
        let a0 = 1.0 + alpha;
        Self {
            b: [
                (1.0 + cos) / 2.0 / a0,
                -(1.0 + cos) / a0,
                (1.0 + cos) / 2.0 / a0,
            ],
            a: [-2.0 * cos / a0, (1.0 - alpha) / a0],
            z: [0.0; 2],
        }
    }

    fn process(&mut self, x: f32) -> f32 {
        let y = self.b[0] * x + self.z[0];
        self.z[0] = self.b[1] * x - self.a[0] * y + self.z[1];
        self.z[1] = self.b[2] * x - self.a[1] * y;
        y
    }
}

/// Power of one frequency in `x` (Goertzel). `coeff` is `2 cos(omega)`.
fn tone_power(x: &[f32], coeff: f32) -> f32 {
    let (mut s1, mut s2) = (0.0f32, 0.0f32);
    for &v in x {
        let s0 = v + coeff * s1 - s2;
        s2 = s1;
        s1 = s0;
    }
    s1 * s1 + s2 * s2 - coeff * s1 * s2
}

enum State {
    /// Scanning for the sync word.
    Search {
        /// Recent `(position, score)` pairs, oldest first.
        recent: VecDeque<(u64, f32)>,
        /// Evaluations left before choosing the best candidate, once the
        /// threshold has been crossed.
        countdown: Option<usize>,
    },
    /// Locked onto a frame whose sync word starts at `origin`.
    Receive {
        origin: u64,
        /// Next symbol to demodulate, counted from the sync word.
        next: usize,
        bytes: Vec<u8>,
        payload_len: Option<usize>,
    },
}

/// Recovers frames from a stream of audio samples.
///
/// Feed samples with [`push`](Self::push) in chunks of any size, then call
/// [`poll`](Self::poll) until it returns `None`.
pub struct Demodulator {
    /// Samples per integration window.
    window: usize,
    /// Samples per symbol.
    period: f32,
    /// Samples of guard interval.
    guard: f32,
    /// Samples between timing candidates while searching.
    hop: usize,
    /// Goertzel coefficients, indexed `[band][tone]`.
    coeffs: [[f32; TONES_PER_BAND]; SUB_BANDS],
    filter: HighPass,
    /// Filtered samples not yet discarded.
    buf: Vec<f32>,
    /// Absolute sample index of `buf[0]`.
    base: u64,
    /// Next search position (absolute sample index).
    cursor: u64,
    state: State,
}

impl Demodulator {
    /// Creates a demodulator for audio at `sample_rate` hertz.
    pub fn new(sample_rate: u32) -> Result<Self, Error> {
        if sample_rate < MIN_SAMPLE_RATE {
            return Err(Error::SampleRate);
        }
        let fs = sample_rate as f32;
        let guard = GUARD_S * fs;
        let mut coeffs = [[0.0; TONES_PER_BAND]; SUB_BANDS];
        for (band, row) in coeffs.iter_mut().enumerate() {
            for (tone, c) in row.iter_mut().enumerate() {
                *c = 2.0 * libm::cosf(tone_omega(band, tone as u8, fs));
            }
        }
        Ok(Self {
            window: libm::roundf(INTEGRATION_S * fs) as usize,
            period: period_samples(fs),
            guard,
            hop: (libm::roundf(guard / HOPS_PER_GUARD) as usize).max(1),
            coeffs,
            filter: HighPass::new(fs),
            buf: Vec::new(),
            base: 0,
            cursor: 0,
            state: State::search(),
        })
    }

    /// Appends audio samples (nominally in `-1.0..=1.0`; scale is irrelevant).
    pub fn push(&mut self, samples: &[f32]) {
        self.buf.reserve(samples.len());
        for &s in samples {
            let y = self.filter.process(s);
            self.buf.push(y);
        }
    }

    /// True while a frame is being received (a sync word has been found and
    /// the frame has not ended). Useful for "hearing the device" feedback.
    pub fn is_receiving(&self) -> bool {
        matches!(self.state, State::Receive { .. })
    }

    /// Processes buffered audio.
    ///
    /// Returns `Some(Ok(payload))` for each frame received,
    /// `Some(Err(Error::Corrupt))` for a frame that was detected but could
    /// not be decoded, and `None` when more audio is needed.
    pub fn poll(&mut self) -> Option<Result<Vec<u8>, Error>> {
        loop {
            let step = match &self.state {
                State::Search { .. } => self.search(),
                State::Receive { .. } => self.receive(),
            };
            match step {
                Step::Continue => {}
                Step::NeedMore => {
                    self.trim();
                    return None;
                }
                Step::Done(result) => return Some(result),
            }
        }
    }

    /// The window of samples starting at absolute index `start`, if buffered.
    fn window_at(&self, start: u64) -> Option<&[f32]> {
        let offset = usize::try_from(start.checked_sub(self.base)?).ok()?;
        self.buf.get(offset..offset + self.window)
    }

    /// Start of the integration window of symbol `index`, for a frame whose
    /// sync word starts at `origin`.
    fn symbol_start(&self, origin: u64, index: usize) -> u64 {
        origin + libm::roundf(index as f32 * self.period + self.guard) as u64
    }

    /// How well the audio matches a sync word starting at `origin`, in
    /// `0.0..=1.0`. `None` if not all of it is buffered yet.
    ///
    /// For each sync symbol this measures the share of signal energy sitting
    /// on the four expected tones; the score is the *worst* symbol's share.
    /// Taking the minimum means a steady whistle or hum, which can match one
    /// symbol perfectly, scores zero: all four different tone sets have to
    /// appear in order.
    fn sync_score(&self, origin: u64) -> Option<f32> {
        // Check the last window first so we fail fast without partial work.
        self.window_at(self.symbol_start(origin, SYNC.len() - 1))?;
        let mut score = 1.0f32;
        for (index, symbol) in SYNC.iter().enumerate() {
            let x = self.window_at(self.symbol_start(origin, index))?;
            let energy: f32 = x.iter().map(|v| v * v).sum();
            if energy <= 1e-12 * x.len() as f32 {
                return Some(0.0);
            }
            let on_tones: f32 = (0..SUB_BANDS)
                .map(|band| tone_power(x, self.coeffs[band][symbol[band] as usize]))
                .sum();
            // A pure tone of amplitude A has power (A N / 2)^2 and energy
            // A^2 N / 2, so this ratio is 1 for a clean symbol.
            score = score.min(on_tones / (energy * x.len() as f32 / 2.0));
        }
        Some(score)
    }

    fn search(&mut self) -> Step {
        let Some(score) = self.sync_score(self.cursor) else {
            return Step::NeedMore;
        };
        let position = self.cursor;
        self.cursor += self.hop as u64;

        let candidates_per_period = libm::ceilf(self.period / self.hop as f32) as usize;
        let State::Search { recent, countdown } = &mut self.state else {
            unreachable!("search called in search state");
        };
        recent.push_back((position, score));
        match countdown {
            None => {
                if score >= SYNC_THRESHOLD {
                    *countdown = Some(candidates_per_period);
                } else if recent.len() > PRE_TRIGGER {
                    recent.pop_front();
                }
                Step::Continue
            }
            Some(n) if *n > 0 => {
                *n -= 1;
                Step::Continue
            }
            Some(_) => {
                // One full symbol period of candidates has been scored since
                // the trigger, so the true alignment is among them. Scores
                // are flat while the integration windows sit inside the
                // symbols (a plateau one guard interval wide) and fall off on
                // both sides; its centre leaves equal timing margin each way.
                let (best_index, best) =
                    recent
                        .iter()
                        .enumerate()
                        .fold(
                            (0, 0.0f32),
                            |acc, (i, &(_, s))| if s > acc.1 { (i, s) } else { acc },
                        );
                let floor = best * PLATEAU_FRACTION;
                let mut first = best_index;
                while first > 0 && recent[first - 1].1 >= floor {
                    first -= 1;
                }
                let mut last = best_index;
                while last + 1 < recent.len() && recent[last + 1].1 >= floor {
                    last += 1;
                }
                let origin = (recent[first].0 + recent[last].0) / 2;
                self.state = State::Receive {
                    origin,
                    next: SYNC.len(),
                    bytes: Vec::new(),
                    payload_len: None,
                };
                Step::Continue
            }
        }
    }

    fn receive(&mut self) -> Step {
        let State::Receive {
            origin,
            next,
            payload_len,
            ..
        } = &self.state
        else {
            unreachable!("receive called in receive state");
        };
        let (origin, index, payload_len) = (*origin, *next, *payload_len);

        let Some(x) = self.window_at(self.symbol_start(origin, index)) else {
            return Step::NeedMore;
        };
        let mut symbol: Symbol = [0; SUB_BANDS];
        for (band, value) in symbol.iter_mut().enumerate() {
            let mut best = -1.0f32;
            for (tone, &coeff) in self.coeffs[band].iter().enumerate() {
                let p = tone_power(x, coeff);
                if p > best {
                    best = p;
                    *value = tone as u8;
                }
            }
        }

        let State::Receive {
            next,
            bytes,
            payload_len: stored_len,
            ..
        } = &mut self.state
        else {
            unreachable!();
        };
        bytes.extend_from_slice(&frame::symbol_to_bytes(symbol));
        *next += 1;
        let received = *next - SYNC.len();

        match payload_len {
            None if received == HEADER_SYMBOLS => {
                let header: [u8; HEADER_LEN] = bytes[..HEADER_LEN].try_into().unwrap();
                match frame::decode_header(&header) {
                    Ok(len) => {
                        *stored_len = Some(len);
                        bytes.clear();
                    }
                    Err(_) => {
                        // Most likely a false trigger on speech or music.
                        // Resume searching one symbol later, silently.
                        self.resume_search(origin + self.period as u64);
                    }
                }
                Step::Continue
            }
            Some(len) if received == HEADER_SYMBOLS + frame::body_symbols(len) => {
                let result = frame::decode_body(len, bytes);
                let end = self.symbol_start(origin, SYNC.len() + received);
                self.resume_search(end);
                Step::Done(result)
            }
            _ => Step::Continue,
        }
    }

    fn resume_search(&mut self, from: u64) {
        self.cursor = self.cursor.max(from);
        self.state = State::search();
    }

    /// Discards samples that can no longer be needed.
    fn trim(&mut self) {
        let keep_from = match &self.state {
            State::Search { recent, .. } => recent.front().map_or(self.cursor, |&(p, _)| p),
            State::Receive { origin, next, .. } => self.symbol_start(*origin, *next),
        };
        let drop = usize::try_from(keep_from.saturating_sub(self.base))
            .unwrap_or(usize::MAX)
            .min(self.buf.len());
        // Amortise the shift: only compact once a few symbols have piled up.
        if drop >= 4 * self.window {
            self.buf.drain(..drop);
            self.base += drop as u64;
        }
    }
}

impl State {
    fn search() -> Self {
        State::Search {
            recent: VecDeque::with_capacity(PRE_TRIGGER + 1),
            countdown: None,
        }
    }
}

enum Step {
    Continue,
    NeedMore,
    Done(Result<Vec<u8>, Error>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Modulator;
    use crate::frame::PREAMBLE_SYMBOLS;
    use alloc::vec;

    /// Number of symbols on air for a payload of `payload_len` bytes.
    fn frame_symbols(payload_len: usize) -> usize {
        PREAMBLE_SYMBOLS + HEADER_SYMBOLS + frame::body_symbols(payload_len)
    }

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 131 + 17) as u8).collect()
    }

    fn drain(rx: &mut Demodulator) -> Vec<Result<Vec<u8>, Error>> {
        core::iter::from_fn(|| rx.poll()).collect()
    }

    #[test]
    fn clean_loopback_at_common_sample_rates() {
        for rate in [16_000u32, 22_050, 32_000, 44_100, 48_000] {
            for len in [1usize, 2, 41, 176, 272] {
                let data = payload(len);
                let mut rx = Demodulator::new(rate).unwrap();
                rx.push(&vec![0.0; 1234]);
                let audio: Vec<f32> = Modulator::new(rate, &data).unwrap().collect();
                assert!(audio.len() as f32 <= (frame_symbols(len) as f32 + 0.1) * rx.period);
                rx.push(&audio);
                rx.push(&vec![0.0; rate as usize / 10]);
                assert_eq!(drain(&mut rx), [Ok(data)], "rate {rate} len {len}");
            }
        }
    }

    #[test]
    fn streaming_in_small_chunks_matches_one_shot() {
        let data = payload(100);
        let mut audio = vec![0.0; 777];
        audio.extend(Modulator::new(16_000, &data).unwrap());
        audio.extend(vec![0.0; 2000]);
        for chunk in [1usize, 7, 160, 4096] {
            let mut rx = Demodulator::new(16_000).unwrap();
            let mut got = Vec::new();
            for piece in audio.chunks(chunk) {
                rx.push(piece);
                got.extend(drain(&mut rx));
            }
            assert_eq!(got, [Ok(data.clone())], "chunk {chunk}");
        }
    }

    #[test]
    fn back_to_back_frames() {
        let (a, b) = (payload(30), payload(55));
        let mut rx = Demodulator::new(48_000).unwrap();
        rx.push(&Modulator::new(48_000, &a).unwrap().collect::<Vec<_>>());
        rx.push(&vec![0.0; 300]);
        rx.push(&Modulator::new(48_000, &b).unwrap().collect::<Vec<_>>());
        rx.push(&vec![0.0; 4800]);
        assert_eq!(drain(&mut rx), [Ok(a), Ok(b)]);
    }

    #[test]
    fn silence_and_constant_tones_do_not_trigger() {
        let mut rx = Demodulator::new(16_000).unwrap();
        rx.push(&vec![0.0; 32_000]);
        assert!(rx.poll().is_none());
        // A steady whistle on one of the sync tones.
        let whistle: Vec<f32> = (0..32_000)
            .map(|n| libm::sinf(2.0 * PI * 1937.5 * n as f32 / 16_000.0))
            .collect();
        rx.push(&whistle);
        assert!(rx.poll().is_none());
        assert!(!rx.is_receiving());
    }

    #[test]
    fn memory_stays_bounded_while_idle() {
        let mut rx = Demodulator::new(16_000).unwrap();
        for _ in 0..200 {
            rx.push(&vec![0.01; 1600]);
            assert!(rx.poll().is_none());
        }
        assert!(rx.buf.len() < 16_000, "buffered {}", rx.buf.len());
    }

    #[test]
    fn rejects_low_sample_rate() {
        assert_eq!(Demodulator::new(8_000).err(), Some(Error::SampleRate));
    }
}
