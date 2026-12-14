//! Audio to bytes.
//!
//! Two stages, both in integer arithmetic on 16-bit samples:
//!
//! * **Search.** Audio is cut into short blocks (a sixteenth of a symbol's
//!   integration window). Each block is correlated once against the sixteen
//!   tones of the sync word. Because the oscillators run continuously, block
//!   results add up coherently, so the correlation over any window is a
//!   running sum of sixteen blocks. Scoring a candidate alignment then costs
//!   a handful of operations instead of re-reading the audio.
//! * **Receive.** Once aligned, each symbol's window is correlated against
//!   all sixty-four tones and the loudest in each sub-band wins.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

use crate::Error;
use crate::dsp::{self, HighPass, POWER_SHIFT};
use crate::frame::{self, HEADER_LEN, HEADER_SYMBOLS};
use crate::profile::{
    GUARD_S, INTEGRATION_S, MIN_SAMPLE_RATE, SUB_BANDS, SYNC, Symbol, TONES_PER_BAND,
    period_samples, tone_hz,
};

/// Blocks per integration window.
const BLOCKS: usize = 16;
/// Sync scores are fractions of one in this many bits.
const SCORE_BITS: u32 = 15;
const SCORE_ONE: u64 = 1 << SCORE_BITS;
/// Minimum sync score to consider a frame present: about 1% of one for
/// noise, one for a clean frame. See [`FrontEnd::score`].
const SYNC_THRESHOLD: u64 = SCORE_ONE * 15 / 100;
/// How many of the sync word's sixteen notes (four voices, four symbols)
/// must be the loudest of their voice's four. Each voice has only four
/// notes to choose from, so energy on the right ones is not enough to tell
/// the sync word from other chords; the order of the notes is. Three may be
/// wrong, for the notes a room swallows. By chance, each is right one time
/// in four, and thirteen of sixteen about four times in a million.
const MIN_SYNC_NOTES: u32 = 13;
/// Candidates within this fraction of the best score count as the plateau.
const PLATEAU_NUM: u64 = 9;
const PLATEAU_DEN: u64 = 10;
/// Scores remembered from before the threshold was crossed.
const PRE_TRIGGER: usize = 8;
/// Corner frequency of the input high-pass, below the lowest tone.
const HIGH_PASS_HZ: f32 = 450.0;
/// Bits dropped from a block's correlation sum so it fits 32 bits.
const BLOCK_SHIFT: u32 = 8;

/// What is remembered about the window ending at one block.
#[derive(Clone, Copy, Default)]
struct WindowStats {
    /// For each sync symbol, the power on its four tones.
    on_tones: [u64; SYNC.len()],
    /// For each sync symbol, in how many voices its note was the loudest
    /// of that voice's four.
    loudest: [u8; SYNC.len()],
    /// The window's energy, scaled so that `on_tones / scale` is the share
    /// of energy on those tones as a `SCORE_BITS` fraction.
    scale: u64,
}

/// The always-running sync correlator.
struct FrontEnd {
    /// Samples per block.
    hop: usize,
    /// Oscillator step for each sync tone, indexed `[symbol][band]`.
    steps: [[u32; SUB_BANDS]; SYNC.len()],
    phases: [[u32; SUB_BANDS]; SYNC.len()],
    /// Correlation of each of the last `BLOCKS` blocks with each sync tone.
    blocks: [[[(i32, i32); SUB_BANDS]; SYNC.len()]; BLOCKS],
    /// Running sums over those blocks.
    window: [[(i64, i64); SUB_BANDS]; SYNC.len()],
    block_energy: [u64; BLOCKS],
    window_energy: u64,
    /// Ring of window statistics, indexed by block number modulo its length.
    history: Vec<WindowStats>,
    /// How many blocks back each sync symbol's window ends, relative to the
    /// last symbol's.
    lags: [usize; SYNC.len()],
    /// Number of blocks processed so far.
    count: u64,
}

impl FrontEnd {
    fn new(sample_rate: f32, hop: usize, period: f32) -> Self {
        let mut steps = [[0; SUB_BANDS]; SYNC.len()];
        let mut lags = [0; SYNC.len()];
        for (index, symbol) in SYNC.iter().enumerate() {
            for band in 0..SUB_BANDS {
                steps[index][band] = dsp::phase_step(tone_hz(band, symbol[band]), sample_rate);
            }
            let symbols_back = (SYNC.len() - 1 - index) as f32;
            lags[index] = libm::roundf(symbols_back * period / hop as f32) as usize;
        }
        Self {
            hop,
            steps,
            phases: [[0; SUB_BANDS]; SYNC.len()],
            blocks: [[[(0, 0); SUB_BANDS]; SYNC.len()]; BLOCKS],
            window: [[(0, 0); SUB_BANDS]; SYNC.len()],
            block_energy: [0; BLOCKS],
            window_energy: 0,
            history: vec![WindowStats::default(); lags[0] + 1],
            lags,
            count: 0,
        }
    }

    /// Absolute index of the first sample not yet processed.
    fn position(&self) -> u64 {
        self.count * self.hop as u64
    }

    /// Consumes one block of `hop` samples.
    fn process(&mut self, block: &[i16]) {
        debug_assert_eq!(block.len(), self.hop);
        let slot = (self.count % BLOCKS as u64) as usize;

        let energy = dsp::energy(block);
        self.window_energy = self.window_energy + energy - self.block_energy[slot];
        self.block_energy[slot] = energy;

        let mut stats = WindowStats::default();
        // Each voice plays each of its four notes once in the sync word, so
        // these correlators cover every note there is, and the loudest in a
        // voice says which sync symbol that voice would be playing.
        let mut loudest = [(0u64, 0usize); SUB_BANDS];
        for symbol in 0..SYNC.len() {
            for band in 0..SUB_BANDS {
                let (re, im, phase) =
                    dsp::correlate(block, self.phases[symbol][band], self.steps[symbol][band]);
                self.phases[symbol][band] = phase;
                let new = ((re >> BLOCK_SHIFT) as i32, (im >> BLOCK_SHIFT) as i32);
                let old = core::mem::replace(&mut self.blocks[slot][symbol][band], new);
                let sum = &mut self.window[symbol][band];
                sum.0 += i64::from(new.0) - i64::from(old.0);
                sum.1 += i64::from(new.1) - i64::from(old.1);
                let power = dsp::power(sum.0, sum.1, POWER_SHIFT - BLOCK_SHIFT);
                stats.on_tones[symbol] += power;
                if power > loudest[band].0 {
                    loudest[band] = (power, symbol);
                }
            }
        }
        for (power, symbol) in loudest {
            if power > 0 {
                stats.loudest[symbol] += 1;
            }
        }
        // A pure tone of amplitude A over N samples has correlation power
        // (A N / 2)^2 * 2^(2 * (15 - POWER_SHIFT)) and energy A^2 N / 2, so
        // power / (energy * N / 2) is 2^(2 * (15 - POWER_SHIFT)) for a clean
        // symbol. Fold that constant and the score scale into the divisor,
        // so that power / scale is SCORE_ONE for a clean symbol.
        let window_len = (BLOCKS * self.hop) as u64;
        stats.scale =
            (self.window_energy * (window_len / 2)) >> (SCORE_BITS - 2 * (15 - POWER_SHIFT));

        let len = self.history.len() as u64;
        self.history[(self.count % len) as usize] = stats;
        self.count += 1;
    }

    /// How well the audio matches a sync word whose last symbol's window is
    /// the most recent `BLOCKS` blocks: zero to `SCORE_ONE`.
    ///
    /// For each sync symbol this is the share of signal energy sitting on its
    /// four tones; the score is the *worst* symbol's share. Taking the minimum
    /// means a steady whistle or hum, which can match one symbol perfectly,
    /// scores zero: all four different tone sets have to appear in order.
    ///
    /// On top of that, the notes have to be the right ones in the right
    /// order (see [`MIN_SYNC_NOTES`]); if they are not, the score is zero
    /// however much energy sits on them.
    fn score(&self) -> u64 {
        let newest = self.count - 1;
        let len = self.history.len() as u64;
        let mut score = SCORE_ONE;
        let mut notes = 0;
        for (symbol, &lag) in self.lags.iter().enumerate() {
            let stats = &self.history[((newest - lag as u64) % len) as usize];
            if stats.scale == 0 {
                return 0;
            }
            score = score.min(stats.on_tones[symbol] / stats.scale);
            notes += u32::from(stats.loudest[symbol]);
        }
        if notes < MIN_SYNC_NOTES {
            return 0;
        }
        score
    }

    /// True once enough audio has been seen for [`score`](Self::score).
    fn warmed_up(&self) -> bool {
        self.count >= (self.lags[0] + BLOCKS) as u64
    }
}

enum State {
    /// Scanning for the sync word.
    Search {
        /// Recent `(origin, score)` pairs, oldest first.
        recent: VecDeque<(u64, u64)>,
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
/// Feed samples with [`push`](Self::push) or [`push_i16`](Self::push_i16) in
/// chunks of any size, then call [`poll`](Self::poll) until it returns
/// `None`.
pub struct Demodulator {
    /// Samples per integration window.
    window: usize,
    /// Samples per symbol.
    period: f32,
    /// Samples of guard interval.
    guard: f32,
    /// Oscillator step for every tone, indexed `[band][tone]`.
    steps: [[u32; TONES_PER_BAND]; SUB_BANDS],
    filter: HighPass,
    front: FrontEnd,
    /// Filtered samples not yet discarded.
    buf: Vec<i16>,
    /// Absolute sample index of `buf[0]`.
    base: u64,
    /// Sync words starting before this sample are ignored.
    earliest_origin: u64,
    state: State,
}

impl Demodulator {
    /// Creates a demodulator for audio at `sample_rate` hertz.
    pub fn new(sample_rate: u32) -> Result<Self, Error> {
        if sample_rate < MIN_SAMPLE_RATE {
            return Err(Error::SampleRate);
        }
        let fs = sample_rate as f32;
        let hop = (libm::roundf(INTEGRATION_S * fs / BLOCKS as f32) as usize).max(1);
        let period = period_samples(fs);
        let mut steps = [[0; TONES_PER_BAND]; SUB_BANDS];
        for (band, row) in steps.iter_mut().enumerate() {
            for (tone, step) in row.iter_mut().enumerate() {
                *step = dsp::phase_step(tone_hz(band, tone as u8), fs);
            }
        }
        Ok(Self {
            window: BLOCKS * hop,
            period,
            guard: GUARD_S * fs,
            steps,
            filter: HighPass::new(HIGH_PASS_HZ, fs),
            front: FrontEnd::new(fs, hop, period),
            buf: Vec::new(),
            base: 0,
            earliest_origin: 0,
            state: State::search(),
        })
    }

    /// Appends audio as float samples (nominally `-1.0..=1.0`).
    ///
    /// Samples are converted to 16 bits, so a signal should use a reasonable
    /// part of that range; anything beyond full scale is clipped.
    pub fn push(&mut self, samples: &[f32]) {
        self.buf.reserve(samples.len());
        for &s in samples {
            let y = self.filter.process(dsp::to_i16(s));
            self.buf.push(y);
        }
    }

    /// Appends audio as signed 16-bit samples. Integer arithmetic only.
    pub fn push_i16(&mut self, samples: &[i16]) {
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

    /// `len` samples starting at absolute index `start`, if buffered.
    fn samples_at(&self, start: u64, len: usize) -> Option<&[i16]> {
        let offset = usize::try_from(start.checked_sub(self.base)?).ok()?;
        self.buf.get(offset..offset + len)
    }

    /// Runs the sync correlator over one more block, if it is buffered.
    fn advance_front(&mut self) -> bool {
        let hop = self.front.hop;
        let Some(offset) = usize::try_from(self.front.position() - self.base).ok() else {
            return false;
        };
        let Some(block) = self.buf.get(offset..offset + hop) else {
            return false;
        };
        self.front.process(block);
        true
    }

    /// Offset from a frame's origin to the integration window of symbol
    /// `index`, in samples.
    fn symbol_offset(&self, index: usize) -> u64 {
        libm::roundf(index as f32 * self.period + self.guard) as u64
    }

    fn search(&mut self) -> Step {
        if !self.advance_front() {
            return Step::NeedMore;
        }
        if !self.front.warmed_up() {
            return Step::Continue;
        }
        // The newest blocks are the last sync symbol's window, so the sync
        // word would have started this many samples earlier.
        let last_window_start = self.front.position() - self.window as u64;
        let Some(origin) = last_window_start.checked_sub(self.symbol_offset(SYNC.len() - 1)) else {
            return Step::Continue;
        };
        if origin < self.earliest_origin {
            return Step::Continue;
        }
        let score = self.front.score();

        let candidates_per_period = libm::ceilf(self.period / self.front.hop as f32) as usize;
        let State::Search { recent, countdown } = &mut self.state else {
            unreachable!("search called in search state");
        };
        recent.push_back((origin, score));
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
                let (best_index, best) = recent.iter().enumerate().fold(
                    (0, 0),
                    |acc, (i, &(_, s))| if s > acc.1 { (i, s) } else { acc },
                );
                let floor = best * PLATEAU_NUM / PLATEAU_DEN;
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

        let start = origin + self.symbol_offset(index);
        let Some(x) = self.samples_at(start, self.window) else {
            return Step::NeedMore;
        };
        let mut symbol: Symbol = [0; SUB_BANDS];
        for (band, value) in symbol.iter_mut().enumerate() {
            let mut best = 0u64;
            for (tone, &step) in self.steps[band].iter().enumerate() {
                let (re, im, _) = dsp::correlate(x, 0, step);
                let p = dsp::power(re, im, POWER_SHIFT);
                if p > best {
                    best = p;
                    *value = tone as u8;
                }
            }
        }
        // Keep the sync correlator in step, so that searching can resume
        // the moment this frame ends.
        while self.front.position() + self.front.hop as u64 <= start + self.window as u64 {
            if !self.advance_front() {
                break;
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
                let end = origin + self.symbol_offset(SYNC.len() + received);
                self.resume_search(end);
                Step::Done(result)
            }
            _ => Step::Continue,
        }
    }

    fn resume_search(&mut self, from: u64) {
        self.earliest_origin = self.earliest_origin.max(from);
        self.state = State::search();
    }

    /// Discards samples that can no longer be needed.
    fn trim(&mut self) {
        // The first symbol read from raw samples is the one after the sync
        // word, so that is how far back a candidate can still reach.
        let first_data = self.symbol_offset(SYNC.len());
        let needed = match &self.state {
            State::Search { recent, .. } => recent.front().map(|&(origin, _)| origin + first_data),
            State::Receive { origin, next, .. } => Some(origin + self.symbol_offset(*next)),
        };
        let keep_from = needed.map_or(self.front.position(), |n| n.min(self.front.position()));
        let drop = usize::try_from(keep_from.saturating_sub(self.base))
            .unwrap_or(usize::MAX)
            .min(self.buf.len());
        // Amortise the shift: only compact once a few blocks have piled up.
        if drop >= self.window {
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
    use crate::profile::{INTRO, OUTRO};
    use alloc::vec;
    use core::f32::consts::PI;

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
                // The frame, and the chords played before and after it.
                let symbols = frame_symbols(len) + INTRO.len() + OUTRO.len();
                assert!(audio.len() as f32 <= (symbols as f32 + 0.2) * rx.period);
                rx.push(&audio);
                rx.push(&vec![0.0; rate as usize / 10]);
                assert_eq!(drain(&mut rx), [Ok(data)], "rate {rate} len {len}");
            }
        }
    }

    #[test]
    fn integer_path_end_to_end() {
        let data = payload(60);
        let mut tx = Modulator::new(16_000, &data).unwrap();
        let mut audio = vec![0i16; 500];
        while let Some(s) = tx.next_i16() {
            audio.push(s);
        }
        audio.extend(vec![0i16; 1600]);
        let mut rx = Demodulator::new(16_000).unwrap();
        for block in audio.chunks(320) {
            rx.push_i16(block);
        }
        assert_eq!(drain(&mut rx), [Ok(data)]);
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
        // Idle listening keeps well under a tenth of a second of audio.
        assert!(rx.buf.len() < 1600, "buffered {}", rx.buf.len());
    }

    #[test]
    fn rejects_low_sample_rate() {
        assert_eq!(Demodulator::new(8_000).err(), Some(Error::SampleRate));
    }
}
