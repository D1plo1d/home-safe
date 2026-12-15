//! Audio to bytes.
//!
//! Two stages, both in integer arithmetic on 16-bit samples:
//!
//! * **Search.** Audio is cut into short blocks (a sixteenth of a symbol's
//!   integration window). Each block is correlated once against the twelve
//!   notes of the sync word. Because the oscillators run continuously, block
//!   results add up coherently, so the correlation over any window is a
//!   running sum of sixteen blocks. Scoring a candidate alignment then costs
//!   a handful of operations instead of re-reading the audio.
//! * **Receive.** Once aligned, the receiver knows where in the piece each
//!   symbol falls: which chord is sounding and which note the tune is on.
//!   Each symbol's window is correlated against the chord's notes that the
//!   tune is not using, and the byte is the one whose four notes together
//!   are loudest.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

use crate::Error;
use crate::dsp::{self, HighPass, POWER_SHIFT};
use crate::frame::{self, HEADER_LEN};
use crate::profile::{
    CANDIDATES, Free, GUARD_S, INTEGRATION_S, MIN_SAMPLE_RATE, SYNC, TOP_NOTE, note_hz,
    period_samples,
};

/// Notes sounding together in each symbol of the sync word.
const PAIR: usize = 2;

/// Blocks per integration window.
const BLOCKS: usize = 16;
/// Sync scores are fractions of one in this many bits.
const SCORE_BITS: u32 = 15;
const SCORE_ONE: u64 = 1 << SCORE_BITS;
/// Minimum sync score to consider a frame present: about 1% of one for
/// noise, one for a clean frame. See [`FrontEnd::score`].
const SYNC_THRESHOLD: u64 = SCORE_ONE * 15 / 100;
/// Candidates within this fraction of the best score count as the plateau.
const PLATEAU_NUM: u64 = 9;
const PLATEAU_DEN: u64 = 10;
/// Scores remembered from before the threshold was crossed.
const PRE_TRIGGER: usize = 8;
/// Corner frequency of the input high-pass, below the lowest note that
/// carries anything.
const HIGH_PASS_HZ: f32 = 450.0;
/// Bits dropped from a block's correlation sum so it fits 32 bits.
const BLOCK_SHIFT: u32 = 8;

/// What is remembered about the window ending at one block.
#[derive(Clone, Copy, Default)]
struct WindowStats {
    /// For each sync symbol, the power on its two notes.
    on_tones: [u64; SYNC.len()],
    /// The window's energy, scaled so that `on_tones / scale` is the share
    /// of energy on those tones as a `SCORE_BITS` fraction.
    scale: u64,
}

/// The always-running sync correlator.
struct FrontEnd {
    /// Samples per block.
    hop: usize,
    /// Oscillator step for each sync note, indexed `[symbol][voice]`.
    steps: [[u32; PAIR]; SYNC.len()],
    phases: [[u32; PAIR]; SYNC.len()],
    /// Correlation of each of the last `BLOCKS` blocks with each sync tone.
    blocks: [[[(i32, i32); PAIR]; SYNC.len()]; BLOCKS],
    /// Running sums over those blocks.
    window: [[(i64, i64); PAIR]; SYNC.len()],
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
        let mut steps = [[0; PAIR]; SYNC.len()];
        let mut lags = [0; SYNC.len()];
        for (index, pair) in SYNC.iter().enumerate() {
            for (voice, &note) in pair.iter().enumerate() {
                steps[index][voice] = dsp::phase_step(note_hz(note), sample_rate);
            }
            let symbols_back = (SYNC.len() - 1 - index) as f32;
            lags[index] = libm::roundf(symbols_back * period / hop as f32) as usize;
        }
        Self {
            hop,
            steps,
            phases: [[0; PAIR]; SYNC.len()],
            blocks: [[[(0, 0); PAIR]; SYNC.len()]; BLOCKS],
            window: [[(0, 0); PAIR]; SYNC.len()],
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
        for symbol in 0..SYNC.len() {
            for band in 0..PAIR {
                let (re, im, phase) =
                    dsp::correlate(block, self.phases[symbol][band], self.steps[symbol][band]);
                self.phases[symbol][band] = phase;
                let new = ((re >> BLOCK_SHIFT) as i32, (im >> BLOCK_SHIFT) as i32);
                let old = core::mem::replace(&mut self.blocks[slot][symbol][band], new);
                let sum = &mut self.window[symbol][band];
                sum.0 += i64::from(new.0) - i64::from(old.0);
                sum.1 += i64::from(new.1) - i64::from(old.1);
                stats.on_tones[symbol] += dsp::power(sum.0, sum.1, POWER_SHIFT - BLOCK_SHIFT);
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
    /// two notes; the score is the *worst* symbol's share. Taking the minimum
    /// means a steady whistle or hum, which can match one symbol perfectly,
    /// scores zero: all six different pairs have to appear in order.
    fn score(&self) -> u64 {
        let newest = self.count - 1;
        let len = self.history.len() as u64;
        let mut score = SCORE_ONE;
        for (symbol, &lag) in self.lags.iter().enumerate() {
            let stats = &self.history[((newest - lag as u64) % len) as usize];
            if stats.scale == 0 {
                return 0;
            }
            score = score.min(stats.on_tones[symbol] / stats.scale);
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

/// What a [`Demodulator`] is doing, for showing to a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// Looking for the opening notes of a frame.
    Searching {
        /// How much the sound of the last moments resembled them, in
        /// percent: the share of its energy that was the right notes in the
        /// right order. Noise, speech and other music stay in single
        /// figures; a frame starts at [`Demodulator::RESEMBLANCE_NEEDED`].
        resemblance: u8,
    },
    /// Reading a frame.
    Receiving {
        /// Bytes read so far, header included.
        received: usize,
        /// Bytes the frame has in all, once its header has been read.
        expected: Option<usize>,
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
    /// Oscillator step for every note.
    steps: [u32; TOP_NOTE as usize + 1],
    filter: HighPass,
    front: FrontEnd,
    /// Filtered samples not yet discarded.
    buf: Vec<i16>,
    /// Absolute sample index of `buf[0]`.
    base: u64,
    /// Sync words starting before this sample are ignored.
    earliest_origin: u64,
    state: State,
    /// The best recent sync score, fading. See [`Progress::Searching`].
    resemblance: u64,
    /// Sync words after which no header could be read.
    false_starts: u32,
}

impl Demodulator {
    /// The resemblance to the opening notes, in percent, at which a frame
    /// is taken to have started.
    pub const RESEMBLANCE_NEEDED: u8 = ((SYNC_THRESHOLD * 100 + SCORE_ONE / 2) / SCORE_ONE) as u8;

    /// Creates a demodulator for audio at `sample_rate` hertz.
    pub fn new(sample_rate: u32) -> Result<Self, Error> {
        if sample_rate < MIN_SAMPLE_RATE {
            return Err(Error::SampleRate);
        }
        let fs = sample_rate as f32;
        let hop = (libm::roundf(INTEGRATION_S * fs / BLOCKS as f32) as usize).max(1);
        let period = period_samples(fs);
        let mut steps = [0; TOP_NOTE as usize + 1];
        for (note, step) in steps.iter_mut().enumerate() {
            *step = dsp::phase_step(note_hz(note as u8), fs);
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
            resemblance: 0,
            false_starts: 0,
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

    /// What the receiver is doing right now.
    pub fn progress(&self) -> Progress {
        match &self.state {
            State::Receive {
                bytes, payload_len, ..
            } => match payload_len {
                None => Progress::Receiving {
                    received: bytes.len(),
                    expected: None,
                },
                Some(len) => Progress::Receiving {
                    received: HEADER_LEN + bytes.len(),
                    expected: Some(HEADER_LEN + frame::body_len(*len)),
                },
            },
            State::Search { .. } => Progress::Searching {
                resemblance: (self.resemblance * 100 / SCORE_ONE).min(100) as u8,
            },
        }
    }

    /// How many times the opening notes were heard but the header after
    /// them could not be read: the sound was too faint, too noisy or cut
    /// off, or it was something else that happened to resemble them. Only
    /// ever goes up (and wraps).
    pub fn false_starts(&self) -> u32 {
        self.false_starts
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
        // Held at its peak and let fade over about an eighth of a second,
        // so that a display can show it.
        self.resemblance = score.max(self.resemblance - self.resemblance / 64);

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
        // How loud each note that could be carrying data is.
        let free = Free::at(index - SYNC.len());
        let mut power = [0u64; CANDIDATES];
        for (power, &note) in power.iter_mut().zip(free.notes()) {
            let (re, im, _) = dsp::correlate(x, 0, self.steps[usize::from(note)]);
            *power = dsp::power(re, im, POWER_SHIFT);
        }
        // The byte whose four notes are loudest together.
        let mut byte = 0u8;
        let mut best = 0u64;
        for (value, &chosen) in free.choices().iter().enumerate() {
            let mut sum = 0;
            let mut left = chosen;
            while left != 0 {
                sum += power[left.trailing_zeros() as usize];
                left &= left - 1;
            }
            if sum > best {
                best = sum;
                byte = value as u8;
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
        bytes.push(byte);
        *next += 1;
        let received = *next - SYNC.len();

        match payload_len {
            None if received == HEADER_LEN => {
                let header: [u8; HEADER_LEN] = bytes[..HEADER_LEN].try_into().unwrap();
                match frame::decode_header(&header) {
                    Ok(len) => {
                        *stored_len = Some(len);
                        bytes.clear();
                    }
                    Err(_) => {
                        // Most likely a false trigger on speech or music.
                        // Resume searching one symbol later, without
                        // reporting a frame.
                        self.false_starts = self.false_starts.wrapping_add(1);
                        self.resume_search(origin + self.period as u64);
                    }
                }
                Step::Continue
            }
            Some(len) if received == HEADER_LEN + frame::body_len(len) => {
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
    use crate::profile::{CLOSE_SYMBOLS, PREAMBLE_SYMBOLS};
    use alloc::vec;
    use core::f32::consts::PI;

    /// Number of symbols on air for a payload of `payload_len` bytes.
    fn frame_symbols(payload_len: usize) -> usize {
        PREAMBLE_SYMBOLS + HEADER_LEN + frame::body_len(payload_len) + CLOSE_SYMBOLS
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
                assert!(audio.len() as f32 <= (frame_symbols(len) as f32 + 0.2) * rx.period);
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
        // A steady whistle on one of the sync word's notes.
        let whistle: Vec<f32> = (0..32_000)
            .map(|n| libm::sinf(2.0 * PI * note_hz(SYNC[2][0]) * n as f32 / 16_000.0))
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
    fn progress_follows_a_frame() {
        let payload = payload(41);
        let audio: Vec<f32> = Modulator::new(16_000, &payload).unwrap().collect();
        let mut rx = Demodulator::new(16_000).unwrap();
        // Silence resembles nothing.
        rx.push(&[0.0; 4000]);
        assert_eq!(rx.poll(), None);
        assert_eq!(rx.progress(), Progress::Searching { resemblance: 0 });

        let mut seen_resemblance = 0;
        let mut seen_without_length = false;
        let mut last_received = 0;
        let mut result = None;
        for chunk in audio.chunks(160) {
            rx.push(chunk);
            if let Some(r) = rx.poll() {
                result = Some(r);
            }
            match rx.progress() {
                Progress::Searching { resemblance } => {
                    seen_resemblance = seen_resemblance.max(resemblance)
                }
                Progress::Receiving { received, expected } => {
                    // Bytes only ever arrive, and never more than expected.
                    assert!(received >= last_received);
                    last_received = received;
                    match expected {
                        None => seen_without_length = true,
                        Some(expected) => {
                            assert_eq!(expected, HEADER_LEN + frame::body_len(41));
                            assert!(received <= expected);
                        }
                    }
                }
            }
        }
        // The opening notes were seen coming, the header was read before the
        // body, and nearly all the bytes were counted in.
        assert!(seen_resemblance >= Demodulator::RESEMBLANCE_NEEDED);
        assert!(seen_without_length);
        assert!(last_received + 2 >= HEADER_LEN + frame::body_len(41));
        assert_eq!(result, Some(Ok(payload)));
        assert_eq!(rx.false_starts(), 0);
        assert!(matches!(rx.progress(), Progress::Searching { .. }));
    }

    #[test]
    fn the_opening_notes_with_nothing_after_them_are_a_false_start() {
        let audio: Vec<f32> = Modulator::new(16_000, &payload(41)).unwrap().collect();
        let period = period_samples(16_000.0) as usize;
        // The lead-in and sync word, then silence where the header would be.
        let mut cut = audio[..PREAMBLE_SYMBOLS * period].to_vec();
        cut.extend(core::iter::repeat_n(0.0, 16_000));
        let mut rx = Demodulator::new(16_000).unwrap();
        rx.push(&cut);
        assert_eq!(rx.poll(), None);
        assert_eq!(rx.false_starts(), 1);
    }

    #[test]
    fn rejects_low_sample_rate() {
        assert_eq!(Demodulator::new(8_000).err(), Some(Error::SampleRate));
    }
}
