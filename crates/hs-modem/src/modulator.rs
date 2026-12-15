//! Bytes to audio: the hi-hat part.

use alloc::vec::Vec;

use crate::dsp::{cos_q15, phase_step, sin_q15};
use crate::profile::{
    ACCENT, ATTACK_S, BAR_HITS, BEAT_HITS, BYTES_PER_HIT, ENDING_HITS, HIT_LENGTH_S, Hit,
    MIN_SAMPLE_RATE, OPEN_LENGTH_S, OPEN_RING_S, RING_S, SYNC, TONES, hit_of, period_samples,
    tone_hz, tones_of,
};
use crate::{Error, frame};

/// Fractional bits in sample positions.
const POS_BITS: u32 = 16;
/// How loud each tone of the open hit that ends the piece is, against a
/// tone of an ordinary hit, in Q15. It has four times as many tones.
const OPEN_LEVEL: i32 = 14_745;
/// What the sum of a hit's twelve tones is divided by. They never all peak
/// together: over a great many hits the most they have added up to is nine,
/// and the output is limited in case a hit ever does better.
const TOGETHER: i32 = 9;
/// The hits of the count-in grow towards the first beat, in Q15.
const COUNT_IN: [i32; 4] = [22_937, 26_214, 29_491, 32_767];

/// A number that looks random and is always the same, for phases and for
/// the hits that fill out a bar.
const fn scrambled(i: u32) -> u32 {
    let mut x = i.wrapping_mul(0x9e37_79b9).wrapping_add(0x7f4a_7c15);
    x ^= x >> 15;
    x = x.wrapping_mul(0x2c1b_3c6d);
    x ^= x >> 12;
    x = x.wrapping_mul(0x297a_2d39);
    x ^ (x >> 15)
}

/// Where each tone's oscillator starts. All starting together would make
/// every hit open with a spike.
const PHASE: [u32; TONES] = {
    let mut phase = [0; TONES];
    let mut tone = 0;
    while tone < TONES {
        phase[tone] = scrambled(tone as u32);
        tone += 1;
    }
    phase
};

/// How a hit rises, rings and stops, at one sample rate.
struct Shape {
    /// Samples of rise.
    attack: u32,
    /// What the loudness is multiplied by each sample while it rings, Q30.
    ring: i64,
    /// The sample at which the cut-off starts, and how long it takes.
    cut: u32,
    fade: u32,
}

impl Shape {
    fn new(sample_rate: f32, ring_s: f32, length_s: f32) -> Self {
        let samples = |seconds: f32| (seconds * sample_rate + 0.5) as u32;
        let fade = samples(0.010);
        Self {
            attack: samples(ATTACK_S).max(1),
            // One step of an exponential decay; near enough to exact at
            // these rates, and needs no exponential.
            ring: (1 << 30) - ((1 << 30) as f32 / (ring_s * sample_rate)) as i64,
            cut: samples(length_s) - fade,
            fade,
        }
    }

    /// Loudness `tick` samples into a hit, Q15, given the ringing level
    /// (Q30) kept by the caller.
    fn level(&self, tick: u32, ringing: i64) -> i32 {
        let ringing = (ringing >> 15) as i32;
        if tick < self.attack {
            let half_turn = ((u64::from(tick) << 31) / u64::from(self.attack)) as u32;
            (ringing * ((32767 - cos_q15(half_turn)) / 2)) >> 15
        } else if tick < self.cut {
            ringing
        } else if tick < self.cut + self.fade {
            (i64::from(ringing) * i64::from(self.cut + self.fade - tick) / i64::from(self.fade))
                as i32
        } else {
            0
        }
    }
}

/// Streams the audio for one frame, one sample at a time.
///
/// As an [`Iterator`] it yields `f32` samples in `-amplitude..=amplitude`
/// (default 0.8) for Web Audio. [`next_i16`](Self::next_i16) yields the same
/// signal as 16-bit samples without touching floating point, for a device's
/// DAC or I2S amplifier. The stream ends when the last hit has rung out; the
/// caller is responsible for any surrounding silence.
///
/// This is the hi-hat alone. The song under it carries nothing and is mixed
/// in by whoever plays it.
pub struct Modulator {
    /// The count-in, the data, hits to fill out the last bar, and the two
    /// beats of the ending.
    hits: Vec<Hit>,
    /// Bars of data.
    bars: usize,
    /// How hard each is played, Q15.
    accents: Vec<i32>,
    sample_rate: f32,
    /// Samples per hit, Q16.
    period: u32,
    steps: [u32; TONES],
    shape: Shape,
    open: Shape,
    open_samples: u32,
    /// Peak amplitude, Q15.
    amplitude: i32,
    /// Index of the hit sounding; one past the last means the open hit.
    index: usize,
    /// Position within the current hit: Q16 for when the next starts, and
    /// whole samples for its shape.
    pos: u32,
    tick: u32,
    /// The ringing level of the current hit, Q30.
    ringing: i64,
    /// Samples produced so far.
    n: u32,
}

impl Modulator {
    /// Prepares to transmit `payload` (1 to [`crate::MAX_PAYLOAD_LEN`] bytes)
    /// as a piece with an ending: after the data the hi-hat plays on to the
    /// end of the bar and for two more beats, then closes on an open hit.
    ///
    /// A receiver has everything once the data is over; see
    /// [`Demodulator::sender_finishes_in`](crate::Demodulator::sender_finishes_in)
    /// for how one that answers aloud waits out the rest.
    pub fn new(sample_rate: u32, payload: &[u8]) -> Result<Self, Error> {
        Self::build(sample_rate, payload, true)
    }

    /// Prepares to transmit `payload` as an answer: the data, and straight
    /// to the open hit that closes it. For the end of an exchange, where
    /// nobody is waiting for the music to finish.
    pub fn reply(sample_rate: u32, payload: &[u8]) -> Result<Self, Error> {
        Self::build(sample_rate, payload, false)
    }

    fn build(sample_rate: u32, payload: &[u8], ending: bool) -> Result<Self, Error> {
        if sample_rate < MIN_SAMPLE_RATE {
            return Err(Error::SampleRate);
        }
        let mut bytes = frame::encode(payload)?;
        bytes.resize(bytes.len().next_multiple_of(BYTES_PER_HIT), 0);

        let mut hits: Vec<Hit> = SYNC.to_vec();
        let mut accents: Vec<i32> = COUNT_IN.to_vec();
        for three in bytes.chunks_exact(BYTES_PER_HIT) {
            hits.push(hit_of([three[0], three[1], three[2]]));
        }
        // Play on to the end of the bar, so that the ending starts on one.
        let mut filler = 0;
        while ending && !(hits.len() - SYNC.len()).is_multiple_of(BAR_HITS) {
            let r = scrambled(1000 + filler).to_le_bytes();
            hits.push(hit_of([r[0], r[1], r[2]]));
            filler += 1;
        }
        while accents.len() < hits.len() {
            accents.push(ACCENT[(accents.len() - SYNC.len()) % BEAT_HITS]);
        }
        let bars = (hits.len() - SYNC.len()).div_ceil(BAR_HITS);
        // Two more beats, easing off.
        for i in 0..if ending { ENDING_HITS } else { 0 } {
            let r = scrambled(2000 + i as u32).to_le_bytes();
            hits.push(hit_of([r[0], r[1], r[2]]));
            accents.push(ACCENT[i % BEAT_HITS] * (100 - 6 * i as i32) / 100);
        }

        let fs = sample_rate as f32;
        let mut steps = [0; TONES];
        for (tone, step) in steps.iter_mut().enumerate() {
            *step = phase_step(tone_hz(tone), fs);
        }
        Ok(Self {
            hits,
            bars,
            accents,
            sample_rate: fs,
            period: (period_samples(fs) * (1u32 << POS_BITS) as f32 + 0.5) as u32,
            steps,
            shape: Shape::new(fs, RING_S, HIT_LENGTH_S),
            open: Shape::new(fs, OPEN_RING_S, OPEN_LENGTH_S),
            open_samples: (OPEN_LENGTH_S * fs + 0.5) as u32,
            amplitude: (0.8 * 32768.0) as i32,
            index: 0,
            pos: 0,
            tick: 0,
            ringing: 1 << 30,
            n: 0,
        })
    }

    /// Sets the peak amplitude (clamped to `0.0..=1.0`).
    pub fn with_amplitude(mut self, amplitude: f32) -> Self {
        self.amplitude = (amplitude.clamp(0.0, 1.0) * 32767.0) as i32;
        self
    }

    /// Whole bars of hi-hat between the count-in and the ending: the bars
    /// that carry data. (A [`reply`](Self::reply) has no ending, and the
    /// last of its bars may be cut short.)
    pub fn bars(&self) -> usize {
        self.bars
    }

    /// Total number of samples this modulator produces.
    pub fn total_samples(&self) -> usize {
        let hits = self.hits.len() as u64 * u64::from(self.period);
        hits.div_ceil(1 << POS_BITS) as usize + self.open_samples as usize
    }

    /// Duration of the frame in seconds.
    pub fn duration_secs(&self) -> f32 {
        self.total_samples() as f32 / self.sample_rate
    }

    /// Seconds from the start to the moment the last hit that carries data
    /// has sounded: when a receiver has everything.
    pub fn data_secs(&self, payload_len: usize) -> f32 {
        let hits = crate::profile::hits_for(frame::HEADER_LEN + frame::body_len(payload_len));
        hits as f32 * period_samples(self.sample_rate) / self.sample_rate
    }

    /// The sum of the given tones' oscillators at this sample.
    #[inline]
    fn tones(&self, tones: impl Iterator<Item = usize>) -> i32 {
        tones
            .map(|tone| {
                sin_q15(
                    self.steps[tone]
                        .wrapping_mul(self.n)
                        .wrapping_add(PHASE[tone]),
                )
            })
            .sum()
    }

    /// The next sample as a signed 16-bit value, or `None` when the frame is
    /// over. Integer arithmetic only.
    pub fn next_i16(&mut self) -> Option<i16> {
        let sum = if let Some(&hit) = self.hits.get(self.index) {
            let level = self.shape.level(self.tick, self.ringing);
            let level = (level * self.accents[self.index]) >> 15;
            let sum = self.tones(tones_of(hit).into_iter()) / TOGETHER;
            (sum.clamp(-32767, 32767) * level) >> 15
        } else if self.tick < self.open_samples {
            // The open hit, left to ring.
            let level = (self.open.level(self.tick, self.ringing) * OPEN_LEVEL) >> 15;
            ((self.tones(0..TONES) / TOGETHER).clamp(-65_534, 65_534) * level) >> 15
        } else {
            return None;
        };

        self.n = self.n.wrapping_add(1);
        self.tick += 1;
        let open = self.index >= self.hits.len();
        let ring = if open {
            self.open.ring
        } else {
            self.shape.ring
        };
        self.ringing = (self.ringing * ring) >> 30;
        if !open {
            self.pos += 1 << POS_BITS;
            if self.pos >= self.period {
                self.pos -= self.period;
                self.index += 1;
                self.tick = 0;
                self.ringing = 1 << 30;
            }
        }
        Some(((sum.clamp(-32767, 32767) * self.amplitude) >> 15) as i16)
    }
}

impl Iterator for Modulator {
    type Item = f32;

    fn next(&mut self) -> Option<f32> {
        self.next_i16().map(|s| f32::from(s) / 32768.0)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.total_samples()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{HIT_S, PER_SLICE};

    #[test]
    fn length_and_amplitude() {
        for rate in [16_000u32, 44_100, 48_000] {
            let payload = [0xa5u8; 40];
            let modulator = Modulator::new(rate, &payload).unwrap();
            let expected = modulator.total_samples();
            let audio: Vec<f32> = modulator.collect();
            assert_eq!(audio.len(), expected, "rate {rate}");
            let peak = audio.iter().fold(0.0f32, |m, s| m.max(s.abs()));
            assert!(peak <= 0.8 + 1e-3, "peak {peak}");
            assert!(peak > 0.2, "peak {peak}");
            // Ends in silence.
            assert!(audio[audio.len() - 1].abs() < 0.01);
        }
    }

    #[test]
    fn hits_are_separate_with_silence_between() {
        let rate = 16_000u32;
        let audio: Vec<f32> = Modulator::new(rate, b"hit").unwrap().collect();
        let period = (HIT_S * rate as f32) as usize;
        for hit in 0..6 {
            let loud = audio[hit * period + 100..hit * period + 600]
                .iter()
                .fold(0.0f32, |m, s| m.max(s.abs()));
            // From the cut-off to the next hit there is nothing.
            let quiet = audio[hit * period + (0.101 * rate as f32) as usize..(hit + 1) * period]
                .iter()
                .fold(0.0f32, |m, s| m.max(s.abs()));
            assert!(loud > 0.1, "hit {hit}: {loud}");
            assert_eq!(quiet, 0.0, "after hit {hit}");
        }
    }

    #[test]
    fn the_hi_hat_keeps_to_whole_bars_and_then_ends() {
        // Whatever the length, the ending starts on a bar line.
        for len in [1, 20, 41, 176] {
            let modulator = Modulator::new(16_000, &[7u8; 512][..len]).unwrap();
            let before_ending = modulator.hits.len() - SYNC.len() - ENDING_HITS;
            assert_eq!(before_ending % BAR_HITS, 0, "length {len}");
            assert_eq!(modulator.accents.len(), modulator.hits.len());
            // The data is all there before the fill starts.
            let data =
                crate::profile::hits_for(frame::HEADER_LEN + frame::body_len(len)) - SYNC.len();
            assert!(data <= before_ending);
            assert!(modulator.data_secs(len) < modulator.duration_secs());
        }
    }

    #[test]
    fn a_reply_stops_when_its_data_does() {
        let payload = [9u8; 41];
        let whole = Modulator::new(16_000, &payload).unwrap();
        let reply = Modulator::reply(16_000, &payload).unwrap();
        let data = crate::profile::hits_for(frame::HEADER_LEN + frame::body_len(41));
        assert_eq!(reply.hits.len(), data);
        assert_eq!(
            whole.hits.len(),
            crate::profile::hits_with_ending(frame::HEADER_LEN + frame::body_len(41))
        );
        // The same hits as far as the data goes.
        assert_eq!(reply.hits[..], whole.hits[..data]);
        assert!(reply.duration_secs() < whole.duration_secs());
        assert_eq!(reply.data_secs(41), whole.data_secs(41));
    }

    #[test]
    fn every_hit_sounds_one_tone_from_each_slice() {
        let modulator = Modulator::new(16_000, &[0x5au8; 30]).unwrap();
        for hit in &modulator.hits {
            assert!(hit.iter().all(|&which| usize::from(which) < PER_SLICE));
        }
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(Modulator::new(8000, b"x").err(), Some(Error::SampleRate));
        assert_eq!(
            Modulator::new(48_000, b"").err(),
            Some(Error::PayloadLength)
        );
    }

    #[test]
    fn integer_and_float_outputs_are_the_same_signal() {
        let mut a = Modulator::new(16_000, b"same").unwrap();
        let b: Vec<f32> = Modulator::new(16_000, b"same").unwrap().collect();
        for sample in b {
            assert_eq!(f32::from(a.next_i16().unwrap()) / 32768.0, sample);
        }
        assert_eq!(a.next_i16(), None);
    }
}
