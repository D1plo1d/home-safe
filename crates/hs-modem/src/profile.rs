//! The on-air signal: the hi-hat of a song. Both ends must agree on every
//! value here; changing any of them is a protocol break.
//!
//! The data is a hi-hat playing straight sixteenth notes at 125 beats a
//! minute: a hit every 120 ms. Each hit is a short burst of twelve tones
//! between 4.75 and 7 kHz, where the ear hears texture and not pitch. That
//! band is cut into twelve slices of four tones; a hit sounds one tone from
//! each slice, and which one is two bits. Twelve slices are three bytes.
//!
//! ```text
//! tone t (0..48) is at (304 + 3 t) cycles in 64 ms: 4750 Hz + t * 46.875 Hz
//! slice s holds tones 4 s .. 4 s + 3
//! byte b of a hit sets slices 4 b .. 4 b + 3, two bits each, low bits first
//! ```
//!
//! Every hit has the same shape (one tone in every slice), so no hit sounds
//! higher or lower than the next: there is no tune in them to hear.
//!
//! A frame opens with a count-in of four hits that are always the same,
//! which is what the receiver looks for. Everything below 4.4 kHz is left
//! to the song, which carries nothing and which the receiver filters out.

/// Time from one hit to the next: a sixteenth note at 125 beats a minute.
pub(crate) const HIT_S: f32 = 0.120;
/// Part of each hit the receiver integrates over. Every tone is a whole
/// number of cycles in this time, which is what lets the receiver tell
/// tones sounding together apart.
pub(crate) const INTEGRATION_S: f32 = 0.064;
/// Lowest supported sample rate. The top tone is 6953 Hz.
pub const MIN_SAMPLE_RATE: u32 = 16_000;

/// Slices the band is cut into: tones sounding in a hit.
pub(crate) const SLICES: usize = 12;
/// Tones in a slice: two bits.
pub(crate) const PER_SLICE: usize = 4;
/// Tones in all.
pub(crate) const TONES: usize = SLICES * PER_SLICE;
/// Bytes a hit carries.
pub(crate) const BYTES_PER_HIT: usize = SLICES * 2 / 8;

/// Cycles of the lowest tone in the integration time, and the step from one
/// tone to the next.
const FIRST_CYCLES: usize = 304;
const CYCLES_APART: usize = 3;

/// Frequency of a tone in hertz.
pub(crate) fn tone_hz(tone: usize) -> f32 {
    (FIRST_CYCLES + CYCLES_APART * tone) as f32 / INTEGRATION_S
}

/// Samples from one hit to the next (may be fractional).
pub(crate) fn period_samples(sample_rate: f32) -> f32 {
    HIT_S * sample_rate
}

/// One hit: which of its four tones each slice sounds.
pub(crate) type Hit = [u8; SLICES];

/// The hit that carries three bytes.
pub(crate) fn hit_of(bytes: [u8; BYTES_PER_HIT]) -> Hit {
    let mut hit = [0; SLICES];
    for (slice, which) in hit.iter_mut().enumerate() {
        *which = (bytes[slice / 4] >> (2 * (slice % 4))) & 3;
    }
    hit
}

/// The three bytes a hit carries.
pub(crate) fn bytes_of(hit: Hit) -> [u8; BYTES_PER_HIT] {
    let mut bytes = [0; BYTES_PER_HIT];
    for (slice, which) in hit.iter().enumerate() {
        bytes[slice / 4] |= which << (2 * (slice % 4));
    }
    bytes
}

/// The tones of a hit.
pub(crate) fn tones_of(hit: Hit) -> [usize; SLICES] {
    let mut tones = [0; SLICES];
    for (slice, tone) in tones.iter_mut().enumerate() {
        *tone = slice * PER_SLICE + usize::from(hit[slice]);
    }
    tones
}

/// The count-in: four hits before the data, always the same. Every slice
/// sounds a different tone in each of them, so a receiver that is one hit
/// or more out of step finds none of the tones it expects.
pub(crate) const SYNC: [Hit; 4] = {
    let mut sync = [[0; SLICES]; 4];
    let mut hit = 0;
    while hit < 4 {
        let mut slice = 0;
        while slice < SLICES {
            // A different order in each slice, so that the count-in is not
            // four parallel lines.
            sync[hit][slice] = ((hit * (1 + 2 * (slice % 2)) + slice) % 4) as u8;
            slice += 1;
        }
        hit += 1;
    }
    sync
};

/// The slices the receiver watches while it looks for the count-in. Half of
/// them is enough to recognise it and half the work.
pub(crate) const WATCHED: [usize; 6] = [0, 2, 4, 6, 8, 10];

// What follows shapes the sound and is the sender's business: a receiver
// works whatever it is.

/// Hits in a beat and in a bar.
pub(crate) const BEAT_HITS: usize = 4;
pub(crate) const BAR_HITS: usize = 4 * BEAT_HITS;
/// How hard each hit of a beat is played, in Q15: loudest on the beat, then
/// the off-beat, softest between. The lilt a drummer gives sixteenths.
pub(crate) const ACCENT: [i32; BEAT_HITS] = [32767, 18022, 26214, 18022];
/// A hit swells for this long, rings with this time constant, and is cut
/// off (over the last ten milliseconds) at this length.
pub(crate) const ATTACK_S: f32 = 0.002;
pub(crate) const RING_S: f32 = 0.045;
pub(crate) const HIT_LENGTH_S: f32 = 0.100;
/// After the data the hi-hat plays on to the end of the bar, then for two
/// more beats, easing off, and ends on an open hit left to ring.
pub(crate) const ENDING_HITS: usize = 2 * BEAT_HITS;
pub(crate) const OPEN_RING_S: f32 = 0.5;
pub(crate) const OPEN_LENGTH_S: f32 = 1.8;

/// Hits from the first of the count-in to the last that carries any of
/// `bytes` bytes.
pub(crate) fn hits_for(bytes: usize) -> usize {
    SYNC.len() + bytes.div_ceil(BYTES_PER_HIT)
}

/// Hits in a whole frame of `bytes` bytes played with its ending: the
/// count-in, the data, on to the end of the bar, and the ending.
///
/// The sender's ending carries nothing, but a receiver that means to answer
/// aloud has to know when it is over, so its length is agreed here.
pub(crate) fn hits_with_ending(bytes: usize) -> usize {
    let data = bytes.div_ceil(BYTES_PER_HIT);
    SYNC.len() + data.next_multiple_of(BAR_HITS) + ENDING_HITS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tones_are_whole_cycles_in_band_and_below_nyquist() {
        assert_eq!(tone_hz(0), 4750.0);
        assert_eq!(tone_hz(1) - tone_hz(0), 46.875);
        assert!(tone_hz(TONES - 1) < MIN_SAMPLE_RATE as f32 / 2.0 - 1000.0);
        for tone in 0..TONES {
            let cycles = tone_hz(tone) * INTEGRATION_S;
            assert!((cycles - libm::roundf(cycles)).abs() < 1e-3);
        }
        assert_eq!(BYTES_PER_HIT, 3);
    }

    #[test]
    fn a_hit_and_its_bytes_are_the_same_thing() {
        for bytes in [[0, 0, 0], [0xff, 0xff, 0xff], [0x1b, 0xe4, 0x5a], [1, 2, 3]] {
            let hit = hit_of(bytes);
            assert!(hit.iter().all(|&which| usize::from(which) < PER_SLICE));
            assert_eq!(bytes_of(hit), bytes);
        }
        // Low bits first, a byte to four slices.
        assert_eq!(hit_of([0b11_10_01_00, 0, 0])[..4], [0, 1, 2, 3]);
        // One tone in every slice.
        let tones = tones_of(hit_of([0x1b, 0xe4, 0x5a]));
        for (slice, tone) in tones.iter().enumerate() {
            assert_eq!(tone / PER_SLICE, slice);
        }
    }

    #[test]
    fn no_slice_repeats_a_tone_in_the_count_in() {
        for slice in 0..SLICES {
            let mut seen = [false; PER_SLICE];
            for hit in SYNC {
                assert!(!seen[usize::from(hit[slice])], "slice {slice}");
                seen[usize::from(hit[slice])] = true;
            }
        }
        // And the slices do not all move the same way.
        assert_ne!(SYNC[1][0], SYNC[1][1]);
    }

    #[test]
    fn the_hit_fits_between_hits() {
        const { assert!(HIT_LENGTH_S < HIT_S) };
        const { assert!(INTEGRATION_S + ATTACK_S < HIT_LENGTH_S) };
        assert_eq!(hits_for(1), SYNC.len() + 1);
        assert_eq!(hits_for(3), SYNC.len() + 1);
        assert_eq!(hits_for(4), SYNC.len() + 2);
        assert_eq!(hits_with_ending(4), SYNC.len() + BAR_HITS + ENDING_HITS);
        assert_eq!(hits_with_ending(48), SYNC.len() + BAR_HITS + ENDING_HITS);
        assert_eq!(
            hits_with_ending(49),
            SYNC.len() + 2 * BAR_HITS + ENDING_HITS
        );
    }
}
