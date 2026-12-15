//! Sound between the device and the real world.
//!
//! The device core hears and speaks at 16 kHz. A computer's microphone and
//! speakers run at whatever rate they like, so sound is converted on the way
//! in and on the way out. Real microphones and speakers need the `audio`
//! feature; pretend ones, for tests, do not.

use hs_sim::channel::resample;

/// Converts a stream of sound from one sample rate to another, a piece at a
/// time, giving the same result as converting it all at once.
pub struct Resampler {
    from: u32,
    to: u32,
    /// Every `group_in` samples in become exactly `group_out` samples out.
    group_in: usize,
    group_out: usize,
    /// Groups kept from before, so that the filter has sound on both sides
    /// of every sample it produces.
    margin: usize,
    /// Sound not finished with: `margin` groups of history (silence at the
    /// start), then what has arrived since.
    pending: Vec<f32>,
}

impl Resampler {
    pub fn new(from: u32, to: u32) -> Self {
        let divisor = gcd(from, to);
        let group_in = (from / divisor) as usize;
        let group_out = (to / divisor) as usize;
        // How far the filter reaches, in input samples (it is wider when
        // converting down, to keep out what the lower rate cannot carry).
        let reach = 26.0 * (f64::from(from) / f64::from(to)).max(1.0);
        let margin = (reach / group_in as f64).ceil() as usize;
        Self {
            from,
            to,
            group_in,
            group_out,
            margin,
            pending: vec![0.0; margin * group_in],
        }
    }

    /// Takes in more sound and returns what can be produced so far: all but
    /// the most recent few milliseconds, which the filter still needs more
    /// sound after.
    pub fn push(&mut self, input: &[f32]) -> Vec<f32> {
        self.pending.extend_from_slice(input);
        // Groups that have `margin` groups before them and after them.
        let groups = self.pending.len() / self.group_in;
        let Some(ready) = groups.checked_sub(2 * self.margin).filter(|&n| n > 0) else {
            return Vec::new();
        };
        let all = resample(&self.pending, f64::from(self.from), f64::from(self.to));
        let start = self.margin * self.group_out;
        let out = all[start..start + ready * self.group_out].to_vec();
        self.pending.drain(..ready * self.group_in);
        out
    }
}

fn gcd(a: u32, b: u32) -> u32 {
    if b == 0 { a } else { gcd(b, a % b) }
}

/// How loud a stretch of sound was.
#[derive(Clone, Copy, Default)]
pub struct Level {
    pub peak: f32,
    sum_of_squares: f64,
    samples: u64,
}

impl Level {
    pub fn add(&mut self, samples: &[f32]) {
        for &s in samples {
            self.peak = self.peak.max(s.abs());
            self.sum_of_squares += f64::from(s) * f64::from(s);
        }
        self.samples += samples.len() as u64;
    }

    /// Root mean square, in decibels below full scale.
    pub fn db(&self) -> f64 {
        if self.samples == 0 {
            return f64::NEG_INFINITY;
        }
        10.0 * (self.sum_of_squares / self.samples as f64).log10()
    }
}

use hs_device::AUDIO_RATE;
use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};

#[cfg(feature = "audio")]
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
#[cfg(feature = "audio")]
use cpal::{FromSample, Sample, SampleFormat, SizedSample, Stream, StreamConfig};

/// The rate of the microphone and speakers that are not there.
pub const PRETEND_RATE: u32 = 48_000;

/// A microphone and speakers, as the device's: this computer's, or ones
/// that are not there, for tests.
pub struct Air {
    // Held so that the streams keep running.
    #[cfg(feature = "audio")]
    _streams: Option<(Stream, Stream)>,
    heard: Receiver<Vec<f32>>,
    to_device: Resampler,
    from_device: Resampler,
    playing: Arc<Mutex<VecDeque<f32>>>,
    speaking: bool,
    /// Microphone level since it was last asked for.
    pub level: Level,
    /// Microphone level since the live line was last drawn.
    pub recent: Level,
    pub description: String,
}

impl Air {
    /// Opens this computer's default microphone and speakers.
    #[cfg(feature = "audio")]
    pub fn open() -> Result<Self, String> {
        let host = cpal::default_host();
        let microphone = host
            .default_input_device()
            .ok_or("this computer has no microphone to listen with")?;
        let speakers = host
            .default_output_device()
            .ok_or("this computer has no speakers to answer with")?;
        let input = microphone
            .default_input_config()
            .map_err(|e| format!("microphone: {e}"))?;
        let output = speakers
            .default_output_config()
            .map_err(|e| format!("speakers: {e}"))?;

        let (heard_tx, heard) = mpsc::channel::<Vec<f32>>();
        let playing = Arc::new(Mutex::new(VecDeque::<f32>::new()));

        macro_rules! by_format {
            ($format:expr, $build:ident, $($arg:expr),*) => {
                match $format {
                    SampleFormat::F32 => $build::<f32>($($arg),*),
                    SampleFormat::I16 => $build::<i16>($($arg),*),
                    SampleFormat::U16 => $build::<u16>($($arg),*),
                    SampleFormat::I32 => $build::<i32>($($arg),*),
                    SampleFormat::I8 => $build::<i8>($($arg),*),
                    SampleFormat::U8 => $build::<u8>($($arg),*),
                    other => Err(format!("sample format {other} is not supported")),
                }
            };
        }
        let input_format = input.sample_format();
        let output_format = output.sample_format();
        let input_config: StreamConfig = input.into();
        let output_config: StreamConfig = output.into();
        let (input_rate, output_rate) = (input_config.sample_rate, output_config.sample_rate);
        let microphone_stream =
            by_format!(input_format, listen, &microphone, input_config, heard_tx)?;
        let speaker_stream = by_format!(
            output_format,
            play,
            &speakers,
            output_config,
            playing.clone()
        )?;
        microphone_stream
            .play()
            .map_err(|e| format!("microphone: {e}"))?;
        speaker_stream
            .play()
            .map_err(|e| format!("speakers: {e}"))?;

        let name = |device: &cpal::Device| {
            device
                .description()
                .map(|d| d.to_string())
                .unwrap_or_else(|_| "unnamed".to_string())
        };
        Ok(Self {
            _streams: Some((microphone_stream, speaker_stream)),
            heard,
            to_device: Resampler::new(input_rate, AUDIO_RATE),
            from_device: Resampler::new(AUDIO_RATE, output_rate),
            playing,
            speaking: false,
            level: Level::default(),
            recent: Level::default(),
            description: format!(
                "microphone: {} ({input_rate} Hz); speakers: {} ({output_rate} Hz)",
                name(&microphone),
                name(&speakers),
            ),
        })
    }

    /// A microphone and speakers that are not there. Sound put in the
    /// returned queue is heard at the pace a microphone would deliver it,
    /// with silence when there is none; what is said drains away at the
    /// pace speakers would play it.
    pub fn pretend() -> (Self, Arc<Mutex<VecDeque<f32>>>) {
        let (heard_tx, heard) = mpsc::channel::<Vec<f32>>();
        let playing = Arc::new(Mutex::new(VecDeque::<f32>::new()));
        let arriving = Arc::new(Mutex::new(VecDeque::<f32>::new()));
        let draining = Arc::downgrade(&playing);
        let source = arriving.clone();
        std::thread::spawn(move || {
            // Ten milliseconds of sound every ten milliseconds, in and out,
            // for as long as anyone is listening.
            let tick = PRETEND_RATE as usize / 100;
            let started = std::time::Instant::now();
            let mut ticks = 0u32;
            while let Some(speakers) = draining.upgrade() {
                let mut speakers = speakers.lock().expect("speaker queue");
                let n = speakers.len().min(tick);
                speakers.drain(..n);
                drop(speakers);
                let mut source = source.lock().expect("microphone queue");
                let n = source.len().min(tick);
                let mut chunk: Vec<f32> = source.drain(..n).collect();
                drop(source);
                chunk.resize(tick, 0.0);
                if heard_tx.send(chunk).is_err() {
                    break;
                }
                ticks += 1;
                let due = std::time::Duration::from_millis(10) * ticks;
                std::thread::sleep(due.saturating_sub(started.elapsed()));
            }
        });
        let air = Self {
            #[cfg(feature = "audio")]
            _streams: None,
            heard,
            to_device: Resampler::new(PRETEND_RATE, AUDIO_RATE),
            from_device: Resampler::new(AUDIO_RATE, PRETEND_RATE),
            playing,
            speaking: false,
            level: Level::default(),
            recent: Level::default(),
            description: "a pretend microphone (POST /microphone) and pretend speakers".into(),
        };
        (air, arriving)
    }

    /// What the microphone has picked up since last asked, at the device's
    /// rate.
    pub fn hear(&mut self) -> Vec<i16> {
        let mut out = Vec::new();
        while let Ok(chunk) = self.heard.try_recv() {
            self.level.add(&chunk);
            self.recent.add(&chunk);
            out.extend(
                self.to_device
                    .push(&chunk)
                    .iter()
                    .map(|&s| (s.clamp(-1.0, 1.0) * 32767.0) as i16),
            );
        }
        out
    }

    /// True while sound is still on its way out of the speakers.
    pub fn playing(&self) -> bool {
        !self.playing.lock().expect("speaker queue").is_empty()
    }

    /// Plays what the device says. Call with an empty slice when it has
    /// nothing to say, so that the end of what it said is played out.
    pub fn say(&mut self, samples: &[i16]) {
        let spoken: Vec<f32> = if samples.is_empty() {
            if !self.speaking {
                return;
            }
            self.speaking = false;
            // Silence, to push the last of the sound through.
            vec![0.0; AUDIO_RATE as usize / 5]
        } else {
            self.speaking = true;
            samples.iter().map(|&s| f32::from(s) / 32768.0).collect()
        };
        let out = self.from_device.push(&spoken);
        self.playing
            .lock()
            .expect("speaker queue")
            .extend(out.iter());
    }
}

#[cfg(feature = "audio")]
/// Starts the microphone, sending its first channel as it arrives.
fn listen<T>(
    device: &cpal::Device,
    config: StreamConfig,
    heard: mpsc::Sender<Vec<f32>>,
) -> Result<Stream, String>
where
    T: SizedSample,
    f32: FromSample<T>,
{
    let channels = usize::from(config.channels).max(1);
    device
        .build_input_stream(
            config,
            move |data: &[T], _: &cpal::InputCallbackInfo| {
                let first: Vec<f32> = data
                    .chunks(channels)
                    .map(|frame| f32::from_sample(frame[0]))
                    .collect();
                let _ = heard.send(first);
            },
            |e| eprintln!("device-sim: microphone: {e}"),
            None,
        )
        .map_err(|e| format!("microphone: {e}"))
}

#[cfg(feature = "audio")]
/// Starts the speakers, playing whatever is queued on every channel.
fn play<T>(
    device: &cpal::Device,
    config: StreamConfig,
    playing: Arc<Mutex<VecDeque<f32>>>,
) -> Result<Stream, String>
where
    T: SizedSample + FromSample<f32>,
{
    let channels = usize::from(config.channels).max(1);
    device
        .build_output_stream(
            config,
            move |data: &mut [T], _: &cpal::OutputCallbackInfo| {
                let mut queue = playing.lock().expect("speaker queue");
                for frame in data.chunks_mut(channels) {
                    let sample = T::from_sample(queue.pop_front().unwrap_or(0.0));
                    frame.fill(sample);
                }
            },
            |e| eprintln!("device-sim: speakers: {e}"),
            None,
        )
        .map_err(|e| format!("speakers: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone(hz: f32, rate: u32, samples: usize) -> Vec<f32> {
        (0..samples)
            .map(|i| (std::f32::consts::TAU * hz * i as f32 / rate as f32).sin() * 0.5)
            .collect()
    }

    /// In pieces of awkward sizes, the output is the tone at the new rate.
    fn check(from: u32, to: u32) {
        let seconds = 2;
        let input = tone(3000.0, from, (from * seconds) as usize);
        let mut resampler = Resampler::new(from, to);
        let mut out = Vec::new();
        for piece in input.chunks(487) {
            out.extend(resampler.push(piece));
        }
        // All but the last of the sound has come out, with nothing added
        // in front of it.
        let expected_len = (to * seconds) as usize;
        let behind = expected_len - out.len();
        assert!(
            behind <= (resampler.margin + 1) * resampler.group_out,
            "{from} -> {to}: {behind} samples behind"
        );
        let expected = tone(3000.0, to, expected_len);
        let worst = out[500..]
            .iter()
            .zip(&expected[500..])
            .map(|(a, b)| (a - b).abs())
            .fold(0.0f32, f32::max);
        assert!(worst < 0.02, "{from} -> {to}: off by {worst}");
    }

    #[test]
    fn microphone_rates_come_down_to_the_devices() {
        check(48_000, 16_000);
        check(44_100, 16_000);
        check(16_000, 16_000);
    }

    #[test]
    fn the_devices_rate_goes_up_to_speaker_rates() {
        check(16_000, 48_000);
        check(16_000, 44_100);
    }

    #[test]
    fn level_is_in_decibels_below_full_scale() {
        let mut level = Level::default();
        level.add(&tone(1000.0, 16_000, 16_000));
        // A sine of amplitude one half: 6 dB down for the amplitude, 3 for
        // being a sine.
        assert!((level.db() + 9.03).abs() < 0.1, "{}", level.db());
        assert!((level.peak - 0.5).abs() < 0.01);
    }

    #[test]
    fn pretend_air_hears_what_it_is_sent_and_plays_at_the_pace_of_speakers() {
        let (mut air, microphone) = Air::pretend();
        microphone
            .lock()
            .unwrap()
            .extend(tone(1000.0, PRETEND_RATE, PRETEND_RATE as usize / 2));
        // Half a second of tone takes half a second to arrive, as it would
        // through a microphone, with silence around it.
        std::thread::sleep(std::time::Duration::from_millis(200));
        let early = air.hear().len();
        assert!(
            (1_600..=4_800).contains(&early),
            "{early} samples after 200 ms"
        );
        std::thread::sleep(std::time::Duration::from_millis(600));
        let heard = air.hear();
        assert!(heard.iter().any(|&s| s.unsigned_abs() > 15_000));
        assert!(heard.ends_with(&[0; 100]), "silence follows the tone");
        assert!(air.level.peak > 0.49);

        // Half a second said takes about half a second to play.
        assert!(!air.playing());
        air.say(&[1000i16; 8000]);
        air.say(&[]);
        assert!(air.playing());
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(air.playing(), "still playing after 200 ms");
        std::thread::sleep(std::time::Duration::from_millis(1300));
        assert!(!air.playing(), "finished within 1.5 s");
    }
}
