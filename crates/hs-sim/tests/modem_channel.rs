//! The modem against the simulated acoustic channel.
//!
//! Thresholds here sit several dB inside what `examples/sweep.rs` measures
//! (reliable to about -6 dB SNR with no echo and -2 dB in the small room),
//! so a failure means a real regression, not an unlucky seed.

use hs_modem::{Demodulator, Error, Modulator};
use hs_sim::channel::{Channel, Hum};
use hs_sim::rng::SimRng;

/// Sends a random payload through `channel` and returns everything the
/// demodulator reported, plus the payload.
fn run(
    channel: &Channel,
    tx_rate: u32,
    rx_rate: u32,
    len: usize,
    seed: u64,
) -> (Vec<Result<Vec<u8>, Error>>, Vec<u8>) {
    let mut rng = SimRng::new(seed);
    let payload = rng.bytes(len);
    let tx: Vec<f32> = Modulator::new(tx_rate, &payload).unwrap().collect();
    let mut channel = channel.clone();
    // Start at an arbitrary point relative to the receiver's sample grid.
    channel.lead_s = 0.1 + rng.uniform() as f32 * 0.2;
    let rx = channel.transmit(&tx, tx_rate, rx_rate, &mut rng);

    let mut demod = Demodulator::new(rx_rate).unwrap();
    let mut events = Vec::new();
    // Feed in sound-card sized chunks, as a real capture loop would.
    for chunk in rx.chunks(rx_rate as usize / 50) {
        demod.push(chunk);
        events.extend(std::iter::from_fn(|| demod.poll()));
    }
    (events, payload)
}

fn assert_delivered(channel: &Channel, tx_rate: u32, rx_rate: u32, len: usize, seeds: u64) {
    for seed in 0..seeds {
        let (events, payload) = run(channel, tx_rate, rx_rate, len, seed);
        assert_eq!(
            events,
            [Ok(payload)],
            "{tx_rate}->{rx_rate} Hz, {len} bytes, seed {seed}, {channel:?}"
        );
    }
}

#[test]
fn across_real_sample_rate_pairs() {
    let clean = Channel::default();
    for (tx, rx) in [
        (48_000, 16_000), // phone speaker to device microphone
        (44_100, 16_000),
        (16_000, 48_000), // device speaker to phone microphone
        (16_000, 44_100),
    ] {
        assert_delivered(&clean, tx, rx, 41, 2);
        assert_delivered(&clean, tx, rx, 176, 1);
    }
}

#[test]
fn noisy_room_with_echo() {
    assert_delivered(
        &Channel::small_room().with_snr_db(3.0),
        48_000,
        16_000,
        176,
        8,
    );
}

#[test]
fn very_noisy_without_echo() {
    assert_delivered(
        &Channel::default().with_snr_db(-3.0),
        48_000,
        16_000,
        176,
        8,
    );
}

#[test]
fn longest_frame_in_a_noisy_room() {
    assert_delivered(
        &Channel::small_room().with_snr_db(6.0),
        48_000,
        16_000,
        512,
        2,
    );
}

#[test]
fn mismatched_clocks() {
    for ppm in [-300.0, 300.0] {
        let channel = Channel {
            clock_ppm: ppm,
            ..Channel::small_room().with_snr_db(6.0)
        };
        assert_delivered(&channel, 48_000, 16_000, 272, 2);
    }
}

#[test]
fn very_quiet_and_clipped_signals() {
    let quiet = Channel {
        gain: 0.001,
        ..Channel::small_room().with_snr_db(6.0)
    };
    assert_delivered(&quiet, 48_000, 16_000, 100, 2);

    // Too loud: the converter hard-clips at a quarter of the peak.
    let clipped = Channel {
        gain: 4.0,
        clip: Some(1.0),
        ..Channel::small_room().with_snr_db(10.0)
    };
    assert_delivered(&clipped, 48_000, 16_000, 100, 2);
}

#[test]
fn hum_far_louder_than_the_signal() {
    let channel = Channel {
        gain: 0.05,
        hum: Some(Hum {
            hz: 50.0,
            amplitude: 0.8,
        }),
        ..Channel::small_room().with_snr_db(6.0)
    };
    assert_delivered(&channel, 48_000, 16_000, 100, 2);
    let channel = Channel {
        hum: Some(Hum {
            hz: 120.0,
            amplitude: 0.8,
        }),
        ..channel
    };
    assert_delivered(&channel, 48_000, 16_000, 100, 2);
}

#[test]
fn noise_alone_never_produces_a_frame() {
    let mut rng = SimRng::new(99);
    let mut demod = Demodulator::new(16_000).unwrap();
    for _ in 0..60 {
        let noise: Vec<f32> = (0..16_000).map(|_| 0.3 * rng.gaussian() as f32).collect();
        demod.push(&noise);
        assert_eq!(demod.poll(), None);
    }
}

/// When the channel is hopeless the modem must say nothing or say
/// "corrupt". It must never hand over bytes that were not sent.
#[test]
fn hopeless_channel_fails_cleanly() {
    for (snr, seeds) in [(-9.0, 6), (-12.0, 4), (-20.0, 2)] {
        let channel = Channel::small_room().with_snr_db(snr);
        for seed in 0..seeds {
            let (events, payload) = run(&channel, 48_000, 16_000, 176, seed);
            for event in events {
                match event {
                    Ok(bytes) => assert_eq!(bytes, payload, "snr {snr} seed {seed}"),
                    Err(e) => assert_eq!(e, Error::Corrupt),
                }
            }
        }
    }
}
