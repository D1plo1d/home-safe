//! Measures modem frame success rate against channel conditions.
//!
//! `cargo run --release -p hs-sim --example sweep`
//!
//! Both directions of a provisioning exchange, as they are really played:
//! the phone's piece (the hi-hat under its song) heard by a device, and a
//! device's answer (the hi-hat alone) heard by the phone. Each is played
//! at its usual level, and the noise is given against full scale, so that
//! the columns are the same room.

use hs_modem::{Demodulator, Modulator};
use hs_sim::channel::Channel;
use hs_sim::rng::SimRng;

const PHONE: u32 = 48_000;
const DEVICE: u32 = 16_000;

#[derive(Clone, Copy)]
enum Sound {
    /// The phone's request: 176 bytes under the song.
    Piece,
    /// The device's answer: 41 bytes, hi-hat alone.
    Answer,
}

fn trial(ch: &Channel, sound: Sound, seed: u64) -> bool {
    let mut rng = SimRng::new(seed);
    let (payload, tx, tx_rate, rx_rate) = match sound {
        Sound::Piece => {
            let payload = rng.bytes(176);
            let piece = hs_song::render(PHONE, &payload).unwrap();
            let tx = piece
                .samples
                .iter()
                .map(|&s| f32::from(s) / 32768.0)
                .collect::<Vec<_>>();
            (payload, tx, PHONE, DEVICE)
        }
        Sound::Answer => {
            let payload = rng.bytes(41);
            let tx = Modulator::reply(DEVICE, &payload)
                .unwrap()
                .collect::<Vec<_>>();
            (payload, tx, DEVICE, PHONE)
        }
    };
    let mut ch = ch.clone();
    ch.lead_s = 0.1 + rng.uniform() as f32 * 0.2;
    let rx = ch.transmit(&tx, tx_rate, rx_rate, &mut rng);
    let mut demod = Demodulator::new(rx_rate).unwrap();
    demod.push(&rx);
    std::iter::from_fn(|| demod.poll()).any(|r| r.as_deref() == Ok(&payload[..]))
}

fn rate(ch: &Channel, sound: Sound, trials: u64) -> f64 {
    let ok = (0..trials).filter(|&s| trial(ch, sound, s)).count();
    100.0 * ok as f64 / trials as f64
}

fn main() {
    let trials = 30;
    println!("frames delivered, of {trials}, against white noise at a level below full scale");
    println!("(the phone's piece peaks at 0.8 of full scale, a device's answer likewise)");
    // Noise levels to try can be given as arguments, to look at a few
    // points quickly; with none, the whole table.
    let chosen: Vec<f32> = std::env::args()
        .skip(1)
        .filter_map(|a| a.parse().ok())
        .collect();
    let quick = !chosen.is_empty();
    for (sound, name, levels) in [
        (
            Sound::Piece,
            "the piece",
            [-42.0, -39.0, -36.0, -33.0, -30.0, -27.0],
        ),
        (
            Sound::Answer,
            "an answer",
            [-30.0, -27.0, -24.0, -21.0, -18.0, -15.0],
        ),
    ] {
        println!(
            "\n{name}\n{:>10} {:>10} {:>12}",
            "noise dB", "no echo", "small room"
        );
        let levels = if quick {
            chosen.clone()
        } else {
            levels.to_vec()
        };
        for level in levels {
            let open = Channel::default().with_noise_dbfs(level);
            let room = Channel::small_room().with_noise_dbfs(level);
            println!(
                "{level:>10.0} {:>9.0}% {:>11.0}%",
                rate(&open, sound, trials),
                rate(&room, sound, trials),
            );
        }
    }
    if quick {
        return;
    }
    println!("\nclock error (the piece, small room, noise at -42 dB)");
    for ppm in [-1000.0, -300.0, -100.0, 100.0, 300.0, 1000.0] {
        let ch = Channel {
            clock_ppm: ppm,
            ..Channel::small_room().with_noise_dbfs(-42.0)
        };
        println!("{ppm:>8.0} ppm {:>5.0}%", rate(&ch, Sound::Piece, trials));
    }
}
