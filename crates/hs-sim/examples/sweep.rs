//! Measures modem frame success rate against channel conditions.
//!
//! `cargo run --release -p hs-sim --example sweep`

use hs_modem::{Demodulator, Modulator};
use hs_sim::channel::Channel;
use hs_sim::rng::SimRng;

fn trial(ch: &Channel, tx_rate: u32, rx_rate: u32, len: usize, seed: u64) -> bool {
    let mut rng = SimRng::new(seed);
    let payload = rng.bytes(len);
    let tx: Vec<f32> = Modulator::new(tx_rate, &payload).unwrap().collect();
    let mut ch = ch.clone();
    ch.lead_s = 0.1 + rng.uniform() as f32 * 0.2;
    let rx = ch.transmit(&tx, tx_rate, rx_rate, &mut rng);
    let mut demod = Demodulator::new(rx_rate).unwrap();
    demod.push(&rx);
    std::iter::from_fn(|| demod.poll()).any(|r| r.as_deref() == Ok(&payload[..]))
}

fn rate(ch: &Channel, tx_rate: u32, rx_rate: u32, len: usize, trials: u64) -> f64 {
    let ok = (0..trials)
        .filter(|&s| trial(ch, tx_rate, rx_rate, len, s))
        .count();
    ok as f64 / trials as f64
}

fn main() {
    let trials = 40;
    println!(
        "frame success rate, 176-byte payload, phone 48 kHz -> device 16 kHz, {trials} trials"
    );
    println!("{:>8} {:>10} {:>12}", "SNR dB", "anechoic", "small room");
    // Signal-to-noise ratios to try can be given as arguments, to look at a
    // few points quickly; with none, the whole table.
    let chosen: Vec<f32> = std::env::args()
        .skip(1)
        .filter_map(|a| a.parse().ok())
        .collect();
    let quick = !chosen.is_empty();
    let snrs = if quick {
        chosen
    } else {
        vec![12.0, 9.0, 6.0, 3.0, 0.0, -2.0, -4.0, -6.0, -8.0]
    };
    for snr in snrs {
        let a = rate(
            &Channel::default().with_snr_db(snr),
            48_000,
            16_000,
            176,
            trials,
        );
        let b = rate(
            &Channel::small_room().with_snr_db(snr),
            48_000,
            16_000,
            176,
            trials,
        );
        println!("{snr:>8.1} {:>9.0}% {:>11.0}%", a * 100.0, b * 100.0);
    }
    if quick {
        return;
    }
    println!("\nclock error (small room, 6 dB SNR)");
    for ppm in [-1000.0, -300.0, -100.0, 100.0, 300.0, 1000.0] {
        let ch = Channel {
            clock_ppm: ppm,
            ..Channel::small_room().with_snr_db(6.0)
        };
        println!(
            "{ppm:>8.0} ppm {:>5.0}%",
            rate(&ch, 48_000, 16_000, 176, trials) * 100.0
        );
    }
}
