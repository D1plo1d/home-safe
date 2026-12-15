//! Writes the provisioning piece to a WAV file, to listen to.
//!
//! `cargo run --release -p hs-sim --example song -- piece.wav`

use std::time::Instant;

fn main() -> std::io::Result<()> {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "piece.wav".into());
    // A request of ordinary size.
    let payload: Vec<u8> = (0..176u32).map(|i| (i * 131 + 17) as u8).collect();
    let started = Instant::now();
    let piece = hs_song::render(48_000, &payload).expect("a payload that fits");
    let took = started.elapsed();
    let seconds = |samples: usize| samples as f32 / 48_000.0;
    println!(
        "{:.1} s: the data is over at {:.1} s and the hi-hat at {:.1} s (made in {} ms)",
        seconds(piece.samples.len()),
        seconds(piece.data_samples),
        seconds(piece.hi_hat_samples),
        took.as_millis()
    );
    let samples: Vec<f32> = piece
        .samples
        .iter()
        .map(|&s| f32::from(s) / 32768.0)
        .collect();
    hs_sim::wav::write(path, 48_000, &samples)
}
