//! Walks through first-contact provisioning and writes the two audio bursts
//! to WAV files so you can hear them.
//!
//! `cargo run -p hs-sim --example provision`

use hs_crypto::identity::IdentitySecret;
use hs_provision::{Hostname, ProvisionRequest, ProvisionStatus, Ssid, WifiSecret};
use hs_sim::channel::Channel;
use hs_sim::provisioning::{self, BROWSER_RATE, DEVICE_RATE};
use hs_sim::rng::SimRng;
use hs_sim::wav;

fn main() -> std::io::Result<()> {
    let seed = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2026);
    let mut rng = SimRng::new(seed);

    let owner = IdentitySecret::generate(&mut rng);
    let request = ProvisionRequest {
        unix_time: 1_797_000_000,
        owner: owner.public().fingerprint(),
        ssid: Ssid::new(b"Attic Network").unwrap(),
        wifi_secret: WifiSecret::new(b"correct horse battery staple").unwrap(),
        hostname: Hostname::new("greenhouse-1").unwrap(),
        lookup: None,
    };
    let room = Channel::small_room().with_snr_db(6.0);
    let joined = ProvisionStatus::Joined {
        ipv4: [192, 168, 4, 27],
        port: 4433,
    };

    let root = provisioning::device_root(&mut rng);
    let t = provisioning::run(&root, &request, &room, |_| joined, &mut rng);

    println!(
        "1. Device QR code ({} characters after the #):",
        t.pairing_text.len()
    );
    println!("   https://app.example/#{}", t.pairing_text);
    println!();
    println!(
        "2. Browser seals the Wi-Fi credentials: {} bytes, {:.1} s of sound.",
        t.request_frame_len,
        t.request_audio.len() as f32 / BROWSER_RATE as f32
    );
    println!("   Room: three echoes within 30 ms, noise 6 dB below the signal.");
    println!();
    match &t.device_received {
        Some(r) => {
            println!("3. Device heard it and decrypted:");
            println!(
                "   network {:?}, hostname {}.local, owner {:?}",
                String::from_utf8_lossy(r.ssid.as_bytes()),
                r.hostname.as_str(),
                r.owner
            );
        }
        None => println!("3. Device did not receive a valid request."),
    }
    println!();
    match &t.browser_received {
        Some(status) => println!(
            "4. Device answered in {:.1} s of sound; browser decrypted: {status:?}",
            t.reply_audio.len() as f32 / DEVICE_RATE as f32
        ),
        None => println!("4. Browser did not receive a valid answer."),
    }

    let dir = std::path::Path::new("target/hs-sim");
    std::fs::create_dir_all(dir)?;
    wav::write(dir.join("request.wav"), BROWSER_RATE, &t.request_audio)?;
    if !t.reply_audio.is_empty() {
        wav::write(dir.join("reply.wav"), DEVICE_RATE, &t.reply_audio)?;
    }
    println!();
    println!(
        "Audio written to {}/request.wav and reply.wav",
        dir.display()
    );
    Ok(())
}
