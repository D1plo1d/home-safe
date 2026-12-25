//! Making and signing releases.
//!
//! ```text
//! hs-release keygen <seed file>         make a release key; prints its public half
//! hs-release public <seed file>         print the public half (for HS_RELEASE_KEY)
//! hs-release sign <seed file | --development> <chip> <product> <channel> <version> <image> <record>
//! hs-release check <public hex | --development> <record> <image>
//! ```
//!
//! `chip` is `c5`, `s31`, `esp32` or `simulator`; `channel` is `stable` or
//! `beta`. `product` is what the firmware was built as, `home-secure` for the
//! one here: devices take releases of their own product only.
//! The image is the app image as espflash writes it
//! (`espflash save-image --chip esp32c5 <elf> <image>`). The seed file
//! holds the 32 bytes that make the key: keep it offline, and back it up;
//! a lost key means devices can only be moved to a new one over USB.

use std::process::exit;
use std::time::{SystemTime, UNIX_EPOCH};
use std::{env, fs};

use hs_release::{
    Channel, Chip, DEVELOPMENT_SEED, Product, Release, ReleaseKey, ReleasePublic, block_hashes,
    blocks_hash,
};

/// The cluster protocol versions this source tree speaks.
const LOWEST: u16 = 4;
const HIGHEST: u16 = 4;

fn fail(message: &str) -> ! {
    eprintln!("{message}");
    exit(1)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    let text = text.trim();
    if text.len() % 2 != 0 {
        fail("hex of odd length");
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap_or_else(|_| fail("not hex")))
        .collect()
}

fn seed(path: &str) -> [u8; 32] {
    if path == "--development" {
        return DEVELOPMENT_SEED;
    }
    let bytes = fs::read(path).unwrap_or_else(|e| fail(&format!("{path}: {e}")));
    bytes
        .try_into()
        .unwrap_or_else(|_| fail(&format!("{path}: not 32 bytes")))
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["keygen", path] => {
            if fs::exists(path).unwrap_or(true) {
                fail(&format!("{path} exists: not overwriting a key"));
            }
            let mut seed = [0u8; 32];
            use std::io::Read;
            fs::File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(&mut seed))
                .unwrap_or_else(|e| fail(&format!("random bytes: {e}")));
            fs::write(path, seed).unwrap_or_else(|e| fail(&format!("{path}: {e}")));
            println!("{}", hex(ReleaseKey::from_seed(&seed).public().as_bytes()));
        }
        ["public", path] => println!(
            "{}",
            hex(ReleaseKey::from_seed(&seed(path)).public().as_bytes())
        ),
        ["sign", path, chip, product, channel, version, image, record] => {
            let key = ReleaseKey::from_seed(&seed(path));
            let chip = match *chip {
                "c5" => Chip::C5,
                "s31" => Chip::S31,
                "p4" => Chip::P4,
                "esp32" => Chip::Esp32,
                "simulator" => Chip::Simulator,
                _ => fail("chip: c5, s31, esp32 or simulator"),
            };
            let product = Product::named(product)
                .unwrap_or_else(|| fail("product: 1 to 16 lowercase letters, digits and hyphens"));
            let channel = match *channel {
                "stable" => Channel::Stable,
                "beta" => Channel::Beta,
                _ => fail("channel: stable or beta"),
            };
            let version: u32 = version
                .parse()
                .unwrap_or_else(|_| fail("version: a number"));
            let image = fs::read(image).unwrap_or_else(|e| fail(&format!("{image}: {e}")));
            let release = Release {
                chip,
                product,
                channel,
                version,
                size: image.len() as u32,
                blocks: blocks_hash(image.len() as u32, &block_hashes(&image)),
                lowest: LOWEST,
                highest: HIGHEST,
                time: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis() as u64),
            };
            if Release::read(&key.sign(&release)).is_none() {
                fail("the image is empty or larger than 4 MB");
            }
            fs::write(record, key.sign(&release))
                .unwrap_or_else(|e| fail(&format!("{record}: {e}")));
            println!(
                "{} release {} of {} bytes, id {}",
                release.product.as_str(),
                release.version,
                release.size,
                hex(&release.id())
            );
        }
        ["check", public, record, image] => {
            let key = if *public == "--development" {
                ReleaseKey::from_seed(&DEVELOPMENT_SEED).public()
            } else {
                ReleasePublic::from_bytes(&unhex(public))
                    .unwrap_or_else(|| fail("not a public key"))
            };
            let record = fs::read(record).unwrap_or_else(|e| fail(&format!("{record}: {e}")));
            let image = fs::read(image).unwrap_or_else(|e| fail(&format!("{image}: {e}")));
            let Some(release) = Release::verify(&record, &key) else {
                fail("the record is not signed by that key")
            };
            if release.size as usize != image.len() || !release.check_blocks(&block_hashes(&image))
            {
                fail("the image is not the one the record names");
            }
            println!("good: {release:?}");
        }
        _ => fail(
            "usage: hs-release keygen <seed> | public <seed> | \
             sign <seed|--development> <chip> <product> <channel> <version> <image> <record> | \
             check <public hex|--development> <record> <image>",
        ),
    }
}
