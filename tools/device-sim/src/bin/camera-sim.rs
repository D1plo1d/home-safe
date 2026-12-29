//! A Home Secure camera on a computer: the real one's core (`hs-camera`), which looks at a
//! street that is not there and records it to a card that is a file.
//!
//! `HS_CAMERA`, such as `1280x720x15`, says how wide and high its pictures are and how many
//! there are a second. `HS_CARD` is the card's file, `camera.img` if it does not say, and
//! `HS_CARD_MB` how large a new one is. The rest is as with `device-sim`.
//!
//! With `HS_LOOKS_AT`, such as `127.0.0.1:8080/eye/up.jpg`, it sees what another simulator
//! draws for it, in place of the street: a JPEG that it gets anew for every picture. As the
//! ESP32-P4's, it has its pictures before they are encoded, and looks for things in those.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Instant;

use device_sim::camera::{Camera as Encoder, Sees as Draws};
use device_sim::card::Card;
use hs_camera::{Camera, Eye, Sees, Stands};
use hs_device::film::Reel;
use hs_device::{Files, Machine};
use hs_see::Grey;
use image::{Rgb, RgbImage};

struct Street {
    encoder: Encoder,
    since: Instant,
    sees: Sees,
    empty: RgbImage,
    gets: u32,
    /// What it looks at instead: the address, and the path there.
    other: Option<(String, String)>,
}

/// Gets a picture from another simulator.
fn fetch(address: &str, path: &str) -> Option<RgbImage> {
    let mut stream = TcpStream::connect(address).ok()?;
    write!(stream, "GET /{path} HTTP/1.0\r\nHost: {address}\r\n\r\n").ok()?;
    let mut all = Vec::new();
    stream.read_to_end(&mut all).ok()?;
    let begins = all.windows(4).position(|four| four == b"\r\n\r\n")? + 4;
    Some(image::load_from_memory(&all[begins..]).ok()?.to_rgb8())
}

const NIGHT: [u8; 3] = [31, 40, 47];

fn fill(picture: &mut RgbImage, [x, y, wide, high]: [f64; 4], colour: [u8; 3]) {
    let (width, height) = (f64::from(picture.width()), f64::from(picture.height()));
    let across = (x.max(0.0) * width) as u32..((x + wide).clamp(0.0, 1.0) * width) as u32;
    let down = (y.max(0.0) * height) as u32..((y + high).clamp(0.0, 1.0) * height) as u32;
    for y in down {
        for x in across.clone() {
            picture.put_pixel(x, y, Rgb(colour));
        }
    }
}

/// A house's front, with nobody about.
fn empty(wide: u32, high: u32) -> RgbImage {
    let mut picture = RgbImage::from_fn(wide, high, |x, y| {
        let down = f64::from(y) / f64::from(high);
        let grain = ((x * 7) ^ (y * 13)) as u8 % 5;
        let light = |base: u8, more: f64| base.saturating_add((more * down) as u8) + grain;
        Rgb([
            light(NIGHT[0], 20.0),
            light(NIGHT[1], 24.0),
            light(NIGHT[2], 24.0),
        ])
    });
    fill(&mut picture, [0.0, 0.7, 1.0, 0.3], [58, 60, 62]);
    fill(&mut picture, [0.08, 0.2, 0.34, 0.5], [92, 74, 62]);
    fill(&mut picture, [0.2, 0.42, 0.09, 0.28], [47, 72, 63]);
    for x in [0.11, 0.33] {
        fill(&mut picture, [x, 0.3, 0.06, 0.12], [226, 182, 96]);
    }
    fill(&mut picture, [0.8, 0.12, 0.012, 0.58], [40, 44, 46]);
    fill(&mut picture, [0.775, 0.1, 0.06, 0.03], [240, 214, 150]);
    picture
}

impl Street {
    /// Every twenty seconds somebody walks by, for eight.
    fn draw(&self, seconds: f64) -> RgbImage {
        if let Some((address, path)) = &self.other {
            // It may be of another size while the other one starts.
            let size = (self.sees.width.into(), self.sees.height.into());
            let picture = fetch(address, path).filter(|p| p.dimensions() == size);
            return picture.unwrap_or_else(|| self.empty.clone());
        }
        let mut picture = self.empty.clone();
        let part = (seconds % 20.0) / 8.0;
        if part < 1.0 {
            let (x, step) = (part * 1.2 - 0.1, (seconds * 8.0).sin());
            fill(&mut picture, [x, 0.47, 0.045, 0.2], [176, 88, 60]);
            fill(&mut picture, [x + 0.008, 0.4, 0.03, 0.06], [214, 168, 138]);
            for leg in [step, -step] {
                fill(
                    &mut picture,
                    [x + 0.014 + leg * 0.014, 0.67, 0.015, 0.14],
                    [38, 44, 66],
                );
            }
        }
        // The seconds, as a bar, to see that it goes on.
        fill(
            &mut picture,
            [0.02, 0.95, 0.96 * (seconds % 1.0), 0.012],
            [224, 173, 69],
        );
        picture
    }
}

impl Eye for Street {
    fn now(&self) -> u64 {
        self.since.elapsed().as_millis() as u64
    }
    fn stands(&self) -> Stands {
        Stands::Works(self.sees)
    }
    fn turn(&mut self, gets: u32, records: bool) {
        // Someone with a slow connection does not spoil the recording.
        self.gets = if records && gets > 0 {
            gets.max(250_000)
        } else {
            gets
        };
    }
    fn has_grey(&self) -> bool {
        true
    }
    fn grey(&mut self, since: u64) -> Option<Grey> {
        if self.now() < since + 80 {
            return None;
        }
        let picture = self.draw(self.since.elapsed().as_secs_f64());
        let bright = |p: &Rgb<u8>| {
            ((u32::from(p[0]) * 77 + u32::from(p[1]) * 151 + u32::from(p[2]) * 28) >> 8) as u8
        };
        let (wide, high) = picture.dimensions();
        Grey::new(
            wide as usize,
            high as usize,
            picture.pixels().map(bright).collect(),
        )
    }
    fn with_reel(&mut self, look: &mut dyn FnMut(&mut Reel)) {
        let a_second = f64::from(self.sees.a_second);
        let mut encoder = std::mem::replace(&mut self.encoder, Encoder::new(16, 16, 1, true));
        encoder.take(self.gets, |n| {
            Draws::Drawn(self.draw(f64::from(n) / a_second))
        });
        self.encoder = encoder;
        look(&mut self.encoder.reel);
    }
}

fn main() {
    let camera = std::env::var("HS_CAMERA").unwrap_or_else(|_| "1280x720x15".into());
    let sizes: Vec<u32> = camera
        .split('x')
        .map(|n| n.parse().expect("a number"))
        .collect();
    let [wide, high, a_second] = sizes[..] else {
        panic!("HS_CAMERA is not like 1280x720x15");
    };
    let card = std::env::var("HS_CARD").unwrap_or_else(|_| "camera.img".into());
    let large = std::env::var("HS_CARD_MB").map_or(4096, |mb| mb.parse().expect("a number"));
    let card = Card::open(Path::new(&card), large);
    if let Err(error) = &card {
        eprintln!("no card: {error}");
    }
    let mut camera = Camera::new(Street {
        encoder: Encoder::new(wide, high, a_second, true),
        since: Instant::now(),
        sees: Sees {
            width: wide as u16,
            height: high as u16,
            a_second: a_second as u8,
            is_film: true,
        },
        empty: empty(wide, high),
        gets: 0,
        other: std::env::var("HS_LOOKS_AT").ok().map(|at| {
            let (address, path) = at.split_once('/').expect("HS_LOOKS_AT: address/path");
            (address.into(), path.into())
        }),
    });
    camera.files(card.ok().map(|card| Box::new(card) as Box<dyn Files>));
    device_sim::run(device_sim::Product {
        app: hs_camera::APP,
        machine: Some(Box::new(camera)),
        ..Default::default()
    })
}
