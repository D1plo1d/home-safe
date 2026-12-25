//! A Home Secure device that is no more than a switch, on a host. See the
//! library for what it does and how to use it.
//!
//! `HS_APP_PAD` makes its app larger by so many bytes, for tests: a product's
//! can be a hundred times the size of the switch's. `HS_APP_GROUP` has it say that
//! it works together with others of that kind. `HS_CAMERA`, such as `1280x720x30`, gives it
//! a camera with pictures so wide and high, and so many a second: a square that goes about
//! on something like cloth. They are JPEGs, or a film with `1280x720x30xh264`.

use std::time::Instant;

use hs_device::film::{Frame, Governor, Kind, Reel, h264::Sorter};
use openh264::encoder::{
    BitRate, Encoder, EncoderConfig, FrameRate, IntraFramePeriod, RateControlMode, UsageType,
};
use openh264::formats::{RgbSliceU8, YUVBuffer};

/// What the camera makes pictures with.
enum Makes {
    /// All of them, made beforehand.
    Jpeg(Vec<Vec<u8>>),
    H264(Box<Encoder>, Sorter, Governor),
}

struct Camera {
    wide: u32,
    high: u32,
    a_second: u32,
    makes: Makes,
    reel: Reel,
    since: Instant,
    /// Pictures taken so far.
    taken: u32,
}

/// The square, on its way across in a second.
fn picture(wide: u32, high: u32, part: f64) -> image::RgbImage {
    let x = (f64::from(wide - wide / 8) * part) as u32;
    let square = x..x + wide / 8;
    image::RgbImage::from_fn(wide, high, |x, y| {
        let cloth = ((x * 7) ^ (y * 5)) as u8 / 8 + 90;
        match square.contains(&x) && (high / 3..high / 2).contains(&y) {
            true => image::Rgb([230, 120, 40]),
            false => image::Rgb([cloth, cloth, cloth / 2 + 60]),
        }
    })
}

/// So many bytes a second at first and at most: 4 Mbit/s, as such cameras make.
const MOST: u32 = 500_000;

fn encoder(a_second: u32, bytes: u32) -> Encoder {
    let config = EncoderConfig::new()
        .bitrate(BitRate::from_bps(bytes * 8))
        .max_frame_rate(FrameRate::from_hz(a_second as f32))
        .rate_control_mode(RateControlMode::Bitrate)
        .usage_type(UsageType::CameraVideoRealTime)
        .intra_frame_period(IntraFramePeriod::from_num_frames(a_second * 2));
    Encoder::with_api_config(openh264::OpenH264API::from_source(), config).expect("an encoder")
}

impl Camera {
    fn new(wide: u32, high: u32, a_second: u32, h264: bool) -> Self {
        let makes = if h264 {
            let encoder = Box::new(encoder(a_second, MOST));
            Makes::H264(encoder, Sorter::new(), Governor::new(MOST / 20, MOST))
        } else {
            let film = (0..a_second).map(|i| {
                let mut jpeg = Vec::new();
                let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 80);
                picture(wide, high, f64::from(i) / f64::from(a_second))
                    .write_with_encoder(encoder)
                    .expect("it is a picture");
                jpeg
            });
            Makes::Jpeg(film.collect())
        };
        Self {
            wide,
            high,
            a_second,
            makes,
            reel: Reel::new(4 << 20),
            since: Instant::now(),
            taken: 0,
        }
    }

    /// Takes the pictures that it should have by now.
    fn take(&mut self, watched: &hs_device::Watched) {
        let due = (self.since.elapsed().as_secs_f64() * f64::from(self.a_second)) as u32;
        // It was not looked at for a while, and takes none for nobody.
        self.taken = self.taken.max(due.saturating_sub(5));
        while self.taken < due {
            self.taken += 1;
            let ms = u64::from(self.taken) * 1000 / u64::from(self.a_second);
            let at = self.taken % self.a_second;
            match &mut self.makes {
                Makes::Jpeg(film) => {
                    self.reel.push(Kind::Jpeg, ms, film[at as usize].clone());
                }
                Makes::H264(encoder, sorter, governor) => {
                    if let Some(rate) = governor.turn(ms, watched.gets, u32::MAX) {
                        **encoder = self::encoder(self.a_second, rate);
                    }
                    if self.reel.wants_key() {
                        encoder.force_intra_frame();
                    }
                    let part = f64::from(at) / f64::from(self.a_second);
                    let picture = picture(self.wide, self.high, part);
                    let size = (self.wide as usize, self.high as usize);
                    let yuv = YUVBuffer::from_rgb_source(RgbSliceU8::new(&picture, size));
                    let stream = encoder.encode(&yuv).expect("it can be encoded").to_vec();
                    // It leaves some out to keep to its rate.
                    if let Some((kind, bytes)) = sorter.sort(stream) {
                        self.reel.push(kind, ms, bytes);
                    }
                }
            }
        }
    }
}

impl hs_device::Machine for Camera {
    fn request(&mut self, _owner: bool, _request: &[u8]) -> Vec<u8> {
        vec![0]
    }

    fn picture_room(&self) -> Option<u32> {
        Some(50_000_000)
    }

    fn picture(&mut self, after: Option<u32>, watched: &hs_device::Watched) -> Option<Frame> {
        self.take(watched);
        self.reel.after(after)
    }
}

fn main() {
    let mut product = device_sim::Product::default();
    if let Some(more) = std::env::var("HS_APP_PAD")
        .ok()
        .and_then(|n| n.parse().ok())
    {
        let mut app = product.app.to_vec();
        app.extend_from_slice(b"\n<!-- ");
        // Not something that shrinks.
        app.extend((0..more).map(|i: u32| b'a' + (i.wrapping_mul(2_654_435_761) >> 27) as u8 % 26));
        app.extend_from_slice(b" -->\n");
        product.app = app.leak();
    }
    if let Ok(kind) = std::env::var("HS_APP_GROUP") {
        let mut app = product.app.to_vec();
        let says = format!("<meta name=\"home-secure-group\" content=\"{kind}\">");
        app.extend_from_slice(says.as_bytes());
        product.app = app.leak();
    }
    if let Ok(camera) = std::env::var("HS_CAMERA") {
        let (camera, h264) = match camera.strip_suffix("xh264") {
            Some(camera) => (camera, true),
            None => (&camera[..], false),
        };
        let mut sizes = camera.split('x').map(|n| n.parse().expect("a number"));
        let mut size = || sizes.next().expect("three numbers");
        let camera = Camera::new(size(), size(), size(), h264);
        product.machine = Some(Box::new(camera));
    }
    device_sim::run(product)
}
