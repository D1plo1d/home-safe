//! A camera that is not there: it encodes what somebody draws for it, as a real one
//! encodes what it sees.

use std::time::Instant;

use hs_device::film::{Governor, Kind, Reel, h264::Sorter};
use openh264::encoder::{
    BitRate, Encoder, EncoderConfig, FrameRate, IntraFramePeriod, RateControlMode, UsageType,
};
use openh264::formats::{RgbSliceU8, YUVBuffer};

/// What the camera makes pictures with.
enum Makes {
    Jpeg,
    H264(Box<Encoder>, Sorter, Governor),
}

/// A camera that is not there, and what it has made lately.
pub struct Camera {
    wide: u32,
    high: u32,
    a_second: u32,
    makes: Makes,
    /// What it has made lately.
    pub reel: Reel,
    since: Instant,
    /// Pictures taken so far.
    taken: u32,
}

/// What it sees: drawn, or as a JPEG, for a camera that makes those. Encoding one here takes
/// longer than a picture may.
pub enum Sees {
    /// It has yet to be encoded.
    Drawn(image::RgbImage),
    /// It has been.
    Jpeg(Vec<u8>),
}

/// A picture as a JPEG.
pub fn jpeg(picture: &image::RgbImage) -> Vec<u8> {
    let mut jpeg = Vec::new();
    let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 80);
    let done = picture.write_with_encoder(encoder);
    done.expect("it is a picture");
    jpeg
}

/// Something like cloth, and a square on its way across it in a second.
pub fn test_picture(wide: u32, high: u32, part: f64) -> image::RgbImage {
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
    /// With pictures so wide and high, and so many a second. H.264, or JPEGs.
    pub fn new(wide: u32, high: u32, a_second: u32, h264: bool) -> Self {
        let makes = if h264 {
            let encoder = Box::new(encoder(a_second, MOST));
            Makes::H264(encoder, Sorter::new(), Governor::new(MOST / 20, MOST))
        } else {
            Makes::Jpeg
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

    /// Takes the pictures that it should have by now. `gets`: the bytes a second that get
    /// through to who watches. `draw`: what it sees, given the number of the picture.
    pub fn take(&mut self, gets: u32, mut draw: impl FnMut(u32) -> Sees) {
        let due = (self.since.elapsed().as_secs_f64() * f64::from(self.a_second)) as u32;
        // It was not looked at for a while, and takes none for nobody.
        self.taken = self.taken.max(due.saturating_sub(5));
        while self.taken < due {
            self.taken += 1;
            let ms = u64::from(self.taken) * 1000 / u64::from(self.a_second);
            let picture = draw(self.taken);
            match &mut self.makes {
                Makes::Jpeg => {
                    let jpeg = match picture {
                        Sees::Drawn(picture) => jpeg(&picture),
                        Sees::Jpeg(jpeg) => jpeg,
                    };
                    self.reel.push(Kind::Jpeg, ms, jpeg);
                }
                Makes::H264(encoder, sorter, governor) => {
                    let Sees::Drawn(picture) = picture else {
                        continue;
                    };
                    if let Some(rate) = governor.turn(ms, gets, u32::MAX) {
                        **encoder = self::encoder(self.a_second, rate);
                    }
                    if self.reel.wants_key() {
                        encoder.force_intra_frame();
                    }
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
