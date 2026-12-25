//! A Home Secure device that is no more than a switch, on a host. See the
//! library for what it does and how to use it.
//!
//! `HS_APP_PAD` makes its app larger by so many bytes, for tests: a product's
//! can be a hundred times the size of the switch's. `HS_APP_GROUP` has it say that
//! it works together with others of that kind. `HS_CAMERA`, such as `1280x720x30`, gives it
//! a camera with pictures so wide and high, and so many a second: a square that goes about
//! on something like cloth.

use std::sync::Arc;
use std::time::Instant;

struct Camera {
    film: Vec<Arc<Vec<u8>>>,
    a_second: u32,
    since: Instant,
}

impl Camera {
    fn new(wide: u32, high: u32, a_second: u32) -> Self {
        let film = (0..a_second).map(|i| {
            let x = i * (wide - wide / 8) / a_second;
            let square = x..x + wide / 8;
            let picture = image::RgbImage::from_fn(wide, high, |x, y| {
                let cloth = ((x * 7) ^ (y * 5)) as u8 / 8 + 90;
                match square.contains(&x) && (high / 3..high / 2).contains(&y) {
                    true => image::Rgb([230, 120, 40]),
                    false => image::Rgb([cloth, cloth, cloth / 2 + 60]),
                }
            });
            let mut jpeg = Vec::new();
            let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 80);
            picture
                .write_with_encoder(encoder)
                .expect("it is a picture");
            Arc::new(jpeg)
        });
        Self {
            film: film.collect(),
            a_second,
            since: Instant::now(),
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

    fn picture(
        &mut self,
        after: Option<u32>,
        _watched: &hs_device::Watched,
    ) -> Option<hs_device::Picture> {
        let number = (self.since.elapsed().as_secs_f64() * f64::from(self.a_second)) as u32;
        after.is_none_or(|after| after < number).then(|| {
            let jpeg = self.film[number as usize % self.film.len()].clone();
            hs_device::Picture { number, jpeg }
        })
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
        let mut sizes = camera.split('x').map(|n| n.parse().expect("a number"));
        let mut size = || sizes.next().expect("three numbers");
        product.machine = Some(Box::new(Camera::new(size(), size(), size())));
    }
    device_sim::run(product)
}
