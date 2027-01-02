//! A Home Secure device that is no more than a switch, on a host. See the
//! library for what it does and how to use it.
//!
//! `HS_APP_PAD` makes its app larger by so many bytes, for tests: a product's
//! can be a hundred times the size of the switch's. `HS_APP_GROUP` has it say that
//! it works together with others of that kind, and `HS_APP_TOGETHER` from the start. `HS_CAMERA`, such as `1280x720x30`, gives it
//! a camera with pictures so wide and high, and so many a second: a square that goes about
//! on something like cloth. They are JPEGs, or a film with `1280x720x30xh264`.
//! `HS_CARD` is a file that is its SD card, for the logs of people's vaults; one is made if
//! there is none.

use device_sim::camera::{Camera, Sees, jpeg, test_picture};
use hs_device::film::Frame;

/// A switch with a camera that looks at a square.
struct Watcher {
    camera: Camera,
    size: (u32, u32),
    a_second: u32,
    /// All of its pictures, if they are JPEGs.
    jpegs: Vec<Vec<u8>>,
}

impl hs_device::Machine for Watcher {
    fn request(&mut self, _owner: bool, _request: &[u8]) -> Vec<u8> {
        vec![0]
    }

    fn picture_room(&self) -> Option<u32> {
        Some(50_000_000)
    }

    fn picture(&mut self, after: Option<u32>, watched: &hs_device::Watched) -> Option<Frame> {
        let ((wide, high), a_second) = (self.size, self.a_second);
        self.camera.take(watched.gets, |number| {
            let at = number % a_second;
            let drawn = || test_picture(wide, high, f64::from(at) / f64::from(a_second));
            let jpeg = self.jpegs.get(at as usize).cloned();
            jpeg.map_or_else(|| Sees::Drawn(drawn()), Sees::Jpeg)
        });
        self.camera.reel.after(after)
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
        if std::env::var("HS_APP_TOGETHER").is_ok() {
            app.extend_from_slice(
                b"<meta name=\"home-secure-together\" content=\"from-the-start\">",
            );
        }
        product.app = app.leak();
    }
    if let Ok(camera) = std::env::var("HS_CAMERA") {
        let (camera, h264) = match camera.strip_suffix("xh264") {
            Some(camera) => (camera, true),
            None => (&camera[..], false),
        };
        let mut sizes = camera.split('x').map(|n| n.parse().expect("a number"));
        let mut size = || sizes.next().expect("three numbers");
        let (wide, high, a_second) = (size(), size(), size());
        product.machine = Some(Box::new(Watcher {
            camera: Camera::new(wide, high, a_second, h264),
            size: (wide, high),
            a_second,
            jpegs: (0..if h264 { 0 } else { a_second })
                .map(|at| {
                    jpeg(&test_picture(
                        wide,
                        high,
                        f64::from(at) / f64::from(a_second),
                    ))
                })
                .collect(),
        }));
    }
    if let Ok(card) = std::env::var("HS_CARD") {
        let card = device_sim::card::Card::open_vaults(card.as_ref(), 64).expect("a card");
        product.vaults = Some(Box::new(card));
    }
    device_sim::run(product)
}
