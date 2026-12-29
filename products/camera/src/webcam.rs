//! A webcam on the ESP32-S31's USB port. It makes the film itself.

use embassy_executor::Spawner;
use esp_hal::time::Instant;
use hs_camera::{Eye, Sees, Stands};
use hs_film::Reel;
use hs_firmware::board;
use hs_firmware::usb_camera::{Stands as Usb, UsbCamera};
use hs_uvc::offer::{Coding, Want};
use hs_uvc::talk::Fault;

/// What is asked of it. JPEGs take ten times the bytes of H.264.
const WANT: Want = Want {
    film: (1920, 1080),
    jpeg: (1280, 720),
    rate: 30,
};

/// The same without H.264, which this chip cannot look at.
const STILLS: Want = Want {
    film: (0, 0),
    ..WANT
};

pub fn start(spawner: Spawner, on: board::Eye, room: usize) -> Option<impl Eye> {
    UsbCamera::start(spawner, on, WANT, room).ok().map(Webcam)
}

struct Webcam(UsbCamera);

impl Eye for Webcam {
    fn now(&self) -> u64 {
        Instant::now().duration_since_epoch().as_millis()
    }

    fn stands(&self) -> Stands {
        match self.0.stands() {
            Usb::None => Stands::None,
            Usb::Begins => Stands::Begins,
            Usb::Works(agreed) => Stands::Works(Sees {
                width: agreed.way.width,
                height: agreed.way.height,
                a_second: (10_000_000 / agreed.way.interval.max(1)) as u8,
                is_film: agreed.way.coding == Coding::H264,
            }),
            Usb::Fails(why) => Stands::Fails(
                match why {
                    Fault::Slow => "This webcam is not a high-speed one.",
                    Fault::NoCamera => "What is on the USB port is no camera that works here.",
                    Fault::NoWay => "This webcam has no size of picture that works here.",
                    Fault::Usb | Fault::Gone => "The webcam does not answer as it should.",
                }
                .into(),
            ),
        }
    }

    fn with_reel(&mut self, look: &mut dyn FnMut(&mut Reel)) {
        look(&mut self.0.film());
    }

    fn stills(&mut self, wanted: bool) {
        self.0.ask_for(if wanted { STILLS } else { WANT });
    }
}
