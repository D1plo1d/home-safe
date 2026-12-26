//! The camera of an ESP32-P4 (`sensor.rs`) as a webcam, for whatever its high-speed USB port is
//! plugged into: an ESP32-S31, which has no encoder of its own, or a computer. `hs_uvc::webcam`
//! has the protocol, and this the port.
//!
//! It works without being set up, and beside everything else that the camera does. Whoever can
//! plug a cable into it sees what it sees now, and nothing that it recorded. If its owner has
//! switched it off, it sends nothing here either.

use alloc::vec;

use embassy_time::{Duration, Instant, Timer};
use esp_hal::peripherals::USB_HS;
use esp_hal::usb::otg::Usb;
use esp_hal::usb::otg::embassy_usb_device::{Config, Driver};
use hs_film::Frame;
use hs_uvc::webcam::{Looks, Name, Source};

use crate::sensor::{Mode, SensorCamera};

/// What it says that it is. The numbers are ones that anybody may try things out with, not
/// sell things (<https://pid.codes/1209/0001/>).
const NAME: Name = Name {
    numbers: (0x1209, 0x0001),
    maker: "Home Secure",
    product: "Home Secure Camera",
};

impl Source for SensorCamera {
    fn after(&self, last: Option<u32>) -> Option<Frame> {
        self.film_if_allowed()?.after(last)
    }

    fn want_key(&self) {
        if let Some(mut film) = self.film_if_allowed() {
            film.want_key();
        }
    }

    fn now(&self) -> u64 {
        Instant::now().as_millis()
    }

    async fn pause(&self) {
        Timer::after(Duration::from_millis(2)).await;
    }
}

#[embassy_executor::task]
pub async fn run(usb: USB_HS<'static>, camera: SensorCamera, mode: Mode) -> ! {
    // Nothing comes in but requests of a few bytes.
    let room = vec![0; 256].leak();
    let driver = Driver::new(Usb::new_hs(usb), room, Config::default());
    let (width, height) = mode.size();
    let looks = Looks {
        width,
        height,
        a_second: mode.a_second(),
    };
    hs_uvc::webcam::run(driver, NAME, looks, &camera).await
}
