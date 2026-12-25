//! A camera of Home Secure's own (`docs/camera.md`): it streams what it sees to its owner's
//! browser, and records it to the SD card in it.
//!
//! The camera itself is `hs-camera`, the same as in the simulator. Here it gets its eye: with
//! the feature `p4` a sensor and the chip's own H.264 encoder, with `s31` a webcam on USB.
//!
//! **Built, never run.** Nobody has flashed this to a chip.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;

use embassy_executor::Spawner;
use hs_firmware::{Product, ProductName, board, run};

#[cfg(all(feature = "p4", feature = "s31"))]
compile_error!("choose one board: --features p4 or s31");
#[cfg(not(any(feature = "p4", feature = "s31")))]
compile_error!("choose a board: --features p4 or s31");

mod code;
#[cfg_attr(feature = "p4", path = "sensor.rs")]
#[cfg_attr(not(feature = "p4"), path = "webcam.rs")]
mod eye;

esp_bootloader_esp_idf::esp_app_desc!();

/// How many bytes of pictures are kept for who watches and for the card: some seconds, as a
/// card may stop to think for one.
const FILM: usize = 4 << 20;

#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    let peripherals = esp_hal::init(hs_firmware::chip_config());
    let (parts, on) = board::parts_and_eye(peripherals);
    let product = Product {
        // For good: cameras take no updates of another name.
        name: ProductName::new("home-secure-camera"),
        app: hs_camera::APP,
        onboarding: board::ONBOARDING,
        machine: move || {
            let eye = eye::start(spawner, on, FILM)?;
            spawner.spawn(code::show().ok()?);
            let camera = hs_camera::Camera::new(eye).on_setup(code::told);
            Some(Box::new(camera) as Box<dyn hs_device::Machine>)
        },
    };
    run(spawner, parts, product).await
}
