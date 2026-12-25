//! The smallest Home Secure product: a switch. See the library.
#![no_std]
#![no_main]

use embassy_executor::Spawner;
use hs_firmware::{Product, ProductName, SWITCH_APP, board, run};

esp_bootloader_esp_idf::esp_app_desc!();

#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    let peripherals = esp_hal::init(hs_firmware::chip_config());
    let product = Product {
        name: ProductName::new("home-secure"),
        app: SWITCH_APP,
        onboarding: board::ONBOARDING,
        machine: || None,
    };
    run(spawner, board::parts(peripherals), product).await
}
