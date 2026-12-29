//! The chip's USB port as a network adapter, for a machine that has a USB socket and none for
//! a network cable (feature `usb-cable`): `hs_usbnet` has the protocol, and this the port.
//!
//! What is plugged in there is on a network of two, with a stack of its own. No packet goes
//! from it to the owner's network, nor the other way: only the product's machine speaks with
//! both ([`crate::links`]). So whatever that machine has open to anybody is open to this
//! device alone, as long as it is on no other network.

use alloc::boxed::Box;
use alloc::vec;
use core::pin::Pin;

use embassy_executor::Spawner;
use embassy_net::{Runner, Stack, StackResources};
use esp_hal::efuse::base_mac_address;
use esp_hal::peripherals::USB_HS;
use esp_hal::usb::otg::Usb;
use esp_hal::usb::otg::embassy_usb_device::{Config, Driver};
use hs_usbnet::{Device, Ends, Name, adapter, net};

/// What it says that it is. The numbers are ones that anybody may try things out with, not
/// sell things (<https://pid.codes/1209/0001/>).
const NAME: Name = Name {
    numbers: (0x1209, 0x0001),
    maker: "Home Secure",
    product: "Home Secure Relay",
};

type Runs = Pin<Box<dyn Future<Output = ()>>>;

#[embassy_executor::task]
async fn run_usb(runs: Runs) {
    runs.await;
}

#[embassy_executor::task]
async fn run_network(mut runner: Runner<'static, Device<'static>>) -> ! {
    runner.run().await
}

#[embassy_executor::task]
async fn run_addresses(stack: Stack<'static>) -> ! {
    net::serve(stack).await
}

/// Starts it. `connections`: how many the machine may have over it.
pub fn start(spawner: Spawner, usb: USB_HS<'static>, seed: u64) -> Stack<'static> {
    let room = vec![0; 2048].leak();
    let driver = Driver::new(Usb::new_hs(usb), room, Config::default());
    // Each chip has four addresses to itself. The third is meant for Bluetooth, which has a
    // random one here.
    let mut spare = [0; 6];
    spare.copy_from_slice(base_mac_address().as_bytes());
    spare[5] = spare[5].wrapping_add(2);
    let (runs, device) = adapter(driver, NAME, Ends::of(spare));
    let resources = Box::leak(Box::new(
        StackResources::<{ crate::links::LINKS + 1 }>::new(),
    ));
    let (stack, runner) = embassy_net::new(device, net::config(), resources, seed);
    let runs: Runs = Box::pin(async {
        runs.await;
    });
    spawner.spawn(run_usb(runs).expect("room for the USB task"));
    spawner.spawn(run_network(runner).expect("room for its network's task"));
    spawner.spawn(run_addresses(stack).expect("room for the task that gives addresses"));
    stack
}
