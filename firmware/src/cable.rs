//! A network cable, in place of `network.rs` on a chip that has no radio (the ESP32-P4). There
//! is nothing to join: the device is on the network whenever the cable is in, also before
//! anybody has set it up.

use embassy_net::Stack;
use embassy_time::{Duration, with_timeout};
use esp_hal::Async;
use esp_hal::delay::Delay;
use esp_hal::efuse::base_mac_address;
use esp_hal::ethernet::clock::ExternalRefClock;
use esp_hal::ethernet::phy::generic::GenericPhy;
use esp_hal::ethernet::{Ethernet, EthernetDmaStorage, RmiiPinBundle};
use esp_hal::gpio::{AnyPin, Level, Output, OutputConfig};
use esp_hal::peripherals::{
    ETH, GPIO28, GPIO29, GPIO30, GPIO31, GPIO34, GPIO35, GPIO49, GPIO50, GPIO52,
};
use hs_device::{Network, ProvisionStatus};
use static_cell::StaticCell;

/// What packets come from and go to.
pub type Interface = Ethernet<'static, Async, GenericPhy>;

/// What of the chip is for the network: its Ethernet, and a chip for the cable (an IP101, say)
/// wired as on Espressif's board and those that follow it, with a clock of its own.
pub struct Port {
    /// The chip's half.
    pub ethernet: ETH<'static>,
    /// 50 MHz, from the other chip.
    pub clock: GPIO50<'static>,
    /// What comes, and whether anything does.
    pub receive: (GPIO29<'static>, GPIO30<'static>, GPIO28<'static>),
    /// What goes, and whether anything does.
    pub send: (GPIO34<'static>, GPIO35<'static>, GPIO49<'static>),
    /// To talk to the other chip: clock and data.
    pub control: (GPIO31<'static>, GPIO52<'static>),
    /// Low to start the other chip anew.
    pub reset: AnyPin<'static>,
}

pub struct Radio;

/// Frames there is room for, each way. Pictures come in bursts of a dozen packets.
const FRAMES: usize = 24;

impl Radio {
    /// Starts it. Returns it and the network interface it provides.
    pub fn new(port: Port) -> (Self, Interface) {
        let mut reset = Output::new(port.reset, Level::Low, OutputConfig::default());
        Delay::new().delay_millis(10);
        reset.set_high();
        Delay::new().delay_millis(50);
        // It stays as it is for as long as the device runs.
        core::mem::forget(reset);
        static STORAGE: StaticCell<EthernetDmaStorage<FRAMES, FRAMES>> = StaticCell::new();
        // The chip's only one, as it has no radio.
        let mac = base_mac_address();
        let mut address = [0; 6];
        address.copy_from_slice(mac.as_bytes());
        let ethernet = Ethernet::new(
            port.ethernet,
            STORAGE.init_with(EthernetDmaStorage::new),
            address,
            GenericPhy::new_auto(),
            RmiiPinBundle {
                clock: ExternalRefClock::new(port.clock),
                rxd0: port.receive.0,
                rxd1: port.receive.1,
                rx_dv: port.receive.2,
                txd0: port.send.0,
                txd1: port.send.1,
                tx_en: port.send.2,
                mdc: port.control.0,
                mdio: port.control.1,
            },
        );
        let ethernet = ethernet.expect("the chip for the cable answers");
        (Self, ethernet.into_async())
    }

    /// The device cannot make a network of its own.
    pub fn open_own(&mut self, _name: &[u8]) {}
    /// See [`Radio::open_own`].
    pub fn open_backup(&mut self, _name: &[u8], _password: &[u8], _channel: u8) {}
    /// See [`Radio::open_own`].
    pub fn close_own(&mut self) {}

    pub fn is_connected(&self, stack: Stack<'static>) -> bool {
        self.address(stack).is_some()
    }

    /// There are none on a cable.
    pub fn channel(&self) -> Option<u8> {
        None
    }

    /// The address on the network that the cable leads to, if it does.
    pub fn address(&self, stack: Stack<'static>) -> Option<[u8; 4]> {
        let config = stack.config_v4().filter(|_| stack.is_link_up())?;
        Some(config.address.address().octets())
    }

    /// Waits for the cable, and an address.
    pub async fn join(
        &mut self,
        _network: &Network,
        stack: Stack<'static>,
    ) -> Result<[u8; 4], ProvisionStatus> {
        let there = async {
            stack.wait_link_up().await;
            stack.wait_config_up().await;
        };
        let _ = with_timeout(Duration::from_secs(20), there).await;
        self.address(stack).ok_or(ProvisionStatus::NoAddress)
    }
}
