//! Being a USB network adapter (CDC-NCM), for something that has a USB socket and no socket
//! for a network cable: a 3D printer, say.
//!
//! To the host it is an adapter with a cable in it. There is no cable: at its other end is
//! this device, and nothing else. It gives the host an address ([`lease`]), and no router and
//! no name server, as there is no way from here to anywhere. Whatever goes on between the two
//! networks that the device is on, its product does.
//!
//! Linux calls an adapter `eth0` only if its address is one that a maker was given, and
//! `usb0` if somebody made it up. Printers look after `eth0` alone. So the host's end has to
//! have one of the chip's own addresses ([`Ends::theirs`]).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod lease;
#[cfg(feature = "net")]
pub mod net;

use alloc::boxed::Box;
use alloc::vec;

use embassy_futures::select::{Either3, select3};
use embassy_net_driver_channel as queue;
use embassy_net_driver_channel::driver::{HardwareAddress, LinkState};
use embassy_usb::Builder;
use embassy_usb::class::cdc_ncm::device::{CdcNcmClass, Config, Receiver, Sender, State};
use embassy_usb::driver::Driver;

/// What it is called on the bus.
#[derive(Debug, Clone, Copy)]
pub struct Name {
    /// The numbers of who made it, and of what it is.
    pub numbers: (u16, u16),
    /// Who made it.
    pub maker: &'static str,
    /// What it is.
    pub product: &'static str,
}

/// The two ends of the cable that there is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ends {
    /// The device's own link address.
    pub ours: [u8; 6],
    /// The host's: a real one, and so without the second bit of its first byte.
    pub theirs: [u8; 6],
}

impl Ends {
    /// Both, from an address that the chip has to itself and uses for nothing else.
    pub fn of(spare: [u8; 6]) -> Self {
        let mut ours = spare;
        // Made up, as only this cable sees it.
        ours[0] |= 2;
        Self {
            ours,
            theirs: spare,
        }
    }
}

/// The longest frame, without its check sequence.
pub const MAX_FRAME_LEN: usize = 1514;
/// Frames that wait, each way.
const WAITING: usize = 8;
/// The most that it takes from the socket that it is plugged into, in milliamperes.
const POWER: u16 = 400;

/// What a network stack has of it.
pub type Device<'d> = queue::Device<'d, MAX_FRAME_LEN>;

/// Makes the adapter. The first is to be run for as long as the device does; the second is
/// what a network stack takes. All of it is on the heap for good, so make only one.
pub fn adapter<D: Driver<'static>>(
    driver: D,
    name: Name,
    ends: Ends,
) -> (impl Future<Output = ()>, Device<'static>) {
    let mut config = embassy_usb::Config::new(name.numbers.0, name.numbers.1);
    config.manufacturer = Some(name.maker);
    config.product = Some(name.product);
    config.max_power = POWER;
    let mut builder = Builder::new(
        driver,
        config,
        vec![0; 256].leak(),
        vec![0; 64].leak(),
        &mut [],
        vec![0; 128].leak(),
    );
    let state = Box::leak(Box::new(State::new()));
    let class = CdcNcmClass::new(&mut builder, state, Config::new(ends.theirs));
    let frames = Box::leak(Box::new(
        queue::State::<MAX_FRAME_LEN, WAITING, WAITING>::new(),
    ));
    let (ours, device) = queue::new(frames, HardwareAddress::Ethernet(ends.ours));
    let (link, arrived, leaving) = ours.split();
    let (to, from) = class.split();
    let mut usb = builder.build();
    let runs = async move {
        match select3(usb.run(), takes(from, link, arrived), gives(to, leaving)).await {
            Either3::First(never) | Either3::Second(never) | Either3::Third(never) => never,
        }
    };
    (runs, device)
}

/// What the host sends. The cable counts as plugged in from when the host has switched the
/// adapter on.
async fn takes<D: Driver<'static>>(
    mut from: Receiver<'static, D>,
    link: queue::StateRunner<'static>,
    mut arrived: queue::RxRunner<'static, MAX_FRAME_LEN>,
) -> ! {
    loop {
        link.set_link_state(LinkState::Down);
        if from.wait_connection().await.is_err() {
            continue;
        }
        link.set_link_state(LinkState::Up);
        // Until it is unplugged, or switched off.
        while let Ok(len) = from.read_packet(arrived.rx_buf().await).await {
            arrived.rx_done(len);
        }
    }
}

/// What is for the host. Without one it is lost, as frames are.
async fn gives<D: Driver<'static>>(
    mut to: Sender<'static, D>,
    mut leaving: queue::TxRunner<'static, MAX_FRAME_LEN>,
) -> ! {
    loop {
        let _ = to.write_packet(leaving.tx_buf().await).await;
        leaving.tx_done();
    }
}
