//! The device's own Wi-Fi network, for a phone to set it up over, or to reach it
//! over while its owner's network is gone: carries
//! frames between the radio and `hs-softap`, and packets between that and
//! the device core. The access point itself is `network::Radio`'s. On a chip with no radio
//! nothing ever comes this way.

use alloc::vec::Vec;

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use hs_device::nearby::SETUP_IPV4;
use hs_softap::Endpoint;

#[cfg(not(feature = "esp32p4"))]
use {
    core::future::poll_fn,
    core::task::Poll,
    embassy_futures::select::{Either, select},
    embassy_net_driver::{Driver, RxToken, TxToken},
    embassy_time::{Duration, with_timeout},
    esp_radio::wifi::Interface,
    hs_softap::{MAX_FRAME_LEN, Received, SoftAp},
};

/// Packets for the device: from whom, to which of its ports, and what.
pub static IN: Channel<CriticalSectionRawMutex, (Endpoint, u16, Vec<u8>), 8> = Channel::new();
/// Packets from the device.
pub static OUT: Channel<CriticalSectionRawMutex, (Endpoint, Vec<u8>), 16> = Channel::new();

/// Whether an address is one of a phone on the device's own network.
pub fn is_own(ip: [u8; 4]) -> bool {
    ip[..3] == SETUP_IPV4[..3]
}

/// Puts a frame on the air. One the radio does not take in time is lost, as
/// frames are: QUIC sends again.
#[cfg(not(feature = "esp32p4"))]
async fn send(interface: &mut Interface, frame: &[u8]) {
    let sending = poll_fn(|cx| match Driver::transmit(interface, cx) {
        Some(token) => {
            TxToken::consume(token, frame.len(), |space| space.copy_from_slice(frame));
            Poll::Ready(())
        }
        None => Poll::Pending,
    });
    let _ = with_timeout(Duration::from_millis(100), sending).await;
}

/// Runs for as long as the device does. While the access point is off,
/// nothing arrives.
#[cfg(not(feature = "esp32p4"))]
#[embassy_executor::task]
pub async fn run(mut interface: Interface) -> ! {
    let mut network = SoftAp::new(interface.mac_address(), SETUP_IPV4);
    let mut out = [0u8; MAX_FRAME_LEN];
    loop {
        let arriving = poll_fn(|cx| match Driver::receive(&mut interface, cx) {
            Some((token, _)) => Poll::Ready(RxToken::consume(token, |frame| {
                match network.receive(frame, &mut out) {
                    Received::Nothing => 0,
                    Received::Reply(n) => n,
                    Received::Udp {
                        from,
                        port,
                        payload,
                    } => {
                        // Full: lost, and sent again.
                        let _ = IN.try_send((from, port, payload.to_vec()));
                        0
                    }
                }
            })),
            None => Poll::Pending,
        });
        let length = match select(arriving, OUT.receive()).await {
            Either::First(length) => length,
            Either::Second((to, payload)) => network.send(to, &payload, &mut out).unwrap_or(0),
        };
        if length > 0 {
            send(&mut interface, &out[..length]).await;
        }
    }
}
