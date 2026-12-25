//! Other devices within radio reach, with no network between: ESP-NOW,
//! Espressif's own way of sending a frame from one radio to another. What is
//! in the packets, and that nobody is trusted for being near, is the device
//! core's (`hs_device::near`).

use alloc::vec::Vec;

use embassy_futures::select::{Either, select};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_time::{Duration, with_timeout};
use esp_radio::esp_now::{EspNow, EspNowManager, EspNowWifiInterface, PeerInfo};
use hs_device::near::{EVERYONE, MAX_PACKET};

/// Packets that arrived, and which radio they are from.
pub static IN: Channel<CriticalSectionRawMutex, ([u8; 6], Vec<u8>), 8> = Channel::new();
/// Packets to send, and to which radio: room for the longest flight of a
/// handshake.
pub static OUT: Channel<CriticalSectionRawMutex, ([u8; 6], Vec<u8>), 16> = Channel::new();

/// The driver sends to radios it has been told of, twenty at most, and one of
/// them is everyone.
const KNOWN: usize = 18;

/// Tells the driver of a radio, in place of the one longest known if there are
/// too many.
fn meet(radio: &EspNowManager, known: &mut Vec<[u8; 6]>, mac: [u8; 6]) {
    if mac == EVERYONE || known.contains(&mac) {
        return;
    }
    if known.len() >= KNOWN {
        let _ = radio.remove_peer(&known.remove(0));
    }
    let peer = PeerInfo {
        interface: EspNowWifiInterface::Station,
        peer_address: mac,
        lmk: None,
        // Whichever the radio is on.
        channel: None,
        // The packets are sealed as they are.
        encrypt: false,
    };
    if radio.add_peer(peer).is_ok() {
        known.push(mac);
    }
}

/// Runs for as long as the device does.
#[embassy_executor::task]
pub async fn run(radio: EspNow) -> ! {
    let (manager, mut sender, mut receiver) = radio.split();
    let mut known = Vec::new();
    loop {
        match select(receiver.receive_async(), OUT.receive()).await {
            // Full: lost, as a packet can be anywhere.
            Either::First(packet) => {
                let _ = IN.try_send((packet.info.src_address, packet.data().to_vec()));
            }
            Either::Second((to, packet)) => {
                if packet.len() > MAX_PACKET {
                    continue;
                }
                meet(&manager, &mut known, to);
                // To one radio, the driver waits for it to say that it has the
                // packet, and sends it again if it does not. The wait is over in
                // milliseconds unless the radio was restarted meanwhile.
                let sending = sender.send_async(&to, &packet);
                let _ = with_timeout(Duration::from_millis(200), sending).await;
            }
        }
    }
}
