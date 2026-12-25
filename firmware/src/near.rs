//! Other devices within radio reach, with no network between: ESP-NOW,
//! Espressif's own way of sending a frame from one radio to another. What is
//! in the packets, and that nobody is trusted for being near, is the device
//! core's (`hs_device::near`).

use alloc::vec::Vec;
use core::cell::Cell;

use embassy_futures::select::{Either, select};
use embassy_sync::blocking_mutex::CriticalSectionMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_time::{Duration, Instant, with_timeout};
use esp_radio::esp_now::{EspNow, EspNowManager, EspNowWifiInterface, PeerInfo};
use hs_device::VISIT_MS;
use hs_device::near::{EVERYONE, MAX_PACKET};

/// Packets that arrived, and which radio they are from.
pub static IN: Channel<CriticalSectionRawMutex, ([u8; 6], Vec<u8>), 8> = Channel::new();
/// Packets to send, and to which radio: room for the longest flight of a
/// handshake.
pub static OUT: Channel<CriticalSectionRawMutex, ([u8; 6], Vec<u8>), 16> = Channel::new();

/// The driver sends to radios it has been told of, twenty at most, and one of
/// them is everyone.
const KNOWN: usize = 18;

/// The channels a new device goes to listen on: those most networks are on first.
/// One the country does not allow is refused by the driver, and passed over.
pub const CHANNELS: &[u8] = &[
    1,
    6,
    11,
    2,
    3,
    4,
    5,
    7,
    8,
    9,
    10,
    12,
    13, //
    #[cfg(feature = "esp32c5")]
    36,
    #[cfg(feature = "esp32c5")]
    40,
    #[cfg(feature = "esp32c5")]
    44,
    #[cfg(feature = "esp32c5")]
    48,
    #[cfg(feature = "esp32c5")]
    149,
    #[cfg(feature = "esp32c5")]
    153,
    #[cfg(feature = "esp32c5")]
    157,
    #[cfg(feature = "esp32c5")]
    161,
];

/// The channel the radio is visiting, and until when.
static VISITING: CriticalSectionMutex<Cell<Option<(u8, Instant)>>> =
    CriticalSectionMutex::new(Cell::new(None));

// Espressif's driver (esp_now.h). For a while on another channel without giving up
// the one that the device's own Wi-Fi is on, which esp-radio has no name for.
unsafe extern "C" {
    safe fn esp_now_remain_on_channel(visit: &mut Visit) -> i32;
    safe fn esp_now_switch_channel_tx(packet: &mut Elsewhere) -> i32;
}

/// `esp_now_remain_on_channel_t`.
#[repr(C)]
struct Visit {
    /// 1: do it; 0: stop.
    kind: u32,
    channel: u8,
    second_channel: u32,
    wait_ms: u32,
    id: u8,
}

/// `esp_now_switch_channel_t`. Its packets are short: a sealed answer at most.
#[repr(C)]
struct Elsewhere {
    kind: u32,
    channel: u8,
    second_channel: u32,
    wait_ms: u32,
    id: u8,
    to: [u8; 6],
    len: u16,
    data: [u8; ELSEWHERE],
}
const ELSEWHERE: usize = 256;

/// Goes to listen on another channel for a moment.
pub fn visit(channel: u8) {
    let mut visit = Visit {
        kind: 1,
        channel,
        second_channel: 0,
        wait_ms: VISIT_MS as u32,
        id: 0,
    };
    if esp_now_remain_on_channel(&mut visit) == 0 {
        let until = Instant::now() + Duration::from_millis(VISIT_MS);
        VISITING.lock(|visiting| visiting.set(Some((channel, until))));
    }
}

/// Sends on the channel being visited, if one is. Whether it was.
fn send_elsewhere(to: [u8; 6], packet: &[u8]) -> bool {
    let visiting = VISITING.lock(|visiting| visiting.get());
    let Some((channel, until)) = visiting.filter(|(_, until)| Instant::now() < *until) else {
        return false;
    };
    let mut elsewhere = Elsewhere {
        kind: 1,
        channel,
        second_channel: 0,
        wait_ms: until.duration_since(Instant::now()).as_millis() as u32 + 1,
        id: 0,
        to,
        len: packet.len() as u16,
        data: [0; ELSEWHERE],
    };
    let Some(data) = elsewhere.data.get_mut(..packet.len()) else {
        return false;
    };
    data.copy_from_slice(packet);
    esp_now_switch_channel_tx(&mut elsewhere) == 0
}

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
                if packet.len() > MAX_PACKET || send_elsewhere(to, &packet) {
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
