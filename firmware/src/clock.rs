//! The time of day, asked of the wider network.

use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{IpAddress, Stack, dns::DnsQueryType};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, with_timeout};
use hs_device::sntp;

/// Where to ask the time. Any public time server will do.
const TIME_SERVER: &str = "pool.ntp.org";

/// Has the task ask.
pub static ASK: Signal<CriticalSectionRawMutex, ()> = Signal::new();
/// What it heard: seconds since 1970, or nothing.
pub static HEARD: Signal<CriticalSectionRawMutex, Option<u64>> = Signal::new();

/// Asks in a task of its own. On a network with no way out it takes eight seconds to find that
/// out, and the main loop has a machine to look after.
#[embassy_executor::task]
pub async fn run(stack: Stack<'static>) -> ! {
    loop {
        ASK.wait().await;
        HEARD.signal(time_of_day(stack).await);
    }
}

/// Asks a time server what time it is. `None` if there is no answer, as on
/// a network with no way out.
async fn time_of_day(stack: Stack<'static>) -> Option<u64> {
    let server = with_timeout(
        Duration::from_secs(5),
        stack.dns_query(TIME_SERVER, DnsQueryType::A),
    )
    .await
    .ok()?
    .ok()?
    .first()
    .copied()?;
    let IpAddress::Ipv4(server) = server;

    let (mut rx_meta, mut tx_meta) = ([PacketMetadata::EMPTY; 2], [PacketMetadata::EMPTY; 2]);
    let (mut rx_buf, mut tx_buf) = ([0u8; 128], [0u8; 128]);
    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx_buf, &mut tx_meta, &mut tx_buf);
    socket.bind(0).ok()?;

    let mut nonce = [0u8; 8];
    crate::entropy(&mut nonce);
    socket
        .send_to(&sntp::request(nonce), (server, sntp::PORT))
        .await
        .ok()?;
    let mut answer = [0u8; 128];
    let (n, _) = with_timeout(Duration::from_secs(3), socket.recv_from(&mut answer))
        .await
        .ok()?
        .ok()?;
    sntp::parse(&answer[..n], nonce)
}
