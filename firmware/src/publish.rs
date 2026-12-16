//! Telling the lookup server where the device is: plain HTTP over TCP.
//!
//! The device core says what to send ([`hs_device::Action::Publish`]); this
//! sends it from a task of its own, so that a slow or missing server never
//! holds up the light, the microphone or a browser's connection, and hands
//! back the status of the answer.

use embassy_net::dns::DnsQueryType;
use embassy_net::tcp::TcpSocket;
use embassy_net::{IpAddress, Stack};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_time::{Duration, with_timeout};
use hs_device::{Publication, lookup_status};

/// What to send, from the main loop to the task.
pub static OUT: Channel<CriticalSectionRawMutex, Publication, 1> = Channel::new();
/// How it went, from the task to the main loop: the HTTP status, or none.
pub static BACK: Channel<CriticalSectionRawMutex, Option<u16>, 1> = Channel::new();

/// How long a whole attempt may take.
const WAIT: Duration = Duration::from_secs(10);

#[embassy_executor::task]
pub async fn run(stack: Stack<'static>) -> ! {
    let mut rx = [0u8; 256];
    let mut tx = [0u8; 512];
    loop {
        let publication = OUT.receive().await;
        let status = with_timeout(WAIT, send(stack, &publication, &mut rx, &mut tx))
            .await
            .ok()
            .flatten();
        BACK.send(status).await;
    }
}

async fn send(
    stack: Stack<'static>,
    publication: &Publication,
    rx: &mut [u8],
    tx: &mut [u8],
) -> Option<u16> {
    let host = &publication.host;
    let address = match host.name().parse::<core::net::Ipv4Addr>() {
        Ok(ipv4) => IpAddress::Ipv4(ipv4),
        Err(_) => *stack
            .dns_query(host.name(), DnsQueryType::A)
            .await
            .ok()?
            .first()?,
    };
    let mut socket = TcpSocket::new(stack, rx, tx);
    socket.set_timeout(Some(WAIT));
    socket.connect((address, host.port())).await.ok()?;
    let mut sent = 0;
    while sent < publication.request.len() {
        sent += socket.write(&publication.request[sent..]).await.ok()?;
    }
    socket.flush().await.ok()?;
    // Only the status line is wanted.
    let mut answer = [0u8; 64];
    let mut len = 0;
    while lookup_status(&answer[..len]).is_none() && len < answer.len() {
        let n = socket.read(&mut answer[len..]).await.ok()?;
        if n == 0 {
            break;
        }
        len += n;
    }
    socket.close();
    lookup_status(&answer[..len])
}
