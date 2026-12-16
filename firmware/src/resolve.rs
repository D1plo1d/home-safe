//! Looking names up for the device core.
//!
//! The device sends its updates to its lookup server itself, over HTTP/3 on
//! its own UDP socket; all it needs from the platform is the server's
//! address ([`hs_device::Action::Resolve`]). This looks names up in a task
//! of its own, so that a slow or missing DNS server never holds up the
//! light, the microphone or a browser's connection.

use alloc::string::String;

use embassy_net::dns::DnsQueryType;
use embassy_net::{IpAddress, Stack};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_time::{Duration, with_timeout};

/// What to look up, from the main loop to the task.
pub static OUT: Channel<CriticalSectionRawMutex, String, 1> = Channel::new();
/// What came of it, from the task to the main loop: the name and its IPv4
/// address, if it has one.
pub static BACK: Channel<CriticalSectionRawMutex, (String, Option<[u8; 4]>), 1> = Channel::new();

/// How long a lookup may take.
const WAIT: Duration = Duration::from_secs(10);

#[embassy_executor::task]
pub async fn run(stack: Stack<'static>) -> ! {
    loop {
        let name = OUT.receive().await;
        let ipv4 = with_timeout(WAIT, stack.dns_query(&name, DnsQueryType::A))
            .await
            .ok()
            .and_then(Result::ok)
            .and_then(|addresses| {
                addresses.iter().find_map(|address| match address {
                    IpAddress::Ipv4(ipv4) => Some(ipv4.octets()),
                    #[allow(unreachable_patterns)]
                    _ => None,
                })
            });
        BACK.send((name, ipv4)).await;
    }
}
