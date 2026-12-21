//! Tailscale (feature `tailscale`): the TCP connections of the device's
//! Tailscale node, its control channel and its relay.
//!
//! Everything else is in the device core (`hs-device`'s `tailnet`): the
//! node shares the device's UDP port, and the core asks for a connection
//! (`Action::Connect`), says what to send on it (`poll_tcp`) and is told
//! what comes back (`tcp_connected`, `tcp_received`, `tcp_closed`). Here a
//! task per connection does the network work, and channels carry the
//! bytes between it and the main loop.
//!
//! The owner turns Tailscale on from the app, which gives the device the
//! control server's key; until then these tasks wait and cost only their
//! buffers.

use alloc::string::String;
use alloc::vec::Vec;

use embassy_futures::select::{Either3, select3};
use embassy_net::dns::DnsQueryType;
use embassy_net::tcp::TcpSocket;
use embassy_net::{IpAddress, IpEndpoint, Stack};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::{Channel, TrySendError};
use embassy_sync::signal::Signal;
use embassy_time::{Duration, with_timeout};
use hs_device::tailnet::TcpConn;

type Lock = CriticalSectionRawMutex;

/// What a connection's task is asked to do, with the connection's number.
pub enum Ask {
    Open {
        generation: u32,
        host: String,
        ipv4: Option<[u8; 4]>,
        port: u16,
    },
    Close(u32),
}

/// What a connection's task tells the main loop.
pub enum News {
    Connected,
    Data(Vec<u8>),
    Closed,
}

const LINKS: usize = 2;

static ASK: [Signal<Lock, Ask>; LINKS] = [Signal::new(), Signal::new()];
static SEND: [Channel<Lock, (u32, Vec<u8>), 8>; LINKS] = [Channel::new(), Channel::new()];
/// News from both tasks.
pub static NEWS: Channel<Lock, (TcpConn, u32, News), 8> = Channel::new();

fn index(conn: TcpConn) -> usize {
    match conn {
        TcpConn::Control => 0,
        TcpConn::Relay => 1,
    }
}

/// The main loop's side: which connection is current, so that news from
/// one already closed is not taken for its successor's.
#[derive(Default)]
pub struct Links {
    generation: [u32; LINKS],
    open: [bool; LINKS],
}

impl Links {
    pub fn connect(&mut self, conn: TcpConn, host: String, ipv4: Option<[u8; 4]>, port: u16) {
        let i = index(conn);
        self.generation[i] = self.generation[i].wrapping_add(1);
        self.open[i] = true;
        ASK[i].signal(Ask::Open {
            generation: self.generation[i],
            host,
            ipv4,
            port,
        });
    }

    pub fn close(&mut self, conn: TcpConn) {
        let i = index(conn);
        if self.open[i] {
            self.open[i] = false;
            ASK[i].signal(Ask::Close(self.generation[i]));
        }
    }

    /// Sends bytes; `false` if they could not be queued, and the
    /// connection, which would now be missing bytes, has to go.
    pub fn send(&mut self, conn: TcpConn, bytes: Vec<u8>) -> bool {
        let i = index(conn);
        if !self.open[i] {
            return true;
        }
        match SEND[i].try_send((self.generation[i], bytes)) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                self.close(conn);
                false
            }
        }
    }

    /// News for a current connection, if it is.
    pub fn current(&mut self, conn: TcpConn, generation: u32, news: &News) -> bool {
        let i = index(conn);
        let current = self.open[i] && self.generation[i] == generation;
        if current && matches!(news, News::Closed) {
            self.open[i] = false;
        }
        current
    }
}

/// One connection: opened when asked, then bytes both ways until either
/// side closes it.
#[embassy_executor::task(pool_size = 2)]
pub async fn link(stack: Stack<'static>, conn: TcpConn) -> ! {
    let i = index(conn);
    let mut rx = [0u8; 4096];
    let mut tx = [0u8; 2048];
    let mut buf = [0u8; 1024];
    loop {
        let Ask::Open {
            generation,
            host,
            ipv4,
            port,
        } = ASK[i].wait().await
        else {
            continue;
        };
        // Anything queued for an earlier connection is not for this one.
        while SEND[i].try_receive().is_ok() {}
        let tell = |news| NEWS.send((conn, generation, news));
        let server = match ipv4 {
            Some(ip) => Some(IpAddress::v4(ip[0], ip[1], ip[2], ip[3])),
            None => with_timeout(
                Duration::from_secs(10),
                stack.dns_query(&host, DnsQueryType::A),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .and_then(|a| a.first().copied()),
        };
        let Some(server) = server else {
            tell(News::Closed).await;
            continue;
        };
        let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
        socket.set_timeout(Some(Duration::from_secs(120)));
        let connected = with_timeout(
            Duration::from_secs(10),
            socket.connect(IpEndpoint::new(server, port)),
        )
        .await;
        if !matches!(connected, Ok(Ok(()))) {
            socket.abort();
            tell(News::Closed).await;
            continue;
        }
        tell(News::Connected).await;
        loop {
            match select3(socket.read(&mut buf), SEND[i].receive(), ASK[i].wait()).await {
                Either3::First(Ok(n)) if n > 0 => tell(News::Data(buf[..n].to_vec())).await,
                Either3::First(_) => {
                    tell(News::Closed).await;
                    break;
                }
                Either3::Second((g, bytes)) => {
                    if g == generation && !write_all(&mut socket, &bytes).await {
                        tell(News::Closed).await;
                        break;
                    }
                }
                // Closed by the device, or replaced by a new connection
                // (asked for again, below).
                Either3::Third(Ask::Close(g)) if g != generation => {}
                Either3::Third(ask) => {
                    if let Ask::Open { .. } = ask {
                        ASK[i].signal(ask);
                    }
                    break;
                }
            }
        }
        socket.abort();
        let _ = socket.flush().await;
    }
}

async fn write_all(socket: &mut TcpSocket<'_>, mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        match socket.write(bytes).await {
            Ok(0) | Err(_) => return false,
            Ok(n) => bytes = &bytes[n..],
        }
    }
    true
}
