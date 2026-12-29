//! TCP connections for a product's machine (feature `links`): to things on the owner's
//! network that speak nothing else, or to what is plugged into the USB port
//! ([`crate::usb_cable`]).
//!
//! The machine opens one by its number, or has it wait for somebody who connects from the
//! owner's network, and asks what has come of it whenever it has its turn. A task for each does the network's part, so nothing here waits.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use embassy_executor::Spawner;
use embassy_futures::select::{Either, Either3, select, select3};
use embassy_net::dns::DnsQueryType;
use embassy_net::tcp::TcpSocket;
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{IpAddress, IpEndpoint, Ipv4Address, Stack};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::mutex::Mutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Timer, with_timeout};
use hs_device::mdns;

use crate::look_now;

type Lock = CriticalSectionRawMutex;

/// How many there can be.
pub const LINKS: usize = 12;
/// The most that is sent, or comes, at once.
pub const PIECE: usize = 4096;
/// Pieces that wait, each way.
const WAITING: usize = 4;
/// How long finding somebody and connecting may take.
const CONNECTS: Duration = Duration::from_secs(8);
/// How often to look whether this device has another address.
const LOOKS: Duration = Duration::from_secs(5);
/// A connection on which nothing is confirmed for so long is gone.
const SILENCE: Duration = Duration::from_secs(30);

/// Which way it goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Over {
    /// The owner's network.
    Network,
    /// The USB port. There is only one host there, whatever name it is asked for by.
    Usb,
}

/// What has come of a connection.
#[derive(Debug, PartialEq, Eq)]
pub enum News {
    /// It waits for somebody, at this address of this device: also when that changes.
    Listening([u8; 4]),
    /// It is there.
    Connected,
    /// This came.
    Data(Vec<u8>),
    /// It is over, or never came about.
    Closed,
}

enum Ask {
    Open {
        generation: u32,
        over: Over,
        host: String,
        port: u16,
    },
    Listen {
        generation: u32,
        port: u16,
    },
    Drop(u32),
}

enum Out {
    Data(u32, Vec<u8>),
    /// That was all.
    End(u32),
}

static ASK: [Signal<Lock, Ask>; LINKS] = [const { Signal::new() }; LINKS];
static SEND: [Channel<Lock, Out, WAITING>; LINKS] = [const { Channel::new() }; LINKS];
static CAME: [Channel<Lock, (u32, News), WAITING>; LINKS] = [const { Channel::new() }; LINKS];
/// One name is looked for at a time: there is one socket for that.
static FINDING: Mutex<Lock, ()> = Mutex::new(());

/// The machine's end of them. Make one.
#[derive(Default)]
pub struct Links {
    /// Which connection of each number it is about, so that news of one that has been given
    /// up is not taken for its successor's.
    generation: [u32; LINKS],
    open: [bool; LINKS],
}

impl Links {
    /// Connects, giving up what there was by that number. `host`: an IPv4 address, or a name,
    /// which may end in `.local`.
    pub fn open(&mut self, i: usize, over: Over, host: &str, port: u16) {
        self.generation[i] = self.generation[i].wrapping_add(1);
        self.open[i] = true;
        ASK[i].signal(Ask::Open {
            generation: self.generation[i],
            over,
            host: host.into(),
            port,
        });
    }

    /// Has it wait for one connection from the owner's network, giving up what there was by
    /// that number. Several may wait at the same port. **Whoever is on that network can be the
    /// one**: what it is allowed is for the machine to find out.
    pub fn listen(&mut self, i: usize, port: u16) {
        self.generation[i] = self.generation[i].wrapping_add(1);
        self.open[i] = true;
        ASK[i].signal(Ask::Listen {
            generation: self.generation[i],
            port,
        });
    }

    /// Whether there is room for another piece to send.
    pub fn has_room(&self, i: usize) -> bool {
        self.open[i] && !SEND[i].is_full()
    }

    /// Sends up to [`PIECE`] bytes. `false` if there was no room.
    pub fn send(&mut self, i: usize, bytes: Vec<u8>) -> bool {
        self.open[i]
            && SEND[i]
                .try_send(Out::Data(self.generation[i], bytes))
                .is_ok()
    }

    /// Says that that was all, once it has gone out. What the other side still says comes.
    /// `false` if there was no room to say so.
    pub fn end(&mut self, i: usize) -> bool {
        self.open[i] && SEND[i].try_send(Out::End(self.generation[i])).is_ok()
    }

    /// Gives it up at once.
    pub fn drop(&mut self, i: usize) {
        if core::mem::take(&mut self.open[i]) {
            ASK[i].signal(Ask::Drop(self.generation[i]));
        }
    }

    /// The next thing that has come of it.
    pub fn news(&mut self, i: usize) -> Option<News> {
        while let Ok((generation, news)) = CAME[i].try_receive() {
            if generation == self.generation[i] && self.open[i] {
                self.open[i] = news != News::Closed;
                return Some(news);
            }
        }
        None
    }
}

pub(crate) fn start(spawner: Spawner, network: Stack<'static>, usb: Option<Stack<'static>>) {
    for i in 0..LINKS {
        spawner.spawn(link(i, network, usb).expect("room for the links' tasks"));
    }
}

/// Who that is.
async fn find(over: Over, stack: Stack<'static>, host: &str) -> Option<IpAddress> {
    #[cfg(feature = "usb-cable")]
    if over == Over::Usb {
        return Some(hs_usbnet::net::HOST.into());
    }
    let _ = over;
    if let Ok(address) = host.parse::<Ipv4Address>() {
        return Some(address.into());
    }
    let Some(name) = host.strip_suffix(".local") else {
        let found = stack.dns_query(host, DnsQueryType::A).await.ok()?;
        return found.first().copied();
    };
    let _one = FINDING.lock().await;
    let (mut rx_meta, mut tx_meta) = ([PacketMetadata::EMPTY; 4], [PacketMetadata::EMPTY; 1]);
    let (mut rx, mut tx) = (vec![0; 2048], vec![0; 300]);
    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
    // Not from the name service's own port, so the answer comes to this one.
    socket.bind(0).ok()?;
    let group = IpEndpoint::new(Ipv4Address::from(mdns::GROUP).into(), mdns::PORT);
    let question = mdns::question(name)?;
    let mut answer = vec![0; 1500];
    loop {
        socket.send_to(&question, group).await.ok()?;
        let hears = async {
            loop {
                if let Ok((len, _)) = socket.recv_from(&mut answer).await
                    && let Some(ip) = mdns::address(&answer[..len], name)
                {
                    return ip;
                }
            }
        };
        // Packets get lost.
        if let Ok(ip) = with_timeout(Duration::from_secs(1), hears).await {
            return Some(Ipv4Address::from(ip).into());
        }
    }
}

async fn tell(i: usize, generation: u32, news: News) {
    CAME[i].send((generation, news)).await;
    look_now();
}

/// This device's address on that network, once it has one.
async fn address(network: Stack<'static>) -> [u8; 4] {
    loop {
        network.wait_config_up().await;
        if let Some(config) = network.config_v4() {
            return config.address.address().octets();
        }
        Timer::after(LOOKS).await;
    }
}

/// Waits for somebody at that port. `false` if something else is wanted in the meantime.
async fn wait_for(
    i: usize,
    generation: u32,
    network: Stack<'static>,
    port: u16,
    socket: &mut TcpSocket<'_>,
) -> bool {
    let changed = async |from: [u8; 4]| {
        while address(network).await == from {
            Timer::after(LOOKS).await;
        }
    };
    loop {
        let here = match select(address(network), ASK[i].wait()).await {
            Either::First(here) => here,
            Either::Second(ask) => return other(i, ask),
        };
        tell(i, generation, News::Listening(here)).await;
        match select3(socket.accept(port), changed(here), ASK[i].wait()).await {
            Either3::First(Ok(())) => return true,
            // Somebody who hung up right away, or another address.
            Either3::First(Err(_)) | Either3::Second(()) => socket.abort(),
            Either3::Third(ask) => return other(i, ask),
        }
    }
}

/// Something else is to be done: keeps what, unless that is only to give this one up.
/// Always `false`.
fn other(i: usize, ask: Ask) -> bool {
    if !matches!(ask, Ask::Drop(_)) {
        ASK[i].signal(ask);
    }
    false
}

#[embassy_executor::task(pool_size = LINKS)]
async fn link(i: usize, network: Stack<'static>, usb: Option<Stack<'static>>) -> ! {
    // Made when they are needed: most of them never are.
    let (mut rx, mut tx) = (Vec::new(), Vec::new());
    loop {
        let ask = ASK[i].wait().await;
        let (generation, over) = match &ask {
            Ask::Open {
                generation, over, ..
            } => (*generation, *over),
            Ask::Listen { generation, .. } => (*generation, Over::Network),
            Ask::Drop(_) => continue,
        };
        let stack = match over {
            Over::Network => Some(network),
            Over::Usb => usb,
        };
        let Some(stack) = stack else {
            tell(i, generation, News::Closed).await;
            continue;
        };
        rx.resize(2 * PIECE, 0);
        tx.resize(2 * PIECE, 0);
        let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
        socket.set_timeout(Some(SILENCE));
        socket.set_keep_alive(Some(Duration::from_secs(10)));
        match ask {
            Ask::Open { host, port, .. } => {
                let connects = async {
                    let address = find(over, stack, &host).await?;
                    socket.connect(IpEndpoint::new(address, port)).await.ok()
                };
                if !matches!(with_timeout(CONNECTS, connects).await, Ok(Some(()))) {
                    socket.abort();
                    tell(i, generation, News::Closed).await;
                    continue;
                }
            }
            Ask::Listen { port, .. } => {
                if !wait_for(i, generation, network, port, &mut socket).await {
                    socket.abort();
                    continue;
                }
            }
            Ask::Drop(_) => continue,
        }
        tell(i, generation, News::Connected).await;
        let mut piece = vec![0; PIECE];
        loop {
            match select3(socket.read(&mut piece), SEND[i].receive(), ASK[i].wait()).await {
                Either3::First(Ok(n)) if n > 0 => {
                    tell(i, generation, News::Data(piece[..n].to_vec())).await;
                }
                Either3::First(_) => {
                    tell(i, generation, News::Closed).await;
                    break;
                }
                Either3::Second(Out::Data(of, bytes)) => {
                    // There is room for another.
                    look_now();
                    if of == generation && !write_all(&mut socket, &bytes).await {
                        tell(i, generation, News::Closed).await;
                        break;
                    }
                }
                Either3::Second(Out::End(of)) => {
                    if of == generation {
                        socket.close();
                    }
                }
                Either3::Third(Ask::Drop(of)) if of != generation => {}
                Either3::Third(ask) => {
                    other(i, ask);
                    break;
                }
            }
        }
        socket.abort();
        let _ = with_timeout(Duration::from_secs(1), socket.flush()).await;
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
