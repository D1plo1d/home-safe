//! TCP for the device's Tailscale node: its control connection and its
//! relay. The device asks for a connection (`Action::Connect`) and says
//! what to send (`poll_tcp`); a thread per connection connects and reads,
//! and reports back through a channel the main loop drains.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::time::Duration;

use hs_device::tailnet::TcpConn;

pub enum Event {
    Connected(TcpConn),
    Data(TcpConn, Vec<u8>),
    Closed(TcpConn),
}

/// What a connection's thread tells the main loop.
enum News {
    Connected(TcpStream),
    Data(Vec<u8>),
    Closed,
}

struct Link {
    /// Which connection this is, so that news from one already closed is
    /// not taken for its successor's.
    generation: u64,
    stream: Option<TcpStream>,
    pending: Vec<Vec<u8>>,
}

type Channel = (
    mpsc::Sender<(TcpConn, u64, News)>,
    mpsc::Receiver<(TcpConn, u64, News)>,
);

#[derive(Default)]
pub struct Links {
    links: HashMap<u8, Link>,
    next: u64,
    channel: Option<Channel>,
}

fn key(conn: TcpConn) -> u8 {
    conn as u8
}

impl Links {
    /// Opens a connection to `host` (or `ipv4`, when given) and `port`.
    pub fn connect(&mut self, conn: TcpConn, host: String, ipv4: Option<[u8; 4]>, port: u16) {
        self.close(conn);
        self.next += 1;
        let generation = self.next;
        self.links.insert(
            key(conn),
            Link {
                generation,
                stream: None,
                pending: Vec::new(),
            },
        );
        let news = self.channel.get_or_insert_with(mpsc::channel).0.clone();
        std::thread::spawn(move || {
            let tell = |n: News| news.send((conn, generation, n)).is_ok();
            let addresses: Vec<SocketAddr> = match ipv4 {
                Some(ip) => vec![SocketAddr::from((ip, port))],
                None => (host.as_str(), port)
                    .to_socket_addrs()
                    .map(|a| a.collect())
                    .unwrap_or_default(),
            };
            let stream = addresses
                .iter()
                .find_map(|a| TcpStream::connect_timeout(a, Duration::from_secs(10)).ok());
            let Some((mut reader, writer)) = stream.and_then(|s| Some((s.try_clone().ok()?, s)))
            else {
                tell(News::Closed);
                return;
            };
            let _ = writer.set_nodelay(true);
            if !tell(News::Connected(writer)) {
                return;
            }
            let mut buf = vec![0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        tell(News::Closed);
                        return;
                    }
                    Ok(n) => {
                        if !tell(News::Data(buf[..n].to_vec())) {
                            return;
                        }
                    }
                }
            }
        });
    }

    /// Closes a connection, if it is open.
    pub fn close(&mut self, conn: TcpConn) {
        if let Some(link) = self.links.remove(&key(conn))
            && let Some(stream) = link.stream
        {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    /// Sends bytes on a connection, or keeps them until it is open.
    pub fn send(&mut self, conn: TcpConn, bytes: Vec<u8>) {
        let Some(link) = self.links.get_mut(&key(conn)) else {
            return;
        };
        match &mut link.stream {
            Some(stream) => {
                if stream.write_all(&bytes).is_err() {
                    let _ = stream.shutdown(Shutdown::Both);
                }
            }
            None => link.pending.push(bytes),
        }
    }

    /// What has happened since last asked, for connections still current.
    pub fn poll(&mut self) -> Option<Event> {
        loop {
            let (conn, generation, news) = self.channel.as_ref()?.1.try_recv().ok()?;
            let Some(link) = self.links.get_mut(&key(conn)) else {
                continue;
            };
            if link.generation != generation {
                continue;
            }
            return Some(match news {
                News::Connected(mut stream) => {
                    for bytes in link.pending.drain(..) {
                        let _ = stream.write_all(&bytes);
                    }
                    link.stream = Some(stream);
                    Event::Connected(conn)
                }
                News::Data(bytes) => Event::Data(conn, bytes),
                News::Closed => {
                    self.links.remove(&key(conn));
                    Event::Closed(conn)
                }
            });
        }
    }
}
