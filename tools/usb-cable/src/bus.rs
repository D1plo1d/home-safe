//! A USB port that is a TCP connection: the device's end of USB/IP
//! (<https://docs.kernel.org/usb/usbip_protocol.html>).

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::rc::Rc;
use std::sync::mpsc::{Receiver, channel};
use std::thread;

use embassy_time::{Duration, Timer};
use embassy_usb_driver::{
    Bus, Direction, Driver, Endpoint, EndpointAddress, EndpointAllocError, EndpointConfig,
    EndpointDisabledError, EndpointError, EndpointIn, EndpointInfo, EndpointOut, EndpointType,
    Event, Speed, Unsupported,
};

const PACKET: usize = 512;
/// What Linux calls a request that it has taken back, and one that the device refuses.
const TAKEN_BACK: i32 = -104;
const REFUSED: i32 = -32;

/// Something that Linux asks of an endpoint.
struct Ask {
    number: u32,
    endpoint: u8,
    /// How much it takes.
    room: usize,
    setup: [u8; 8],
    /// What it gives.
    data: Vec<u8>,
}

enum Heard {
    Plugged(TcpStream),
    Ask(Ask),
    TakeBack { number: u32, which: u32 },
    Unplugged,
}

#[derive(Default)]
struct Wire {
    heard: Option<Receiver<Heard>>,
    to: Option<TcpStream>,
    events: VecDeque<Event>,
    asks: BTreeMap<u8, VecDeque<Ask>>,
    /// The request to the device itself that is being answered.
    control: Option<Ask>,
    enabled: Vec<u8>,
    endpoints: u8,
}

/// The port.
#[derive(Clone, Default)]
pub struct Port(Rc<RefCell<Wire>>);

/// Waits for Linux to come and plug it in.
pub fn listen() -> (Port, u16) {
    let listener = TcpListener::bind("0.0.0.0:3240").expect("port 3240 is free");
    let port = listener.local_addr().expect("an address").port();
    let (say, heard) = channel();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let _ = serve(stream, &say);
            let _ = say.send(Heard::Unplugged);
        }
    });
    let wire = Wire {
        heard: Some(heard),
        ..Default::default()
    };
    (Port(Rc::new(RefCell::new(wire))), port)
}

fn serve(mut from: TcpStream, say: &std::sync::mpsc::Sender<Heard>) -> std::io::Result<()> {
    let _ = from.set_nodelay(true);
    let mut ask = [0; 40];
    from.read_exact(&mut ask)?;
    assert_eq!(
        ask[..4],
        [0x01, 0x11, 0x80, 0x03],
        "it asks to be plugged in"
    );
    let mut answer = vec![0x01, 0x11, 0, 3, 0, 0, 0, 0];
    let mut path = b"/sys/devices/home-secure/1-1".to_vec();
    path.resize(256, 0);
    answer.extend(path);
    answer.extend_from_slice(&ask[8..40]);
    // Bus 1, device 1, high speed.
    for n in [1u32, 1, 3] {
        answer.extend(n.to_be_bytes());
    }
    answer.extend([0x12, 0x09, 0, 1, 0, 0x10, 0, 0, 0, 0, 1, 2]);
    from.write_all(&answer)?;
    let _ = say.send(Heard::Plugged(from.try_clone()?));
    loop {
        let mut head = [0; 48];
        from.read_exact(&mut head)?;
        let n = |at: usize| u32::from_be_bytes(head[at..at + 4].try_into().expect("four bytes"));
        let number = n(4);
        let heard = match n(0) {
            1 => {
                let (is_in, room) = (n(12) == 1, n(24) as usize);
                let mut data = vec![0; if is_in { 0 } else { room }];
                from.read_exact(&mut data)?;
                Heard::Ask(Ask {
                    number,
                    endpoint: n(16) as u8 | if is_in { 0x80 } else { 0 },
                    room,
                    setup: head[40..48].try_into().expect("eight bytes"),
                    data,
                })
            }
            2 => Heard::TakeBack {
                number,
                which: n(20),
            },
            other => panic!("Linux says {other}"),
        };
        let _ = say.send(heard);
    }
}

impl Wire {
    fn say(&mut self, kind: u32, number: u32, status: i32, len: usize, data: &[u8]) {
        let mut out = Vec::with_capacity(48 + data.len());
        out.extend(kind.to_be_bytes());
        out.extend(number.to_be_bytes());
        out.extend([0; 12]);
        out.extend(status.to_be_bytes());
        out.extend((len as u32).to_be_bytes());
        out.extend([0; 20]);
        out.extend_from_slice(data);
        if let Some(to) = &mut self.to {
            let _ = to.write_all(&out);
        }
    }

    fn done(&mut self, ask: &Ask, status: i32, data: &[u8]) {
        let len = if ask.endpoint & 0x80 != 0 {
            data.len()
        } else {
            ask.data.len()
        };
        self.say(3, ask.number, status, len, data);
    }

    /// Takes in what Linux has said meanwhile.
    fn listen(&mut self) {
        while let Some(heard) = self.heard.as_ref().and_then(|heard| heard.try_recv().ok()) {
            match heard {
                Heard::Plugged(to) => {
                    self.to = Some(to);
                    self.events.push_back(Event::PowerDetected);
                    self.events.push_back(Event::Reset(Speed::High));
                }
                Heard::Ask(ask) if ask.endpoint & 0x7f == 0 => {
                    // USB/IP does this one itself on a real bus.
                    self.events.push_back(Event::Setup(ask.setup));
                    self.control = Some(ask);
                }
                Heard::Ask(ask) => self.asks.entry(ask.endpoint).or_default().push_back(ask),
                Heard::TakeBack { number, which } => {
                    let mut status = 0;
                    for asks in self.asks.values_mut() {
                        let before = asks.len();
                        asks.retain(|ask| ask.number != which);
                        if asks.len() != before {
                            status = TAKEN_BACK;
                        }
                    }
                    self.say(4, number, status, 0, &[]);
                }
                Heard::Unplugged => {
                    self.to = None;
                    self.asks.clear();
                    self.enabled.clear();
                    self.events.push_back(Event::PowerRemoved);
                }
            }
        }
    }
}

impl Port {
    async fn until<T>(&self, mut look: impl FnMut(&mut Wire) -> Option<T>) -> T {
        loop {
            {
                let mut wire = self.0.borrow_mut();
                wire.listen();
                if let Some(found) = look(&mut wire) {
                    return found;
                }
            }
            Timer::after(Duration::from_micros(100)).await;
        }
    }

    fn alloc(&self, asked: &EndpointConfig, way: Direction) -> Result<End, EndpointAllocError> {
        let mut wire = self.0.borrow_mut();
        wire.endpoints += 1;
        let address = EndpointAddress::from_parts(wire.endpoints.into(), way);
        let packet = match asked.ep_type {
            EndpointType::Bulk => PACKET as u16,
            _ => asked.max_packet_size,
        };
        let info = EndpointInfo::new(address, asked.ep_type, packet, asked.interval);
        Ok(End {
            info,
            port: self.clone(),
            left: Vec::new(),
            begun: None,
        })
    }
}

pub struct End {
    info: EndpointInfo,
    port: Port,
    /// Of what Linux sent, what has not been read.
    left: Vec<u8>,
    /// A request that packets are being gathered for.
    begun: Option<(Ask, Vec<u8>)>,
}

impl End {
    fn address(&self) -> u8 {
        self.info.addr.into()
    }
}

impl Endpoint for End {
    fn info(&self) -> EndpointInfo {
        self.info
    }
    async fn wait_enabled(&mut self) {
        let address = self.address();
        let port = self.port.clone();
        port.until(|wire| wire.enabled.contains(&address).then_some(()))
            .await;
    }
    fn is_enabled(&self) -> bool {
        self.port.0.borrow().enabled.contains(&self.address())
    }
    async fn set_stalled(&mut self, _: bool) {}
    fn is_stalled(&self) -> bool {
        false
    }
}

impl EndpointIn for End {
    async fn write_transfer(&mut self, bytes: &[u8], ends: bool) -> Result<(), EndpointError> {
        let address = self.address();
        let packet = usize::from(self.info.max_packet_size);
        let mut packets: Vec<&[u8]> = bytes.chunks(packet).collect();
        if ends && bytes.len().is_multiple_of(packet) {
            packets.push(&[]);
        }
        for bytes in packets {
            if self.begun.is_none() {
                let port = self.port.clone();
                let ask = port
                    .until(|wire| match wire.enabled.contains(&address) {
                        true => Some(Ok(wire.asks.get_mut(&address)?.pop_front()?)),
                        false => Some(Err(EndpointError::Disabled)),
                    })
                    .await?;
                self.begun = Some((ask, Vec::new()));
            }
            let (ask, data) = self.begun.as_mut().expect("begun");
            data.extend_from_slice(bytes);
            // As on a bus: a packet that is not full ends what was asked for.
            if bytes.len() < packet || data.len() >= ask.room {
                let (ask, data) = self.begun.take().expect("begun");
                assert!(data.len() <= ask.room, "more than Linux has room for");
                self.port.0.borrow_mut().done(&ask, 0, &data);
            }
        }
        Ok(())
    }
}

impl EndpointOut for End {
    async fn read_transfer(&mut self, out: &mut [u8]) -> Result<usize, EndpointError> {
        let address = self.address();
        let packet = usize::from(self.info.max_packet_size);
        if self.left.is_empty() {
            let port = self.port.clone();
            let ask = port
                .until(|wire| match wire.enabled.contains(&address) {
                    true => Some(Ok(wire.asks.get_mut(&address)?.pop_front()?)),
                    false => Some(Err(EndpointError::Disabled)),
                })
                .await?;
            self.port.0.borrow_mut().done(&ask, 0, &[]);
            self.left = ask.data;
        }
        // Up to the packet that is not full, or as much as there is room for.
        let len = self.left.len().min(out.len() / packet * packet);
        if len == 0 && !self.left.is_empty() {
            return Err(EndpointError::BufferOverflow);
        }
        out[..len].copy_from_slice(&self.left[..len]);
        self.left.drain(..len);
        Ok(len)
    }
}

impl Driver<'static> for Port {
    type EndpointOut = End;
    type EndpointIn = End;
    type Bus = Self;

    fn max_speed(&self) -> Speed {
        Speed::High
    }
    fn alloc_endpoint_out(&mut self, asked: &EndpointConfig) -> Result<End, EndpointAllocError> {
        self.alloc(asked, Direction::Out)
    }
    fn alloc_endpoint_in(&mut self, asked: &EndpointConfig) -> Result<End, EndpointAllocError> {
        self.alloc(asked, Direction::In)
    }
    fn start(self, _: u16) -> Self {
        self
    }
}

impl Bus for Port {
    async fn enable(&mut self) {}
    async fn disable(&mut self) {}
    async fn poll(&mut self) -> Event {
        self.until(|wire| wire.events.pop_front()).await
    }
    fn control_max_packet_size(&self) -> usize {
        64
    }
    async fn control_data_out(&mut self, out: &mut [u8]) -> Result<usize, EndpointError> {
        let wire = self.0.borrow();
        let sent = wire.control.as_ref().map_or(&[][..], |ask| &ask.data);
        out[..sent.len()].copy_from_slice(sent);
        Ok(sent.len())
    }
    async fn control_data_in(&mut self, data: &[u8], _: bool) -> Result<(), EndpointDisabledError> {
        let mut wire = self.0.borrow_mut();
        if let Some(ask) = wire.control.take() {
            let len = data.len().min(ask.room);
            wire.done(&ask, 0, &data[..len]);
        }
        Ok(())
    }
    async fn control_accept(&mut self) {
        let mut wire = self.0.borrow_mut();
        if let Some(ask) = wire.control.take() {
            wire.done(&ask, 0, &[]);
        }
    }
    async fn control_reject(&mut self) {
        let mut wire = self.0.borrow_mut();
        if let Some(ask) = wire.control.take() {
            wire.done(&ask, REFUSED, &[]);
        }
    }
    async fn control_accept_set_address(&mut self, _: u8) {
        self.control_accept().await;
    }
    async fn endpoint_set_enabled(&mut self, address: EndpointAddress, enabled: bool) {
        let mut wire = self.0.borrow_mut();
        let address = address.into();
        wire.enabled.retain(|other| *other != address);
        if enabled {
            wire.enabled.push(address);
        }
    }
    fn endpoint_is_enabled(&mut self, address: EndpointAddress) -> bool {
        self.0.borrow().enabled.contains(&address.into())
    }
    async fn endpoint_set_stalled(&mut self, _: EndpointAddress, _: bool) {}
    fn endpoint_is_stalled(&mut self, _: EndpointAddress) -> bool {
        false
    }
    async fn remote_wakeup(&mut self) -> Result<(), Unsupported> {
        Err(Unsupported)
    }
}
