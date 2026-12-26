//! The webcam that a chip can be (`hs_uvc::webcam`), plugged into what reads webcams
//! (`hs_uvc::talk`), over a pretend bus: as an ESP32-P4 on the USB port of an ESP32-S31.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use embassy_futures::block_on;
use embassy_futures::select::{Either, select};
use embassy_futures::yield_now;
use embassy_usb::driver::{
    Bus, Direction, Driver, Endpoint, EndpointAddress, EndpointAllocError, EndpointConfig,
    EndpointDisabledError, EndpointError, EndpointIn, EndpointInfo, EndpointOut, Event, Speed,
    Unsupported,
};
use embassy_usb_driver::host::pipe::{
    Bulk, Control, Direction as Way, In, InOut, IsBulkOrInterrupt, IsControl, IsIn, IsOut, Type,
};
use embassy_usb_driver::host::{
    HostError, PipeError, SplitInfo, TimeoutConfig, UsbHostAllocator, UsbPipe,
};
use hs_film::{Kind, Reel};
use hs_uvc::offer::{Coding, Want};
use hs_uvc::talk::{ADDRESS, Agreed, BULK, Link, Reading, greet, source};
use hs_uvc::webcam::{Looks, Name, Source, run};
use hs_uvc::{Film, Got};

/// The packets of a high-speed bulk endpoint, and how many the device has room for.
const PACKET: usize = 512;
const WAITING: usize = 4;

/// What is on the wire.
#[derive(Default)]
struct Wire {
    events: VecDeque<Event>,
    /// Of the request that is being answered: what the host sent, and got.
    sent: Vec<u8>,
    answer: Option<Result<Vec<u8>, ()>>,
    /// Packets of the camera that the host has not taken.
    packets: VecDeque<Vec<u8>>,
    enabled: bool,
    transfers: usize,
}

#[derive(Clone, Default)]
struct Cable(Rc<RefCell<Wire>>);

async fn until<T>(mut look: impl FnMut() -> Option<T>) -> T {
    loop {
        if let Some(found) = look() {
            return found;
        }
        yield_now().await;
    }
}

struct End(EndpointInfo, Cable);

impl Endpoint for End {
    fn info(&self) -> EndpointInfo {
        self.0
    }
    async fn wait_enabled(&mut self) {
        until(|| self.1.0.borrow().enabled.then_some(())).await;
    }
    fn is_enabled(&self) -> bool {
        self.1.0.borrow().enabled
    }
    async fn set_stalled(&mut self, _: bool) {}
    fn is_stalled(&self) -> bool {
        false
    }
}

impl EndpointIn for End {
    async fn write_transfer(&mut self, bytes: &[u8], ends: bool) -> Result<(), EndpointError> {
        let mut packets: Vec<Vec<u8>> = bytes.chunks(PACKET).map(<[u8]>::to_vec).collect();
        if ends && bytes.len().is_multiple_of(PACKET) {
            packets.push(Vec::new());
        }
        for packet in packets {
            until(|| {
                let wire = self.1.0.borrow();
                (wire.packets.len() < WAITING || !wire.enabled).then_some(())
            })
            .await;
            let mut wire = self.1.0.borrow_mut();
            if !wire.enabled {
                return Err(EndpointError::Disabled);
            }
            wire.packets.push_back(packet);
        }
        Ok(())
    }
}

impl EndpointOut for End {
    async fn read_transfer(&mut self, _: &mut [u8]) -> Result<usize, EndpointError> {
        unreachable!()
    }
}

impl Driver<'static> for Cable {
    type EndpointOut = End;
    type EndpointIn = End;
    type Bus = Self;

    fn max_speed(&self) -> Speed {
        Speed::High
    }
    fn alloc_endpoint_out(&mut self, _: &EndpointConfig) -> Result<End, EndpointAllocError> {
        unreachable!()
    }
    fn alloc_endpoint_in(&mut self, asked: &EndpointConfig) -> Result<End, EndpointAllocError> {
        let address = EndpointAddress::from_parts(1, Direction::In);
        let info = EndpointInfo::new(address, asked.ep_type, PACKET as u16, asked.interval);
        Ok(End(info, self.clone()))
    }
    fn start(self, _: u16) -> Self {
        self
    }
}

impl Bus for Cable {
    async fn enable(&mut self) {}
    async fn disable(&mut self) {}
    async fn poll(&mut self) -> Event {
        until(|| self.0.borrow_mut().events.pop_front()).await
    }
    fn control_max_packet_size(&self) -> usize {
        64
    }
    async fn control_data_out(&mut self, out: &mut [u8]) -> Result<usize, EndpointError> {
        let sent = std::mem::take(&mut self.0.borrow_mut().sent);
        out[..sent.len()].copy_from_slice(&sent);
        Ok(sent.len())
    }
    async fn control_data_in(
        &mut self,
        bytes: &[u8],
        _: bool,
    ) -> Result<(), EndpointDisabledError> {
        self.0.borrow_mut().answer = Some(Ok(bytes.to_vec()));
        Ok(())
    }
    async fn control_accept(&mut self) {
        self.0.borrow_mut().answer = Some(Ok(Vec::new()));
    }
    async fn control_reject(&mut self) {
        self.0.borrow_mut().answer = Some(Err(()));
    }
    async fn control_accept_set_address(&mut self, address: u8) {
        assert_eq!(address, ADDRESS);
        self.control_accept().await;
    }
    async fn endpoint_set_enabled(&mut self, _: EndpointAddress, enabled: bool) {
        self.0.borrow_mut().enabled = enabled;
    }
    fn endpoint_is_enabled(&mut self, _: EndpointAddress) -> bool {
        self.0.borrow().enabled
    }
    async fn endpoint_set_stalled(&mut self, _: EndpointAddress, _: bool) {}
    fn endpoint_is_stalled(&mut self, _: EndpointAddress) -> bool {
        false
    }
    async fn remote_wakeup(&mut self) -> Result<(), Unsupported> {
        Err(Unsupported)
    }
}

impl Cable {
    async fn control(&self, setup: &[u8; 8], sent: &[u8]) -> Result<Vec<u8>, PipeError> {
        {
            let mut wire = self.0.borrow_mut();
            (wire.sent, wire.answer) = (sent.to_vec(), None);
            wire.events.push_back(Event::Setup(*setup));
        }
        let answer = until(|| self.0.borrow_mut().answer.take()).await;
        answer.map_err(|()| PipeError::Stall)
    }
}

impl UsbHostAllocator<'static> for Cable {
    type Pipe<T: Type, D: Way> = Self;
    fn alloc_pipe<T: Type, D: Way>(
        &self,
        _: u8,
        _: &EndpointInfo,
        _: Option<SplitInfo>,
    ) -> Result<Self, HostError> {
        Ok(self.clone())
    }
}

impl<T: Type, D: Way> UsbPipe<T, D> for Cable {
    async fn control_in(&mut self, setup: &[u8; 8], out: &mut [u8]) -> Result<usize, PipeError>
    where
        T: IsControl,
        D: IsIn,
    {
        let bytes = self.control(setup, &[]).await?;
        out[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
    async fn control_out(&mut self, setup: &[u8; 8], bytes: &[u8]) -> Result<(), PipeError>
    where
        T: IsControl,
        D: IsOut,
    {
        self.control(setup, bytes).await.map(|_| ())
    }
    async fn request_in(&mut self, out: &mut [u8]) -> Result<usize, PipeError>
    where
        D: IsIn,
    {
        assert!(out.len().is_multiple_of(PACKET), "a packet would not fit");
        self.0.borrow_mut().transfers += 1;
        let mut len = 0;
        while len < out.len() {
            let packet = until(|| self.0.borrow_mut().packets.pop_front()).await;
            out[len..][..packet.len()].copy_from_slice(&packet);
            len += packet.len();
            if packet.len() < PACKET {
                break;
            }
        }
        Ok(len)
    }
    async fn request_out(&mut self, _: &[u8], _: bool) -> Result<(), PipeError>
    where
        D: IsOut,
    {
        unreachable!()
    }
    fn set_timeout(&mut self, _: TimeoutConfig)
    where
        T: IsControl,
    {
    }
    fn reset_data_toggle(&mut self)
    where
        T: IsBulkOrInterrupt,
    {
    }
}

/// What makes the film: a picture for every 35 ms that go by, unless nobody asked for one in
/// the last second.
struct Sensor {
    needed: Cell<u64>,
    reel: RefCell<Reel>,
    ms: Cell<u64>,
    /// How many needed no other.
    keys: Cell<u32>,
    length: fn(u32) -> usize,
}

impl Sensor {
    fn new(length: fn(u32) -> usize) -> Self {
        Self {
            needed: Cell::new(0),
            reel: RefCell::new(Reel::new(4 << 20)),
            ms: Cell::new(0),
            keys: Cell::new(0),
            length,
        }
    }
    /// The picture that was made at this time.
    fn picture(&self, ms: u64, kind: Kind) -> Vec<u8> {
        let mut bytes = match kind {
            Kind::Key => vec![0, 0, 0, 1, 0x67, 1, 2, 0, 0, 1, 0x68, 3, 0, 0, 1, 0x65],
            _ => vec![0, 0, 0, 1, 0x41],
        };
        let length = (self.length)(ms as u32).max(bytes.len() + 8);
        bytes.extend((ms + (1 << 40)).to_be_bytes().map(|byte| byte | 0x40));
        while bytes.len() < length {
            bytes.push((bytes.len() * 7 + ms as usize) as u8 | 4);
        }
        bytes
    }
    fn go_on(&self, ms: u64) {
        for _ in 0..ms {
            self.ms.set(self.ms.get() + 1);
            let is_needed = self.ms.get() < self.needed.get() + 1000;
            if self.ms.get().is_multiple_of(35) && is_needed {
                let mut reel = self.reel.borrow_mut();
                let is_key = reel.wants_key() || reel.newest().is_none();
                let kind = if is_key { Kind::Key } else { Kind::Follows };
                self.keys.set(self.keys.get() + u32::from(is_key));
                let bytes = self.picture(self.ms.get(), kind);
                reel.push(kind, self.ms.get(), bytes);
            }
        }
    }
}

impl Source for Sensor {
    fn after(&self, last: Option<u32>) -> Option<hs_film::Frame> {
        self.needed.set(self.ms.get());
        self.reel.borrow_mut().after(last)
    }
    fn want_key(&self) {
        self.reel.borrow_mut().want_key();
    }
    fn now(&self) -> u64 {
        self.ms.get()
    }
    async fn pause(&self) {
        yield_now().await;
    }
}

const WANT: Want = Want {
    film: (1920, 1080),
    jpeg: (1280, 720),
    rate: 30,
};
const LOOKS: Looks = Looks {
    width: 1920,
    height: 1080,
    a_second: 28,
};
const NAME: Name = Name {
    numbers: (0x1209, 1),
    maker: "Home Secure",
    product: "Camera",
};

/// A host with the camera plugged in, as `firmware/src/usb_camera.rs` has it.
struct Host {
    cable: Cable,
    link: Link<Cable>,
    agreed: Agreed,
    film: Film,
    reading: Reading,
    buffer: Vec<u8>,
}

impl Host {
    async fn plug(cable: &Cable) -> Self {
        cable
            .0
            .borrow_mut()
            .events
            .push_back(Event::Reset(Speed::High));
        let greeted = greet(cable, Speed::High, async |_| yield_now().await).await;
        let mut link = greeted.unwrap();
        let agreed = link.agree(&WANT).await.unwrap();
        Self {
            cable: cable.clone(),
            link,
            agreed,
            film: Film::new(agreed.way.coding, 1 << 20),
            reading: Reading::new(&agreed),
            buffer: vec![0; BULK],
        }
    }
    /// The pictures of one transfer.
    async fn read(&mut self) -> Vec<Got> {
        let asked = self.reading.ask();
        let pipe = &mut self.cable;
        let request = UsbPipe::<Bulk, In>::request_in(pipe, &mut self.buffer[..asked]);
        let len = request.await.unwrap();
        let mut all = Vec::new();
        self.reading
            .take(&self.buffer[..len], &mut self.film, |got| {
                all.extend((got != Got::Nothing).then_some(got));
            });
        all
    }
}

/// Runs the camera, the time and the host, until the host is done.
fn together<T>(sensor: &Sensor, host: impl AsyncFnOnce(Cable) -> T) -> T {
    let cable = Cable::default();
    let time = async {
        let mut turn = 0u32;
        loop {
            turn += 1;
            if turn.is_multiple_of(20) {
                sensor.go_on(1);
            }
            yield_now().await;
        }
    };
    let camera = run(cable.clone(), NAME, LOOKS, sensor);
    let both = async {
        match select(camera, time).await {
            Either::First(never) => never,
            Either::Second(never) => never,
        }
    };
    block_on(async {
        match select(both, host(cable)).await {
            Either::First(never) => never,
            Either::Second(done) => done,
        }
    })
}

#[test]
fn it_is_a_camera_that_the_other_side_takes() {
    // Of every length there is around the size of a packet, and then large ones.
    let sensor = Sensor::new(|ms| match ms / 35 {
        n @ 0..1100 => n as usize,
        n => 20_000 + (n as usize * 977) % 130_000,
    });
    together(&sensor, async |cable| {
        let mut host = Host::plug(&cable).await;
        let way = host.agreed.way;
        assert_eq!(
            (way.coding, way.width, way.height, way.interval),
            (Coding::H264, 1920, 1080, 357_142)
        );
        assert!(!host.agreed.setting.isochronous);
        // By its driver a computer knows what this is; `source` says how it is read.
        assert_eq!(source(&host.agreed.setting).max_packet_size, 512);

        let (mut last, mut seen, mut bytes) = (0, 0, 0);
        while seen < 1500 {
            for got in host.read().await {
                // The first may have begun before anybody read.
                let Got::Picture(kind, picture) = got else {
                    assert_eq!((got, seen), (Got::Lost, 0));
                    continue;
                };
                let at = picture.len().min(if kind == Kind::Key { 24 } else { 13 });
                let number = u64::from_be_bytes(picture[at - 8..at].try_into().unwrap());
                let ms = sensor.ms.get();
                // It is the one that was made, whole, and right after the last.
                let when = (1..=ms / 35)
                    .rev()
                    .map(|n| n * 35)
                    .find(|when| {
                        (when + (1 << 40)).to_be_bytes().map(|b| b | 0x40) == number.to_be_bytes()
                            && sensor.picture(*when, kind) == picture
                    })
                    .expect("one that was made");
                assert!(seen == 0 || when == last + 35, "{last} {when}");
                assert!(ms - when < 100, "{when} at {ms}");
                (last, seen, bytes) = (when, seen + 1, bytes + picture.len());
            }
        }
        // Few enough transfers: whoever reads is woken for each.
        let transfers = cable.0.borrow().transfers;
        assert!(
            transfers < 3 * seen + bytes / 8000,
            "{transfers} for {bytes}"
        );
    });
    // One every two seconds, for whoever does not ask.
    let (keys, seconds) = (sensor.keys.get(), sensor.ms.get() as u32 / 1000);
    assert!(
        (seconds / 3..seconds).contains(&keys),
        "{keys} in {seconds} s"
    );
}

/// The next picture that needs no other, and when it came.
async fn next_key(host: &mut Host, sensor: &Sensor) -> u64 {
    loop {
        for got in host.read().await {
            if matches!(got, Got::Picture(Kind::Key, _)) {
                return sensor.ms.get();
            }
        }
    }
}

#[test]
fn a_picture_that_needs_no_other_comes_when_it_is_asked_for() {
    let sensor = Sensor::new(|_| 9000);
    together(&sensor, async |cable| {
        let mut host = Host::plug(&cable).await;
        next_key(&mut host, &sensor).await;
        for _ in 0..20 {
            let asked = sensor.ms.get();
            let agreed = host.agreed;
            host.link.key_frame(&agreed).await.unwrap();
            let came = next_key(&mut host, &sensor).await;
            assert!(came - asked < 120, "{asked} {came}");
        }
    });
}

#[test]
fn nothing_old_comes_after_a_pause_or_when_it_is_plugged_in_again() {
    let sensor = Sensor::new(|_| 3000);
    together(&sensor, async |cable| {
        let mut host = Host::plug(&cable).await;
        next_key(&mut host, &sensor).await;
        for again in [false, true, false, true] {
            // Nobody reads for a while. Before the sensor rests it makes one that needs no
            // other, for somebody else.
            let since = sensor.ms.get();
            until(|| (sensor.ms.get() > since + 300).then_some(())).await;
            sensor.want_key();
            until(|| (sensor.ms.get() > since + 5000).then_some(())).await;
            host = if again {
                {
                    let mut wire = cable.0.borrow_mut();
                    wire.enabled = false;
                    wire.packets.clear();
                }
                Host::plug(&cable).await
            } else {
                let agreed = host.agreed;
                host.link.rest(&agreed).await.unwrap();
                let agreed = host.link.agree(&WANT).await.unwrap();
                Host {
                    film: Film::new(agreed.way.coding, 1 << 20),
                    reading: Reading::new(&agreed),
                    ..host
                }
            };
            // The film goes on with one that needs no other, and all are new. What was under
            // way when they stopped is not shown.
            let (mut seen, mut has_key) = (0, false);
            while seen < 20 {
                for got in host.read().await {
                    let Got::Picture(kind, bytes) = got else {
                        continue;
                    };
                    let now = sensor.ms.get() / 35 * 35;
                    let is_new = (0..10).any(|n| bytes == sensor.picture(now - n * 35, kind));
                    has_key |= kind == Kind::Key;
                    assert!(is_new && has_key, "one of before: {kind:?}");
                    seen += 1;
                }
            }
        }
    });
}

#[test]
fn it_takes_nothing_else_for_a_request() {
    let sensor = Sensor::new(|_| 100);
    together(&sensor, async |cable| {
        let host = Host::plug(&cable).await;
        let mut pipe = cable.clone();
        let interface = host.link.camera.streams[0].interface;
        for (kind, request, value, index) in [
            (0x21, 1, 0x0700, 0),
            (0x21, 1, 0x0900, interface),
            (0x21, 5, 0x0700, interface),
            (0x21, 1, 0x0700, 7),
            (0x41, 1, 0x0700, interface),
        ] {
            let [low, high] = u16::to_le_bytes(value);
            let setup = [kind, request, low, high, index, 0, 1, 0];
            let sent = UsbPipe::<Control, InOut>::control_out(&mut pipe, &setup, &[1]).await;
            assert_eq!(sent, Err(PipeError::Stall), "{setup:?}");
        }
    });
}
