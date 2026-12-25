//! Pretend cameras on a pretend bus, set up and agreed with as on a chip.

use std::cell::RefCell;
use std::pin::pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use embassy_usb_driver::host::pipe::{Direction, IsControl, IsIn, IsOut, Type};
use embassy_usb_driver::host::{HostError, PipeError, SplitInfo, UsbHostAllocator, UsbPipe};
use embassy_usb_driver::{EndpointInfo, Speed};
use hs_uvc::offer::{Coding, Want, read, ways};
use hs_uvc::talk::{Fault, greet, source};

const H264: &[u8] = b"H264\x00\x00\x10\x00\x80\x00\x00\xaa\x00\x38\x9b\x71";
const WANT: Want = Want {
    film: (1920, 1080),
    jpeg: (1280, 720),
    rate: 30,
};

struct Sized(u8, u16, u16, &'static [u32]);

/// The descriptors of a stream: an interface with its formats, and an endpoint for each
/// setting.
fn stream(interface: u8, formats: &[(u8, u8, &[Sized])], settings: &[(u8, u16)]) -> Vec<u8> {
    let mut out = vec![9, 4, interface, 0, 0, 14, 2, 0, 0];
    out.extend([
        14,
        0x24,
        1,
        formats.len() as u8,
        0,
        0,
        0x80 | interface,
        0,
        3,
        0,
        0,
        0,
        1,
        0,
    ]);
    for (index, kind, sizes) in formats {
        match kind {
            0x06 => out.extend([11, 0x24, 6, *index, sizes.len() as u8, 1, 1, 0, 0, 0, 0]),
            0x10 => {
                out.extend([28, 0x24, 0x10, *index, sizes.len() as u8]);
                out.extend(H264);
                out.extend([16, 1, 0, 0, 0, 0, 1]);
            }
            _ => {
                out.extend([27, 0x24, 4, *index, sizes.len() as u8]);
                out.extend(b"YUY2\x00\x00\x10\x00\x80\x00\x00\xaa\x00\x38\x9b\x71");
                out.extend([16, 1, 0, 0, 0, 0]);
            }
        }
        for Sized(size, wide, high, intervals) in *sizes {
            out.extend([26 + 4 * intervals.len() as u8, 0x24, kind + 1, *size, 0]);
            out.extend(wide.to_le_bytes());
            out.extend(high.to_le_bytes());
            out.extend([0; 8]);
            if *kind == 0x10 {
                out.extend(intervals[0].to_le_bytes());
                out.push(intervals.len() as u8);
                out.extend([0; 4]);
            } else {
                out.extend([0; 4]);
                out.extend(intervals[0].to_le_bytes());
                out.push(intervals.len() as u8);
            }
            out.extend(intervals.iter().flat_map(|i| i.to_le_bytes()));
        }
    }
    for (alternate, (kind, size)) in (1u8..).zip(settings) {
        if *kind == 5 {
            out.extend([9, 4, interface, alternate, 1, 14, 2, 0, 0]);
        }
        out.extend([
            7,
            5,
            0x80 | interface,
            *kind,
            size.to_le_bytes()[0],
            size.to_le_bytes()[1],
            1,
        ]);
    }
    out
}

fn configuration(version: u16, streams: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![9, 2, 0, 0, 1 + streams.len() as u8, 1, 0, 0x80, 250];
    out.extend([8, 11, 0, 2, 14, 3, 0, 0]);
    out.extend([9, 4, 0, 0, 1, 14, 1, 0, 0]);
    out.extend([
        13,
        0x24,
        1,
        version.to_le_bytes()[0],
        version.to_le_bytes()[1],
    ]);
    out.extend([0; 8]);
    // Its button: an endpoint that has nothing to do with pictures.
    out.extend([7, 5, 0x87, 3, 16, 0, 8]);
    out.extend(streams.iter().flatten());
    // A microphone.
    out.extend([
        9, 4, 9, 0, 1, 1, 2, 0, 0, 7, 0x24, 6, 1, 1, 1, 1, 7, 5, 0x89, 5, 100, 0, 4,
    ]);
    let len = (out.len() as u16).to_le_bytes();
    (out[2], out[3]) = (len[0], len[1]);
    out
}

const USUAL: &[u32] = &[333_333, 400_000, 666_666];

/// As ELP's: one stream with JPEGs and raw pictures, and another with H.264.
fn elp() -> Vec<u8> {
    configuration(
        0x100,
        &[
            stream(
                1,
                &[
                    (
                        1,
                        0x06,
                        &[
                            Sized(1, 1920, 1080, USUAL),
                            Sized(2, 1280, 720, USUAL),
                            Sized(3, 640, 480, USUAL),
                        ],
                    ),
                    (2, 0x04, &[Sized(1, 640, 480, USUAL)]),
                ],
                &[(5, 192), (5, 512), (5, 1024), (5, 0x0b00), (5, 0x1400)],
            ),
            stream(
                2,
                &[(
                    1,
                    0x10,
                    &[
                        Sized(1, 640, 480, USUAL),
                        Sized(2, 1920, 1080, USUAL),
                        Sized(3, 1280, 720, USUAL),
                    ],
                )],
                &[(5, 192), (5, 512), (5, 1024), (5, 0x1400)],
            ),
        ],
    )
}

/// What a pretend camera does with what it is asked.
#[derive(Debug)]
struct Pretend {
    configuration: Vec<u8>,
    /// How many bytes at a time it says that it needs, for a stream and a size.
    payload: fn(u8, u8) -> u32,
    /// How much of an answer it gives to what it is to send.
    answers: usize,
    log: Vec<String>,
    asked: Vec<u8>,
    address: u8,
    slow: u32,
    gone: bool,
}

#[derive(Clone)]
struct Bus(Rc<RefCell<Pretend>>);
#[derive(Debug)]
struct Pipe(Rc<RefCell<Pretend>>, u8);

impl<'d> UsbHostAllocator<'d> for Bus {
    type Pipe<T: Type, D: Direction> = Pipe;
    fn alloc_pipe<T: Type, D: Direction>(
        &self,
        address: u8,
        _: &EndpointInfo,
        _: Option<SplitInfo>,
    ) -> Result<Pipe, HostError> {
        Ok(Pipe(self.0.clone(), address))
    }
}

impl<T: Type, D: Direction> UsbPipe<T, D> for Pipe {
    async fn control_in(&mut self, setup: &[u8; 8], out: &mut [u8]) -> Result<usize, PipeError>
    where
        T: IsControl,
        D: IsIn,
    {
        let me = self.0.borrow();
        assert_eq!(self.1, me.address);
        assert_eq!(
            usize::from(u16::from_le_bytes([setup[6], setup[7]])),
            out.len()
        );
        if me.gone {
            return Err(PipeError::Disconnected);
        }
        let bytes = match (setup[0], setup[1], setup[3]) {
            (0x80, 6, 2) => me.configuration.clone(),
            (0xa1, 0x81, 1) => {
                let mut answer = me.asked.clone();
                let payload = (me.payload)(setup[4], answer[3]);
                answer[22..26].copy_from_slice(&payload.to_le_bytes());
                answer.truncate(me.answers);
                answer
            }
            _ => return Err(PipeError::Stall),
        };
        let len = bytes.len().min(out.len());
        out[..len].copy_from_slice(&bytes[..len]);
        Ok(len)
    }

    async fn control_out(&mut self, setup: &[u8; 8], bytes: &[u8]) -> Result<(), PipeError>
    where
        T: IsControl,
        D: IsOut,
    {
        let mut me = self.0.borrow_mut();
        assert_eq!(self.1, me.address);
        match (setup[0], setup[1], setup[3]) {
            (0, 5, _) if me.slow > 0 => {
                me.slow -= 1;
                return Err(PipeError::Timeout);
            }
            (0, 5, _) => me.address = setup[2],
            (0, 9, _) => me.log.push(format!("configuration {}", setup[2])),
            (1, 11, _) => me
                .log
                .push(format!("interface {} to {}", setup[4], setup[2])),
            (0x21, 1, 1) => me.asked = bytes.to_vec(),
            (0x21, 1, 2) => me
                .log
                .push(format!("commit {} {} of {}", bytes[2], bytes[3], setup[4])),
            (0x21, 1, 7) => me.log.push("key frame".into()),
            other => panic!("{other:?}"),
        }
        Ok(())
    }

    async fn request_in(&mut self, _: &mut [u8]) -> Result<usize, PipeError>
    where
        D: IsIn,
    {
        unreachable!()
    }

    async fn request_out(&mut self, _: &[u8], _: bool) -> Result<(), PipeError>
    where
        D: IsOut,
    {
        unreachable!()
    }

    fn set_timeout(&mut self, _: embassy_usb_driver::host::TimeoutConfig)
    where
        T: IsControl,
    {
    }

    fn reset_data_toggle(&mut self)
    where
        T: embassy_usb_driver::host::pipe::IsBulkOrInterrupt,
    {
    }
}

fn now<T>(future: impl Future<Output = T>) -> T {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("nothing here waits"),
    }
}

fn plug(configuration: Vec<u8>, payload: fn(u8, u8) -> u32) -> Bus {
    Bus(Rc::new(RefCell::new(Pretend {
        configuration,
        payload,
        answers: 26,
        log: Vec::new(),
        asked: Vec::new(),
        address: 0,
        slow: 2,
        gone: false,
    })))
}

#[test]
fn h264_is_chosen_where_there_is_some() {
    let bus = plug(elp(), |_, size| if size == 2 { 1000 } else { 400 });
    let mut link = now(greet(&bus, Speed::High, async |_| ())).unwrap();
    let agreed = now(link.agree(&WANT)).unwrap();
    assert_eq!(
        (agreed.way.coding, agreed.way.width, agreed.way.height),
        (Coding::H264, 1920, 1080)
    );
    assert_eq!((agreed.way.interval, agreed.payload), (333_333, 1000));
    assert_eq!((agreed.setting.alternate, agreed.setting.packet), (3, 1024));
    let info = source(&agreed.setting);
    assert_eq!(
        (
            info.max_packet_size,
            info.additional_transactions,
            u8::from(info.addr)
        ),
        (1024, 0, 0x82)
    );
    now(link.key_frame(&agreed)).unwrap();
    assert_eq!(
        bus.0.borrow().log,
        [
            "configuration 1",
            "interface 2 to 0",
            "commit 1 2 of 2",
            "interface 2 to 3",
            "key frame"
        ]
    );
}

#[test]
fn a_camera_that_needs_too_much_is_asked_for_less() {
    // H.264 needs more than any setting has, and so does the larger JPEG.
    let bus = plug(elp(), |interface, size| match (interface, size) {
        (2, _) | (1, 2) => 4000,
        _ => 3000,
    });
    let mut link = now(greet(&bus, Speed::High, async |_| ())).unwrap();
    let agreed = now(link.agree(&WANT)).unwrap();
    assert_eq!((agreed.way.coding, agreed.way.width), (Coding::Jpeg, 640));
    // Three packets of 1024 at a time.
    assert_eq!(
        (
            agreed.setting.packet,
            agreed.setting.more,
            agreed.setting.room()
        ),
        (1024, 2, 3072)
    );
    // One that does not say how much gets what there is.
    let bus = plug(elp(), |_, _| 0);
    let mut link = now(greet(&bus, Speed::High, async |_| ())).unwrap();
    assert_eq!(now(link.agree(&WANT)).unwrap().setting.room(), 3072);
}

#[test]
fn what_is_no_use_is_said_to_be_none() {
    let raw = configuration(
        0x110,
        &[stream(
            1,
            &[(1, 0x04, &[Sized(1, 640, 480, USUAL)])],
            &[(5, 1024)],
        )],
    );
    assert_eq!(
        now(greet(&plug(raw, |_, _| 9), Speed::High, async |_| ())).unwrap_err(),
        Fault::NoCamera
    );
    assert_eq!(
        now(greet(&plug(elp(), |_, _| 9), Speed::Full, async |_| ())).unwrap_err(),
        Fault::Slow
    );
    let bus = plug(elp(), |_, _| 9);
    bus.0.borrow_mut().answers = 10;
    let mut link = now(greet(&bus, Speed::High, async |_| ())).unwrap();
    assert_eq!(now(link.agree(&WANT)).unwrap_err(), Fault::NoWay);
    let bus = plug(elp(), |_, _| 9);
    let mut link = now(greet(&bus, Speed::High, async |_| ())).unwrap();
    bus.0.borrow_mut().gone = true;
    assert_eq!(now(link.agree(&WANT)).unwrap_err(), Fault::Gone);
}

#[test]
fn a_bulk_camera_with_any_interval() {
    // Between two intervals, all are fine: 0 of them listed.
    let mut one = stream(
        1,
        &[(3, 0x06, &[Sized(7, 1280, 720, &[333_333])])],
        &[(2, 512)],
    );
    let at = one.windows(3).position(|w| w == [30, 0x24, 7]).unwrap();
    one[at] = 38;
    one[at + 25] = 0;
    one.splice(
        at + 26..at + 30,
        [160_000u32, 2_000_000, 1]
            .iter()
            .flat_map(|i| i.to_le_bytes()),
    );
    let camera = read(&configuration(0x150, &[one.clone()])).unwrap();
    assert_eq!(
        camera.streams[0].formats[0].sizes[0].intervals[..3],
        [160_000, 333_333, 400_000]
    );
    let bus = plug(configuration(0x150, &[one]), |_, _| 30_000);
    bus.0.borrow_mut().answers = 48;
    let mut link = now(greet(&bus, Speed::High, async |_| ())).unwrap();
    let agreed = now(link.agree(&WANT)).unwrap();
    assert!(!agreed.setting.isochronous && agreed.way.interval == 333_333);
    assert_eq!(bus.0.borrow().log.len(), 3, "it has one setting only");
}

#[test]
fn whatever_a_camera_says_it_ends() {
    let good = elp();
    for cut in 0..good.len() {
        if let Some(camera) = read(&good[..cut]) {
            ways(&camera, &WANT);
        }
    }
    let mut random = 3u32;
    for _ in 0..30_000 {
        let mut bad = good.clone();
        for _ in 0..4 {
            random = random.wrapping_mul(1_103_515_245).wrapping_add(12345);
            let at = (random >> 8) as usize % bad.len();
            bad[at] = (random >> 24) as u8;
        }
        if let Some(camera) = read(&bad) {
            assert!(camera.streams.iter().all(|s| s.settings.len() <= 40));
            ways(&camera, &WANT);
        }
    }
}
