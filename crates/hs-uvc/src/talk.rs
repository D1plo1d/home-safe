//! Setting a camera up, and agreeing with it on what it is to send (USB 2.0, 9.4; UVC 1.5,
//! 4.3.1.1).

use alloc::vec;
use alloc::vec::Vec;

use embassy_usb_driver::host::pipe::{Control, InOut};
use embassy_usb_driver::host::{HostError, PipeError, UsbHostAllocator, UsbPipe};
use embassy_usb_driver::{
    Direction, EndpointAddress, EndpointInfo, EndpointInterval, EndpointType, Speed,
};

use crate::offer::{Camera, Setting, Want, Way, read, setting, ways};
use crate::{Film, Got};

/// Why there is no picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// It did not answer as it should.
    Usb,
    /// It is gone.
    Gone,
    /// It is not a camera, or none that compresses its pictures.
    NoCamera,
    /// It is one, and would do nothing that is of use here.
    NoWay,
    /// It is not a high-speed device.
    Slow,
}

impl From<PipeError> for Fault {
    fn from(error: PipeError) -> Self {
        match error {
            PipeError::Disconnected => Self::Gone,
            _ => Self::Usb,
        }
    }
}

impl From<HostError> for Fault {
    fn from(error: HostError) -> Self {
        match error {
            HostError::PipeError(error) => error.into(),
            _ => Self::Usb,
        }
    }
}

/// What it is called on the bus, where it is alone.
pub const ADDRESS: u8 = 1;
/// Longer than any camera's.
const LONGEST: usize = 16 * 1024;

const SET_CUR: u8 = 0x01;
const GET_CUR: u8 = 0x81;
const PROBE: u8 = 1;
const COMMIT: u8 = 2;
const KEY_FRAME: u8 = 7;

/// A camera that has been set up.
#[derive(Debug)]
pub struct Link<P> {
    pipe: P,
    /// What it can do.
    pub camera: Camera,
}

/// What a camera will send from now on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Agreed {
    /// Which pictures.
    pub way: Way,
    /// Where they come from.
    pub setting: Setting,
    /// The most bytes at a time, with their head. 0 if it did not say.
    pub payload: u32,
}

const fn endpoint(packet: u16) -> EndpointInfo {
    let address = EndpointAddress::from_parts(0, Direction::Out);
    let interval = EndpointInterval::NONE;
    EndpointInfo::new(address, EndpointType::Control, packet, interval)
}

/// A request: what kind, which, about what, to what, and how many bytes go with it.
const fn setup(kind: u8, request: u8, value: u16, index: u16, len: u16) -> [u8; 8] {
    let (value, index, len) = (value.to_le_bytes(), index.to_le_bytes(), len.to_le_bytes());
    [
        kind, request, value[0], value[1], index[0], index[1], len[0], len[1],
    ]
}

/// Sets up the camera that was just plugged in. `pause` waits for so many milliseconds.
pub async fn greet<'d, A: UsbHostAllocator<'d>>(
    allocator: &A,
    speed: Speed,
    pause: impl AsyncFn(u32),
) -> Result<Link<A::Pipe<Control, InOut>>, Fault> {
    if speed != Speed::High {
        return Err(Fault::Slow);
    }
    // At high speed every device's first endpoint takes 64 bytes.
    {
        let mut pipe = allocator.alloc_pipe::<Control, InOut>(0, &endpoint(64), None)?;
        let set_address = setup(0, 5, ADDRESS.into(), 0, 0);
        let mut again = 0;
        while let Err(error) = pipe.control_out(&set_address, &[]).await {
            // Some take their time after they were plugged in.
            again += 1;
            if again == 5 || error == PipeError::Disconnected {
                return Err(error.into());
            }
            pause(100).await;
        }
    }
    pause(10).await;
    let mut pipe = allocator.alloc_pipe::<Control, InOut>(ADDRESS, &endpoint(64), None)?;
    // Some want to have been asked for this first. It says nothing that is needed.
    let mut device = [0; 18];
    let _ = pipe
        .control_in(&setup(0x80, 6, 0x100, 0, 18), &mut device)
        .await;
    let mut head = [0; 9];
    if pipe
        .control_in(&setup(0x80, 6, 0x200, 0, 9), &mut head)
        .await?
        < 9
    {
        return Err(Fault::Usb);
    }
    let len = u16::from_le_bytes([head[2], head[3]]);
    let mut all = vec![0; usize::from(len).min(LONGEST)];
    let len = all.len() as u16;
    let got = pipe
        .control_in(&setup(0x80, 6, 0x200, 0, len), &mut all)
        .await?;
    let camera = read(all.get(..got).ok_or(Fault::Usb)?).ok_or(Fault::NoCamera)?;
    let configure = setup(0, 9, camera.configuration.into(), 0, 0);
    pipe.control_out(&configure, &[]).await?;
    Ok(Link { pipe, camera })
}

/// What the camera and the host tell each other about a way of sending.
fn question(way: &Way, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    // The interval is to stay as it is, and the camera decides about the rest.
    out[0] = 1;
    out[2] = way.format;
    out[3] = way.size;
    out[4..8].copy_from_slice(&way.interval.to_le_bytes());
    out
}

impl<P: UsbPipe<Control, InOut>> Link<P> {
    async fn set(&mut self, interface: u8, what: u8, bytes: &[u8]) -> Result<(), Fault> {
        let value = u16::from(what) << 8;
        let head = setup(0x21, SET_CUR, value, interface.into(), bytes.len() as u16);
        Ok(self.pipe.control_out(&head, bytes).await?)
    }

    /// Which of an interface's settings is used from now on.
    async fn turn(&mut self, interface: u8, alternate: u8) -> Result<(), Fault> {
        let head = setup(1, 11, alternate.into(), interface.into(), 0);
        Ok(self.pipe.control_out(&head, &[]).await?)
    }

    /// Has the camera send the best that it can and that is wanted. The pipe to read it from
    /// has to be there right after.
    pub async fn agree(&mut self, want: &Want) -> Result<Agreed, Fault> {
        let len = match self.camera.version {
            0..0x0110 => 26,
            0x0110..0x0150 => 34,
            _ => 48,
        };
        for way in ways(&self.camera, want) {
            match self.try_way(&way, len).await {
                Ok(Some(agreed)) => return Ok(agreed),
                Err(Fault::Gone) => return Err(Fault::Gone),
                // It does not do what it offers, or needs more room than there is.
                Ok(None) | Err(_) => {}
            }
        }
        Err(Fault::NoWay)
    }

    async fn try_way(&mut self, way: &Way, len: usize) -> Result<Option<Agreed>, Fault> {
        let Some(stream) = self.camera.streams.get(way.stream) else {
            return Ok(None);
        };
        let interface = stream.interface;
        self.turn(interface, 0).await?;
        self.set(interface, PROBE, &question(way, len)).await?;
        let mut answer = vec![0; len];
        let head = setup(
            0xa1,
            GET_CUR,
            u16::from(PROBE) << 8,
            interface.into(),
            len as u16,
        );
        let got = self.pipe.control_in(&head, &mut answer).await?;
        if got < 26 || (answer[2], answer[3]) != (way.format, way.size) {
            return Ok(None);
        }
        let word = |at: usize| {
            u32::from_le_bytes([answer[at], answer[at + 1], answer[at + 2], answer[at + 3]])
        };
        let payload = word(22);
        let stream = &self.camera.streams[way.stream];
        let Some(setting) = setting(stream, payload) else {
            return Ok(None);
        };
        let interval = if word(4) == 0 { way.interval } else { word(4) };
        // As it answered, and no longer than it answered.
        answer.truncate(got);
        self.set(interface, COMMIT, &answer).await?;
        if setting.isochronous {
            self.turn(interface, setting.alternate).await?;
        }
        Ok(Some(Agreed {
            way: Way { interval, ..*way },
            setting,
            payload,
        }))
    }

    /// Has the camera send nothing, until the next [`Link::agree`].
    pub async fn rest(&mut self, agreed: &Agreed) -> Result<(), Fault> {
        if agreed.setting.isochronous {
            let interface = self.camera.streams[agreed.way.stream].interface;
            return self.turn(interface, 0).await;
        }
        // There is no other setting. This has it begin with a new transfer.
        let head = setup(2, 1, 0, agreed.setting.endpoint.into(), 0);
        Ok(self.pipe.control_out(&head, &[]).await?)
    }

    /// Asks for a picture that needs no other. Not every camera can be asked; those that
    /// cannot send one every few seconds anyway.
    pub async fn key_frame(&mut self, agreed: &Agreed) -> Result<(), Fault> {
        let interface = self.camera.streams[agreed.way.stream].interface;
        self.set(interface, KEY_FRAME, &[1]).await
    }
}

/// The endpoint that an agreed way comes from, for allocating its pipe.
pub fn source(setting: &Setting) -> EndpointInfo {
    let address = EndpointAddress::from(setting.endpoint);
    let kind = if setting.isochronous {
        EndpointType::Isochronous
    } else {
        EndpointType::Bulk
    };
    let interval = EndpointInterval::from_microframes(1 << (setting.interval - 1).min(15));
    let mut info = EndpointInfo::new(address, kind, setting.packet, interval);
    info.additional_transactions = if setting.isochronous { setting.more } else { 0 };
    info
}

/// The most that is taken for one transfer from a bulk endpoint.
pub const BULK: usize = 16 * 1024;

/// How to read a camera that sends whenever there is room on the bus.
///
/// What it sends at a time (a payload, with a head) ends with a packet that is not full, or
/// when it is as long as was agreed. Those that agree on little, one packet say, would have
/// somebody woken for each: where payloads are made of whole packets, as many are taken in
/// one transfer as there is room for.
#[derive(Debug)]
pub struct Reading {
    /// The longest payload.
    payload: usize,
    /// How much of a payload has come in earlier transfers.
    come: usize,
    asked: usize,
    packet: usize,
}

impl Reading {
    /// What was agreed with the camera.
    pub fn new(agreed: &Agreed) -> Self {
        Self {
            payload: match agreed.payload {
                0..=12 => usize::MAX,
                payload => payload as usize,
            },
            come: 0,
            asked: 0,
            packet: usize::from(agreed.setting.packet).clamp(1, BULK),
        }
    }

    /// How many bytes to ask for in the next transfer, [`BULK`] at most.
    pub fn ask(&mut self) -> usize {
        let whole = |bytes: usize| bytes.next_multiple_of(self.packet);
        self.asked = if self.payload > BULK {
            whole((self.payload - self.come).min(BULK)).min(BULK / self.packet * self.packet)
        } else if self.payload.is_multiple_of(self.packet) {
            BULK / self.payload * self.payload
        } else {
            whole(self.payload)
        };
        self.asked
    }

    /// Gives what came of it to `film`, and hands on what that makes of it.
    pub fn take(&mut self, bytes: &[u8], film: &mut Film, mut got: impl FnMut(Got)) {
        if self.come > 0 {
            got(film.take(bytes, false));
        } else {
            for payload in bytes.chunks(self.payload) {
                got(film.take(payload, true));
            }
        }
        self.come += bytes.len();
        if bytes.len() < self.asked || self.come >= self.payload {
            self.come = 0;
            got(film.rest());
        }
    }
}
