//! A stick on a USB port, by `embassy-usb-driver`. It is alone on it, without a hub.

use embassy_usb_driver::host::pipe::{Bulk, Control, In, InOut, Out};
use embassy_usb_driver::host::{HostError, PipeError, UsbHostAllocator, UsbPipe};
use embassy_usb_driver::{
    Direction, EndpointAddress, EndpointInfo, EndpointInterval, EndpointType,
};

use crate::stick::{Fault, Link, Way};

/// What it is called on the bus.
pub const ADDRESS: u8 = 1;
/// The most that its description may be, in bytes.
const LONGEST: usize = 256;

impl From<PipeError> for Fault {
    fn from(error: PipeError) -> Self {
        match error {
            PipeError::Disconnected => Self::Gone,
            PipeError::Stall => Self::Stalls,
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

const fn setup(kind: u8, request: u8, value: u16, index: u16, len: u16) -> [u8; 8] {
    let (value, index, len) = (value.to_le_bytes(), index.to_le_bytes(), len.to_le_bytes());
    [
        kind, request, value[0], value[1], index[0], index[1], len[0], len[1],
    ]
}

/// The endpoint that every device has.
const fn first(packet: u16) -> EndpointInfo {
    let address = EndpointAddress::from_parts(0, Direction::Out);
    EndpointInfo::new(
        address,
        EndpointType::Control,
        packet,
        EndpointInterval::NONE,
    )
}

/// What a stick says of itself: how to have it work, which of its parts stores things, and where bytes come
/// from and go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct About {
    configuration: u8,
    part: u8,
    /// Address and longest packet of each way, in and out.
    ways: [(u8, u16); 2],
}

/// Reads a description. Only what stores things by the commands of SCSI and with bulk transfers alone is of use,
/// as all sticks do; a part may have other ways of being used, of which the first counts.
fn read(mut all: &[u8]) -> Option<About> {
    let mut configuration = 0;
    let mut part = None;
    let mut ways = [None; 2];
    while let [len, kind, ..] = *all {
        let len = usize::from(len);
        let it = all.get(..len).filter(|_| len >= 2)?;
        all = &all[len..];
        match (kind, it) {
            (2, [_, _, _, _, _, value, ..]) => configuration = *value,
            (4, [_, _, number, _, _, class, sub, how, ..]) => {
                if ways.iter().all(Option::is_some) {
                    break;
                }
                part = ([*class, *sub, *how] == [8, 6, 0x50]).then_some(*number);
                ways = [None; 2];
            }
            (5, [_, _, address, how, low, high, ..]) if *how & 3 == 2 && part.is_some() => {
                let packet = u16::from_le_bytes([*low, *high]) & 0x7ff;
                ways[usize::from(address & 0x80 == 0)].get_or_insert((*address, packet));
            }
            _ => {}
        }
    }
    let [Some(from), Some(to)] = ways else {
        return None;
    };
    Some(About {
        configuration,
        part: part?,
        ways: [from, to],
    })
}

/// The pipes to a stick. `pause` waits for so many milliseconds.
pub struct Port<'d, A: UsbHostAllocator<'d>, P> {
    control: A::Pipe<Control, InOut>,
    from: A::Pipe<Bulk, In>,
    to: A::Pipe<Bulk, Out>,
    about: About,
    pause: P,
}

/// Sets up what was just plugged in, if it is a stick.
pub async fn greet<'d, A: UsbHostAllocator<'d>, P: AsyncFn(u32)>(
    allocator: &A,
    pause: P,
) -> Result<Port<'d, A, P>, Fault> {
    // How much it takes at a time it says itself, in the first eight bytes, which any can send.
    let mut head = [0; 8];
    let mut again = 0;
    loop {
        let mut pipe = allocator.alloc_pipe::<Control, InOut>(0, &first(8), None)?;
        match pipe
            .control_in(&setup(0x80, 6, 0x100, 0, 8), &mut head)
            .await
        {
            Ok(8) => break,
            Err(PipeError::Disconnected) => return Err(Fault::Gone),
            // Some take their time after they were plugged in.
            _ if again < 10 => again += 1,
            _ => return Err(Fault::Usb),
        }
        drop(pipe);
        pause(100).await;
    }
    let packet = u16::from(head[7]);
    if !matches!(packet, 8 | 16 | 32 | 64) {
        return Err(Fault::Usb);
    }
    {
        let mut pipe = allocator.alloc_pipe::<Control, InOut>(0, &first(packet), None)?;
        let set_address = setup(0, 5, ADDRESS.into(), 0, 0);
        pipe.control_out(&set_address, &[]).await?;
    }
    pause(10).await;
    let mut control = allocator.alloc_pipe::<Control, InOut>(ADDRESS, &first(packet), None)?;
    let mut all = [0; LONGEST];
    let ask = setup(0x80, 6, 0x200, 0, LONGEST as u16);
    let got = control.control_in(&ask, &mut all).await?;
    let about = read(all.get(..got).ok_or(Fault::Usb)?).ok_or(Fault::Other)?;
    let configure = setup(0, 9, about.configuration.into(), 0, 0);
    control.control_out(&configure, &[]).await?;
    let way = |(address, packet)| {
        let address = EndpointAddress::from(address);
        EndpointInfo::new(address, EndpointType::Bulk, packet, EndpointInterval::NONE)
    };
    let [from, to] = about.ways.map(way);
    Ok(Port {
        control,
        from: allocator.alloc_pipe(ADDRESS, &from, None)?,
        to: allocator.alloc_pipe(ADDRESS, &to, None)?,
        about,
        pause,
    })
}

impl<'d, A: UsbHostAllocator<'d>, P: AsyncFn(u32)> Link for Port<'d, A, P> {
    async fn send(&mut self, bytes: &[u8]) -> Result<(), Fault> {
        // No transfer here ends where a stick would wait for an empty packet: it knows how much comes.
        Ok(self.to.request_out(bytes, false).await?)
    }

    async fn fetch(&mut self, out: &mut [u8]) -> Result<usize, Fault> {
        Ok(self.from.request_in(out).await?)
    }

    async fn go_on(&mut self, way: Way) -> Result<(), Fault> {
        let (address, _) = self.about.ways[usize::from(way == Way::Out)];
        // "Clear feature", "endpoint halt". Both sides count packets from nothing again.
        let clear = setup(2, 1, 0, address.into(), 0);
        self.control.control_out(&clear, &[]).await?;
        match way {
            Way::In => self.from.reset_data_toggle(),
            Way::Out => self.to.reset_data_toggle(),
        }
        Ok(())
    }

    async fn forget(&mut self) -> Result<(), Fault> {
        let reset = setup(0x21, 0xff, 0, self.about.part.into(), 0);
        self.control.control_out(&reset, &[]).await?;
        Ok(())
    }

    async fn pause(&mut self, ms: u32) {
        (self.pause)(ms).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stick_is_told_from_other_things() {
        // As a usual stick has it: one part, bulk only, at high speed or at full.
        let stick = |class: [u8; 3]| {
            let [a, b, c] = class;
            [
                &[9, 2, 32, 0, 1, 7, 0, 0x80, 50][..],
                &[9, 4, 0, 0, 2, a, b, c, 0],
                &[7, 5, 0x81, 2, 64, 0, 0],
                &[7, 5, 0x02, 2, 64, 0, 0],
            ]
            .concat()
        };
        extern crate std;
        let about = About {
            configuration: 7,
            part: 0,
            ways: [(0x81, 64), (0x02, 64)],
        };
        assert_eq!(read(&stick([8, 6, 0x50])), Some(about));
        // A keyboard, a printer, and a description that is cut short.
        assert_eq!(read(&stick([3, 1, 1])), None);
        assert_eq!(read(&stick([7, 1, 2])), None);
        assert_eq!(read(&stick([8, 6, 0x50])[..27]), None);
        // Another way to use it (UAS) comes behind, and is passed over.
        let mut both = stick([8, 6, 0x50]);
        both.extend([9, 4, 0, 1, 1, 8, 6, 0x62, 0, 7, 5, 0x83, 2, 64, 0, 0]);
        assert_eq!(read(&both), Some(about));
    }
}
