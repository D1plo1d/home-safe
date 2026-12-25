//! The camera port: a receiver for a sensor's two lanes (MIPI CSI-2), and what brings the
//! pictures from there, through the picture processor, to memory outside the chip.
//!
//! After Espressif's `esp_cam_ctlr_csi.c`, `mipi_csi_hal.c` and `dw_gdma_ll.h`. The DMA is
//! the one that esp-hal calls VDMA, of which its display driver (`mipi_dsi`) uses one channel
//! and resets all of them: a device has either a display on that port or a camera.

use core::cell::RefCell;
use core::future::poll_fn;
use core::task::Poll;

use critical_section::Mutex;
use embassy_sync::waitqueue::AtomicWaker;
use esp_hal::interrupt::Priority;
use esp_hal::time::Instant;
use esp32p4::{DMA, HP_SYS_CLKRST, Interrupt, MIPI_CSI_BRIDGE, MIPI_CSI_HOST, PMU};

use crate::memory::{Area, soon};
use crate::{isp, ov5647};

/// Why there are no pictures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// There is no memory for them.
    Memory,
    /// The DMA does not start.
    Stuck,
}

/// Where the bridge gives out what it has.
const BRIDGE: u32 = 0x5010_4000;
/// Pictures there is room for: one that comes, one that waits, and one that somebody has.
const PICTURES: usize = 3;

static WAKER: AtomicWaker = AtomicWaker::new();
static PORT: Mutex<RefCell<Port>> = Mutex::new(RefCell::new(Port {
    at: [0; PICTURES],
    len: 0,
    coming: 0,
    waits: None,
    held: None,
}));

/// What the interrupt has to know.
struct Port {
    /// Where the pictures go, and how many bytes each is.
    at: [u32; PICTURES],
    len: u32,
    /// The one that is coming.
    coming: usize,
    /// One that is whole, and when it was.
    waits: Option<(usize, Instant)>,
    /// One that somebody looks at.
    held: Option<usize>,
}

impl Port {
    /// The one that was coming is whole. Another begins, in place of one that nobody took if
    /// need be.
    fn next(&mut self) {
        self.waits = Some((self.coming, Instant::now()));
        let free = |place: &usize| *place != self.coming && Some(*place) != self.held;
        self.coming = (0..PICTURES)
            .find(free)
            .expect("of three, two are not free");
        self.receive();
    }

    fn receive(&self) {
        // SAFETY: this is the only one who uses the DMA. It writes to memory that is the
        // camera's, and that nobody reads now.
        unsafe {
            let dma = DMA::steal();
            let channel = dma.ch(0);
            channel.sar0().write(|w| w.bits(BRIDGE));
            channel.sar1().write(|w| w.bits(0));
            channel.dar0().write(|w| w.bits(self.at[self.coming]));
            channel.dar1().write(|w| w.bits(0));
            // Eight bytes at a time.
            channel.block_ts0().write(|w| w.bits(self.len / 8 - 1));
            channel.ctl0().write(|w| {
                // From the bridge, always the same address, to memory.
                w.ch1_sms().clear_bit();
                w.ch1_dms().set_bit();
                w.ch1_sinc().set_bit();
                w.ch1_dinc().clear_bit();
                w.ch1_src_tr_width().bits(3);
                w.ch1_dst_tr_width().bits(3);
                w.ch1_src_msize().bits(8);
                w.ch1_dst_msize().bits(8)
            });
            channel.ctl1().write(|w| {
                w.ch1_arlen_en().set_bit();
                w.ch1_arlen().bits(16);
                w.ch1_awlen_en().set_bit();
                w.ch1_awlen().bits(16)
            });
            dma.chen0().write(|w| w.bits(0x0101));
        }
    }
}

/// A sensor's pictures, while it is [started](Camera::start). Dots are packed as the encoder takes them, twelve bits
/// each: `U Y Y` for every two dots of the odd lines, and `V Y Y` of the even ones.
pub struct Camera {
    mode: ov5647::Mode,
    pictures: [Area; PICTURES],
}

/// One of them. It stays as it is until this is dropped.
pub struct Picture<'a> {
    camera: &'a Camera,
    index: usize,
    /// When all of it was here.
    pub taken: Instant,
}

impl Camera {
    /// For a sensor's mode. It takes the memory of three pictures, for good. Only one may be
    /// made.
    pub fn new(mode: ov5647::Mode) -> Result<Self, Fault> {
        let size = mode.size();
        let len = usize::from(size.0) * usize::from(size.1) * 3 / 2;
        let area = || Area::new(len, false).ok_or(Fault::Memory);
        let pictures = [area()?, area()?, area()?];
        critical_section::with(|token| {
            let mut port = PORT.borrow_ref_mut(token);
            port.at = [0, 1, 2].map(|i: usize| pictures[i].address());
            port.len = len as u32;
        });
        Ok(Self { mode, pictures })
    }

    /// Starts the port. After that the sensor may send.
    pub fn start(&mut self) -> Result<(), Fault> {
        let (mode, size) = (self.mode, self.mode.size());
        power();
        clocks();
        receiver(mode.lane());
        bridge(size);
        isp::start(size);
        dma()?;

        critical_section::with(|token| {
            let mut port = PORT.borrow_ref_mut(token);
            port.waits = None;
            port.receive();
        });
        // SAFETY: only this function and `stop` have it.
        let bridge = unsafe { MIPI_CSI_BRIDGE::steal() };
        bridge.csi_en().modify(|_, w| w.csi_brig_en().set_bit());
        Ok(())
    }

    /// Stops it, after the sensor. No pictures come until it is started again.
    pub fn stop(&mut self) {
        // SAFETY: as in `start`.
        let bridge = unsafe { MIPI_CSI_BRIDGE::steal() };
        bridge.csi_en().modify(|_, w| w.csi_brig_en().clear_bit());
        isp::stop();
        // SAFETY: as in `receive`: off, and given up if it does not end by itself.
        unsafe {
            let dma = DMA::steal();
            dma.chen0().write(|w| w.bits(0x0100));
            if !soon(|| dma.chen0().read().bits() & 1 == 0) {
                dma.chen1().write(|w| w.bits(0x0101));
                soon(|| dma.chen1().read().bits() & 1 == 0);
            }
        }
    }

    /// The next picture, or the last if it was not taken. Those that nobody took in time are
    /// lost. Give one back before asking for another.
    pub async fn next(&mut self) -> Picture<'_> {
        let (index, taken) = poll_fn(|context| {
            WAKER.register(context.waker());
            critical_section::with(|token| {
                let mut port = PORT.borrow_ref_mut(token);
                match port.waits.take() {
                    Some((index, taken)) => {
                        port.held = Some(index);
                        Poll::Ready((index, taken))
                    }
                    None => Poll::Pending,
                }
            })
        })
        .await;
        Picture {
            camera: self,
            index,
            taken,
        }
    }

    /// What the receiver found wrong since this was last asked: a bit for each kind, none if
    /// all is well. A bad cable shows here.
    pub fn trouble(&self) -> u32 {
        // SAFETY: reading it clears it, and nobody else does.
        unsafe { MIPI_CSI_HOST::steal() }
            .int_st_main()
            .read()
            .bits()
    }
}

impl Picture<'_> {
    /// Dots across and down.
    pub fn size(&self) -> (u16, u16) {
        self.camera.mode.size()
    }

    /// Its bytes.
    pub fn bytes(&self) -> &[u8] {
        let area = &self.camera.pictures[self.index];
        // What the processor remembers of that place is from before.
        area.forget(area.len());
        area.bytes()
    }

    pub(crate) fn address(&self) -> u32 {
        self.camera.pictures[self.index].address()
    }
}

impl Drop for Picture<'_> {
    fn drop(&mut self) {
        critical_section::with(|token| PORT.borrow_ref_mut(token).held = None);
    }
}

/// 2.5 volts for the lanes, from the chip's third regulator, which boards wire to them.
fn power() {
    // SAFETY: as esp-hal does it for displays (`mipi_dsi::dphy_ldo_power_on`).
    unsafe {
        let pmu = PMU::steal();
        pmu.ext_ldo_p0_0p2a().write(|w| w.bits(0x4020_0180));
        pmu.ext_ldo_p0_0p2a_ana()
            .write(|w| w.bits(9 << 28 | 6 << 23));
    }
    esp_hal::delay::Delay::new().delay_micros(500);
}

fn clocks() {
    critical_section::with(|_| {
        // SAFETY: only the port's own bits are changed, and nobody else changes others of
        // these registers meanwhile.
        let system = unsafe { HP_SYS_CLKRST::steal() };
        system.soc_clk_ctrl1().modify(|_, w| {
            w.csi_host_sys_clk_en().set_bit();
            w.csi_brg_sys_clk_en().set_bit();
            w.gdma_sys_clk_en().set_bit()
        });
        system
            .soc_clk_ctrl0()
            .modify(|_, w| w.gdma_cpu_clk_en().set_bit());
        for on in [true, false] {
            system.hp_rst_en0().modify(|_, w| {
                w.rst_en_csi_host().bit(on);
                w.rst_en_csi_brg().bit(on);
                w.rst_en_gdma().bit(on)
            });
        }
        // The lanes' own clock: 20 MHz.
        system
            .ref_clk_ctrl2()
            .modify(|_, w| w.ref_20m_clk_en().set_bit());
        // SAFETY: the first source.
        system
            .peri_clk_ctrl03()
            .modify(|_, w| unsafe { w.mipi_csi_dphy_clk_src_sel().bits(0) });
        system
            .peri_clk_ctrl03()
            .modify(|_, w| w.mipi_csi_dphy_cfg_clk_en().clear_bit());
        system
            .peri_clk_ctrl03()
            .modify(|_, w| w.mipi_csi_dphy_cfg_clk_en().set_bit());
    });
}

/// How the lanes are told how quick they are: from so many million bits a second on.
const SPEEDS: [(u32, u8); 38] = [
    (90, 0x00),
    (100, 0x10),
    (110, 0x20),
    (130, 0x01),
    (140, 0x11),
    (150, 0x21),
    (170, 0x02),
    (180, 0x12),
    (200, 0x22),
    (220, 0x03),
    (240, 0x13),
    (250, 0x23),
    (270, 0x04),
    (300, 0x14),
    (330, 0x05),
    (360, 0x15),
    (400, 0x25),
    (450, 0x06),
    (500, 0x16),
    (550, 0x07),
    (600, 0x17),
    (650, 0x08),
    (700, 0x18),
    (750, 0x09),
    (800, 0x19),
    (850, 0x29),
    (900, 0x39),
    (950, 0x0a),
    (1000, 0x1a),
    (1050, 0x2a),
    (1100, 0x3a),
    (1150, 0x0b),
    (1200, 0x1b),
    (1250, 0x2b),
    (1300, 0x3b),
    (1350, 0x0c),
    (1400, 0x1c),
    (1450, 0x2c),
];

fn receiver(lane: u32) {
    let speed = SPEEDS.iter().rev().find(|speed| speed.0 <= lane);
    let speed = speed.map_or(0, |speed| speed.1);
    // SAFETY: only this function and `trouble` have it, and the values are those that the
    // manufacturer's driver writes.
    unsafe {
        let host = MIPI_CSI_HOST::steal();
        host.phy_shutdownz().write(|w| w.bits(0));
        host.dphy_rstz().write(|w| w.bits(0));
        host.csi2_resetn().write(|w| w.bits(0));
        // A register behind registers: its number, a clock, its value, a clock.
        let clock = |level: u32| host.phy_test_ctrl0().write(|w| w.bits(level << 1));
        host.phy_test_ctrl1().write(|w| w.bits(1 << 16));
        host.phy_test_ctrl0().write(|w| w.bits(1));
        clock(0);
        clock(0);
        host.phy_test_ctrl1().write(|w| w.bits(1 << 16 | 0x44));
        clock(1);
        clock(0);
        host.phy_test_ctrl1()
            .write(|w| w.bits(u32::from(speed) << 1));
        clock(1);
        clock(0);
        host.phy_shutdownz().write(|w| w.bits(1));
        host.dphy_rstz().write(|w| w.bits(1));
        host.csi2_resetn().write(|w| w.bits(1));
        // Two lanes, one camera on them, and nothing scrambled.
        host.n_lanes().write(|w| w.bits(1));
        host.vc_extension().write(|w| w.bits(1));
        host.scrambling().write(|w| w.bits(0));
    }
}

fn bridge((width, height): (u16, u16)) {
    // SAFETY: only this file has it. The values are within their fields, and those that the
    // manufacturer's driver sets.
    unsafe {
        let bridge = MIPI_CSI_BRIDGE::steal();
        bridge
            .host_ctrl()
            .modify(|_, w| w.csi_enableclk().set_bit());
        bridge.frame_cfg().modify(|_, w| {
            w.hadr_num().bits(width);
            w.vadr_num().bits(height)
        });
        bridge
            .buf_flow_ctl()
            .modify(|_, w| w.csi_buf_afull_thrd().bits(960));
        bridge
            .endian_mode()
            .modify(|_, w| w.byte_endian_order().clear_bit());
        bridge
            .dma_req_cfg()
            .modify(|_, w| w.dma_burst_len().bits(512));
        // Any kind of picture.
        bridge.data_type_cfg().modify(|_, w| {
            w.data_type_min().bits(0x12);
            w.data_type_max().bits(0x2f)
        });
        // Out again as they come.
        bridge.host_cm_ctrl().modify(|_, w| {
            w.csi_host_cm_en().set_bit();
            w.csi_host_cm_bypass().set_bit()
        });
    }
}

fn dma() -> Result<(), Fault> {
    // SAFETY: only this file has it.
    let dma = unsafe { DMA::steal() };
    dma.reset0().write(|w| w.dmac_rst().set_bit());
    if !soon(|| dma.reset0().read().dmac_rst().bit_is_clear()) {
        return Err(Fault::Stuck);
    }
    dma.cfg0()
        .modify(|_, w| w.dmac_en().set_bit().int_en().set_bit());
    let channel = dma.ch(0);
    // SAFETY: from a device to memory, one block at a time, at the pace of the device, which
    // is the second of those it knows.
    unsafe {
        channel.cfg0().write(|w| {
            w.ch1_src_multblk_type()
                .bits(0)
                .ch1_dst_multblk_type()
                .bits(0)
        });
        channel.cfg1().write(|w| {
            w.ch1_tt_fc().bits(4);
            w.ch1_hs_sel_src().clear_bit();
            w.ch1_hs_sel_dst().clear_bit();
            w.ch1_src_per().bits(1);
            w.ch1_ch_prior().bits(1);
            w.ch1_src_osr_lmt().bits(4);
            w.ch1_dst_osr_lmt().bits(4)
        });
        // When all of a transfer is done.
        const ALL_DONE: u32 = 1 << 1;
        channel.intstatus_enable0().write(|w| w.bits(ALL_DONE));
        channel.intsignal_enable0().write(|w| w.bits(ALL_DONE));
        channel.intclear0().write(|w| w.bits(u32::MAX));
    }
    esp_hal::interrupt::bind_handler(
        Interrupt::DMA,
        esp_hal::interrupt::InterruptHandler::new(on_interrupt, Priority::Priority3),
    );
    Ok(())
}

/// A picture is here. The next has begun within the pause between them.
#[esp_hal::ram]
extern "C" fn on_interrupt() {
    // SAFETY: only what is the first channel's.
    let done = unsafe {
        let channel = &DMA::steal();
        let done = channel.ch(0).intstatus0().read().bits();
        channel.ch(0).intclear0().write(|w| w.bits(done));
        done
    };
    if done & 1 << 1 != 0 {
        critical_section::with(|token| PORT.borrow_ref_mut(token).next());
        WAKER.wake();
    }
}
