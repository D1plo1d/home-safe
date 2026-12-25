//! The chip's H.264 encoder: up to 1920 by 1088 dots, thirty a second, as Constrained
//! Baseline.
//!
//! After Espressif's `esp_h264` for silicon v3 (`esp_h264_enc_single_hw.c`, `h264_hal.c`,
//! `h264_dma_hal.c` and what they include). The encoder has a DMA of its own, with a channel
//! for everything that goes in or out:
//!
//! ```text
//! out 0  the picture                       in 0  reconstructed: 12 lines of each block row
//! out 1  the reference, from `near`        in 1  the other 4, once they are smoothed
//! out 2  what smoothing left of a row      in 2  what smoothing leaves of a row
//! out 3, 4  reconstructed, on their way    in 3  motion vectors (not used)
//!           to being the reference         in 4  the encoder's bits
//!                                          in 5  the reference, to `near`
//! ```

use alloc::vec::Vec;
use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use core::task::Poll;

use embassy_futures::select::{Either, select};
use embassy_sync::waitqueue::AtomicWaker;
use embassy_time::{Duration, Timer};
use esp_hal::interrupt::Priority;
use esp32p4::{H264, H264_DMA, HP_SYS_CLKRST, Interrupt};

use crate::csi::Picture;
use crate::memory::{Area, soon};
use crate::nal::{Slice, parameter_sets};
use crate::rate::{Came, Rate};

/// Why there is no film.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// There is no memory for it.
    Memory,
    /// Pictures that large, or that small, it does not do.
    Size,
    /// It did not finish. The next picture may do.
    Stuck,
    /// The picture took more room than there was. The next is a key frame.
    Overflow,
}

/// An encoded picture.
pub struct Encoded {
    /// Whether it needs no other. Then the parameter sets are before it.
    pub is_key: bool,
    /// With start codes.
    pub bytes: Vec<u8>,
}

/// What a block row of the reconstructed picture takes for each block: 12 of its lines, and
/// the other 4, with their colours.
const TWELVE: usize = 256;
const FOUR: usize = 128;
/// Room for a picture's bits. One seldom has a fifth of that.
const LARGEST: usize = 768 * 1024;
/// It takes 33 ms at most.
const PATIENCE: Duration = Duration::from_millis(100);
/// Between these the quantiser stays. Finer than that nobody sees, and coarser is no picture.
const FINEST: u8 = 18;
const COARSEST: u8 = 46;

/// For the interrupt: whether a key frame is being encoded, and what came of it.
static IS_KEY: AtomicBool = AtomicBool::new(false);
static DONE: AtomicU8 = AtomicU8::new(0);
static WAKER: AtomicWaker = AtomicWaker::new();
const FINISHED: u8 = 1;
const OVERFLOWN: u8 = 2;

const TMP_READY: u32 = 1;
const REC_READY: u32 = 1 << 1;
const FRAME_DONE: u32 = 1 << 2;
const TWO_ROWS: u32 = 1 << 3;
const NO_ROOM: u32 = 1 << 4;

fn regs() -> (H264, H264_DMA) {
    // SAFETY: there is one encoder (`Encoder::new`), and its interrupt, which only touches
    // what the encoder does not while it runs.
    unsafe { (H264::steal(), H264_DMA::steal()) }
}

/// Fields of a register that the generated names have no safe way for.
macro_rules! set {
    ($register:expr, $w:ident => $($field:ident = $value:expr),+) => {
        // SAFETY: values within the fields, as the manufacturer's driver sets them.
        $register.modify(|_, $w| unsafe { $($w.$field().bits($value);)+ $w })
    };
}

/// One descriptor of the encoder's DMA, on cache lines of its own.
struct Link(Area);

impl Link {
    fn new() -> Option<Self> {
        Area::new(16, true).map(Self)
    }

    fn set(&mut self, words: [u32; 2], address: u32, next: u32) {
        for (place, word) in self
            .0
            .bytes_mut()
            .chunks_mut(4)
            .zip([words[0], words[1], address, next])
        {
            place.copy_from_slice(&word.to_le_bytes());
        }
        self.0.write_out(16);
    }

    /// So many bytes in a row, over and over if `again`.
    fn row(&mut self, address: u32, len: usize, again: bool) {
        let len = len as u32;
        const EOF: u32 = 1 << 30;
        const OWNED: u32 = 1 << 31;
        let (low, high) = (len & 0x3fff, len >> 14);
        let next = if again { self.0.address() } else { 0 };
        // Of the one that the bits go to, only the first halves say how long it is.
        let (low, high) = match again {
            true => (low | low << 14, high | high << 14),
            false => (low, high),
        };
        self.set([low | EOF | OWNED, high], address, next);
    }

    /// Blocks of a picture that is `size` large.
    fn blocks(&mut self, address: u32, block: (u32, u32), size: (u32, u32), again: bool) {
        const IN_TWO: u32 = 1 << 29;
        const EOF: u32 = 1 << 30;
        const OWNED: u32 = 1 << 31;
        let end = if again { EOF } else { 0 };
        let next = if again { self.0.address() } else { 0 };
        self.set(
            [
                block.1 | block.0 << 14 | IN_TWO | end | OWNED,
                size.1 | size.0 << 14 | 1 << 29,
            ],
            address,
            next,
        );
    }
}

/// The encoder, set up for pictures of one size.
pub struct Encoder {
    size: (u16, u16),
    a_second: u8,
    /// Pictures from one key frame to the next, and the one that is next.
    group: u8,
    number: u8,
    rate: Rate,
    sets: Vec<u8>,
    out: Area,
    picture: Link,
    bits: Link,
    /// What the hardware has for as long as it runs.
    _keeps: [Area; 3],
    _links: [Link; 7],
}

impl Encoder {
    /// Starts it, for pictures of this size (both even), so many a second, and that many bits
    /// a second at most. It takes about one and a half times as much memory outside the chip
    /// as a picture has dots, and a hundred bytes inside for each dot across.
    ///
    /// Only one may be made.
    pub fn new(size: (u16, u16), a_second: u8, bits: u32) -> Result<Self, Fault> {
        let (width, height) = size;
        if !(80..=1920).contains(&width) || !(80..=1088).contains(&height) || a_second == 0 {
            return Err(Fault::Size);
        }
        let across = usize::from(width.div_ceil(16));
        let down = usize::from(height.div_ceil(16));
        let keep = |len, inside| Area::new(len, inside).ok_or(Fault::Memory);
        let link = || Link::new().ok_or(Fault::Memory);
        // The reference around the blocks being encoded; what smoothing leaves of a row; and
        // the reconstructed picture, in its two parts.
        let near = keep(3 * 16 * 24 * across + 8, true)?;
        let left = keep(FOUR * across + 80, true)?;
        let twelve = TWELVE * across * down + FOUR * across;
        let four = FOUR * across * (down - 1);
        let whole = keep(twelve.next_multiple_of(8) + four, false)?;
        let out = keep(LARGEST, false)?;

        clocks();
        let (h264, dma) = regs();
        // SAFETY: all clocks on, and nothing started.
        unsafe {
            h264.conf().write(|w| w.bits(u32::MAX));
            h264.sys_ctrl().modify(|_, w| w.sys_rst_pulse().set_bit());
            h264.int_ena().write(|w| w.bits(0));
            h264.int_clr().write(|w| w.bits(u32::MAX));
        }
        let group = a_second.saturating_mul(2).min(250);
        set!(h264.gop_conf(), w => gop_num = group);
        h264.gop_conf()
            .modify(|_, w| w.dual_stream_mode().clear_bit());
        h264.sys_ctrl().modify(|_, w| w.frame_mode().clear_bit());
        // Differences this small are left out.
        set!(h264.a_deci_score(), w => a_l_deci_score = 6, a_c_deci_score = 7);
        // SAFETY: nothing of these is used: offsets, regions, other thresholds.
        unsafe {
            h264.a_deci_score_offset().write(|w| w.bits(0));
            h264.a_rc_conf1().write(|w| w.bits(0));
            h264.a_db_bypass().write(|w| w.bits(0));
            h264.a_roi_config().write(|w| w.bits(0));
            h264.mv_merge_config().write(|w| w.bits(0));
        }
        set!(h264.a_sys_mb_res(), w => a_sys_total_mb_x = across as u8, a_sys_total_mb_y = down as u8);
        let half = (across / 2).max(3) as u8;
        set!(h264.a_sys_conf(), w => a_db_tmp_ready_trigger_mb_num = half, a_rec_ready_trigger_mb_lines = 4);
        set!(h264.a_sys_conf(), w => a_intra_cost_cmp_offset = 0);
        set!(h264.a_rc_conf1(), w => a_qp_min = FINEST, a_qp_max = COARSEST);
        h264.a_rc_conf0()
            .modify(|_, w| w.a_mb_rate_ctrl_en().set_bit());
        // Pictures come as the picture processor makes them: for every two lines, a colour
        // before every two dots, the one in the first line and the other in the second.
        const PACKED_420: u8 = 4;
        set!(h264.a_ori_conf(), w => a_ori_color_space = PACKED_420);

        // SAFETY: any memory, bursts as the manufacturer's driver has them.
        unsafe {
            dma.exter_mem_start_addr0().write(|w| w.bits(0));
            dma.exter_mem_start_addr1().write(|w| w.bits(0));
            dma.exter_mem_end_addr0().write(|w| w.bits(u32::MAX));
            dma.exter_mem_end_addr1().write(|w| w.bits(u32::MAX));
            dma.inter_mem_start_addr0().write(|w| w.bits(0));
            dma.inter_mem_start_addr1().write(|w| w.bits(0));
            dma.inter_mem_end_addr0().write(|w| w.bits(u32::MAX));
            dma.inter_mem_end_addr1().write(|w| w.bits(u32::MAX));
        }
        const BURST: u8 = 4;
        for channel in 0..5 {
            // SAFETY: only what is set here is on.
            unsafe {
                dma.out_ch(channel).conf0().write_with_zero(|w| {
                    w.out_eof_mode().set_bit();
                    w.out_reorder_en().bit(channel == 0);
                    w.out_mem_burst_length().bits(BURST)
                });
                dma.in_ch(channel).conf0().write(|w| w.bits(0));
            }
            set!(dma.in_ch(channel).conf0(), w => in_mem_burst_length = BURST);
        }
        // SAFETY: as above.
        unsafe { dma.in_ch5().conf0().write(|w| w.bits(0)) };
        set!(dma.in_ch5().conf0(), w => in_mem_burst_length = BURST);
        // How many bytes a dot has: one and a half.
        const ONE_AND_A_HALF: u8 = 2;
        set!(dma.pbyte(), w => ori_pbyte = ONE_AND_A_HALF);

        // Where each channel goes. None of this changes from picture to picture.
        let mut links = [
            link()?,
            link()?,
            link()?,
            link()?,
            link()?,
            link()?,
            link()?,
        ];
        let [
            tmp_out,
            tmp_in,
            twelve_out,
            twelve_in,
            four_out,
            four_in,
            reference,
        ] = &mut links;
        tmp_out.row(left.address(), FOUR * across, true);
        tmp_in.row(left.address(), FOUR * across, true);
        twelve_out.row(whole.address(), twelve, true);
        twelve_in.row(whole.address(), twelve, true);
        let second = whole.address() + twelve.next_multiple_of(8) as u32;
        four_out.row(second, four, true);
        four_in.row(second, four, true);
        reference.blocks(near.address(), (256, 3), (256 * across as u32, 3), true);
        // SAFETY: addresses of descriptors that stay where they are.
        unsafe {
            let address = |link: &Link| link.0.address();
            dma.out_ch(1)
                .link_addr()
                .write(|w| w.bits(address(reference)));
            dma.out_ch(2)
                .link_addr()
                .write(|w| w.bits(address(tmp_out)));
            dma.in_ch(2).link_addr().write(|w| w.bits(address(tmp_in)));
            dma.out_ch(3)
                .link_addr()
                .write(|w| w.bits(address(twelve_out)));
            dma.in_ch(0)
                .link_addr()
                .write(|w| w.bits(address(twelve_in)));
            dma.out_ch(4)
                .link_addr()
                .write(|w| w.bits(address(four_out)));
            dma.in_ch(1).link_addr().write(|w| w.bits(address(four_in)));
            dma.in_ch5().conf1().write(|w| w.bits(near.address()));
        }
        set!(dma.in_ch5().conf2(), w =>
            block_row_length_12line = (TWELVE * across) as u16,
            block_row_length_4line = (FOUR * across) as u16);
        set!(dma.in_ch5().conf3(), w => block_length_12line = TWELVE as u16, block_length_4line = FOUR as u16);

        esp_hal::interrupt::bind_handler(
            Interrupt::H264_REG,
            esp_hal::interrupt::InterruptHandler::new(on_interrupt, Priority::Priority2),
        );
        // SAFETY: the five that the handler knows.
        unsafe { h264.int_ena().write(|w| w.bits(0x1f)) };

        let quality = FINEST.midpoint(COARSEST);
        Ok(Self {
            size,
            a_second,
            group,
            number: 0,
            rate: Rate::new(FINEST, COARSEST, bits, a_second, (across * down) as u32),
            sets: parameter_sets(width, height, a_second, quality),
            out,
            picture: link()?,
            bits: link()?,
            _keeps: [near, left, whole],
            _links: links,
        })
    }

    /// How many bits a second it may make from now on.
    pub fn set_rate(&mut self, bits: u32) {
        self.rate.set(bits, self.a_second);
    }

    /// Encodes a picture. `key`: as one that needs no other, even if it is not time for one.
    pub async fn encode(&mut self, picture: &Picture<'_>, key: bool) -> Result<Encoded, Fault> {
        if picture.size() != self.size {
            return Err(Fault::Size);
        }
        if key || self.number >= self.group {
            self.number = 0;
        }
        let done = self.one(picture).await;
        match &done {
            Ok(_) => self.number += 1,
            // Whoever watches has not seen it, so nothing can build on it.
            Err(_) => self.number = 0,
        }
        done
    }

    async fn one(&mut self, picture: &Picture<'_>) -> Result<Encoded, Fault> {
        let is_key = self.number == 0;
        let (h264, dma) = regs();
        let aim = self.rate.aim(is_key);
        set!(h264.a_rc_conf0(), w => a_qp = aim.quality, a_rate_ctrl_u = aim.rate);
        set!(h264.a_rc_conf1(), w => a_mad_frame_pred = aim.differs);

        // The heads. The encoder goes on in the middle of a byte, and is given the last
        // bytes, up to eight, to write them again.
        let base = FINEST.midpoint(COARSEST);
        let slice = Slice::new(self.number, i32::from(aim.quality) - i32::from(base));
        let sets = if is_key { self.sets.len() } else { 0 };
        let len = sets + slice.bytes.len();
        let out = &mut self.out.bytes_mut()[..len];
        out[..sets].copy_from_slice(&self.sets[..sets]);
        out[sets..].copy_from_slice(&slice.bytes);
        // It takes a start code for something to be broken up. It gets it afterwards.
        out[sets..sets + 4].fill(0xff);
        let bits = sets as u32 * 8 + slice.bits;
        let whole = (bits / 8) as usize;
        let from = whole & !7;
        let mut last = [0; 8];
        for (i, byte) in out[from..whole].iter().enumerate() {
            last[7 - i] = *byte;
        }
        let part = out[len - 1];
        let word =
            |at: usize| u32::from_le_bytes([last[at], last[at + 1], last[at + 2], last[at + 3]]);
        // SAFETY: bits of the picture's head, whatever they are.
        unsafe {
            h264.slice_header_byte0().write(|w| w.bits(word(0)));
            h264.slice_header_byte1().write(|w| w.bits(word(4)));
            h264.slice_header_remain()
                .write(|w| w.bits(bits & 7 | u32::from(part) << 3));
            h264.slice_header_byte_length()
                .write(|w| w.bits((whole - from) as u32));
        }
        self.out.write_out(len);
        self.out.forget(LARGEST);

        // Sixty-four dots at a time, of sixteen lines.
        let size = (u32::from(self.size.0), u32::from(self.size.1));
        self.picture
            .blocks(picture.address(), (64, 16), size, false);
        self.bits
            .row(self.out.address() + from as u32, LARGEST - from, false);
        // SAFETY: descriptors that stay as they are until it is done.
        unsafe {
            dma.out_ch(0)
                .link_addr()
                .write(|w| w.bits(self.picture.0.address()));
            dma.in_ch(4)
                .link_addr()
                .write(|w| w.bits(self.bits.0.address()));
        }

        IS_KEY.store(is_key, Ordering::Release);
        DONE.store(0, Ordering::Release);
        if !start(is_key) {
            halt();
            return Err(Fault::Stuck);
        }
        let wait = poll_fn(|context| {
            WAKER.register(context.waker());
            match DONE.load(Ordering::Acquire) {
                0 => Poll::Pending,
                done => Poll::Ready(done),
            }
        });
        let done = match select(wait, Timer::after(PATIENCE)).await {
            Either::First(done) => done,
            Either::Second(()) => {
                halt();
                return Err(Fault::Stuck);
            }
        };
        let len = from + h264.frame_code_length().read().bits() as usize;
        if done & OVERFLOWN != 0 || len > LARGEST {
            return Err(Fault::Overflow);
        }
        self.out.forget(len);
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).map_err(|_| Fault::Memory)?;
        bytes.extend_from_slice(&self.out.bytes()[..len]);
        bytes[sets..sets + 4].copy_from_slice(&[0, 0, 0, 1]);
        let came = Came {
            // Of a key frame it counts something else.
            bits: match is_key {
                true => (len - from) as u32 * 8,
                false => h264.rc_status1().read().bits() & 0x7ff_ffff,
            },
            qualities: h264.rc_status2().read().bits() & 0x7_ffff,
            differ: h264.rc_status0().read().bits() & 0x1f_ffff,
        };
        self.rate.came(aim, is_key, came);
        Ok(Encoded { is_key, bytes })
    }
}

fn clocks() {
    critical_section::with(|_| {
        // SAFETY: only the encoder's own bits are changed, and nobody else changes others of
        // these registers meanwhile.
        let system = unsafe { HP_SYS_CLKRST::steal() };
        system
            .soc_clk_ctrl1()
            .modify(|_, w| w.h264_sys_clk_en().set_bit());
        system
            .ref_clk_ctrl2()
            .modify(|_, w| w.ref_160m_clk_en().set_bit());
        system.peri_clk_ctrl26().modify(|_, w| {
            w.h264_clk_src_sel().set_bit();
            w.h264_clk_en().set_bit()
        });
        system.hp_rst_en2().modify(|_, w| w.rst_en_h264().set_bit());
        system
            .hp_rst_en2()
            .modify(|_, w| w.rst_en_h264().clear_bit());
    });
}

/// Has a channel begin at its descriptor. `false` if it does not stop what it did before.
fn send(dma: &H264_DMA, channel: usize) -> bool {
    let out = dma.out_ch(channel);
    out.link_conf().modify(|_, w| w.outlink_stop().set_bit());
    out.conf0().modify(|_, w| w.out_cmd_disable().set_bit());
    let is_still = soon(|| out.state().read().out_reset_avail().bit());
    out.conf0().modify(|_, w| w.out_rst().set_bit());
    out.conf0()
        .modify(|_, w| w.out_rst().clear_bit().out_cmd_disable().clear_bit());
    out.link_conf().modify(|_, w| w.outlink_start().set_bit());
    is_still
}

fn take(dma: &H264_DMA, channel: usize) -> bool {
    let into = dma.in_ch(channel);
    into.link_conf().modify(|_, w| w.inlink_stop().set_bit());
    into.conf0().modify(|_, w| w.in_cmd_disable().set_bit());
    let is_still = soon(|| into.state().read().in_reset_avail().bit());
    into.conf0().modify(|_, w| w.in_rst().set_bit());
    into.conf0()
        .modify(|_, w| w.in_rst().clear_bit().in_cmd_disable().clear_bit());
    into.link_conf().modify(|_, w| w.inlink_start().set_bit());
    is_still
}

fn start(is_key: bool) -> bool {
    let (h264, dma) = regs();
    // SAFETY: writing ones clears what there is.
    unsafe {
        for channel in 0..5 {
            dma.in_ch(channel).int_clr().write(|w| w.bits(u32::MAX));
            dma.out_ch(channel).int_clr().write(|w| w.bits(u32::MAX));
        }
        dma.in_ch5().int_clr().write(|w| w.bits(u32::MAX));
        h264.int_clr().write(|w| w.bits(u32::MAX));
    }
    let counters = dma.counter_rst();
    counters.modify(|_, w| w.rx_ch2_inter_counter_rst().set_bit());
    counters.modify(|_, w| w.rx_ch2_inter_counter_rst().clear_bit());
    let mut is_still;
    if is_key {
        counters.modify(|_, w| w.rx_ch0_exter_counter_rst().set_bit());
        counters.modify(|_, w| w.rx_ch0_exter_counter_rst().clear_bit());
        counters.modify(|_, w| w.rx_ch1_exter_counter_rst().set_bit());
        counters.modify(|_, w| w.rx_ch1_exter_counter_rst().clear_bit());
        counters.modify(|_, w| w.rx_ch5_inter_counter_rst().set_bit());
        counters.modify(|_, w| w.rx_ch5_inter_counter_rst().clear_bit());
        is_still = send(&dma, 0);
        is_still &= take(&dma, 0) & take(&dma, 1) & take(&dma, 4);
        is_still &= send(&dma, 2) & take(&dma, 2);
        h264.sys_ctrl().modify(|_, w| w.sys_rst_pulse().set_bit());
    } else {
        is_still = send(&dma, 0);
        is_still &= take(&dma, 4) & take(&dma, 0) & take(&dma, 1);
        is_still &= send(&dma, 2) & take(&dma, 2);
    }
    h264.sys_ctrl().modify(|_, w| w.frame_start().set_bit());
    is_still
}

/// Gives a picture up, so that another can be begun.
fn halt() {
    let (h264, dma) = regs();
    h264.sys_ctrl().modify(|_, w| w.sys_rst_pulse().set_bit());
    for channel in 0..5 {
        if channel < 3 {
            dma.out_ch(channel)
                .conf0()
                .modify(|_, w| w.out_cmd_disable().set_bit());
        } else {
            dma.out_ch(channel)
                .link_conf()
                .modify(|_, w| w.outlink_stop().set_bit());
        }
        dma.in_ch(channel)
            .conf0()
            .modify(|_, w| w.in_cmd_disable().set_bit());
    }
    dma.in_ch5()
        .conf0()
        .modify(|_, w| w.in_cmd_disable().set_bit());
    soon(|| {
        let outs = (0..3).all(|n| dma.out_ch(n).state().read().out_reset_avail().bit());
        outs && (0..5).all(|n| dma.in_ch(n).state().read().in_reset_avail().bit())
    });
}

/// During a key frame the reconstructed picture becomes the reference for the next: that has
/// to be started once there is enough of it. Of the others the encoder sees to it itself.
#[esp_hal::ram]
extern "C" fn on_interrupt() {
    let (h264, dma) = regs();
    let clear = |what: u32| {
        // SAFETY: a bit that is set.
        unsafe { h264.int_clr().write(|w| w.bits(what)) };
    };
    // Again and again, as more may come meanwhile; but not for ever.
    for _ in 0..16 {
        let status = h264.int_st().read().bits() & 0x1f;
        if status == 0 {
            break;
        }
        let is_key = IS_KEY.load(Ordering::Acquire);
        if status & TMP_READY != 0 {
            clear(TMP_READY);
        }
        if status & REC_READY != 0 {
            clear(REC_READY);
            if is_key {
                for channel in [3, 4] {
                    let out = dma.out_ch(channel);
                    out.link_conf().modify(|_, w| w.outlink_stop().set_bit());
                }
                let five = dma.in_ch5();
                five.conf0().modify(|_, w| w.in_cmd_disable().set_bit());
                soon(|| five.state().read().in_reset_avail().bit());
                five.conf0().modify(|_, w| w.in_rst().set_bit());
                five.conf0()
                    .modify(|_, w| w.in_rst().clear_bit().in_cmd_disable().clear_bit());
                for channel in [3, 4] {
                    let out = dma.out_ch(channel);
                    out.link_conf().modify(|_, w| w.outlink_start().set_bit());
                }
                h264.sys_ctrl().modify(|_, w| w.dma_move_start().set_bit());
            }
        }
        if status & TWO_ROWS != 0 {
            clear(TWO_ROWS);
            if is_key {
                send(&dma, 1);
            }
        }
        if status & (FRAME_DONE | NO_ROOM) != 0 {
            clear(status & (FRAME_DONE | NO_ROOM));
            let no_room = status & NO_ROOM != 0;
            DONE.fetch_or(if no_room { OVERFLOWN } else { FINISHED }, Ordering::AcqRel);
            WAKER.wake();
        }
    }
}
