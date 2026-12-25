//! The picture processor. A sensor's dots each see one colour; this makes pictures of them
//! that have all, makes the dark parts lighter as eyes and screens expect it, and packs them
//! the way the encoder takes them.
//!
//! After Espressif's `isp_core.c`, `isp_gamma.c` and `isp_ll.h`.

use esp32p4::{HP_SYS_CLKRST, ISP};

/// What is made of how much light, at the ends of sixteen parts. The parts get longer, as it
/// is in the dark that eyes tell little differences.
const LIGHT: [(u32, u8); 16] = {
    const ENDS: [u32; 16] = [
        8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256,
    ];
    // ITU-R BT.709, 1.2: light to the power of 0.45, and straight at the dark end.
    const MADE: [u8; 16] = [
        34, 55, 71, 85, 96, 107, 116, 125, 141, 155, 168, 180, 202, 221, 239, 255,
    ];
    let mut parts = [(0, 0); 16];
    let (mut i, mut before) = (0, 0);
    while i < 16 {
        parts[i] = ((ENDS[i] - before).trailing_zeros(), MADE[i]);
        before = ENDS[i];
        i += 1;
    }
    parts
};

/// Starts it, for pictures of this size, of ten bits a dot.
pub(crate) fn start((width, height): (u16, u16)) {
    critical_section::with(|_| {
        // SAFETY: only its own bits are changed, and nobody else changes others of these
        // registers meanwhile.
        let system = unsafe { HP_SYS_CLKRST::steal() };
        system
            .ref_clk_ctrl1()
            .modify(|_, w| w.ref_240m_clk_en().set_bit());
        // 120 MHz: a dot at a time, and more than come.
        // SAFETY: the second source, and half of it.
        system
            .peri_clk_ctrl25()
            .modify(|_, w| unsafe { w.isp_clk_src_sel().bits(1) });
        system
            .peri_clk_ctrl26()
            .modify(|_, w| unsafe { w.isp_clk_div_num().bits(1) });
        system
            .peri_clk_ctrl25()
            .modify(|_, w| w.isp_clk_en().set_bit());
        system.hp_rst_en0().modify(|_, w| w.rst_en_isp().set_bit());
        system
            .hp_rst_en0()
            .modify(|_, w| w.rst_en_isp().clear_bit());
    });
    // SAFETY: only this function has it.
    let isp = unsafe { ISP::steal() };
    // SAFETY: values within their fields, as the manufacturer's driver sets them.
    unsafe {
        isp.cntl().write(|w| w.bits(0));
        isp.int_ena().write(|w| w.bits(0));
        isp.int_clr().write(|w| w.bits(u32::MAX));
        isp.clk_en().modify(|_, w| w.clk_en().set_bit());
        isp.frame_cfg().modify(|_, w| {
            w.hadr_num().bits(width - 1);
            w.vadr_num().bits(height - 1);
            // Green and blue in the first line, red and green in the second.
            w.bayer_mode().bits(1);
            w.hsync_start_exist().clear_bit();
            w.hsync_end_exist().clear_bit()
        });
        // BT.709, from 16 to 235: what a player takes it for when nobody says.
        isp.yuv_format()
            .modify(|_, w| w.yuv_mode().set_bit().yuv_range().set_bit());
        // What is set counts at once, as nothing runs yet.
        isp.shadow_reg_ctrl()
            .modify(|_, w| w.shadow_update_sel().bits(0));
    }
    light(&isp);
    // SAFETY: as above.
    unsafe {
        isp.cntl().write_with_zero(|w| {
            w.mipi_data_en().set_bit();
            w.isp_in_src().bits(0);
            // Ten bits in; colours for every two dots of every two lines out.
            w.isp_data_type().bits(1);
            w.isp_out_type().bits(3);
            w.demosaic_en().set_bit();
            w.gamma_en().set_bit();
            w.rgb2yuv_en().set_bit()
        });
        isp.cntl().modify(|_, w| w.isp_en().set_bit());
    }
}

/// Stops it.
pub(crate) fn stop() {
    // SAFETY: as in `start`.
    let isp = unsafe { ISP::steal() };
    isp.cntl().modify(|_, w| w.isp_en().clear_bit());
}

fn light(isp: &ISP) {
    let mut lengths = [0u32; 2];
    let mut made = [0u32; 4];
    for (i, (power, value)) in LIGHT.into_iter().enumerate() {
        lengths[i / 8] |= power << (21 - i % 8 * 3);
        made[i / 4] |= u32::from(value) << (24 - i % 4 * 8);
    }
    macro_rules! colour {
        ($x1:ident, $x2:ident, $y1:ident, $y2:ident, $y3:ident, $y4:ident) => {
            // SAFETY: a curve, whatever its shape.
            unsafe {
                isp.$x1().write(|w| w.bits(lengths[0]));
                isp.$x2().write(|w| w.bits(lengths[1]));
                isp.$y1().write(|w| w.bits(made[0]));
                isp.$y2().write(|w| w.bits(made[1]));
                isp.$y3().write(|w| w.bits(made[2]));
                isp.$y4().write(|w| w.bits(made[3]));
            }
        };
    }
    colour!(
        gamma_rx1, gamma_rx2, gamma_ry1, gamma_ry2, gamma_ry3, gamma_ry4
    );
    colour!(
        gamma_gx1, gamma_gx2, gamma_gy1, gamma_gy2, gamma_gy3, gamma_gy4
    );
    colour!(
        gamma_bx1, gamma_bx2, gamma_by1, gamma_by2, gamma_by3, gamma_by4
    );
    isp.gamma_ctrl().modify(|_, w| w.gamma_update().set_bit());
    crate::memory::soon(|| isp.gamma_ctrl().read().gamma_update().bit_is_clear());
}
