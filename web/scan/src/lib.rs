//! Reads a QR code off a picture from a camera (`docs/protocols/join.md`).
//!
//! Not every browser does that by itself. A module of its own, as it is three times as
//! large as the one that draws them (`web/join`) and only needed where a page looks through
//! the camera. It is called as `web/bootstrap`'s module is, and imports nothing.
//!
//! | Operation | Input | Output |
//! |---|---|---|
//! | 1 | width\[2\] ‖ how bright each pixel is, row by row | the text of a QR code in that picture; refused if there is none |

#![cfg_attr(target_arch = "wasm32", no_std)]

extern crate alloc;

use alloc::vec::Vec;

/// Carries out one operation. `None`: there is no code to be read, or the input makes no
/// sense.
pub fn call(op: u32, input: &[u8]) -> Option<Vec<u8>> {
    match op {
        1 => read_qr(input),
        _ => None,
    }
}

/// Reads a QR code off a picture from a camera, big-endian width first.
fn read_qr(input: &[u8]) -> Option<Vec<u8>> {
    let (wide, pixels) = input.split_first_chunk::<2>()?;
    let wide = usize::from(u16::from_be_bytes(*wide));
    let high = pixels.len().checked_div(wide)?;
    // Three squares in the corners take more than this.
    if wide < 21 || high < 21 || !pixels.len().is_multiple_of(wide) {
        return None;
    }
    let mut picture =
        rqrr::PreparedImage::prepare_from_greyscale(wide, high, |x, y| pixels[y * wide + x]);
    let found = picture.detect_grids();
    let text = found.iter().find_map(|grid| grid.decode().ok())?.1;
    Some(text.into_bytes())
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use alloc::vec::Vec;
    use core::cell::RefCell;

    #[global_allocator]
    static ALLOCATOR: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

    #[panic_handler]
    fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
        core::arch::wasm32::unreachable()
    }

    struct SingleThreaded(RefCell<(Vec<u8>, Vec<u8>)>);

    // SAFETY: wasm32-unknown-unknown has no threads; nothing else can reach
    // the cell while a call is using it.
    #[allow(unsafe_code)]
    unsafe impl Sync for SingleThreaded {}

    static GLOBAL: SingleThreaded = SingleThreaded(RefCell::new((Vec::new(), Vec::new())));

    /// Makes room for `len` bytes of input and returns where to write them.
    #[allow(unsafe_code)]
    #[unsafe(no_mangle)]
    pub extern "C" fn hs_input(len: u32) -> *mut u8 {
        let input = &mut GLOBAL.0.borrow_mut().0;
        input.clear();
        input.resize(len as usize, 0);
        input.as_mut_ptr()
    }

    /// Carries out an operation on the input. Returns the length of the output,
    /// or -1 if the operation was refused.
    #[allow(unsafe_code)]
    #[unsafe(no_mangle)]
    pub extern "C" fn hs_call(op: u32) -> i32 {
        let (input, output) = &mut *GLOBAL.0.borrow_mut();
        let result = super::call(op, input);
        // There are secrets in it; do not leave them lying in memory.
        input.iter_mut().for_each(|b| *b = 0);
        let ok = result.is_some();
        *output = result.unwrap_or_default();
        if ok { output.len() as i32 } else { -1 }
    }

    /// Where the output of the last operation is.
    #[allow(unsafe_code)]
    #[unsafe(no_mangle)]
    pub extern "C" fn hs_output() -> *const u8 {
        GLOBAL.0.borrow().1.as_ptr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qrcodegen_no_heap::{QrCode, QrCodeEcc, Version};

    /// The code for a text: its side, and a byte for each square.
    fn drawn(text: &str) -> Vec<u8> {
        const MAX: Version = Version::new(20);
        let (mut a, mut b) = ([0; MAX.buffer_len()], [0; MAX.buffer_len()]);
        let least = Version::MIN;
        let code =
            QrCode::encode_text(text, &mut a, &mut b, QrCodeEcc::Low, least, MAX, None, true);
        let code = code.unwrap();
        let side = code.size();
        let mut all = alloc::vec![side as u8];
        all.extend((0..side * side).map(|at| u8::from(code.get_module(at % side, at / side))));
        all
    }

    /// A picture of a code as a camera has it: turned, grey, uneven light, and noise.
    fn picture(code: &[u8], wide: usize, high: usize, square: f32, turned: f32) -> Vec<u8> {
        let side = usize::from(code[0]);
        let (sin, cos) = turned.sin_cos();
        let middle = side as f32 / 2.0;
        let mut noise = 1u32;
        let mut picture = (wide as u16).to_be_bytes().to_vec();
        for y in 0..high {
            for x in 0..wide {
                let (dx, dy) = (x as f32 - wide as f32 / 2.0, y as f32 - high as f32 / 2.0);
                let (u, v) = (dx * cos + dy * sin, dy * cos - dx * sin);
                let (u, v) = (u / square + middle, v / square + middle);
                let within = |v: f32| (0.0..side as f32).contains(&v);
                let dark = within(u) && within(v) && code[1 + v as usize * side + u as usize] == 1;
                noise = noise.wrapping_mul(1_103_515_245).wrapping_add(12345);
                let light = 110.0 + 60.0 * x as f32 / wide as f32;
                let light = if dark { light * 0.3 } else { light } + (noise >> 16 & 15) as f32;
                picture.push(light as u8);
            }
        }
        picture
    }

    #[test]
    fn a_code_is_read_off_a_picture() {
        let link = alloc::format!(
            "https://d1plo1d.github.io/home-safe/#join.{}",
            "AbC9_-x".repeat(42)
        );
        let code = drawn(&link);
        // At nearly any angle: a camera gives another picture a moment later.
        for square in [4.0, 4.5, 5.0] {
            let turns = (0..40).map(|turn| turn as f32 * 0.157);
            let seen = |turned: f32| call(1, &picture(&code, 640, 480, square, turned));
            let read = turns.filter(|turned| seen(*turned).as_deref() == Some(link.as_bytes()));
            let read = read.count();
            assert!(read >= 34, "{read} of 40 with squares of {square}");
        }
        // A picture with none in it, and nonsense.
        assert!(call(1, &picture(&[0], 640, 480, 5.0, 0.0)).is_none());
        for len in [0, 1, 2, 3, 600] {
            for wide in [0, 1, 21, 255] {
                assert!(call(1, &[&[0, wide][..], &alloc::vec![9; len]].concat()).is_none());
            }
        }
    }
}
