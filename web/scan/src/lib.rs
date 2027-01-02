//! Reads a QR code off a picture from a camera (`docs/protocols/join.md`).
//!
//! Not every browser does that by itself. A module of its own, as it is
//! larger than the one that draws them (`web/join`) and only needed where a page looks through
//! the camera. It is called as `web/bootstrap`'s module is, and imports nothing.
//!
//! | Operation | Input | Output |
//! |---|---|---|
//! | 1 | width\[2\] ‖ how bright each pixel is, row by row | the text of a QR code in that picture; refused if there is none |

use rxing::common::{DetectorRXingResult, HybridBinarizer};
use rxing::qrcode::cpp_port::decoder::Decode;
use rxing::qrcode::cpp_port::detector::{FindFinderPatterns, GenerateFinderPatternSets, SampleQR};
use rxing::{Binarizer, Luma8LuminanceSource};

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
    let picture = Luma8LuminanceSource::new(pixels.to_vec(), wide as u32, high as u32).ok()?;
    let picture = HybridBinarizer::new(picture);
    let picture = picture.get_black_matrix().ok()?;
    // The steps of rxing's own `QrReader`, but for the text at the end: that takes tables of
    // old character sets, and a link has none.
    let mut corners = FindFinderPatterns(picture, false, 0);
    let codes = GenerateFinderPatternSets(&mut corners);
    codes.iter().find_map(|corners| {
        let squares = SampleQR(picture, corners).ok()?;
        let read = Decode(squares.getBits()).ok()?;
        let text = read.content().bytes();
        (read.isValid() && !text.is_empty()).then(|| text.to_vec())
    })
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use std::cell::RefCell;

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
        // Taken out meanwhile, so that it can be called again if this should trap.
        let mut input = std::mem::take(&mut GLOBAL.0.borrow_mut().0);
        let result = super::call(op, &input);
        // There are secrets in it; do not leave them lying in memory.
        input.iter_mut().for_each(|b| *b = 0);
        let ok = result.is_some();
        let (kept, output) = &mut *GLOBAL.0.borrow_mut();
        *kept = input;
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
        let mut all = vec![side as u8];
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
    fn a_picture_of_anything_else_is_no_trouble() {
        let link = format!(
            "https://d1plo1d.github.io/home-safe/#join.{}",
            "AbC9_-x".repeat(42)
        );
        let code = drawn(&link);
        let mut noise = 7u32;
        let mut next = || {
            noise = noise.wrapping_mul(1_103_515_245).wrapping_add(12345);
            noise >> 16
        };
        for round in 0..400 {
            let mut seen = picture(
                &code,
                320,
                240,
                2.0 + (round % 9) as f32 * 0.4,
                round as f32,
            );
            // Squares of anything over it, up to nothing of the code.
            for _ in 0..round % 40 {
                let (x, y, side, value) = (next() % 280, next() % 200, 1 + next() % 40, next());
                for at in 0..side * side {
                    let (x, y) = (x + at % side, y + at / side);
                    seen[2 + (y * 320 + x) as usize] = (value ^ (at * (value & 1))) as u8;
                }
            }
            if let Some(read) = call(1, &seen) {
                assert_eq!(
                    read,
                    link.as_bytes(),
                    "what is read is right, or nothing is"
                );
            }
        }
        for _ in 0..50 {
            let mut seen = vec![1, 64];
            seen.extend((0..320 * 240).map(|_| next() as u8));
            assert!(call(1, &seen).is_none());
        }
    }

    #[test]
    fn a_code_is_read_off_a_picture() {
        let link = format!(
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
            assert!(read >= 38, "{read} of 40 with squares of {square}");
        }
        // A picture with none in it, and nonsense.
        assert!(call(1, &picture(&[0], 640, 480, 5.0, 0.0)).is_none());
        for len in [0, 1, 2, 3, 600] {
            for wide in [0, 1, 21, 255] {
                assert!(call(1, &[&[0, wide][..], &vec![9; len]].concat()).is_none());
            }
        }
    }
}
