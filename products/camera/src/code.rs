//! The code that a phone sets the camera up with, on the board's serial port while the camera
//! has no owner: for whoever has flashed one and has no label to stick on it.

use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_time::{Duration, Timer};
use esp_println::{print, println};
use hs_device::Setup;
use qrcodegen_no_heap::{QrCode, QrCodeEcc, Version};

/// The link, for as long as it may be shown.
static LINK: Mutex<CriticalSectionRawMutex, RefCell<Option<String>>> =
    Mutex::new(RefCell::new(None));

/// The largest code that is drawn, for some 420 characters. A link has half of that.
const LARGEST: Version = Version::new(13);
/// White around it, which readers need to find it by.
const BORDER: i32 = 4;

/// What the device core says of being set up.
pub fn told(setup: &Setup<'_>) {
    let link = setup.link.map(String::from);
    LINK.lock(|kept| *kept.borrow_mut() = link);
}

/// Shows it now and then, as nobody knows when somebody looks.
#[embassy_executor::task]
pub async fn show() -> ! {
    loop {
        Timer::after(Duration::from_secs(10)).await;
        let Some(link) = LINK.lock(|kept| kept.borrow().clone()) else {
            continue;
        };
        println!("\r\nSet this camera up: scan this, or open the link.\r");
        let (size, black) = squares(&link);
        let is_black = |x: i32, y: i32| {
            let within = |v: i32| (0..size).contains(&v);
            within(x) && within(y) && black[(y * size + x) as usize]
        };
        // Two rows of squares are one line of text, black on white whatever colours the
        // terminal has.
        for y in (-BORDER..size + BORDER).step_by(2) {
            print!("\x1b[30;107m");
            for x in -BORDER..size + BORDER {
                print!(
                    "{}",
                    match (is_black(x, y), is_black(x, y + 1)) {
                        (false, false) => ' ',
                        (true, false) => '▀',
                        (false, true) => '▄',
                        (true, true) => '█',
                    }
                );
            }
            println!("\x1b[0m\r");
            // The port is slow, and there is more to do than this.
            Timer::after(Duration::from_millis(20)).await;
        }
        println!("{link}\r");
    }
}

/// The code: how many squares it has in a row, and row by row whether each is black.
#[inline(never)]
fn squares(link: &str) -> (i32, Vec<bool>) {
    let (mut work, mut out) = ([0; LARGEST.buffer_len()], [0; LARGEST.buffer_len()]);
    let (ecc, least) = (QrCodeEcc::Low, Version::MIN);
    let made = QrCode::encode_text(link, &mut work, &mut out, ecc, least, LARGEST, None, true);
    let Ok(code) = made else {
        return (0, Vec::new());
    };
    let size = code.size();
    let black = (0..size * size).map(|at| code.get_module(at % size, at / size));
    (size, black.collect())
}
