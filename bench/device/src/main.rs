//! Counts the instructions each Home Secure operation costs on a 32-bit
//! RISC-V core.
//!
//! Built for `riscv32imac-unknown-none-elf` (the ESP32-C6's instruction set)
//! or `riscv32imafc-unknown-none-elf` (the same plus a single-precision FPU)
//! and run under `qemu-system-riscv32 -icount shift=0`, where the `minstret`
//! counter is exact. See `run.sh`.
//!
//! On a host it runs the same suite as a smoke test and reports nanoseconds
//! in place of instructions, which are only good for spotting breakage.

#![cfg_attr(target_os = "none", no_std, no_main)]

extern crate alloc;

mod suite;

#[cfg(target_os = "none")]
mod bare_metal {
    use core::fmt::Write;
    use core::mem::MaybeUninit;
    use core::ptr::addr_of_mut;

    use embedded_alloc::LlffHeap;

    use crate::suite::{self, Platform};

    #[global_allocator]
    static HEAP: LlffHeap = LlffHeap::empty();
    const HEAP_SIZE: usize = 8 << 20;
    static mut HEAP_MEMORY: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];

    /// QEMU `virt` machine: 16550 UART data register.
    const UART: *mut u8 = 0x1000_0000 as *mut u8;
    /// QEMU `virt` machine: test finisher. Writing here stops the emulator.
    const FINISHER: *mut u32 = 0x0010_0000 as *mut u32;

    struct Console;

    impl Write for Console {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            for byte in s.bytes() {
                // SAFETY: the UART data register is always writable on this
                // machine and has no side effect other than output.
                unsafe { UART.write_volatile(byte) };
            }
            Ok(())
        }
    }

    fn exit(failed: bool) -> ! {
        let code = if failed { (1 << 16) | 0x3333 } else { 0x5555 };
        // SAFETY: writing the finisher register powers the machine off.
        unsafe { FINISHER.write_volatile(code) };
        loop {
            core::hint::spin_loop();
        }
    }

    struct Qemu;

    impl Platform for Qemu {
        fn instructions(&mut self) -> u64 {
            // The counter is 64 bits wide, read as two halves; re-read the
            // high half to catch a carry between the two reads.
            loop {
                let high = riscv::register::minstreth::read();
                let low = riscv::register::minstret::read();
                if high == riscv::register::minstreth::read() {
                    return ((high as u64) << 32) | low as u64;
                }
            }
        }

        fn report(&mut self, name: &str, instructions: u64) {
            let _ = writeln!(Console, "BENCH,{name},{instructions}");
        }
    }

    #[riscv_rt::entry]
    fn main() -> ! {
        // SAFETY: called once, before any allocation, with memory nothing
        // else refers to.
        unsafe { HEAP.init(addr_of_mut!(HEAP_MEMORY) as usize, HEAP_SIZE) };
        suite::run(&mut Qemu);
        let _ = writeln!(Console, "DONE");
        exit(false)
    }

    #[panic_handler]
    fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
        let _ = writeln!(Console, "PANIC {info}");
        exit(true)
    }
}

#[cfg(not(target_os = "none"))]
fn main() {
    struct Host(std::time::Instant);

    impl suite::Platform for Host {
        fn instructions(&mut self) -> u64 {
            self.0.elapsed().as_nanos() as u64
        }

        fn report(&mut self, name: &str, nanoseconds: u64) {
            println!("HOST,{name},{nanoseconds}");
        }
    }

    suite::run(&mut Host(std::time::Instant::now()));
    println!("DONE");
}
