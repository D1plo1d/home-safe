//! Memory that the camera's hardware reads and writes by itself, behind the processor's back:
//! what is in its caches has to be written out before, and forgotten after.

use alloc::alloc::Layout;
use core::ptr::NonNull;

/// As much as the caches move at once, or a multiple of it.
const LINE: usize = 128;

/// A piece of memory whose cache lines are nobody else's. It is never given back: whoever has
/// one keeps it as long as the device runs.
pub(crate) struct Area {
    at: NonNull<u8>,
    len: usize,
}

// SAFETY: nothing else has a pointer to it.
unsafe impl Send for Area {}

impl Area {
    /// `None` if there is no room. `inside`: in the chip's own memory, or else outside.
    pub(crate) fn new(len: usize, inside: bool) -> Option<Self> {
        use esp_alloc::MemoryCapability::{External, Internal};
        let len = len.next_multiple_of(LINE);
        let layout = Layout::from_size_align(len, LINE).ok()?;
        let place = if inside { Internal } else { External };
        // SAFETY: the layout is not empty.
        let at = unsafe { esp_alloc::HEAP.alloc_caps(place.into(), layout) };
        let at = NonNull::new(at)?;
        // SAFETY: it was just given to us, so many bytes long.
        unsafe { at.write_bytes(0, len) };
        let area = Self { at, len };
        area.write_out(len);
        area.forget(len);
        Some(area)
    }

    /// Where it is, for the hardware.
    pub(crate) fn address(&self) -> u32 {
        self.at.as_ptr() as u32
    }

    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    /// What is in it. The hardware must not be writing there.
    pub(crate) fn bytes(&self) -> &[u8] {
        // SAFETY: it is ours, whole, and was written when it was made.
        unsafe { core::slice::from_raw_parts(self.at.as_ptr(), self.len) }
    }

    /// The same, to change it. The hardware must have no part in it now.
    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: as above, and nobody else has it.
        unsafe { core::slice::from_raw_parts_mut(self.at.as_ptr(), self.len) }
    }

    /// What the processor wrote to the first bytes gets to where the hardware sees it.
    pub(crate) fn write_out(&self, len: usize) {
        self.sync(len, Cache_WriteBack_Addr);
    }

    /// What the hardware wrote to the first bytes gets to where the processor sees it.
    pub(crate) fn forget(&self, len: usize) {
        self.sync(len, Cache_Invalidate_Addr);
    }

    fn sync(&self, len: usize, how: unsafe extern "C" fn(u32, u32, u32)) {
        let len = len.next_multiple_of(LINE).min(self.len) as u32;
        // The first cache for data, and the second, which is only for memory outside.
        const FIRST: u32 = 1 << 4;
        const SECOND: u32 = 1 << 5;
        let outside = !(0x4ff0_0000..0x5000_0000).contains(&self.address());
        let caches = if outside { FIRST | SECOND } else { FIRST };
        // The chip has one set of registers for this. esp-hal has a lock of its own for them,
        // so nothing else may do this on the other core.
        critical_section::with(|_| {
            // SAFETY: whole lines, and only ours.
            unsafe { how(caches, self.address(), len) };
        });
    }
}

// In the chip's ROM.
unsafe extern "C" {
    fn Cache_WriteBack_Addr(caches: u32, address: u32, len: u32);
    fn Cache_Invalidate_Addr(caches: u32, address: u32, len: u32);
}

/// Waits for something that hardware does within microseconds. `false` if it does not.
pub(crate) fn soon(mut is_so: impl FnMut() -> bool) -> bool {
    let from = esp_hal::time::Instant::now();
    while !is_so() {
        if from.elapsed() > esp_hal::time::Duration::from_millis(5) {
            return is_so();
        }
    }
    true
}
