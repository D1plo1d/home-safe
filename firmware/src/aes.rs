//! AES-GCM by the chip's own hardware, for the connections to browsers: about a tenth of
//! the processor's work for each kilobyte sent (`docs/device-timings.md`). The chip reads
//! and writes the packet itself; the processor only waits for it, some microseconds.
//!
//! The software takes over for anything the hardware refuses, so nothing depends on it.

use alloc::boxed::Box;

use embedded_quic::GcmHardware;
use esp_hal::aes::cipher_modes::Ecb;
use esp_hal::aes::dma::AesDmaBackend;
use esp_hal::aes::gcm::{AesGcmContext, GcmError};
use esp_hal::aes::{AesContext, Key, Operation};

/// What it takes of the chip.
pub struct AesParts {
    /// The hardware.
    pub aes: esp_hal::peripherals::AES<'static>,
    /// The channel that moves the bytes.
    pub dma: esp_hal::peripherals::DMA_AXI_CH1<'static>,
}

static HARDWARE: GcmHardware = GcmHardware {
    seal: |key, nonce, aad, payload| {
        let mut tag = [0; 16];
        let mut context = AesGcmContext::new(self::key(key)?);
        // Refused before anything was touched: the software does it.
        let handle = context.encrypt_in_place(nonce, aad, payload, &mut tag);
        if handle.ok()?.wait_blocking().is_err() {
            // Nobody stops it, so this does not happen. If it did, a part would be
            // encrypted: neither that nor the rest may go out, and nobody takes this.
            payload.fill(0);
        }
        Some(tag)
    },
    open: |key, nonce, aad, payload, tag| {
        let mut context = AesGcmContext::new(self::key(key)?);
        let handle = context.decrypt_in_place(nonce, aad, payload, tag).ok()?;
        match handle.wait_blocking() {
            Ok(()) => Some(true),
            Err(GcmError::TagMismatch) => Some(false),
            // It did not say. What was to be decrypted is not to be used.
            Err(_) => Some(false),
        }
    },
    block: |key, block| {
        let Some(key) = self::key(key) else {
            return false;
        };
        let mut context = AesContext::new(Ecb, Operation::Encrypt, key);
        // A copy, as it may be left half done.
        let mut out = *block;
        let Ok(handle) = context.process_in_place(&mut out) else {
            return false;
        };
        handle.wait_blocking();
        *block = out;
        true
    },
};

fn key(bytes: &[u8]) -> Option<Key> {
    match bytes.len() {
        16 => Some(<[u8; 16]>::try_from(bytes).ok()?.into()),
        32 => Some(<[u8; 32]>::try_from(bytes).ok()?.into()),
        _ => None,
    }
}

/// Turns it on, for good. Call it once there is a heap.
pub fn start(parts: AesParts) {
    let backend = Box::leak(Box::new(AesDmaBackend::new(parts.aes, parts.dma)));
    // It works for as long as this is there.
    core::mem::forget(backend.start());
    embedded_quic::set_gcm_hardware(&HARDWARE);
}
