//! The WebAssembly core of the Home Secure bootstrap app.
//!
//! The bootstrap is the only centrally hosted piece of Home Secure: a static
//! page whose job is to get the user securely connected to a device and then
//! hand over to the app that device serves. It has to load fast on a phone
//! over a bad connection, so it is written in Rust without a framework,
//! without `std`, and without generated JavaScript bindings. Its size is
//! tracked in CI.
//!
//! Right now this crate proves the foundation: the exact crates the device
//! runs (`hs-crypto`, `hs-provision`, `hs-modem`) compile to a small
//! WebAssembly module with **no imports**, and a complete provisioning
//! exchange runs correctly inside it ([`self_test`]). The user-facing app
//! (camera, audio, passkeys, transport) is built on top of this next.

#![cfg_attr(target_arch = "wasm32", no_std)]

extern crate alloc;

use alloc::vec::Vec;

use hs_crypto::Entropy;
use hs_crypto::identity::IdentitySecret;
use hs_modem::{Demodulator, Modulator};
use hs_provision::{
    DeviceSecrets, Hostname, MAX_REQUEST_FRAME_LEN, ProvisionRequest, ProvisionStatus, Ssid,
    WifiSecret, seal_request,
};

/// Sample rate used by the self-test's audio loopback.
const SELF_TEST_RATE: u32 = 16_000;

/// A fixed byte stream standing in for randomness in [`self_test`].
///
/// A self-test must be reproducible, and its keys protect nothing. Real
/// builds take entropy from `crypto.getRandomValues`.
struct FixedStream(u64);

impl Entropy for FixedStream {
    fn fill(&mut self, dest: &mut [u8]) {
        for b in dest {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *b = (z ^ (z >> 31)) as u8;
        }
    }
}

/// Modulates `frame`, demodulates the audio, and returns what was heard.
fn over_sound(frame: &[u8]) -> Option<Vec<u8>> {
    let mut rx = Demodulator::new(SELF_TEST_RATE).ok()?;
    let tx = Modulator::new(SELF_TEST_RATE, frame).ok()?;
    let mut chunk = [0.0f32; 512];
    let mut filled = 0;
    for sample in tx {
        chunk[filled] = sample;
        filled += 1;
        if filled == chunk.len() {
            rx.push(&chunk);
            filled = 0;
        }
    }
    rx.push(&chunk[..filled]);
    rx.push(&[0.0; 2048]);
    rx.poll()?.ok()
}

/// Runs a complete provisioning exchange in memory and checks every step.
///
/// Covers the hybrid post-quantum identity (X-Wing key generation,
/// encapsulation, decapsulation), the sealed request and reply, and the
/// audio modem in both directions. Returns `true` only if all of it agrees.
pub fn self_test() -> bool {
    let mut entropy = FixedStream(0x686f_6d65_2d73_6166);

    // Hybrid post-quantum identity.
    let owner = IdentitySecret::generate(&mut entropy);
    let (ciphertext, sent_key) = owner.public().encapsulate(&mut entropy);
    let Ok(received_key) = owner.decapsulate(&ciphertext) else {
        return false;
    };
    if sent_key.expose() != received_key.expose() {
        return false;
    }

    // Device, pairing code, request.
    let device = DeviceSecrets::from_root(&entropy.array());
    let (Ok(ssid), Ok(wifi_secret), Ok(hostname)) = (
        Ssid::new(b"self-test"),
        WifiSecret::new(b"not a real password"),
        Hostname::new("self-test"),
    ) else {
        return false;
    };
    let request = ProvisionRequest {
        unix_time: 1_797_000_000,
        owner: owner.public().fingerprint(),
        ssid,
        wifi_secret,
        hostname,
    };

    // Browser to device.
    let mut frame = [0u8; MAX_REQUEST_FRAME_LEN];
    let Ok((len, mut opener)) =
        seal_request(device.pairing_code(), &request, &mut entropy, &mut frame)
    else {
        return false;
    };
    let Some(heard) = over_sound(&frame[..len]) else {
        return false;
    };
    let Ok((received, mut sealer)) = device.open_request(&heard) else {
        return false;
    };
    if received != request {
        return false;
    }

    // Device to browser.
    let status = ProvisionStatus::Joined {
        ipv4: [192, 0, 2, 1],
        port: 4433,
    };
    let Ok(reply) = sealer.seal(&status, &mut entropy) else {
        return false;
    };
    let Some(heard) = over_sound(&reply) else {
        return false;
    };
    opener.open(&heard) == Ok(status)
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    #[global_allocator]
    static ALLOCATOR: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

    /// Panics trap. No formatting machinery is linked in.
    #[panic_handler]
    fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
        core::arch::wasm32::unreachable()
    }

    /// Exported to JavaScript: returns 1 if [`crate::self_test`] passes.
    #[allow(unsafe_code)]
    #[unsafe(no_mangle)]
    pub extern "C" fn hs_self_test() -> u32 {
        u32::from(crate::self_test())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn self_test_passes_natively() {
        assert!(super::self_test());
    }
}
