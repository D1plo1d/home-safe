//! The WebAssembly core of the Home Secure single-page app.
//!
//! The page is the only centrally hosted piece of Home Secure: three static
//! files whose job is to get the user securely connected to a device and
//! then hand over to the app that device serves. It has to load fast on a
//! phone over a bad connection, so the core is Rust without a framework,
//! without `std`, and without generated JavaScript bindings. Its size is
//! tracked in CI.
//!
//! The page's script (`www/boot.js`) owns what only a browser can do. This
//! module is everything Home Secure itself defines, compiled from the same
//! crates the device runs, behind one entry point ([`engine::Core::call`]).
//! The module imports nothing.
//!
//! [`self_test`] runs both sides of every exchange in one process. It is a
//! native test; the browser's build does not carry the device's half.

#![cfg_attr(target_arch = "wasm32", no_std)]

extern crate alloc;

pub mod engine;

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
/// Covers the post-quantum identity (ML-KEM-768 key generation,
/// encapsulation, decapsulation), the sealed request and reply, the audio
/// modem in both directions, the derived transport certificate, and the
/// end-to-end session handshake. Returns
/// `true` only if all of it agrees.
pub fn self_test() -> bool {
    let mut entropy = FixedStream(0x686f_6d65_2d73_6166);

    // Post-quantum identity.
    let owner = IdentitySecret::generate(&mut entropy);
    let (ciphertext, sent_key) = owner.public().encapsulate(&mut entropy);
    if sent_key.expose() != owner.decapsulate(&ciphertext).expose() {
        return false;
    }

    // Device, pairing code, request.
    // The browser never needs the device's half of the transport key, so
    // this build has no elliptic-curve code to derive one with. Any 64 bytes
    // stand in for it here.
    let transport = hs_cert::TransportPublic(entropy.array());
    let device = DeviceSecrets::from_root_with_transport(&entropy.array(), transport);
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
        lookup: None,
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
    if opener.open(&heard) != Ok(status) {
        return false;
    }

    // The hashes to pin for the device's WebTransport certificate, worked
    // out from the pairing code alone.
    let now = 1_765_584_000;
    let pinned = hs_cert::certificate_hashes(&device.pairing_code().transport, now);
    let presented = hs_cert::certificate(&transport, hs_cert::Period::at(now));
    if pinned[1] != presented.hash() || pinned[0] == pinned[2] {
        return false;
    }

    // End-to-end session with the device, and one record each way.
    let device_identity = device.identity();
    let owner_fingerprint = owner.public().fingerprint();
    let mut hello = alloc::boxed::Box::new([0u8; hs_session::CLIENT_HELLO_LEN]);
    let pending =
        hs_session::client_start(&device_identity.public(), &owner, &mut entropy, &mut hello);
    let mut reply = [0u8; hs_session::DEVICE_REPLY_LEN];
    let Ok(answered) = hs_session::device_accept(
        &device_identity,
        &device.pairing_code().identity,
        |who| *who == owner_fingerprint,
        &hello,
        &mut entropy,
        &mut reply,
    ) else {
        return false;
    };
    let Ok((mut browser_side, finish)) = pending.finish(&owner, &reply) else {
        return false;
    };
    let Ok((mut device_side, who)) = answered.finish(&finish) else {
        return false;
    };
    // One stream, opened by the browser, with a record each way.
    let (header, mut ask, mut hear) = browser_side.streams.open();
    let Ok(Some((hs_session::StreamKind::Records(number), _))) =
        hs_session::StreamKind::parse(&header)
    else {
        return false;
    };
    let Ok((mut answer, mut listen)) = device_side.streams.accept(number) else {
        return false;
    };
    let mut wire = [0u8; 64];
    let said = |sealer: &mut hs_session::Sealer,
                opener: &mut hs_session::Opener,
                wire: &mut [u8; 64],
                text: &[u8]| {
        sealer.seal_record(text, true, wire).is_ok_and(|n| {
            matches!(opener.open_record(&mut wire[..n]), Ok(Some(r)) if r.content == text && r.last)
        })
    };
    // And a datagram.
    let mut datagram = [0u8; 64];
    let heard = browser_side
        .datagrams_out
        .seal_datagram(b"ping", &mut datagram)
        .is_ok_and(|n| device_side.datagrams_in.open_datagram(&mut datagram[..n]) == Ok(b"ping"));
    who == owner_fingerprint
        && said(&mut ask, &mut listen, &mut wire, b"lights on")
        && said(&mut answer, &mut hear, &mut wire, b"done")
        && heard
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use alloc::vec::Vec;
    use core::cell::RefCell;

    #[global_allocator]
    static ALLOCATOR: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

    /// Panics trap. No formatting machinery is linked in.
    #[panic_handler]
    fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
        core::arch::wasm32::unreachable()
    }

    /// The module's state and the buffers shared with the page.
    struct Global {
        core: crate::engine::Core,
        input: Vec<u8>,
        output: Vec<u8>,
    }

    /// The page calls into the module from one thread, one call at a time.
    struct SingleThreaded(RefCell<Global>);

    // SAFETY: wasm32-unknown-unknown has no threads; nothing else can reach
    // the cell while a call is using it.
    #[allow(unsafe_code)]
    unsafe impl Sync for SingleThreaded {}

    static GLOBAL: SingleThreaded = SingleThreaded(RefCell::new(Global {
        core: crate::engine::Core::new(),
        input: Vec::new(),
        output: Vec::new(),
    }));

    /// Makes room for `len` bytes of input and returns where to write them.
    #[allow(unsafe_code)]
    #[unsafe(no_mangle)]
    pub extern "C" fn hs_input(len: u32) -> *mut u8 {
        let mut global = GLOBAL.0.borrow_mut();
        global.input.clear();
        global.input.resize(len as usize, 0);
        global.input.as_mut_ptr()
    }

    /// Carries out an operation on the input. Returns the length of the
    /// output, or -1 if the operation was refused.
    #[allow(unsafe_code)]
    #[unsafe(no_mangle)]
    pub extern "C" fn hs_call(op: u32) -> i32 {
        let global = &mut *GLOBAL.0.borrow_mut();
        let result = global.core.call(op, &global.input);
        // Inputs include secrets; do not leave them lying in memory.
        global.input.iter_mut().for_each(|b| *b = 0);
        match result {
            Ok(output) => {
                global.output = output;
                global.output.len() as i32
            }
            Err(crate::engine::Refused) => {
                global.output = Vec::new();
                -1
            }
        }
    }

    /// Where the output of the last operation is.
    #[allow(unsafe_code)]
    #[unsafe(no_mangle)]
    pub extern "C" fn hs_output() -> *const u8 {
        GLOBAL.0.borrow().output.as_ptr()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn self_test_passes_natively() {
        assert!(super::self_test());
    }
}
