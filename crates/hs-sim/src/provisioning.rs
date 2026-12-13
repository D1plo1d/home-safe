//! The whole first-contact flow, end to end, with both parties simulated.
//!
//! ```text
//! browser                                   device
//!    |  <------- QR code (pairing code) ------  |
//!    |  == sealed request, as sound ========>   |
//!    |                                 joins Wi-Fi
//!    |  <======= sealed status, as sound =====  |
//! ```
//!
//! The browser and the device here share nothing but the QR code and two
//! one-way audio paths, exactly as in reality.

use hs_crypto::Entropy;
use hs_modem::{Demodulator, Modulator};
use hs_provision::{
    DeviceSecrets, MAX_REQUEST_FRAME_LEN, PairingCode, ProvisionRequest, ProvisionStatus,
    ReplyOpener, seal_request,
};

use crate::channel::Channel;
use crate::rng::SimRng;

/// Sample rate of the phone's audio hardware.
pub const BROWSER_RATE: u32 = 48_000;
/// Sample rate of the device's microphone and speaker.
pub const DEVICE_RATE: u32 = 16_000;

/// What happened during a simulated provisioning run.
#[derive(Debug)]
pub struct Transcript {
    /// The QR code content the browser scanned.
    pub pairing_text: String,
    /// Size of the sealed request in bytes.
    pub request_frame_len: usize,
    /// What the browser's speaker played.
    pub request_audio: Vec<f32>,
    /// What the device decrypted, if it heard and accepted the request.
    pub device_received: Option<ProvisionRequest>,
    /// What the device's speaker played, if it answered.
    pub reply_audio: Vec<f32>,
    /// The status the browser ended up with, if the reply got through.
    pub browser_received: Option<ProvisionStatus>,
}

/// Something that can hear frames: a demodulator fed by a microphone.
fn listen(recording: &[f32], sample_rate: u32) -> Vec<Vec<u8>> {
    let mut demod = Demodulator::new(sample_rate).expect("supported rate");
    let mut frames = Vec::new();
    for chunk in recording.chunks(sample_rate as usize / 50) {
        demod.push(chunk);
        frames.extend(std::iter::from_fn(|| demod.poll()).flatten());
    }
    frames
}

/// Runs one provisioning attempt.
///
/// `join_wifi` stands in for the device's Wi-Fi stack: given the decrypted
/// request it returns the outcome to report.
pub fn run(
    device_root: &[u8; 32],
    request: &ProvisionRequest,
    room: &Channel,
    join_wifi: impl FnOnce(&ProvisionRequest) -> ProvisionStatus,
    rng: &mut SimRng,
) -> Transcript {
    // Factory: the device derives its secrets and its QR code is printed.
    let device = DeviceSecrets::from_root(device_root);
    let pairing_text = device.pairing_code().to_text().as_str().to_owned();

    // Browser: scan the QR code, seal the request, play it.
    let code = PairingCode::from_text(&pairing_text).expect("freshly encoded");
    let mut frame = [0u8; MAX_REQUEST_FRAME_LEN];
    let (request_frame_len, opener) =
        seal_request(&code, request, rng, &mut frame).expect("valid request");
    let request_audio: Vec<f32> = Modulator::new(BROWSER_RATE, &frame[..request_frame_len])
        .expect("frame fits")
        .collect();

    let mut transcript = Transcript {
        pairing_text,
        request_frame_len,
        request_audio,
        device_received: None,
        reply_audio: Vec::new(),
        browser_received: None,
    };

    // Device: listen, decrypt, act, answer.
    let heard = room.transmit(&transcript.request_audio, BROWSER_RATE, DEVICE_RATE, rng);
    let Some((received, mut sealer)) = listen(&heard, DEVICE_RATE)
        .iter()
        .find_map(|frame| device.open_request(frame).ok())
    else {
        return transcript;
    };
    let status = join_wifi(&received);
    transcript.device_received = Some(received);
    let reply = sealer.seal(&status, rng).expect("first reply");
    transcript.reply_audio = Modulator::new(DEVICE_RATE, &reply)
        .expect("frame fits")
        .collect();

    // Browser: listen for the answer.
    let heard = room.transmit(&transcript.reply_audio, DEVICE_RATE, BROWSER_RATE, rng);
    transcript.browser_received = open_any(opener, &listen(&heard, BROWSER_RATE));
    transcript
}

fn open_any(mut opener: ReplyOpener, frames: &[Vec<u8>]) -> Option<ProvisionStatus> {
    frames.iter().find_map(|frame| opener.open(frame).ok())
}

/// Generates a fresh device root secret for a simulation.
pub fn device_root(rng: &mut SimRng) -> [u8; 32] {
    rng.array()
}
