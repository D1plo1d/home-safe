//! Host-side simulation for Home Secure.
//!
//! Real hardware is slow to iterate on and acoustics are hard to reproduce,
//! so every flow is first made to work here, against models that are
//! deliberately unkind: a noisy, echoing room between two sound cards whose
//! clocks disagree.
//!
//! * [`provisioning`] — the complete first-contact flow, both parties.
//! * [`channel`] — the acoustic path between a speaker and a microphone.
//! * [`wav`] — write audio to disk so you can listen to it.
//! * [`rng`] — small deterministic generators for reproducible runs.

pub mod channel;
pub mod provisioning;
pub mod rng;
pub mod wav;
