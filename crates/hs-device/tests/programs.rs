//! Programs, through the requests a browser makes to install and use them.
//!
//! These reach the request handler directly; the transport underneath is
//! covered by the browser test.

use hs_device::app::{
    MAX_PROGRAM_LEN, OP_CALL, OP_FOLLOW, OP_INSTALL, OP_PROGRAMS, STATUS_NO_PROGRAM,
    STATUS_NOT_A_PROGRAM, STATUS_OK, STATUS_PROGRAM_FAILED,
};
use hs_device::{Action, Device, State};
use hs_programs::Channel;

fn entropy(dest: &mut [u8]) {
    dest.fill(7);
}

fn device(stored: Option<&[u8]>) -> Device<u8> {
    Device::new(&[3; 32], stored, b"", entropy, 1)
}

/// A program that answers with its version and how many requests it has
/// had. A request starting with 1 switches the output on; 3 crashes.
fn program(version: u8) -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module
          (import "hs" "output_set" (func $output_set (param i32)))
          (memory (export "memory") 1)
          (func (export "hs_alloc") (param i32) (result i32) (i32.const 1024))
          (func (export "hs_handle") (param $ptr i32) (param $len i32) (result i64)
            (if (i32.gt_s (local.get $len) (i32.const 0)) (then
              (if (i32.eq (i32.load8_u (local.get $ptr)) (i32.const 1))
                (then (call $output_set (i32.const 1))))
              (if (i32.eq (i32.load8_u (local.get $ptr)) (i32.const 3)) (then (unreachable)))))
            (i32.store8 (i32.const 0) (i32.add (i32.load8_u (i32.const 0)) (i32.const 1)))
            (i32.store8 (i32.const 2048) (i32.const {version}))
            (i32.store8 (i32.const 2049) (i32.load8_u (i32.const 0)))
            (i64.or (i64.shl (i64.const 2048) (i64.const 32)) (i64.const 2)))
          (func (export "hs_save") (result i64) (i64.const 1))
          (func (export "hs_restore") (param $ptr i32) (param $len i32) (result i32)
            (i32.store8 (i32.const 0) (i32.load8_u (local.get $ptr)))
            (i32.const 0)))"#
    ))
    .unwrap()
}

fn install(channel: Channel, wasm: &[u8]) -> Vec<u8> {
    [&[OP_INSTALL, channel.to_byte()][..], wasm].concat()
}

fn actions(device: &mut Device<u8>) -> Vec<Action> {
    std::iter::from_fn(|| device.poll_action()).collect()
}

#[test]
fn install_call_replace_and_follow() {
    let mut device = device(None);
    assert_eq!(device.request(&[OP_PROGRAMS]), [STATUS_OK, 0, 0, 0, 0]);
    assert_eq!(device.request(&[OP_CALL]), [STATUS_NO_PROGRAM]);

    // Install on stable: it starts at once and is to be stored.
    assert_eq!(
        device.request(&install(Channel::Stable, &program(1))),
        [STATUS_OK]
    );
    assert_eq!(
        actions(&mut device),
        [Action::StoreProgram(Channel::Stable)]
    );
    assert_eq!(device.program(Channel::Stable).unwrap(), program(1));
    let listed = device.request(&[OP_PROGRAMS]);
    assert_eq!(listed[..4], [STATUS_OK, 0, 1, 1]);
    assert_eq!(listed.len(), 4 + 32 + 1);

    assert_eq!(device.request(&[OP_CALL]), [STATUS_OK, 1, 1]);
    assert_eq!(device.request(&[OP_CALL, 9, 9]), [STATUS_OK, 1, 2]);

    // The program switches the device's output.
    assert_eq!(device.request(&[OP_CALL, 1]), [STATUS_OK, 1, 3]);
    assert!(device.state().output);
    assert_eq!(
        actions(&mut device),
        [Action::SetOutput(true), Action::Persist]
    );

    // A crash is reported and the program carries on.
    assert_eq!(device.request(&[OP_CALL, 3]), [STATUS_PROGRAM_FAILED]);
    assert_eq!(device.request(&[OP_CALL]), [STATUS_OK, 1, 4]);

    // Version 2 takes over with the count.
    assert_eq!(
        device.request(&install(Channel::Stable, &program(2))),
        [STATUS_OK]
    );
    assert_eq!(device.request(&[OP_CALL]), [STATUS_OK, 2, 5]);

    // Junk is refused and changes nothing.
    assert_eq!(
        device.request(&install(Channel::Stable, b"junk")),
        [STATUS_NOT_A_PROGRAM]
    );
    assert_eq!(device.request(&[OP_CALL]), [STATUS_OK, 2, 6]);
    actions(&mut device);

    // Beta: nothing there, then something, then followed.
    assert_eq!(device.request(&[OP_FOLLOW, 1]), [STATUS_NO_PROGRAM]);
    assert_eq!(
        device.request(&install(Channel::Beta, &program(7))),
        [STATUS_OK]
    );
    assert_eq!(
        device.request(&[OP_CALL]),
        [STATUS_OK, 2, 7],
        "still on stable"
    );
    assert_eq!(device.request(&[OP_FOLLOW, 1]), [STATUS_OK]);
    assert_eq!(device.request(&[OP_CALL]), [STATUS_OK, 7, 8]);
    assert!(device.state().beta);
    assert_eq!(
        actions(&mut device),
        [Action::StoreProgram(Channel::Beta), Action::Persist]
    );
    assert_eq!(device.request(&[OP_PROGRAMS])[..3], [STATUS_OK, 1, 1]);
}

#[test]
fn programs_and_the_channel_come_back_after_a_restart() {
    let mut first = device(None);
    first.request(&install(Channel::Stable, &program(1)));
    first.request(&install(Channel::Beta, &program(7)));
    first.request(&[OP_FOLLOW, 1]);
    let state = first.state().to_bytes();
    let stored: Vec<(Channel, Vec<u8>)> = [Channel::Stable, Channel::Beta]
        .into_iter()
        .map(|channel| (channel, first.program(channel).unwrap().to_vec()))
        .collect();

    let mut second = device(Some(&state));
    assert!(State::from_bytes(&state).unwrap().beta);
    for (channel, wasm) in &stored {
        assert!(second.restore_program(*channel, wasm));
    }
    // It follows beta again. The count starts over: a program's own state
    // lives in its memory and is not kept across a restart.
    assert_eq!(second.request(&[OP_CALL]), [STATUS_OK, 7, 1]);
    assert_eq!(second.request(&[OP_PROGRAMS])[..3], [STATUS_OK, 1, 1]);
}

#[test]
fn malformed_requests_are_refused() {
    let mut device = device(None);
    assert_eq!(device.request(&[OP_INSTALL]), [1]);
    assert_eq!(
        device.request(&[OP_INSTALL, 5, 0, 0]),
        [1],
        "no such channel"
    );
    assert_eq!(device.request(&[OP_FOLLOW]), [1]);
    assert_eq!(device.request(&[OP_FOLLOW, 9]), [1]);
    assert_eq!(device.request(&[OP_PROGRAMS, 0]), [1]);
    // A module as large as is allowed is still a request the device reads.
    let largest = [&[OP_INSTALL, 0][..], &vec![0u8; MAX_PROGRAM_LEN]].concat();
    assert_eq!(device.request(&largest), [STATUS_NOT_A_PROGRAM]);
}
