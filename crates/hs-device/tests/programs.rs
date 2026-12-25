//! Programs, through the requests a browser makes to install and use them.
//!
//! These reach the request handler directly; the transport underneath is
//! covered by the browser test.

mod asking;

use asking::{Ask, Install, Status, ask, said, told};
use hs_device::app::MAX_PROGRAM_LEN;
use hs_device::proto::app::{Channel as Named, Programs};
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
    ask(Ask::Install(Install {
        channel: Named(channel.to_byte().into()),
        module: wasm,
    }))
}

/// Calls the program with this, and what it says.
fn call(device: &mut Device<u8>, request: &[u8]) -> Vec<u8> {
    let answer = device.request(&ask(Ask::Call(request)));
    told!(Called, &answer).to_vec()
}

fn listed(answer: &[u8]) -> Programs<'_> {
    told!(Programs, answer)
}

fn actions(device: &mut Device<u8>) -> Vec<Action> {
    std::iter::from_fn(|| device.poll_action()).collect()
}

#[test]
fn install_call_replace_and_follow() {
    let mut device = device(None);
    let answer = device.request(&ask(Ask::Programs));
    assert_eq!(listed(&answer), Programs::default());
    assert_eq!(
        device.request(&ask(Ask::Call(&[]))),
        said(Status::NO_PROGRAM)
    );

    // Install on stable: it starts at once and is to be stored.
    assert_eq!(
        device.request(&install(Channel::Stable, &program(1))),
        said(Status::OK)
    );
    assert_eq!(
        actions(&mut device),
        [Action::StoreProgram(Channel::Stable)]
    );
    assert_eq!(device.program(Channel::Stable).unwrap(), program(1));
    let answer = device.request(&ask(Ask::Programs));
    let there = listed(&answer);
    assert!(there.following == Named::STABLE && there.running);
    assert_eq!((there.stable.len(), there.beta.len()), (32, 0));

    assert_eq!(call(&mut device, &[]), [1, 1]);
    assert_eq!(call(&mut device, &[9, 9]), [1, 2]);

    // The program switches the device's output.
    assert_eq!(call(&mut device, &[1]), [1, 3]);
    assert!(device.state().output);
    assert_eq!(
        actions(&mut device),
        [Action::SetOutput(true), Action::Persist]
    );

    // A crash is reported and the program carries on.
    assert_eq!(
        device.request(&ask(Ask::Call(&[3]))),
        said(Status::PROGRAM_FAILED)
    );
    assert_eq!(call(&mut device, &[]), [1, 4]);

    // Version 2 takes over with the count.
    assert_eq!(
        device.request(&install(Channel::Stable, &program(2))),
        said(Status::OK)
    );
    assert_eq!(call(&mut device, &[]), [2, 5]);

    // Junk is refused and changes nothing.
    assert_eq!(
        device.request(&install(Channel::Stable, b"junk")),
        said(Status::NOT_A_PROGRAM)
    );
    assert_eq!(call(&mut device, &[]), [2, 6]);
    actions(&mut device);

    // Beta: nothing there, then something, then followed.
    assert_eq!(
        device.request(&ask(Ask::Follow(Named::BETA))),
        said(Status::NO_PROGRAM)
    );
    assert_eq!(
        device.request(&install(Channel::Beta, &program(7))),
        said(Status::OK)
    );
    assert_eq!(call(&mut device, &[]), [2, 7], "still on stable");
    assert_eq!(
        device.request(&ask(Ask::Follow(Named::BETA))),
        said(Status::OK)
    );
    assert_eq!(call(&mut device, &[]), [7, 8]);
    assert!(device.state().beta);
    assert_eq!(
        actions(&mut device),
        [Action::StoreProgram(Channel::Beta), Action::Persist]
    );
    let answer = device.request(&ask(Ask::Programs));
    let there = listed(&answer);
    assert!(there.following == Named::BETA && there.running);
}

#[test]
fn programs_and_the_channel_come_back_after_a_restart() {
    let mut first = device(None);
    first.request(&install(Channel::Stable, &program(1)));
    first.request(&install(Channel::Beta, &program(7)));
    first.request(&ask(Ask::Follow(Named::BETA)));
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
    assert_eq!(call(&mut second, &[]), [7, 1]);
    let answer = second.request(&ask(Ask::Programs));
    let there = listed(&answer);
    assert!(there.following == Named::BETA && there.running);
}

#[test]
fn malformed_requests_are_refused() {
    let mut device = device(None);
    let nonsense = [
        Ask::Install(Install {
            channel: Named(5),
            module: &[0, 0],
        }),
        Ask::Follow(Named(9)),
        Ask::Follow(Named(256)),
    ];
    for nonsense in nonsense {
        let answer = device.request(&ask(nonsense));
        assert_eq!(answer, said(Status::BAD_REQUEST), "no such channel");
    }
    // A module as large as is allowed is still a request the device reads.
    let largest = install(Channel::Stable, &vec![0u8; MAX_PROGRAM_LEN]);
    assert_eq!(device.request(&largest), said(Status::NOT_A_PROGRAM));
}
