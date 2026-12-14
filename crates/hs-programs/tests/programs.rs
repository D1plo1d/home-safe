//! Programs written in WebAssembly text, installed, run and replaced.

use hs_programs::{Channel, Error, Programs};

/// A program that counts the requests it has answered. Its response is the
/// count (four bytes, little endian) and its version number. The first
/// byte of a request can ask for more:
///
/// 1 switch the output on, 2 never return, 3 crash, 4 flip the output,
/// 5 switch the output on and then crash.
fn counter(version: u8, takes_state: bool) -> Vec<u8> {
    let restore = if takes_state {
        "(i32.store (i32.const 0) (i32.load (local.get $ptr))) (i32.const 0)"
    } else {
        "(i32.const 1)"
    };
    wat::parse_str(format!(
        r#"(module
          (import "hs" "output_get" (func $output_get (result i32)))
          (import "hs" "output_set" (func $output_set (param i32)))
          (memory (export "memory") 1)
          (func (export "hs_alloc") (param i32) (result i32) (i32.const 1024))
          (func (export "hs_handle") (param $ptr i32) (param $len i32) (result i64)
            (local $op i32)
            (if (i32.gt_s (local.get $len) (i32.const 0))
              (then (local.set $op (i32.load8_u (local.get $ptr)))))
            (if (i32.eq (local.get $op) (i32.const 1)) (then (call $output_set (i32.const 1))))
            (if (i32.eq (local.get $op) (i32.const 2)) (then (loop $forever (br $forever))))
            (if (i32.eq (local.get $op) (i32.const 3)) (then (unreachable)))
            (if (i32.eq (local.get $op) (i32.const 4))
              (then (call $output_set (i32.eqz (call $output_get)))))
            (if (i32.eq (local.get $op) (i32.const 5))
              (then (call $output_set (i32.const 1)) (unreachable)))
            (i32.store (i32.const 0) (i32.add (i32.load (i32.const 0)) (i32.const 1)))
            (i32.store (i32.const 2048) (i32.load (i32.const 0)))
            (i32.store8 (i32.const 2052) (i32.const {version}))
            (i64.or (i64.shl (i64.const 2048) (i64.const 32)) (i64.const 5)))
          (func (export "hs_save") (result i64) (i64.const 4))
          (func (export "hs_restore") (param $ptr i32) (param $len i32) (result i32)
            (if (i32.ne (local.get $len) (i32.const 4)) (then (return (i32.const 1))))
            {restore}))"#
    ))
    .unwrap()
}

/// Asks the running program a question; returns (count, version).
fn ask(programs: &mut Programs, request: &[u8]) -> Result<(u32, u8), Error> {
    let mut output = false;
    let response = programs.call(&mut output, request)?;
    assert_eq!(response.len(), 5);
    Ok((
        u32::from_le_bytes(response[..4].try_into().unwrap()),
        response[4],
    ))
}

#[test]
fn nothing_runs_until_something_is_installed() {
    let mut programs = Programs::new();
    assert!(!programs.is_running());
    assert_eq!(programs.following(), Channel::Stable);
    assert_eq!(programs.call(&mut false, b""), Err(Error::Missing));
    assert_eq!(programs.hash(Channel::Stable), None);
}

#[test]
fn a_program_answers_requests_and_keeps_state() {
    let mut programs = Programs::new();
    programs.install(Channel::Stable, counter(1, true)).unwrap();
    assert!(programs.is_running());
    assert_eq!(ask(&mut programs, b""), Ok((1, 1)));
    assert_eq!(ask(&mut programs, b""), Ok((2, 1)));
    assert_eq!(programs.bytes(Channel::Stable).unwrap(), counter(1, true));
}

#[test]
fn a_new_version_takes_over_between_two_requests_with_the_state() {
    let mut programs = Programs::new();
    programs.install(Channel::Stable, counter(1, true)).unwrap();
    for expected in 1..=3 {
        assert_eq!(ask(&mut programs, b""), Ok((expected, 1)));
    }
    let before = programs.hash(Channel::Stable);

    programs.install(Channel::Stable, counter(2, true)).unwrap();

    // The very next request is answered by the new version, carrying on
    // from where the old one was.
    assert_eq!(ask(&mut programs, b""), Ok((4, 2)));
    assert_eq!(ask(&mut programs, b""), Ok((5, 2)));
    assert_ne!(programs.hash(Channel::Stable), before);
}

#[test]
fn a_replacement_that_fails_leaves_the_old_program_running() {
    let mut programs = Programs::new();
    programs.install(Channel::Stable, counter(1, true)).unwrap();
    assert_eq!(ask(&mut programs, b""), Ok((1, 1)));
    let installed = programs.hash(Channel::Stable);

    // One that will not take the state over.
    assert_eq!(
        programs.install(Channel::Stable, counter(2, false)),
        Err(Error::StateRefused)
    );
    // Things that are not programs at all.
    assert_eq!(
        programs.install(Channel::Stable, b"not wasm".to_vec()),
        Err(Error::NotAProgram)
    );
    let no_exports = wat::parse_str("(module (memory (export \"memory\") 1))").unwrap();
    assert_eq!(
        programs.install(Channel::Stable, no_exports),
        Err(Error::NotAProgram)
    );
    let crashes_on_start = wat::parse_str(
        r#"(module (memory (export "memory") 1)
             (func $start (unreachable)) (start $start)
             (func (export "hs_alloc") (param i32) (result i32) (i32.const 0))
             (func (export "hs_handle") (param i32 i32) (result i64) (i64.const 0)))"#,
    )
    .unwrap();
    assert_eq!(
        programs.install(Channel::Stable, crashes_on_start),
        Err(Error::NotAProgram)
    );
    let too_big = wat::parse_str(
        r#"(module (memory (export "memory") 8)
             (func (export "hs_alloc") (param i32) (result i32) (i32.const 0))
             (func (export "hs_handle") (param i32 i32) (result i64) (i64.const 0)))"#,
    )
    .unwrap();
    assert_eq!(
        programs.install(Channel::Stable, too_big),
        Err(Error::NotAProgram)
    );

    // Through all of that the old program kept its place and its count.
    assert_eq!(programs.hash(Channel::Stable), installed);
    assert_eq!(ask(&mut programs, b""), Ok((2, 1)));
}

#[test]
fn channels() {
    let mut programs = Programs::new();
    programs.install(Channel::Stable, counter(1, true)).unwrap();
    assert_eq!(ask(&mut programs, b""), Ok((1, 1)));

    // Nothing on beta yet.
    assert_eq!(programs.follow(Channel::Beta), Err(Error::Missing));
    assert_eq!(programs.following(), Channel::Stable);

    // Installing on the channel the device does not follow changes nothing
    // that is running.
    programs.install(Channel::Beta, counter(9, true)).unwrap();
    assert_eq!(ask(&mut programs, b""), Ok((2, 1)));
    assert_ne!(programs.hash(Channel::Beta), programs.hash(Channel::Stable));
    // Something that could never start is refused there too.
    assert_eq!(
        programs.install(Channel::Beta, b"junk".to_vec()),
        Err(Error::NotAProgram)
    );

    // Following beta hands the state to beta's program, and back again.
    programs.follow(Channel::Beta).unwrap();
    assert_eq!(programs.following(), Channel::Beta);
    assert_eq!(ask(&mut programs, b""), Ok((3, 9)));
    programs.follow(Channel::Stable).unwrap();
    assert_eq!(ask(&mut programs, b""), Ok((4, 1)));
    programs.follow(Channel::Stable).unwrap();
    assert_eq!(ask(&mut programs, b""), Ok((5, 1)));

    // A beta that will not take the state: the device stays where it is.
    programs.install(Channel::Beta, counter(8, false)).unwrap();
    assert_eq!(programs.follow(Channel::Beta), Err(Error::StateRefused));
    assert_eq!(programs.following(), Channel::Stable);
    assert_eq!(ask(&mut programs, b""), Ok((6, 1)));

    assert_eq!(
        Channel::from_byte(Channel::Beta.to_byte()),
        Some(Channel::Beta)
    );
    assert_eq!(Channel::from_byte(0), Some(Channel::Stable));
    assert_eq!(Channel::from_byte(2), None);
}

#[test]
fn a_program_that_never_returns_or_crashes_is_stopped_and_survives() {
    let mut programs = Programs::new();
    programs.install(Channel::Stable, counter(1, true)).unwrap();
    assert_eq!(ask(&mut programs, b""), Ok((1, 1)));
    assert_eq!(ask(&mut programs, &[2]), Err(Error::Failed), "endless loop");
    assert_eq!(ask(&mut programs, &[3]), Err(Error::Failed), "crash");
    // The next request gets a fresh allowance and the count is intact.
    assert_eq!(ask(&mut programs, b""), Ok((2, 1)));
}

#[test]
fn a_program_can_read_and_switch_the_output() {
    let mut programs = Programs::new();
    programs.install(Channel::Stable, counter(1, true)).unwrap();

    let mut output = false;
    programs.call(&mut output, &[1]).unwrap();
    assert!(output);
    programs.call(&mut output, &[4]).unwrap();
    assert!(!output, "flipped from what the device said it was");
    programs.call(&mut output, &[4]).unwrap();
    assert!(output);

    // A call that fails changes nothing on the device.
    let mut output = false;
    assert_eq!(programs.call(&mut output, &[5]), Err(Error::Failed));
    assert!(!output);
}

#[test]
fn a_program_cannot_take_more_memory_than_it_is_allowed() {
    let grows = wat::parse_str(
        r#"(module (memory (export "memory") 1)
             (func (export "hs_alloc") (param i32) (result i32) (i32.const 0))
             (func (export "hs_handle") (param i32 i32) (result i64)
               (drop (memory.grow (i32.const 100)))
               (i64.const 0)))"#,
    )
    .unwrap();
    let mut programs = Programs::new();
    programs.install(Channel::Stable, grows).unwrap();
    assert_eq!(programs.call(&mut false, b""), Err(Error::Failed));

    // Nor answer with more than a response may hold, or from outside its
    // memory.
    for (ptr, len) in [(0i64, 17 * 1024i64), (70_000, 16)] {
        let lies = wat::parse_str(format!(
            r#"(module (memory (export "memory") 1)
                 (func (export "hs_alloc") (param i32) (result i32) (i32.const 0))
                 (func (export "hs_handle") (param i32 i32) (result i64)
                   (i64.or (i64.shl (i64.const {ptr}) (i64.const 32)) (i64.const {len}))))"#
        ))
        .unwrap();
        let mut programs = Programs::new();
        programs.install(Channel::Stable, lies).unwrap();
        assert_eq!(programs.call(&mut false, b""), Err(Error::Failed));
    }
}

#[test]
fn a_request_that_does_not_fit_the_programs_memory_fails() {
    let mut programs = Programs::new();
    programs.install(Channel::Stable, counter(1, true)).unwrap();
    // The counter hands out address 1024 in a 64 kB memory.
    assert_eq!(
        programs.call(&mut false, &vec![0u8; 70_000]),
        Err(Error::Failed)
    );
    assert_eq!(ask(&mut programs, b""), Ok((1, 1)));
}
