#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers fail loudly"
)]
//! Steps under gdbserver, for real (skipped where gdbserver is not
//! installed), on `tests/fixtures/debuggee-x86_64.elf` (`debuggee.c`): a
//! step over keeps to `level_two`, never into `level_three`, and leaves
//! through its return to `level_one`; a step out of `parse_header` lands
//! at its return address in `main` with its result; a run-to's hit below
//! its stack pointer is passed; another breakpoint, an interrupt from
//! another thread and the deadline each end a run-to with their own stop;
//! the temporary breakpoint is gone after every one.

#![cfg(target_os = "linux")]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use binbun_debugger::breakpoints::BreakpointKind;
use binbun_debugger::helper::Helper;
use binbun_debugger::launch::{Launch, Stdio};
use binbun_debugger::stop::StopKind;
use binbun_debugger::symbols::SymbolTable;
use binbun_debugger::target::{Options, Target};
use binbun_loader::Image;

const LONG: Duration = Duration::from_secs(20);
const INPUT: &[u8] = b"GET / HTTP/1.0\nHost: binbun\n\n";

/// Whether gdbserver is installed; says so when it is not.
fn have_gdbserver() -> bool {
    let found = std::env::var_os("PATH")
        .iter()
        .flat_map(std::env::split_paths)
        .any(|dir| dir.join("gdbserver").is_file());
    if !found {
        eprintln!("gdbserver not installed: skipped");
    }
    found
}

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/debuggee-x86_64.elf")
        .canonicalize()
        .unwrap()
}

/// The fixture's function `name`: its static address and size.
fn function(name: &str) -> (u64, u64) {
    let table = SymbolTable::read(&fixture()).unwrap();
    let symbol = table.defined(name).unwrap();
    (symbol.address, symbol.size)
}

/// The fixture launched (ASLR off), stopped at its entry; its input
/// `input`, or its stdin left open.
fn started(input: Option<&[u8]>) -> Target {
    let data = std::fs::read(fixture()).unwrap();
    let entry = Image::parse(&data).unwrap().entry.unwrap();
    let launch = Launch {
        argv: vec![fixture().into_os_string()],
        cwd: None,
        env: Vec::new(),
        aslr: false,
        gdbserver: None,
        helper: Helper::new(
            env!("CARGO_BIN_EXE_binbun-debugger-exec"),
            Vec::<OsString>::new(),
        ),
        output_limit: 1 << 20,
        stdio: Stdio::Pipes,
    };
    let options = Options {
        static_entry: Some(entry),
        timeout: LONG,
    };
    let target = Target::launch(&launch, options).unwrap();
    if let Some(input) = input {
        let stdin = target.stdin().unwrap();
        stdin.write(input).unwrap();
        stdin.close();
    }
    target
}

/// Runs `target` to a breakpoint at the fixture's function `name`, then
/// removes it.
fn break_at(target: &mut Target, name: &str) {
    let live = target.to_live(function(name).0).unwrap();
    let id = target
        .add_breakpoint(live, BreakpointKind::Software)
        .unwrap();
    target.cont().unwrap();
    let stop = target.wait(LONG).unwrap().unwrap();
    assert_eq!(stop.kind, StopKind::Breakpoint { id });
    target.remove_breakpoint(id).unwrap();
}

fn register(target: &mut Target, name: &str) -> u64 {
    target.register(name).unwrap().unwrap().to_u64().unwrap()
}

/// The fixture's function holding the live `pc`, by its symbols.
fn holder(target: &Target, pc: u64) -> Option<&'static str> {
    let address = target.to_static(pc)?;
    [
        "level_one",
        "level_two",
        "level_three",
        "main",
        "parse_header",
    ]
    .into_iter()
    .find(|&name| {
        let (start, size) = function(name);
        (start..start + size).contains(&address)
    })
}

#[test]
fn a_step_over_keeps_to_the_function_and_leaves_by_its_return() {
    if !have_gdbserver() {
        return;
    }
    let mut target = started(Some(INPUT));
    break_at(&mut target, "level_two");
    let mut seen = Vec::new();
    let mut calls = 0;
    for _ in 0..200 {
        let before = register(&mut target, "rsp");
        let call = target.call_return().unwrap();
        let stop = target.step_over(LONG).unwrap();
        assert_eq!(stop.kind, StopKind::Step, "{stop:?}");
        let pc = stop.pc.unwrap();
        if let Some(after) = call {
            // The call run whole: where it returns, its stack popped.
            calls += 1;
            assert_eq!(pc, after);
            assert_eq!(register(&mut target, "rsp"), before);
        }
        let place = holder(&target, pc).unwrap();
        seen.push(place);
        if place != "level_two" {
            break;
        }
    }
    assert_eq!(calls, 1, "level_two calls level_three once");
    assert_eq!(seen.last(), Some(&"level_one"));
    assert!(!seen.contains(&"level_three"));
    assert_eq!(target.breakpoints(), []);
}

#[test]
fn a_step_out_lands_at_the_return_address_with_the_result() {
    if !have_gdbserver() {
        return;
    }
    let mut target = started(Some(INPUT));
    break_at(&mut target, "parse_header");
    let frames = target.frames(None, 2, None).unwrap();
    let stop = target.step_out(None, LONG).unwrap();
    assert_eq!(stop.kind, StopKind::Step);
    assert_eq!(stop.pc, Some(frames[1].pc));
    assert_eq!(holder(&target, frames[1].pc), Some("main"));
    // Its stack popped to the canonical frame address; its result in rax.
    assert_eq!(register(&mut target, "rsp"), frames[0].cfa);
    let header = INPUT.iter().position(|&byte| byte == b'\n').unwrap();
    assert_eq!(register(&mut target, "rax"), header as u64);
    assert_eq!(target.stop().unwrap().kind, StopKind::Step);
    assert_eq!(target.breakpoints(), []);
    target.cont().unwrap();
    let end = target.wait(LONG).unwrap().unwrap();
    assert_eq!(end.kind, StopKind::Exited { code: 3 });
}

#[test]
fn a_hit_below_the_stack_pointer_is_passed() {
    if !have_gdbserver() {
        return;
    }
    let mut target = started(Some(INPUT));
    let level_three = target.to_live(function("level_three").0).unwrap();
    // No frame's stack pointer is this high: level_three's one hit is
    // passed, and the program runs to its end.
    let stop = target.run_to(level_three, Some(u64::MAX), LONG).unwrap();
    assert_eq!(stop.kind, StopKind::Exited { code: 3 });
    assert!(String::from_utf8_lossy(&target.output().stdout).contains("header 14 of 29"));
}

#[test]
fn another_breakpoint_ends_a_run_to_and_its_own_breakpoint_goes() {
    if !have_gdbserver() {
        return;
    }
    let mut target = started(Some(INPUT));
    let parse_header = target.to_live(function("parse_header").0).unwrap();
    let ours = target
        .add_breakpoint(parse_header, BreakpointKind::Software)
        .unwrap();
    let level_three = target.to_live(function("level_three").0).unwrap();
    let stop = target.run_to(level_three, None, LONG).unwrap();
    assert_eq!(stop.kind, StopKind::Breakpoint { id: ours });
    let left: Vec<_> = target.breakpoints().iter().map(|b| b.id).collect();
    assert_eq!(left, [ours]);
    // Again, from there: its own hit, as a step.
    let stop = target.run_to(level_three, None, LONG).unwrap();
    assert_eq!(stop.kind, StopKind::Step);
    assert_eq!(stop.pc, Some(level_three));
    let left: Vec<_> = target.breakpoints().iter().map(|b| b.id).collect();
    assert_eq!(left, [ours]);
}

#[test]
fn an_interrupt_or_the_deadline_ends_a_run_to_stopped() {
    if !have_gdbserver() {
        return;
    }
    // Its stdin stays open: it waits in `read`.
    let mut target = started(None);
    let level_three = target.to_live(function("level_three").0).unwrap();
    let interrupter = target.interrupter().unwrap();
    let pause = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        interrupter.interrupt().unwrap();
    });
    let stop = target.run_to(level_three, None, LONG).unwrap();
    pause.join().unwrap();
    assert_eq!(stop.kind, StopKind::Interrupt);
    assert!(!target.is_running());
    assert_eq!(target.breakpoints(), []);
    // The deadline: the target interrupts it itself.
    let stop = target
        .run_to(level_three, None, Duration::from_millis(300))
        .unwrap();
    assert_eq!(stop.kind, StopKind::Interrupt);
    assert_eq!(target.breakpoints(), []);
    // In parts: nothing yet, then the input, then its hit.
    let run = target.begin_run_to(level_three, None).unwrap();
    let waited = target
        .wait_run_to(&run, Duration::from_millis(200))
        .unwrap();
    assert_eq!(waited, None);
    let stdin = target.stdin().unwrap();
    stdin.write(INPUT).unwrap();
    stdin.close();
    let stop = target.wait_run_to(&run, LONG).unwrap().unwrap();
    assert_eq!(stop.kind, StopKind::Step);
    assert_eq!(target.breakpoints().len(), 1);
    target.end_run_to(&run).unwrap();
    assert_eq!(target.breakpoints(), []);
}
