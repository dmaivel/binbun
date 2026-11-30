#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers fail loudly"
)]
//! The target under gdbserver, for real (skipped where gdbserver is not
//! installed), on `tests/fixtures/debuggee-x86_64.elf` (`debuggee.c`),
//! with ASLR off and on: the main image's slide from the auxiliary vector
//! is where the program runs; a breakpoint at `parse_header` hits with the
//! input in its first argument; the program's `SIGALRM` passes; its fault
//! says its address; the libraries are listed once the dynamic linker has
//! run; a read across the end of a mapping returns what is mapped;
//! requests while it runs are refused; an interrupt a step out of a
//! blocking read answers leaves no `SIGINT` stop behind; and nothing is
//! left at the end.

#![cfg(target_os = "linux")]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use binbun_debugger::Error;
use binbun_debugger::breakpoints::BreakpointKind;
use binbun_debugger::helper::Helper;
use binbun_debugger::launch::{Launch, Stdio};
use binbun_debugger::modules::Linked;
use binbun_debugger::stop::{Fault, StopKind};
use binbun_debugger::target::{Options, Target};
use binbun_loader::Image;
use binbun_semantics::core::Memory;
use gdb_remote::signal::Signal;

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

/// The fixture's entry point and `parse_header`, from its file.
fn statics() -> (u64, u64) {
    let data = std::fs::read(fixture()).unwrap();
    let image = Image::parse(&data).unwrap();
    let parse_header = image
        .symbols
        .iter()
        .find(|symbol| symbol.name == "parse_header")
        .unwrap()
        .address;
    (image.entry.unwrap(), parse_header)
}

/// The fixture launched with `arguments`, stopped at its entry.
fn started(arguments: &[&str], aslr: bool) -> Target {
    let argv = std::iter::once(fixture().into_os_string())
        .chain(arguments.iter().map(OsString::from))
        .collect();
    let launch = Launch {
        argv,
        cwd: None,
        env: Vec::new(),
        aslr,
        gdbserver: None,
        helper: Helper::new(
            env!("CARGO_BIN_EXE_binbun-debugger-exec"),
            Vec::<OsString>::new(),
        ),
        output_limit: 1 << 20,
        stdio: Stdio::Pipes,
    };
    let options = Options {
        static_entry: Some(statics().0),
        timeout: LONG,
    };
    let target = Target::launch(&launch, options).unwrap();
    let stop = target.stop().unwrap();
    assert_eq!(stop.kind, StopKind::Entry);
    assert_eq!(stop.generation, 0);
    target
}

/// Whether process `pid` is gone (or a zombie nobody waits for any more).
fn gone(pid: u64) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => true,
        Ok(stat) => stat
            .rsplit(')')
            .next()
            .is_some_and(|rest| rest.trim_start().starts_with('Z')),
    }
}

/// Finishes `target` and checks that neither the program nor gdbserver
/// is left.
fn finish(target: Target) -> binbun_debugger::launch::Output {
    let pids = [
        target.pid().unwrap(),
        u64::from(target.gdbserver_pid().unwrap()),
    ];
    assert!(!gone(pids[0]) || target.stop().unwrap().kind.is_end());
    let output = target.finish();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !pids.iter().all(|&pid| gone(pid)) {
        assert!(Instant::now() < deadline, "left behind: {pids:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    output
}

/// The breakpoint at `parse_header` and what it sees, then the run to the
/// end: `aslr` off or on.
fn breakpoint_run(aslr: bool) {
    let (_, parse_header) = statics();
    let mut target = started(&[], aslr);
    let slide = target.slide().unwrap();
    if !aslr {
        assert_eq!(slide, 0x5555_5555_4000);
    }
    // The slide is where the program runs: its file's first page there.
    let mappings = target.mappings().unwrap().unwrap();
    let image = mappings
        .iter()
        .find(|mapping| mapping.path.as_deref() == fixture().to_str() && mapping.offset == 0)
        .unwrap();
    assert_eq!(image.start, slide);
    // Before the dynamic linker has run, it has no list.
    let modules = target.modules().unwrap();
    assert_eq!(modules.linked, Linked::NotYet);
    assert_eq!(modules.libraries, []);
    assert_eq!(modules.main.as_ref().unwrap().base, slide);

    let live = target.to_live(parse_header).unwrap();
    assert_eq!(target.to_static(live), Some(parse_header));
    let id = target
        .add_breakpoint(live, BreakpointKind::Software)
        .unwrap();
    let stdin = target.stdin().unwrap();
    stdin.write(INPUT).unwrap();
    stdin.close();
    target.cont().unwrap();
    let stop = target.wait(LONG).unwrap().unwrap();
    assert_eq!(stop.kind, StopKind::Breakpoint { id });
    assert_eq!(stop.pc, Some(live));
    assert_eq!(stop.generation, 1);
    assert_eq!(target.stop(), Some(&stop));

    // Registers: `rip` is the pc, `rdi` the buffer, `rsi` its length.
    let rip = target.register("rip").unwrap().unwrap();
    assert_eq!(rip.to_u64(), Some(live));
    let rdi = target.register("rdi").unwrap().unwrap().to_u64().unwrap();
    let rsi = target.register("rsi").unwrap().unwrap().to_u64().unwrap();
    assert_eq!(rsi, INPUT.len() as u64);
    let mut input = vec![0; INPUT.len()];
    assert_eq!(target.read_memory(rdi, &mut input).unwrap(), INPUT.len());
    assert_eq!(input, INPUT);

    let modules = target.modules().unwrap();
    assert_eq!(modules.linked, Linked::Listed);
    assert!(
        modules
            .libraries
            .iter()
            .any(|library| library.name.ends_with("/libc.so.6") && library.base != 0),
        "{:?}",
        modules.libraries
    );
    assert!(modules.main.unwrap().dynamic.is_some());
    let threads = target.threads().unwrap();
    assert_eq!(threads.len(), 1, "{threads:?}");
    assert_eq!(Some(threads[0].id), stop.thread);

    // A write to a register reads back; the pc is unchanged.
    let rax = target.register("rax").unwrap().unwrap();
    target
        .set_register("rax", &0x1122_3344_5566_7788u64.to_le_bytes())
        .unwrap();
    assert_eq!(
        target.register("rax").unwrap().unwrap().to_u64(),
        Some(0x1122_3344_5566_7788)
    );
    target.set_register("rax", &rax.bytes).unwrap();
    assert_eq!(
        target.register("rip").unwrap().unwrap().to_u64(),
        Some(live)
    );

    // A step moves past the breakpoint (taken out for it, and put back).
    target.step(stop.thread.unwrap()).unwrap();
    let stepped = target.wait(LONG).unwrap().unwrap();
    assert_eq!(stepped.kind, StopKind::Step);
    assert_ne!(stepped.pc, Some(live));
    assert_eq!(stepped.generation, 2);
    assert_eq!(target.breakpoints().len(), 1);

    // From a breakpoint at the pc, the program continues past it; its
    // `SIGALRM` passes: it runs to its end.
    let here = target
        .add_breakpoint(stepped.pc.unwrap(), BreakpointKind::Software)
        .unwrap();
    target.cont().unwrap();
    let end = target.wait(LONG).unwrap().unwrap();
    assert_eq!(end.kind, StopKind::Exited { code: 3 });
    assert!(matches!(target.register("rip"), Err(Error::Exited)));
    assert!(matches!(target.remove_breakpoint(here), Err(Error::Exited)));
    assert_eq!(target.breakpoints(), []);
    let output = finish(target);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.starts_with("alarm\n"), "{stdout:?}");
}

#[test]
fn a_breakpoint_hits_parse_header_with_its_input_without_aslr() {
    if have_gdbserver() {
        breakpoint_run(false);
    }
}

#[test]
fn a_breakpoint_hits_parse_header_with_its_input_with_aslr() {
    if have_gdbserver() {
        breakpoint_run(true);
    }
}

#[test]
fn a_fault_says_its_signal_and_address() {
    if !have_gdbserver() {
        return;
    }
    for aslr in [false, true] {
        let mut target = started(&["crash"], aslr);
        target.stdin().unwrap().close();
        target.cont().unwrap();
        let stop = target.wait(LONG).unwrap().unwrap();
        assert_eq!(
            stop.kind,
            StopKind::Signal {
                signal: Signal::SEGV,
                // SEGV_MAPERR
                fault: Some(Fault {
                    code: 1,
                    address: 0x10
                }),
            }
        );
        assert_eq!(target.pending_signal(), Some(Signal::SEGV));
        // Delivered on resume: it ends the program.
        target.cont().unwrap();
        let end = target.wait(LONG).unwrap().unwrap();
        assert_eq!(
            end.kind,
            StopKind::Terminated {
                signal: Signal::SEGV
            }
        );
        finish(target);
    }
}

#[test]
fn a_read_across_the_end_of_a_mapping_returns_what_is_mapped() {
    if !have_gdbserver() {
        return;
    }
    let mut target = started(&[], false);
    let mappings = target.mappings().unwrap().unwrap();
    // A mapping with nothing mapped right after it.
    let end = mappings
        .iter()
        .find(|mapping| {
            mapping.permissions.read && !mappings.iter().any(|next| next.start == mapping.end)
        })
        .unwrap()
        .end;
    let mut expected = [0u8; 16];
    assert_eq!(target.read_memory(end - 16, &mut expected).unwrap(), 16);
    let memory = target.memory().unwrap();
    let mut buffer = [0xaau8; 64];
    assert_eq!(memory.read(end - 16, &mut buffer), Ok(16));
    assert_eq!(buffer[..16], expected);
    assert_eq!(memory.read(end, &mut buffer), Ok(0));
    let region = memory.region(end - 1).unwrap();
    assert_eq!(region.end, end);
    assert!(region.permissions.read);
    assert_eq!(memory.region(end), None);
    finish(target);
}

#[test]
fn requests_while_running_are_refused_until_the_interrupt_stops_it() {
    if !have_gdbserver() {
        return;
    }
    let mut target = started(&[], false);
    // Its stdin stays open: it waits in `read`.
    target.cont().unwrap();
    assert!(target.stop().is_none());
    assert!(matches!(target.register("rip"), Err(Error::Running)));
    assert!(matches!(
        target.read_memory(0x5555_5555_4000, &mut [0; 4]),
        Err(Error::Running)
    ));
    assert!(matches!(
        target.add_breakpoint(0x5555_5555_4000, BreakpointKind::Software),
        Err(Error::Running)
    ));
    assert!(matches!(target.threads(), Err(Error::Running)));
    assert!(matches!(target.memory(), Err(Error::Running)));
    assert!(matches!(target.cont(), Err(Error::Running)));
    assert_eq!(target.wait(Duration::from_millis(200)).unwrap(), None);

    let interrupter = target.interrupter().unwrap();
    std::thread::spawn(move || interrupter.interrupt().unwrap())
        .join()
        .unwrap();
    let stop = target.wait(LONG).unwrap().unwrap();
    assert_eq!(stop.kind, StopKind::Interrupt);
    // The interrupt is not delivered.
    assert_eq!(target.pending_signal(), None);
    assert!(target.register("rip").unwrap().is_some());
    target.kill().unwrap();
    assert_eq!(
        target.stop().unwrap().kind,
        StopKind::Terminated {
            signal: Signal::KILL
        }
    );
    finish(target);
}

#[test]
fn an_interrupted_step_leaves_no_sigint_stop_behind() {
    if !have_gdbserver() {
        return;
    }
    let mut target = started(&[], false);
    // Its stdin stays open: it waits in `read`.
    target.cont().unwrap();
    assert_eq!(target.wait(Duration::from_millis(200)).unwrap(), None);
    target.interrupter().unwrap().interrupt().unwrap();
    let stop = target.wait(LONG).unwrap().unwrap();
    assert_eq!(stop.kind, StopKind::Interrupt);
    let thread = stop.thread.unwrap();
    // A step into the read, restarted, waits too; the interrupt's stop is
    // the step's trap, the SIGINT pending behind it.
    target.step(thread).unwrap();
    assert_eq!(target.wait(Duration::from_millis(200)).unwrap(), None);
    target.interrupter().unwrap().interrupt().unwrap();
    let stopped = target.wait(LONG).unwrap().unwrap();
    assert!(
        matches!(stopped.kind, StopKind::Step | StopKind::Interrupt),
        "{stopped:?}"
    );
    assert_eq!(target.pending_signal(), None);
    // That SIGINT is not a stop: the next step reads the input.
    let stdin = target.stdin().unwrap();
    stdin.write(INPUT).unwrap();
    stdin.close();
    target.step(thread).unwrap();
    let next = target.wait(LONG).unwrap().unwrap();
    assert_eq!(next.kind, StopKind::Step, "{next:?}");
    target.cont().unwrap();
    let end = target.wait(LONG).unwrap().unwrap();
    assert_eq!(end.kind, StopKind::Exited { code: 3 });
    finish(target);
}
