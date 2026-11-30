#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers fail loudly"
)]
//! A stub someone else started, connected to (skipped where gdbserver is
//! not installed): gdbserver on a loopback TCP port with
//! `tests/fixtures/debuggee-x86_64.elf` (`debuggee.c`), its input and
//! output gdbserver's own. A breakpoint at `parse_header` hits with the
//! input in its first argument and its frames reach `main`; the program
//! runs to its exit; finishing detaches, and the program runs on to its
//! end by itself; a target connected to has no stdin and no output.

#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use binbun_debugger::breakpoints::BreakpointKind;
use binbun_debugger::remote::{self, Address};
use binbun_debugger::stop::StopKind;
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

/// gdbserver serving the fixture on a loopback port of its choosing, the
/// input written to the program (gdbserver's stdin).
struct Stub {
    child: Child,
    port: u16,
    // Kept open: gdbserver writes to it until it ends.
    _stderr: BufReader<ChildStderr>,
}

impl Stub {
    fn start() -> Self {
        let mut child = Command::new("gdbserver")
            .arg("--once")
            .arg("127.0.0.1:0")
            .arg(fixture())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(INPUT).unwrap();
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        let mut line = String::new();
        let port = loop {
            line.clear();
            assert_ne!(stderr.read_line(&mut line).unwrap(), 0, "gdbserver ended");
            if let Some(port) = line.trim().strip_prefix("Listening on port ") {
                break port.parse().unwrap();
            }
        };
        Self {
            child,
            port,
            _stderr: stderr,
        }
    }

    fn connect(&self) -> Target {
        let address = Address::parse(&format!("127.0.0.1:{}", self.port)).unwrap();
        let stream = remote::open(&address, false, LONG).unwrap();
        let options = Options {
            static_entry: Some(statics().0),
            timeout: LONG,
        };
        let program = fixture().to_string_lossy().into_owned();
        Target::connect(stream, Some(program), options).unwrap()
    }

    /// Waits for gdbserver's end: its status and the program's stdout.
    fn ended(mut self) -> (ExitStatus, String) {
        let deadline = Instant::now() + LONG;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "gdbserver did not end");
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut stdout = String::new();
        self.child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        (status, stdout)
    }
}

/// Connected, the program runs to `parse_header` (its input in `rdi`, its
/// frames to `main`'s file): the target, and the breakpoint's address.
fn at_parse_header(stub: &Stub) -> (Target, u64) {
    let mut target = stub.connect();
    assert!(!target.is_launched());
    assert!(target.stdin().is_none() && target.gdbserver_pid().is_none());
    assert_eq!(target.stop().unwrap().kind, StopKind::Entry);
    // gdbserver turns ASLR off by default.
    assert_eq!(target.slide(), Some(0x5555_5555_4000));
    let live = target.to_live(statics().1).unwrap();
    let id = target
        .add_breakpoint(live, BreakpointKind::Software)
        .unwrap();
    target.cont().unwrap();
    let stop = target.wait(LONG).unwrap().unwrap();
    assert_eq!(stop.kind, StopKind::Breakpoint { id });
    assert_eq!(stop.pc, Some(live));
    let rdi = target.register("rdi").unwrap().unwrap().to_u64().unwrap();
    let mut input = vec![0; INPUT.len()];
    assert_eq!(target.read_memory(rdi, &mut input).unwrap(), INPUT.len());
    assert_eq!(input, INPUT);
    let frames = target.frames(None, 8, None).unwrap();
    assert_eq!(frames[0].pc, live);
    assert_eq!(frames[0].return_address, Some(frames[1].pc));
    let main_file = fixture().to_string_lossy().into_owned();
    assert_eq!(frames[1].module.as_deref(), Some(main_file.as_str()));
    (target, live)
}

#[test]
fn a_stub_on_loopback_runs_the_program_to_its_breakpoint_and_its_end() {
    if !have_gdbserver() {
        return;
    }
    let stub = Stub::start();
    let (mut target, _) = at_parse_header(&stub);
    target.cont().unwrap();
    let end = target.wait(LONG).unwrap().unwrap();
    assert_eq!(end.kind, StopKind::Exited { code: 3 });
    // Its output is the stub's, not ours.
    assert_eq!(target.finish(), binbun_debugger::launch::Output::default());
    let (status, stdout) = stub.ended();
    assert!(status.success(), "{status}");
    assert!(stdout.contains("header 14 of 29"), "{stdout:?}");
}

#[test]
fn finishing_detaches_and_the_program_runs_on() {
    if !have_gdbserver() {
        return;
    }
    let stub = Stub::start();
    let (target, live) = at_parse_header(&stub);
    // Stopped at our breakpoint: removed, then detached, not killed.
    assert_eq!(target.stop().unwrap().pc, Some(live));
    target.finish();
    let (status, stdout) = stub.ended();
    assert!(status.success(), "{status}");
    assert!(stdout.contains("alarm\nheader 14 of 29"), "{stdout:?}");
}
