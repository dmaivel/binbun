#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers fail loudly"
)]
//! A program on a terminal the caller owns (`Stdio::Terminal`), under
//! gdbserver, for real (skipped where gdbserver is not installed), on
//! `tests/fixtures/debuggee-x86_64.elf` (`debuggee.c`): a line written to
//! the master reaches its `read`, Ctrl-D ends its input, and its output
//! arrives line by line while it is stopped; the terminal is its
//! controlling terminal, its process group the foreground one, and
//! gdbserver's session's; Ctrl-C written to the master stops it with
//! `SIGINT`, a pause the program never gets (as GDB's); `/dev/tty` is the
//! terminal; its input may be a file instead; and nothing is left at the
//! end.

#![cfg(target_os = "linux")]

use std::ffi::OsString;
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use binbun_debugger::breakpoints::BreakpointKind;
use binbun_debugger::helper::Helper;
use binbun_debugger::launch::{Launch, Stdio};
use binbun_debugger::stop::StopKind;
use binbun_debugger::symbols::SymbolTable;
use binbun_debugger::target::{Options, Target};
use binbun_loader::Image;
use gdb_remote::signal::Signal;
use rustix::fs::OFlags;
use rustix::pty::OpenptFlags;

const LONG: Duration = Duration::from_secs(20);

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

/// A terminal as a GUI's would be: its master (non-blocking) and its
/// slave's path; the line discipline as a new pty has it (canonical,
/// echo, signals).
struct Terminal {
    master: File,
    slave: PathBuf,
    /// What the master has read so far.
    seen: Vec<u8>,
}

impl Terminal {
    fn new() -> Self {
        let master: OwnedFd =
            rustix::pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
                .unwrap();
        rustix::pty::grantpt(&master).unwrap();
        rustix::pty::unlockpt(&master).unwrap();
        let slave = PathBuf::from(OsString::from_vec(
            rustix::pty::ptsname(&master, Vec::new())
                .unwrap()
                .into_bytes(),
        ));
        rustix::fs::fcntl_setfl(&master, OFlags::NONBLOCK).unwrap();
        Self {
            master: File::from(master),
            slave,
            seen: Vec::new(),
        }
    }

    fn write(&mut self, bytes: &[u8]) {
        self.master.write_all(bytes).unwrap();
    }

    /// Reads what the master has until `needle` is in it (or the
    /// deadline): whether it is.
    fn wait_for(&mut self, needle: &str) -> bool {
        let deadline = Instant::now() + LONG;
        loop {
            if String::from_utf8_lossy(&self.seen).contains(needle) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            self.drain();
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Reads what the master has now.
    fn drain(&mut self) {
        let mut buffer = [0; 4096];
        loop {
            match self.master.read(&mut buffer) {
                Ok(0) => return,
                Ok(read) => self.seen.extend_from_slice(&buffer[..read]),
                Err(error) if error.kind() == ErrorKind::WouldBlock => return,
                // EIO: no slave open (the program ended).
                Err(_) => return,
            }
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.seen).into_owned()
    }
}

/// `argv` launched on `terminal` (its stdin the file `input` if given),
/// stopped at its entry.
fn launched(argv: Vec<OsString>, terminal: &Terminal, input: Option<PathBuf>) -> Target {
    let data = std::fs::read(fixture()).unwrap();
    let entry = Image::parse(&data).unwrap().entry.unwrap();
    let launch = Launch {
        argv,
        cwd: None,
        env: Vec::new(),
        aslr: false,
        gdbserver: None,
        helper: Helper::new(
            env!("CARGO_BIN_EXE_binbun-debugger-exec"),
            Vec::<OsString>::new(),
        ),
        output_limit: 1 << 20,
        stdio: Stdio::Terminal {
            slave: terminal.slave.clone(),
            input,
        },
    };
    let options = Options {
        static_entry: Some(entry),
        timeout: LONG,
    };
    Target::launch(&launch, options).unwrap()
}

fn fixture_argv(arguments: &[&str]) -> Vec<OsString> {
    std::iter::once(fixture().into_os_string())
        .chain(arguments.iter().map(OsString::from))
        .collect()
}

/// `/proc/<pid>/stat`'s fields after the command: state first (field 3).
fn stat(pid: u64) -> Vec<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let rest = text.rsplit(')').next().unwrap();
    rest.split_whitespace().map(str::to_owned).collect()
}

/// The kernel's number of the terminal at `path`, as `/proc/<pid>/stat`'s
/// `tty_nr` says it.
fn tty_nr(path: &Path) -> u64 {
    let rdev = rustix::fs::stat(path).unwrap().st_rdev;
    let (major, minor) = (
        u64::from(rustix::fs::major(rdev)),
        u64::from(rustix::fs::minor(rdev)),
    );
    (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)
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

#[test]
fn a_line_reaches_read_eof_ends_it_and_output_arrives_line_by_line() {
    if !have_gdbserver() {
        return;
    }
    let mut terminal = Terminal::new();
    let mut target = launched(fixture_argv(&["heap"]), &terminal, None);
    let pid = target.pid().unwrap();
    let gdbserver = u64::from(target.gdbserver_pid().unwrap());
    // Its terminal is the program's only way in.
    assert!(target.stdin().unwrap().write(b"x").is_err());
    let xfree = SymbolTable::read(&fixture())
        .unwrap()
        .defined("xfree")
        .unwrap()
        .address;
    let xfree = target.to_live(xfree).unwrap();
    let id = target
        .add_breakpoint(xfree, BreakpointKind::Software)
        .unwrap();
    target.cont().unwrap();
    // A line at a time, each read as typed; then Ctrl-D at the start of a
    // line, the end of its input.
    terminal.write(b"GET / HTTP/1.0\n");
    terminal.write(b"Host: binbun\n");
    terminal.write(b"\x04");
    let stop = target.wait(LONG).unwrap().unwrap();
    assert_eq!(stop.kind, StopKind::Breakpoint { id });
    // Stopped after its heap line, before its last: each line came as it
    // was written (a terminal's stdout is line-buffered).
    assert!(terminal.wait_for("heap binbun heap"), "{}", terminal.text());
    assert!(terminal.text().contains("alarm\r\n"), "{}", terminal.text());
    assert!(!terminal.text().contains("header"), "{}", terminal.text());

    // The terminal is its controlling terminal and gdbserver's session's,
    // its process group in front: no other terminal reaches it.
    let fields = stat(pid);
    let (group, session, tty, foreground) = (&fields[2], &fields[3], &fields[4], &fields[5]);
    assert_eq!(tty.parse::<u64>().unwrap(), tty_nr(&terminal.slave));
    assert_eq!(session.parse::<u64>().unwrap(), gdbserver);
    assert_eq!(group.parse::<u64>().unwrap(), pid);
    assert_eq!(foreground, group);
    assert_eq!(stat(gdbserver)[4], *tty);

    target.cont().unwrap();
    let end = target.wait(LONG).unwrap().unwrap();
    assert_eq!(end.kind, StopKind::Exited { code: 3 });
    // 28 bytes: the two lines, the end of input adding none.
    assert!(
        terminal.wait_for("header 14 of 28\r\n"),
        "{}",
        terminal.text()
    );
    // Its output is the terminal's, none of it here. gdbserver ends with
    // its stream, not killed at the teardown's deadline.
    let finishing = Instant::now();
    let output = target.finish();
    assert!(
        finishing.elapsed() < Duration::from_secs(1),
        "{:?}",
        finishing.elapsed()
    );
    assert_eq!(output.stdout, b"");
    assert_eq!(output.stderr, b"");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !(gone(pid) && gone(gdbserver)) {
        assert!(Instant::now() < deadline, "left behind: {pid} {gdbserver}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn ctrl_c_stops_the_program_with_sigint() {
    if !have_gdbserver() {
        return;
    }
    let mut terminal = Terminal::new();
    let mut target = launched(fixture_argv(&[]), &terminal, None);
    target.cont().unwrap();
    // It waits in `read` for its terminal.
    assert_eq!(target.wait(Duration::from_millis(300)).unwrap(), None);
    terminal.write(b"\x03");
    let stop = target.wait(LONG).unwrap().unwrap();
    assert_eq!(
        stop.kind,
        StopKind::Signal {
            signal: Signal::named("SIGINT").unwrap(),
            fault: None
        }
    );
    // A pause, as GDB's Ctrl-C: not delivered, it reads on to its end.
    assert_eq!(target.pending_signal(), None);
    target.cont().unwrap();
    terminal.write(b"GET / HTTP/1.0\n\x04");
    let end = target.wait(LONG).unwrap().unwrap();
    assert_eq!(end.kind, StopKind::Exited { code: 3 });
    assert!(
        terminal.wait_for("header 14 of 15\r\n"),
        "{}",
        terminal.text()
    );
}

#[test]
fn dev_tty_is_the_terminal() {
    if !have_gdbserver() {
        return;
    }
    let mut terminal = Terminal::new();
    let script = "tty; echo through-dev-tty > /dev/tty";
    let argv = ["/bin/sh", "-c", script]
        .into_iter()
        .map(OsString::from)
        .collect();
    let mut target = launched(argv, &terminal, None);
    target.cont().unwrap();
    let end = target.wait(LONG).unwrap().unwrap();
    assert_eq!(end.kind, StopKind::Exited { code: 0 });
    let slave = terminal.slave.to_string_lossy().into_owned();
    assert!(terminal.wait_for("through-dev-tty"), "{}", terminal.text());
    assert!(
        terminal.text().contains(&format!("{slave}\r\n")),
        "{}",
        terminal.text()
    );
}

#[test]
fn input_may_come_from_a_file_the_output_to_the_terminal() {
    if !have_gdbserver() {
        return;
    }
    let input = b"GET / HTTP/1.0\nHost: binbun\n\n";
    let dir = std::env::temp_dir().join(format!("binbun-terminal-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("input");
    std::fs::write(&file, input).unwrap();
    let mut terminal = Terminal::new();
    let mut target = launched(fixture_argv(&[]), &terminal, Some(file));
    target.cont().unwrap();
    let end = target.wait(LONG).unwrap().unwrap();
    assert_eq!(end.kind, StopKind::Exited { code: 3 });
    assert!(
        terminal.wait_for("header 14 of 29\r\n"),
        "{}",
        terminal.text()
    );
    drop(target);
    std::fs::remove_dir_all(&dir).unwrap();
}
