#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers fail loudly"
)]
//! Launching under gdbserver, for real (skipped where gdbserver is not
//! installed): arguments no shell could pass arrive exactly, stdin is the
//! program's input and stderr stays apart from gdbserver's lines; a
//! megabyte in and out passes while the program runs, kept to the limit;
//! the program has no terminal; its environment and working directory are
//! the spec's, its `SHELL` the user's; and killing the launching process
//! outright leaves neither gdbserver nor the program behind.

#![cfg(target_os = "linux")]

use std::ffi::OsString;
use std::fs::File;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use binbun_debugger::Error;
use binbun_debugger::connection::Connection;
use binbun_debugger::helper::Helper;
use binbun_debugger::launch::{self, Launch, Launched, Output};
use gdb_remote::Request;
use gdb_remote::stop::StopReply;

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

/// A launch of `argv` by this crate's helper.
fn launch_of(argv: Vec<OsString>) -> Launch {
    Launch {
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
        stdio: launch::Stdio::Pipes,
    }
}

/// A shell script run by `/bin/sh` with `args` (`$0` is `sh`).
fn sh(script: &str, args: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
    ["/bin/sh", "-c", script, "sh"]
        .into_iter()
        .map(OsString::from)
        .chain(args)
        .collect()
}

/// Launched and connected: stopped at its first instruction.
fn started(launch: &Launch) -> (Launched, Connection<File>) {
    let mut launched = launch::launch(launch).unwrap();
    let mut connection = Connection::new(launched.stream().unwrap(), usize::MAX);
    connection.handshake(&[], LONG).unwrap();
    launched.connected();
    (launched, connection)
}

/// Runs `launch` to its end with `input` as its stdin: its exit status
/// and what it wrote.
fn run(launch: &Launch, input: &[u8]) -> (u8, Output, String) {
    let (launched, mut connection) = started(launch);
    launched.stdin().write(input).unwrap();
    launched.stdin().close();
    connection.resume(&Request::Continue(None)).unwrap();
    let body = connection
        .wait_stop(LONG)
        .unwrap()
        .expect("the program ended");
    let Ok(StopReply::Exited { status, .. }) = StopReply::parse(&body) else {
        panic!("not an exit: {}", body.escape_ascii());
    };
    drop(connection);
    // gdbserver writes its exit line about when it sends `W`: its pump
    // may not have read it yet.
    let deadline = Instant::now() + LONG;
    let mut log = launched.server_log();
    while !log.contains("Child exited") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
        log = launched.server_log();
    }
    (status, launched.finish(), log)
}

#[test]
fn a_gdbserver_that_cannot_run_is_told_at_once() {
    // No gdbserver needed: the missing one is the point.
    let mut launch = launch_of(vec!["/bin/true".into()]);
    launch.gdbserver = Some(PathBuf::from("/nonexistent/gdbserver"));
    let started = Instant::now();
    let mut launched = launch::launch(&launch).unwrap();
    let error = launched.ready(Duration::from_secs(30)).unwrap_err();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(
        matches!(&error, Error::Launch(why) if why.contains("No such file")),
        "{error}"
    );
}

#[test]
fn arguments_no_shell_could_pass_arrive_exactly_and_stderr_stays_apart() {
    if !have_gdbserver() {
        return;
    }
    let args = [
        OsString::new(),
        "a b".into(),
        "q\"uote's".into(),
        "back\\slash".into(),
        "$HOME".into(),
        "*".into(),
        "tab\there".into(),
        OsString::from_vec(vec![0xff, b'x', 0xfe]),
    ];
    let script = "read line; printf 'in=[%s]\\n' \"$line\"; \
                  for a; do printf '[%s]\\n' \"$a\"; done; echo to-stderr >&2; exit 7";
    let (status, output, log) = run(&launch_of(sh(script, args)), b"INPUT LINE\n");
    assert_eq!(status, 7);
    let mut expected =
        b"in=[INPUT LINE]\n[]\n[a b]\n[q\"uote's]\n[back\\slash]\n[$HOME]\n[*]\n[tab\there]\n["
            .to_vec();
    expected.extend_from_slice(&[0xff, b'x', 0xfe]);
    expected.extend_from_slice(b"]\n");
    assert_eq!(output.stdout, expected);
    assert_eq!(output.stderr, b"to-stderr\n");
    assert!(!log.contains("to-stderr"), "gdbserver's lines: {log}");
    assert!(log.contains("Child exited with status 7"), "{log}");
}

#[test]
fn a_megabyte_in_and_out_passes_and_is_kept_to_the_limit() {
    if !have_gdbserver() {
        return;
    }
    let mut launch = launch_of(vec!["/bin/cat".into()]);
    launch.output_limit = 64 << 10;
    let input: Vec<u8> = (0..1u32 << 20).map(|n| (n % 251) as u8).collect();
    let (status, output, _) = run(&launch, &input);
    assert_eq!(status, 0);
    assert_eq!(output.stdout_dropped, (1 << 20) - (64 << 10));
    assert_eq!(output.stdout, input[input.len() - (64 << 10)..]);
}

#[test]
fn the_program_has_no_terminal() {
    if !have_gdbserver() {
        return;
    }
    // `true`, not `:`: a failed redirection of a special builtin ends a
    // POSIX shell. `2>` first, so the failure says nothing.
    let script = "if true 2>/dev/null >/dev/tty; then echo tty; else echo no-tty; fi; \
                  [ -t 0 ] || echo stdin-not-a-tty; [ -t 1 ] || echo stdout-not-a-tty";
    let (status, output, _) = run(&launch_of(sh(script, [])), b"");
    assert_eq!(
        (status, String::from_utf8_lossy(&output.stdout)),
        (0, "no-tty\nstdin-not-a-tty\nstdout-not-a-tty\n".into()),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn the_environment_and_directory_are_the_specs_and_the_shell_the_users() {
    if !have_gdbserver() {
        return;
    }
    // `env`, not a shell: bash sets `SHELL` itself when it is unset.
    let mut launch = launch_of(vec!["/usr/bin/env".into()]);
    launch.env = vec![("ADDED".into(), Some("1".into())), ("HOME".into(), None)];
    let (_, output, _) = run(&launch, b"");
    let env = String::from_utf8_lossy(&output.stdout);
    let value = |name: &str| {
        env.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .map(str::to_owned)
    };
    assert_eq!(value("ADDED").as_deref(), Some("1"));
    assert_eq!(value("HOME"), None);
    // gdbserver's `SHELL` (`/bin/sh`, for its startup shell) is not the
    // program's: the user's, or none.
    assert_eq!(value("SHELL"), std::env::var("SHELL").ok());
    // The working directory.
    let mut launch = launch_of(vec!["/bin/pwd".into()]);
    launch.cwd = Some(PathBuf::from("/"));
    assert_eq!(run(&launch, b"").1.stdout, b"/\n");
}

/// The child's part of the next test: launch `sleep`, say gdbserver's and
/// the program's process ids, and wait to be killed.
fn orphan_child() {
    let (launched, mut connection) = started(&launch_of(vec!["/bin/sleep".into(), "60".into()]));
    connection.resume(&Request::Continue(None)).unwrap();
    let program = launched
        .server_log()
        .split("pid = ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .map(str::to_owned)
        .unwrap();
    println!("pids {} {program}", launched.gdbserver_pid().unwrap());
    std::thread::sleep(Duration::from_secs(60));
}

/// Whether process `pid` is gone (or a zombie nobody waits for any more).
fn gone(pid: &str) -> bool {
    match std::fs::read_to_string(Path::new("/proc").join(pid).join("stat")) {
        Err(_) => true,
        Ok(stat) => stat
            .rsplit(')')
            .next()
            .is_some_and(|rest| rest.trim_start().starts_with('Z')),
    }
}

#[test]
fn killing_the_launching_process_leaves_no_process_behind() {
    if std::env::var_os("BINBUN_DEBUGGER_ORPHAN").is_some() {
        orphan_child();
        return;
    }
    if !have_gdbserver() {
        return;
    }
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "killing_the_launching_process_leaves_no_process_behind",
            "--nocapture",
        ])
        .env("BINBUN_DEBUGGER_ORPHAN", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    let pids = loop {
        line.clear();
        assert_ne!(
            std::io::BufRead::read_line(&mut out, &mut line).unwrap(),
            0,
            "the child said no pids"
        );
        if let Some(pids) = line.strip_prefix("pids ") {
            break pids
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>();
        }
    };
    assert!(pids.iter().all(|pid| !gone(pid)), "both run: {pids:?}");
    child.kill().unwrap();
    child.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !pids.iter().all(|pid| gone(pid)) {
        assert!(Instant::now() < deadline, "left behind: {pids:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}
