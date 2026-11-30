//! The exec helper as a program of its own (`binbun_debugger::helper`):
//! `binbun-debugger-exec session <gdbserver> <args>...` or
//! `binbun-debugger-exec program <spec> [<ignored>...]`. For hosts with no
//! binary of their own to run it from, and for this crate's tests.
//! Linux only, as the debugger is: elsewhere it says so and fails.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let error = binbun_debugger::helper::run(&args);
    eprintln!("binbun-debugger-exec: {error}");
    ExitCode::from(127)
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("binbun-debugger-exec: debugging needs Linux for now");
    ExitCode::from(127)
}
