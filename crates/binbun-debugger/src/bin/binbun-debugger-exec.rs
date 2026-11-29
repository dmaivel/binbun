//! The exec helper as a program of its own (`binbun_debugger::helper`):
//! `binbun-debugger-exec session <gdbserver> <args>...` or
//! `binbun-debugger-exec program <spec> [<ignored>...]`. For hosts with no
//! binary of their own to run it from, and for this crate's tests.

use std::ffi::OsString;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let error = binbun_debugger::helper::run(&args);
    eprintln!("binbun-debugger-exec: {error}");
    ExitCode::from(127)
}
