//! binbun's debugger: a program run under gdbserver, driven through GDB's
//! Remote Serial Protocol (RSP), whose wire is the `gdb-remote` crate
//! (sans-I/O). This crate is the I/O and the state `gdb-remote` leaves to
//! its caller (`research/debug-agents-design.md`).
//!
//! - **Launching** ([`launch`]): one gdbserver per run, a session leader
//!   speaking RSP on a pseudo-terminal this process owns; the program
//!   started through the exec helper ([`helper`]) with its arguments,
//!   working directory and environment from a spec file, its stdin and
//!   stdout this process's pipes, its stderr a FIFO of its own; output
//!   drained from the start, everything killed and reaped at the end.
//! - **The connection** ([`connection`]): requests and their replies,
//!   acknowledgements until no-ack mode, resends, the interrupt byte,
//!   deadlines, every length the stub sends capped.

use std::fmt;
use std::io;

pub mod connection;
pub mod helper;
pub mod launch;
mod pty;

/// What went wrong running a program or talking to its stub.
#[derive(Debug)]
pub enum Error {
    /// The operating system refused (a process, the pty, a pipe, a file).
    Io(io::Error),
    /// gdbserver or the program could not be started: why.
    Launch(String),
    /// The stub said what the protocol does not allow, or more than a cap
    /// lets through: what.
    Protocol(String),
    /// No reply came in time.
    Timeout,
    /// The stub hung up or died without saying the program ended.
    Lost,
    /// The program is running: only an interrupt may be sent.
    Running,
    /// The caller asked what the connection's state does not allow (a
    /// wait with nothing running, a resume with a request that does not
    /// resume): what.
    Misuse(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Launch(why) => write!(f, "could not start the program: {why}"),
            Self::Protocol(what) => write!(f, "the stub broke the protocol: {what}"),
            Self::Timeout => f.write_str("the stub did not answer in time"),
            Self::Lost => f.write_str("the stub went away without saying the program ended"),
            Self::Running => f.write_str("the program is running: interrupt it first"),
            Self::Misuse(what) => write!(f, "{what}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Launch(_)
            | Self::Protocol(_)
            | Self::Timeout
            | Self::Lost
            | Self::Running
            | Self::Misuse(_) => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
