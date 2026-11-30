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
//!   drained from the start, everything killed and reaped at the end. Or
//!   its stdio a terminal the caller owns, which is its controlling
//!   terminal, its process group in front ([`launch::Stdio::Terminal`]).
//! - **Connecting** ([`remote`]): a stub someone else started (a virtual
//!   machine's), by TCP on loopback or a Unix socket (another host only
//!   when allowed: RSP has no authentication); detached from at the end,
//!   not killed.
//! - **The connection** ([`connection`]): requests and their replies,
//!   acknowledgements until no-ack mode, resends, the interrupt byte,
//!   deadlines, every length the stub sends capped (`gdb-remote`'s client
//!   and link, with binbun's policy; the stream and its timing here).
//! - **The target** ([`target`]): a launched or connected program in live addresses;
//!   run control and its [`stop`]s, [`registers`], [`memory`],
//!   [`breakpoints`], [`signals`], [`threads`] and [`modules`]. What is
//!   read belongs to one stop: every resume starts a new generation, and
//!   the caches of the one before are dropped.
//! - **Frames** ([`frames`]): a thread's call frames at a stop, by its
//!   modules' call frame information, else an analysis's stack pointer
//!   and save slots, else the frame-pointer chain, each caller read at
//!   its call with the registers recovered there.
//! - **Steps** ([`steps`]): over an instruction (a call run whole), out of
//!   a function, to an address: a temporary breakpoint and the stack
//!   pointer its hit must have, whole or in parts for a caller that serves
//!   other requests while the program runs.
//! - **Chains** ([`chain`]): a value's dereferences while each is a
//!   readable address, each with its mapping's [`memory::Kind`], its
//!   file's symbol, and the code or string it points to.
//! - **Files** ([`symbols`], [`checksec`]): a module's symbols, to name
//!   an address in a library and find its functions by name; a binary's
//!   hardening as its file says it.
//!
//! # What the stub offers, and what is used
//!
//! gdbserver 17.2 on x86-64 Linux, as it answers this crate's
//! `qSupported` (`multiprocess+`, `swbreak+`, `hwbreak+`,
//! `vContSupported+`, `no-resumed+`, `error-message+`,
//! `xmlRegisters=i386`). *Needed*: the target refuses a stub without it.
//! *Optional*: used when offered, else the fallback said. *Lacking*: not
//! used by D0-D3 (the slice that would take it, if one does).
//!
//! | What | gdbserver 17.2 | Here |
//! |---|---|---|
//! | `PacketSize`, `QStartNoAckMode` | 0x2001f, yes | optional (D0): the limit lowered to it; acknowledgements kept without |
//! | `?`, `vCont?` with `c`, `s` | yes (`c;C;t;s;S;r`) | needed (D1); `vCont`'s `C`/`S` to deliver a signal, else `Hc` and the `C`/`S` packets |
//! | `vCont` `t`, `r` (stop, range step) | yes | lacking (D3 range steps may take `r`) |
//! | `multiprocess+` | yes | optional (D1): the process id for `vKill` and `/proc/<pid>/maps`; else `k` and no mappings |
//! | `swbreak+`, `hwbreak+` | yes | optional (D1): stops attributed by the pc alone without them |
//! | `qXfer:features:read` (`target.xml`) | yes, no includes | needed (D1); includes followed through the stub, capped |
//! | `g` / `G` | yes | needed / optional (D1): registers read whole, written whole |
//! | `p` / `P` | no / no | optional (D1): used when the stub answers them |
//! | `m` / `x` (`binary-upload+`) | yes / yes | needed / optional (D1): `x` when offered |
//! | `M` / `X` | yes / yes | needed / optional (D1): `X` until the stub says it lacks it |
//! | `Z0` / `Z1` | yes / yes | D1 |
//! | `Z2` / `Z4` (write, access watch) | yes / yes; up to 8 bytes, an unaligned range split over registers, 16 refused (`E01`) | D1: one slot each, of 1, 2, 4 or 8 aligned bytes |
//! | `Z3` (read watch) | no on x86 | optional (D1): refused as unsupported |
//! | `QPassSignals` | yes | optional (D1): GDB's default policy; without it every signal stops |
//! | `QProgramSignals` | yes | lacking: every signal may be delivered |
//! | `qXfer:siginfo:read` | yes | optional (D1): a fault's code and address |
//! | `qXfer:siginfo:write` | yes | lacking |
//! | `qXfer:threads:read` | yes | optional (D1): else `qfThreadInfo` |
//! | `qXfer:auxv:read` | yes | optional (D1): the main image's slide; its entry (D5: allocation tracking runs there) |
//! | `qXfer:libraries-svr4:read` | yes | optional (D1): the libraries |
//! | `qXfer:memory-map:read` | no | lacking: `/proc/<pid>/maps` through `vFile` instead |
//! | `vFile` (host I/O) | yes | optional (D1): the mappings; `/proc` files of the stub's machine (D5: the process's personality) |
//! | `qXfer:exec-file:read` | yes | optional (D3): the main image of a stub connected to without a file named; launched, it is `argv[0]` |
//! | `D` (detach) | yes | D3: a stub connected to is detached from at the end |
//! | `QDisableRandomization` | yes | lacking: gdbserver's `--no-disable-randomization` instead (D0) |
//! | `QStartupWithShell`, `QEnvironment*`, `QSetWorkingDir` | yes | lacking: the exec helper's spec instead (D0) |
//! | `QNonStop`, `QThreadEvents`, `QThreadOptions` | yes | lacking: all-stop only |
//! | `fork-events`, `vfork-events`, `exec-events` | yes | lacking |
//! | `QCatchSyscalls` | yes | lacking |
//! | tracepoints, `QAgent`, `Qbtrace*`, `qXfer:btrace*` | yes | lacking |
//! | `ConditionalBreakpoints`, `BreakpointCommands` | yes | lacking: conditions run in the client (D2) |
//! | `qXfer:osdata:read` | yes | lacking |
//!
//! # Platforms
//!
//! Linux only (`research/debugger-gui-design.md` §2): gdbserver, ptys,
//! FIFOs and session leaders. Elsewhere the crate is empty.

#![cfg(target_os = "linux")]

use std::fmt;
use std::io;

pub mod breakpoints;
pub mod chain;
pub mod checksec;
pub mod connection;
pub mod frames;
pub mod helper;
pub mod launch;
pub mod memory;
pub mod modules;
mod pty;
pub mod registers;
pub mod remote;
pub mod signals;
pub mod steps;
pub mod stop;
pub mod symbols;
pub mod target;
pub mod threads;

/// What went wrong running a program or talking to its stub.
#[derive(Debug)]
pub enum Error {
    /// The operating system refused (a process, the pty, a pipe, a file).
    Io(io::Error),
    /// gdbserver or the program could not be started: why.
    Launch(String),
    /// A stub's address was refused, or the stub could not be reached:
    /// why.
    Connect(String),
    /// The stub said what the protocol does not allow, or more than a cap
    /// lets through: what.
    Protocol(String),
    /// No reply came in time.
    Timeout,
    /// The stub hung up or died without saying the program ended.
    Lost,
    /// The program is running: only an interrupt may be sent.
    Running,
    /// The program has ended: there is nothing left to read or resume.
    Exited,
    /// The caller asked what the connection's state does not allow (a
    /// wait with nothing running, a resume with a request that does not
    /// resume): what.
    Misuse(&'static str),
    /// The stub answered a request with an error: the request, and the
    /// error.
    Refused(String),
    /// The stub lacks what was asked: what.
    Unsupported(&'static str),
    /// A breakpoint the hardware cannot hold, said before the stub is
    /// asked.
    Breakpoint(breakpoints::Refusal),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Launch(why) => write!(f, "could not start the program: {why}"),
            Self::Connect(why) => write!(f, "could not connect to the stub: {why}"),
            Self::Protocol(what) => write!(f, "the stub broke the protocol: {what}"),
            Self::Timeout => f.write_str("the stub did not answer in time"),
            Self::Lost => f.write_str("the stub went away without saying the program ended"),
            Self::Running => f.write_str("the program is running: interrupt it first"),
            Self::Exited => f.write_str("the program has ended"),
            Self::Misuse(what) => write!(f, "{what}"),
            Self::Refused(what) => write!(f, "the stub refused {what}"),
            Self::Unsupported(what) => write!(f, "the stub does not support {what}"),
            Self::Breakpoint(refusal) => write!(f, "{refusal}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Launch(_)
            | Self::Connect(_)
            | Self::Protocol(_)
            | Self::Timeout
            | Self::Lost
            | Self::Running
            | Self::Exited
            | Self::Misuse(_)
            | Self::Refused(_)
            | Self::Unsupported(_)
            | Self::Breakpoint(_) => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
