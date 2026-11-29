//! Stops: why the program stopped, in which thread, at which live pc, in
//! which generation; and the decoding behind them: a stop reply
//! attributed to a breakpoint, a watchpoint, a step, an interrupt or a
//! signal, and a fault's code and address from the target's `siginfo_t`.

use gdb_remote::signal::Signal;
use gdb_remote::stop::{Reason, Signalled, StopReply};
use gdb_remote::thread::ThreadId;

use crate::breakpoints::{BreakpointId, Breakpoints};

/// Why the program stopped, where, and when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stop {
    /// Why.
    pub kind: StopKind,
    /// The thread that stopped (none when the program ended, or the stub
    /// did not say).
    pub thread: Option<ThreadId>,
    /// The live program counter (none when the program ended).
    pub pc: Option<u64>,
    /// The generation: how many times the program had been resumed.
    pub generation: u64,
}

/// Why the program stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopKind {
    /// At its first instruction, as launched.
    Entry,
    /// At a breakpoint of ours (software or hardware).
    Breakpoint {
        /// Which.
        id: BreakpointId,
    },
    /// A watchpoint of ours fired.
    Watch {
        /// Which.
        id: BreakpointId,
        /// The address accessed, as the stub says.
        address: u64,
    },
    /// A signal the policy stops on, or a trap nothing of ours explains.
    Signal {
        /// The signal, by GDB's number.
        signal: Signal,
        /// The fault, for `SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE` and
        /// `SIGTRAP`, when the stub gives the signal's information.
        fault: Option<Fault>,
    },
    /// A step ended.
    Step,
    /// Our interrupt stopped it.
    Interrupt,
    /// It exited.
    Exited {
        /// Its exit status.
        code: u8,
    },
    /// A signal ended it.
    Terminated {
        /// The signal, by GDB's number.
        signal: Signal,
    },
}

impl StopKind {
    /// Whether the program has ended.
    pub fn is_end(&self) -> bool {
        matches!(self, Self::Exited { .. } | Self::Terminated { .. })
    }
}

/// What a fault's `siginfo_t` says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    /// `si_code` (`SEGV_MAPERR` is 1, `SEGV_ACCERR` 2).
    pub code: i32,
    /// `si_addr`: the address that faulted (for `SIGILL` and `SIGFPE`, the
    /// instruction's).
    pub address: u64,
}

/// Whether a stop on `signal` has a fault to read from its `siginfo_t`.
pub(crate) fn faults(signal: Signal) -> bool {
    [
        Signal::SEGV,
        Signal::BUS,
        Signal::ILL,
        Signal::FPE,
        Signal::TRAP,
    ]
    .contains(&signal)
}

/// The fault in an x86-64 Linux `siginfo_t` (`si_signo` an `i32` at 0,
/// `si_errno` at 4, `si_code` at 8, the union from 16, `si_addr` its first
/// `u64`); `None` if the bytes are too few or say no signal.
pub fn decode_fault(siginfo: &[u8]) -> Option<Fault> {
    let word = |at: usize| -> Option<[u8; 4]> { siginfo.get(at..at + 4)?.try_into().ok() };
    let signo = i32::from_le_bytes(word(0)?);
    if signo == 0 {
        return None;
    }
    let code = i32::from_le_bytes(word(8)?);
    let address = u64::from_le_bytes(siginfo.get(16..24)?.try_into().ok()?);
    Some(Fault { code, address })
}

/// What the program was doing when it stopped, besides the stop reply.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Context {
    /// It was stepping.
    pub stepping: bool,
    /// We interrupted it.
    pub interrupted: bool,
}

/// Whether the stop reply `body` is a step's end: a `SIGTRAP` with no
/// reason (a breakpoint's says `swbreak` or `hwbreak`, a watchpoint's its
/// address).
pub(crate) fn is_step(body: &[u8]) -> bool {
    matches!(
        StopReply::parse(body),
        Ok(StopReply::Signal(Signalled {
            signal: 5,
            reason: None,
            ..
        }))
    )
}

/// Whether the stop reply `body` says the program ended.
pub(crate) fn is_end(body: &[u8]) -> bool {
    matches!(
        StopReply::parse(body),
        Ok(StopReply::Exited { .. } | StopReply::Terminated { .. })
    )
}

/// Whether the stop reply `body` is a `SIGINT` stop.
pub(crate) fn is_interrupt(body: &[u8]) -> bool {
    matches!(
        StopReply::parse(body),
        Ok(StopReply::Signal(Signalled { signal, .. })) if Signal(signal) == Signal::INT
    )
}

/// Why a signal stopped the program at `pc`: a `SIGTRAP` attributed to a
/// watchpoint by the address the stub gives, to a breakpoint by the
/// stub's `swbreak`/`hwbreak` and the pc, to the step that was asked;
/// `SIGINT` after our interrupt is the interrupt. A signal's fault is left
/// for the caller to read.
pub(crate) fn kind_of(
    signalled: &Signalled<'_>,
    pc: Option<u64>,
    breakpoints: &Breakpoints,
    context: Context,
) -> StopKind {
    let signal = Signal(signalled.signal);
    let plain = StopKind::Signal {
        signal,
        fault: None,
    };
    if signal == Signal::INT {
        return if context.interrupted {
            StopKind::Interrupt
        } else {
            plain
        };
    }
    if signal != Signal::TRAP {
        return plain;
    }
    match &signalled.reason {
        Some(
            Reason::Watch(address) | Reason::ReadWatch(address) | Reason::AccessWatch(address),
        ) => breakpoints
            .watching(*address)
            .map_or(plain, |id| StopKind::Watch {
                id,
                address: *address,
            }),
        Some(Reason::SoftwareBreak) => pc
            .and_then(|pc| breakpoints.at(pc, Some(false)))
            .map_or(plain, |id| StopKind::Breakpoint { id }),
        Some(Reason::HardwareBreak) => pc
            .and_then(|pc| breakpoints.at(pc, Some(true)))
            .map_or(plain, |id| StopKind::Breakpoint { id }),
        Some(
            Reason::Library
            | Reason::ReplayLog(_)
            | Reason::Exec(_)
            | Reason::Fork(_)
            | Reason::VFork(_)
            | Reason::VForkDone
            | Reason::Clone(_)
            | Reason::Create
            | Reason::SyscallEntry(_)
            | Reason::SyscallReturn(_),
        )
        | None => {
            if context.stepping {
                StopKind::Step
            } else if let Some(id) = pc.and_then(|pc| breakpoints.at(pc, Some(true))) {
                // A stub that does not say `hwbreak` stops at the
                // hardware breakpoint's address.
                StopKind::Breakpoint { id }
            } else {
                plain
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::breakpoints::{Access, BreakpointKind};

    fn signalled(body: &[u8]) -> Signalled<'_> {
        let StopReply::Signal(signalled) = StopReply::parse(body).unwrap() else {
            panic!("{}", body.escape_ascii());
        };
        signalled
    }

    fn ours() -> (Breakpoints, BreakpointId, BreakpointId, BreakpointId) {
        let mut breakpoints = Breakpoints::default();
        let software = breakpoints.add(0x1000, BreakpointKind::Software).0;
        let hardware = breakpoints.add(0x2000, BreakpointKind::Hardware).0;
        let watch = breakpoints
            .add(
                0x5000,
                BreakpointKind::Watch {
                    access: Access::Write,
                    length: 8,
                },
            )
            .0;
        (breakpoints, software, hardware, watch)
    }

    #[test]
    fn traps_are_attributed_by_the_stubs_reason_and_the_pc() {
        let (breakpoints, software, hardware, watch) = ours();
        let stopped = Context::default();
        let trap = StopKind::Signal {
            signal: Signal::TRAP,
            fault: None,
        };
        let cases = [
            (
                &b"T05swbreak:;"[..],
                0x1000,
                StopKind::Breakpoint { id: software },
            ),
            (
                b"T05hwbreak:;",
                0x2000,
                StopKind::Breakpoint { id: hardware },
            ),
            // A software breakpoint's reason does not match a hardware one.
            (b"T05swbreak:;", 0x2000, trap.clone()),
            // No reason: a hardware breakpoint at the pc, not a software one
            // (whose pc would be past its `int3`).
            (b"T05", 0x2000, StopKind::Breakpoint { id: hardware }),
            (b"T05", 0x1000, trap.clone()),
            (
                b"T05watch:5004;",
                0x3000,
                StopKind::Watch {
                    id: watch,
                    address: 0x5004,
                },
            ),
            (b"T05watch:5008;", 0x3000, trap),
        ];
        for (body, pc, kind) in cases {
            assert_eq!(
                kind_of(&signalled(body), Some(pc), &breakpoints, stopped),
                kind,
                "{}",
                body.escape_ascii()
            );
        }
    }

    #[test]
    fn a_step_and_an_interrupt_are_ours_only_when_asked() {
        let (breakpoints, software, _, _) = ours();
        let stepping = Context {
            stepping: true,
            interrupted: false,
        };
        let interrupted = Context {
            stepping: false,
            interrupted: true,
        };
        let pc = Some(0x1000);
        assert_eq!(
            kind_of(&signalled(b"T05"), pc, &breakpoints, stepping),
            StopKind::Step
        );
        // A step onto a breakpoint stops before it runs: still a step; one
        // that runs into it says so.
        assert_eq!(
            kind_of(&signalled(b"T05swbreak:;"), pc, &breakpoints, stepping),
            StopKind::Breakpoint { id: software }
        );
        assert_eq!(
            kind_of(&signalled(b"T02"), pc, &breakpoints, interrupted),
            StopKind::Interrupt
        );
        assert_eq!(
            kind_of(&signalled(b"T02"), pc, &breakpoints, Context::default()),
            StopKind::Signal {
                signal: Signal::INT,
                fault: None
            }
        );
        // Another signal while interrupted is that signal.
        assert_eq!(
            kind_of(&signalled(b"T0b"), pc, &breakpoints, interrupted),
            StopKind::Signal {
                signal: Signal::SEGV,
                fault: None
            }
        );
    }

    #[test]
    fn a_fault_reads_its_code_and_address_from_x86_64_siginfo() {
        // gdbserver 17.2's siginfo for a write through 0x10: SIGSEGV (Linux
        // 11), SEGV_MAPERR.
        let mut siginfo = [0u8; 128];
        siginfo[0] = 11;
        siginfo[8] = 1;
        siginfo[16] = 0x10;
        siginfo[23] = 0x80;
        assert_eq!(
            decode_fault(&siginfo),
            Some(Fault {
                code: 1,
                address: 0x8000_0000_0000_0010
            })
        );
        siginfo[8..12].copy_from_slice(&(-6i32).to_le_bytes());
        assert_eq!(decode_fault(&siginfo).map(|fault| fault.code), Some(-6));
        assert_eq!(decode_fault(&siginfo[..23]), None);
        assert_eq!(decode_fault(&[0; 128]), None);
    }

    #[test]
    fn a_step_over_continues_only_after_a_trap_with_no_reason() {
        assert!(is_step(b"T05thread:p1.1;10:0010000000000000;"));
        for other in [
            &b"T05swbreak:;thread:p1.1;"[..],
            b"T05watch:1000;",
            b"T0b",
            b"W03",
        ] {
            assert!(!is_step(other), "{}", other.escape_ascii());
        }
        assert!(is_end(b"W03;process:1"));
        assert!(is_end(b"X0b"));
        assert!(!is_end(b"T05"));
    }
}
