//! The signal policy: which signals the stub gives the program at once,
//! without a stop (`QPassSignals`), and which stops deliver their signal
//! when the program resumes. Signals are GDB's numbers
//! ([`gdb_remote::signal`]), whatever the target's.

use std::collections::BTreeSet;

use gdb_remote::signal::Signal;

/// The signals GDB passes without stopping by default: the program's own
/// timers, children, I/O and window changes, and the threads library's.
pub const PASSED_BY_DEFAULT: [&str; 13] = [
    "SIGALRM",
    "SIGURG",
    "SIGCHLD",
    "SIGIO",
    "SIGVTALRM",
    "SIGPROF",
    "SIGWINCH",
    "SIGPOLL",
    "SIGWAITING",
    "SIGLWP",
    "SIGPRIO",
    "SIGCANCEL",
    "SIGLIBRT",
];

/// Which signals pass to the program without a stop; every other stops it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalPolicy {
    passed: BTreeSet<Signal>,
}

impl Default for SignalPolicy {
    /// GDB's: [`PASSED_BY_DEFAULT`] pass, the rest stop.
    fn default() -> Self {
        Self {
            passed: PASSED_BY_DEFAULT
                .iter()
                .filter_map(|name| Signal::named(name))
                .collect(),
        }
    }
}

impl SignalPolicy {
    /// Whether `signal` passes to the program without a stop.
    pub fn passes(&self, signal: Signal) -> bool {
        self.passed.contains(&signal)
    }

    /// The signals that pass, in GDB's numbering's order.
    pub fn passed(&self) -> impl Iterator<Item = Signal> + '_ {
        self.passed.iter().copied()
    }

    /// Makes `signal` pass without a stop, or stop.
    ///
    /// # Errors
    ///
    /// `SIGTRAP` (breakpoints and steps) and `SIGINT` (the interrupt) are
    /// the debugger's own, and no signal (0) is none: never passed.
    pub fn set_pass(&mut self, signal: Signal, pass: bool) -> Result<(), &'static str> {
        if !pass {
            self.passed.remove(&signal);
            return Ok(());
        }
        if is_debuggers(signal) || signal == Signal::NONE {
            return Err("SIGTRAP and SIGINT are the debugger's own, and are never passed");
        }
        self.passed.insert(signal);
        Ok(())
    }

    /// The `QPassSignals` list.
    pub(crate) fn numbers(&self) -> Vec<u8> {
        self.passed.iter().map(|signal| signal.0).collect()
    }
}

/// Whether a stop on `signal` delivers it to the program when it resumes:
/// not `SIGTRAP` nor `SIGINT`, which the debugger caused (GDB's `nopass`
/// for them).
pub fn delivered(signal: Signal) -> bool {
    !is_debuggers(signal) && signal != Signal::NONE
}

fn is_debuggers(signal: Signal) -> bool {
    signal == Signal::TRAP || signal == Signal::INT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gdbs_default_passes_timers_children_and_io_in_gdbs_numbers() {
        let policy = SignalPolicy::default();
        assert_eq!(
            policy.numbers(),
            [14, 16, 20, 23, 26, 27, 28, 33, 36, 37, 44, 76, 151]
        );
        assert!(policy.passes(Signal::ALRM));
        assert!(policy.passes(Signal::CHLD));
        for stops in [Signal::SEGV, Signal::USR1, Signal::TRAP, Signal::INT] {
            assert!(!policy.passes(stops), "{stops:?}");
        }
    }

    #[test]
    fn a_signal_is_made_to_pass_or_stop_but_the_debuggers_own_never_pass() {
        let mut policy = SignalPolicy::default();
        assert_eq!(policy.set_pass(Signal::USR1, true), Ok(()));
        assert!(policy.passes(Signal::USR1));
        assert_eq!(policy.set_pass(Signal::ALRM, false), Ok(()));
        assert!(!policy.passes(Signal::ALRM));
        for own in [Signal::TRAP, Signal::INT, Signal::NONE] {
            assert!(policy.set_pass(own, true).is_err(), "{own:?}");
            assert!(!policy.passes(own));
        }
        assert_eq!(policy.set_pass(Signal::TRAP, false), Ok(()));
    }

    #[test]
    fn stops_deliver_the_programs_signals_not_the_debuggers() {
        assert!(delivered(Signal::SEGV));
        assert!(delivered(Signal::USR1));
        assert!(!delivered(Signal::TRAP));
        assert!(!delivered(Signal::INT));
        assert!(!delivered(Signal::NONE));
    }
}
