//! Someone else's stop as presence tells it: a peer's own program or an
//! agent's, debugged in their process, where it stopped and why, never
//! its values. Its words for their card (`stopped at count_request+20h ·
//! breakpoint`) and its tooltip, and where its line is in this binary
//! (what Follow shows).

use std::time::Duration;

use binbun_session::debugger::Reason as DebugReason;

use crate::debug::StopView;

/// How long a stop not told again stays shown (as a cursor unheard of,
/// in the live session): whoever runs the program tells it again every
/// few seconds while it lasts.
pub const STALE: Duration = Duration::from_secs(15);

/// Why someone's program stopped, as presence's code says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reason {
    /// At its first instruction, as launched.
    Entry,
    /// At a breakpoint.
    Breakpoint,
    /// A step ended (or a run to a place).
    Step,
    /// Interrupted.
    Pause,
    /// A signal, by its Linux number.
    Signal(u8),
}

impl Reason {
    /// The reason a debugger's stop kind names (`entry`, `breakpoint`,
    /// `step`, `interrupt`, `signal` with the signal's name), as
    /// `binbun.debugger` and the session's debugger say them.
    pub fn of_kind(kind: &str, signal: Option<&str>) -> Option<Self> {
        Some(match kind {
            "entry" => Self::Entry,
            "breakpoint" | "watch" => Self::Breakpoint,
            "step" | "cursor" => Self::Step,
            "interrupt" | "pause" => Self::Pause,
            "signal" => Self::Signal(signal.and_then(signal_number)?),
            _ => return None,
        })
    }

    /// Its word on a card: `breakpoint`, `step`, `paused`, `entry`, or
    /// the signal's name (`SIGSEGV`).
    pub fn word(self) -> String {
        match self {
            Self::Entry => "entry".to_owned(),
            Self::Breakpoint => "breakpoint".to_owned(),
            Self::Step => "step".to_owned(),
            Self::Pause => "paused".to_owned(),
            Self::Signal(number) => {
                signal_name(number).map_or_else(|| format!("signal {number}"), str::to_owned)
            }
        }
    }
}

/// Linux's signals, numbered from 1 (x86-64's, the platform the
/// debugger runs on).
const SIGNALS: [&str; 31] = [
    "SIGHUP",
    "SIGINT",
    "SIGQUIT",
    "SIGILL",
    "SIGTRAP",
    "SIGABRT",
    "SIGBUS",
    "SIGFPE",
    "SIGKILL",
    "SIGUSR1",
    "SIGSEGV",
    "SIGUSR2",
    "SIGPIPE",
    "SIGALRM",
    "SIGTERM",
    "SIGSTKFLT",
    "SIGCHLD",
    "SIGCONT",
    "SIGSTOP",
    "SIGTSTP",
    "SIGTTIN",
    "SIGTTOU",
    "SIGURG",
    "SIGXCPU",
    "SIGXFSZ",
    "SIGVTALRM",
    "SIGPROF",
    "SIGWINCH",
    "SIGIO",
    "SIGPWR",
    "SIGSYS",
];

/// The Linux number of signal `name` (`SIGSEGV` is 11; `SIGIOT` and
/// `SIGPOLL` are other names of 6 and 29).
pub fn signal_number(name: &str) -> Option<u8> {
    let name = match name {
        "SIGIOT" => "SIGABRT",
        "SIGPOLL" => "SIGIO",
        other => other,
    };
    SIGNALS
        .iter()
        .position(|known| *known == name)
        .and_then(|i| u8::try_from(i + 1).ok())
}

/// The name of Linux signal `number`, if it is one of the standard ones.
pub fn signal_name(number: u8) -> Option<&'static str> {
    SIGNALS.get(usize::from(number).checked_sub(1)?).copied()
}

/// Where someone's program stopped.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Stopped {
    /// The module the pc is in, by its file name: `None` for this
    /// binary (its build, by build-id where both have one).
    pub module: Option<String>,
    /// The pc's static address in that module.
    pub address: u64,
    /// The thread that stopped, if known.
    pub thread: Option<u64>,
    /// Why.
    pub reason: Reason,
}

impl Stopped {
    /// This window's own stop as the others are told it: in the binary at
    /// its static address, else in the module its place names (at the
    /// live pc: its static address there is not known); `None` for a
    /// signal without a name.
    pub fn of_own(stop: &StopView) -> Option<Self> {
        let (module, address) = match (stop.address, &stop.place) {
            (Some(address), _) => (None, address),
            (None, place) => (
                Some(
                    place
                        .as_deref()
                        .and_then(|place| place.rsplit_once(" in "))
                        .map_or("?", |(_, module)| module)
                        .to_owned(),
                ),
                stop.pc,
            ),
        };
        let reason = match &stop.reason {
            DebugReason::Entry => Reason::Entry,
            DebugReason::Breakpoint { .. } => Reason::Breakpoint,
            DebugReason::Step | DebugReason::Cursor => Reason::Step,
            DebugReason::Pause => Reason::Pause,
            DebugReason::Signal { signal, .. } => {
                Reason::Signal(signal.name.as_deref().and_then(signal_number)?)
            }
        };
        Some(Self {
            module,
            address,
            thread: stop.thread,
            reason,
        })
    }

    /// Its address in this binary, if it stopped in it: where its line
    /// is.
    pub fn in_binary(&self) -> Option<u64> {
        self.module.is_none().then_some(self.address)
    }

    /// What their card says of it, the function holding it named
    /// `function` (its name and entry) if it is in this binary:
    /// `stopped at count_request+20h · breakpoint`, `stopped at 14EDh ·
    /// step` in no function, `stopped in libc.so.6 · SIGSEGV` outside
    /// this binary.
    pub fn text(&self, function: Option<(&str, u64)>) -> String {
        let place = match (&self.module, function) {
            (Some(module), _) => format!("in {module}"),
            (None, Some((name, entry))) => match self.address.checked_sub(entry) {
                Some(0) => format!("at {name}"),
                Some(offset) => format!("at {name}+{offset:X}h"),
                None => format!("at {:X}h", self.address),
            },
            (None, None) => format!("at {:X}h", self.address),
        };
        format!("stopped {place} \u{b7} {}", self.reason.word())
    }

    /// Its tooltip's line of the thread, if known: `thread 4242`.
    pub fn thread_text(&self) -> Option<String> {
        self.thread.map(|thread| format!("thread {thread}"))
    }
}

#[cfg(test)]
mod tests {
    use binbun_session::debugger::{Reason as DebugReason, Signal};

    use super::{Reason, Stopped, signal_name, signal_number};
    use crate::debug::StopView;

    #[test]
    fn ones_own_stop_is_told_in_the_binary_else_by_its_module() {
        let view = |address, place: Option<&str>, reason| StopView {
            generation: 3,
            pc: 0x5555_5555_54ED,
            address,
            place: place.map(str::to_owned),
            reason,
            thread: Some(7),
        };
        assert_eq!(
            Stopped::of_own(&view(Some(0x14ED), None, DebugReason::Breakpoint { id: 1 })),
            Some(Stopped {
                module: None,
                address: 0x14ED,
                thread: Some(7),
                reason: Reason::Breakpoint,
            })
        );
        let paused = Stopped::of_own(&view(
            None,
            Some("read+0x9d in libc.so.6"),
            DebugReason::Pause,
        ))
        .unwrap();
        assert_eq!(
            (paused.module.as_deref(), paused.in_binary()),
            (Some("libc.so.6"), None)
        );
        let signal = |name: Option<&str>| DebugReason::Signal {
            signal: Signal {
                number: 11,
                name: name.map(str::to_owned),
            },
            fault: None,
        };
        assert_eq!(
            Stopped::of_own(&view(Some(0x14ED), None, signal(Some("SIGSEGV")))).map(|s| s.reason),
            Some(Reason::Signal(11))
        );
        assert_eq!(
            Stopped::of_own(&view(Some(0x14ED), None, signal(None))),
            None
        );
    }

    #[test]
    fn a_stop_is_said_by_its_function_and_offset_and_its_reason() {
        let stop = |module: Option<&str>, address, reason| Stopped {
            module: module.map(str::to_owned),
            address,
            thread: Some(4242),
            reason,
        };
        let at = stop(None, 0x14ED, Reason::Breakpoint);
        assert_eq!(
            at.text(Some(("count_request", 0x14CD))),
            "stopped at count_request+20h \u{b7} breakpoint"
        );
        assert_eq!(at.in_binary(), Some(0x14ED));
        assert_eq!(
            stop(None, 0x14CD, Reason::Step).text(Some(("count_request", 0x14CD))),
            "stopped at count_request \u{b7} step"
        );
        assert_eq!(
            stop(None, 0x14ED, Reason::Pause).text(None),
            "stopped at 14EDh \u{b7} paused"
        );
        let outside = stop(Some("libc.so.6"), 0x9D, Reason::Signal(11));
        assert_eq!(
            outside.text(Some(("count_request", 0x14CD))),
            "stopped in libc.so.6 \u{b7} SIGSEGV"
        );
        assert_eq!(outside.in_binary(), None);
        assert_eq!(Reason::Signal(40).word(), "signal 40");
    }

    #[test]
    fn a_kind_and_a_signal_name_read_as_the_code_presence_carries() {
        assert_eq!(
            Reason::of_kind("signal", Some("SIGSEGV")),
            Some(Reason::Signal(11))
        );
        assert_eq!(Reason::of_kind("signal", Some("SIGNOPE")), None);
        assert_eq!(Reason::of_kind("interrupt", None), Some(Reason::Pause));
        assert_eq!(Reason::of_kind("exit", None), None);
        assert_eq!(signal_number("SIGIOT"), Some(6));
        assert_eq!(
            (
                signal_name(0),
                signal_name(1),
                signal_name(31),
                signal_name(32)
            ),
            (None, Some("SIGHUP"), Some("SIGSYS"), None)
        );
        for number in 1..=31 {
            assert_eq!(signal_name(number).and_then(signal_number), Some(number));
        }
    }
}
