//! The target: a program launched under gdbserver, stopped or running, in
//! live addresses. It owns the launch and the connection; every resume
//! starts a new generation, and what was read in the one before (its
//! registers, memory and mappings) is dropped.
//!
//! Requests while the program runs are [`Error::Running`]; once it ended,
//! [`Error::Exited`]. While it runs, [`Target::wait`] waits for its stop,
//! and an [`Interrupter`] (from any thread) stops it.

use std::fs::File;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use std::{fmt, io};

use gdb_remote::Request;
use gdb_remote::features::{Feature, Support};
use gdb_remote::reply::{BinaryUpload, ErrorCode, ResumeActions, Status};
use gdb_remote::request::{Action, ThreadAction};
use gdb_remote::signal::Signal;
use gdb_remote::stop::{Signalled, StopReply};
use gdb_remote::thread::{Id, ThreadId};
use gdb_remote::xfer::Auxv;

use crate::breakpoints::{Breakpoint, Breakpoints};
use crate::connection::{self, Connection, Handshake, MAX_PACKET};
use crate::frames::UnwindFiles;
use crate::launch::{self, Launch, Launched, Output, Stdin};
use crate::memory::MemoryCache;
use crate::registers::{self, Layout, RegisterCache};
use crate::signals::{self, SignalPolicy};
use crate::stop::{self, Context, Stop, StopKind};
use crate::{Error, modules};

type Result<T, E = Error> = std::result::Result<T, E>;

/// What this crate tells the stub it understands.
const FEATURES: [Feature<'static>; 7] = [
    yes("multiprocess"),
    yes("swbreak"),
    yes("hwbreak"),
    yes("vContSupported"),
    yes("no-resumed"),
    yes("error-message"),
    Feature {
        name: "xmlRegisters",
        support: Support::Value("i386"),
    },
];

const fn yes(name: &'static str) -> Feature<'static> {
    Feature {
        name,
        support: Support::Yes,
    }
}

/// How a target is set up.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// The main image's entry point in its file (its ELF header's), to
    /// learn its slide from where the program's auxiliary vector says it
    /// is (`AT_ENTRY`); none, no slide.
    pub static_entry: Option<u64>,
    /// How long one request may take.
    pub timeout: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            static_entry: None,
            timeout: Duration::from_secs(10),
        }
    }
}

/// Whether the program is stopped, running, or ended.
#[derive(Clone, Debug)]
enum State {
    Stopped(Stop),
    Running,
    Ended(Stop),
}

/// A program under gdbserver.
#[derive(Debug)]
pub struct Target {
    // Declared first, so dropped first: gdbserver goes only once every
    // handle of the pty's master is closed.
    connection: Connection<File>,
    launched: Launched,
    handshake: Handshake,
    timeout: Duration,
    actions: ResumeActions,
    state: State,
    generation: u64,
    stepping: bool,
    step_over: Option<StepOver>,
    interrupted: Arc<AtomicBool>,
    pending: Option<Signal>,
    policy: SignalPolicy,
    pub(crate) pid: Option<u64>,
    pub(crate) layout: Layout,
    pub(crate) registers: RegisterCache,
    pub(crate) memory: MemoryCache,
    pub(crate) breakpoints: Breakpoints,
    /// How memory is read: `x` in this dialect, else `m`.
    pub(crate) binary: Option<BinaryUpload>,
    /// Whether memory is written with `X` (until the stub says it lacks it).
    pub(crate) write_binary: bool,
    /// Whether the stub answers `p` and `P` (none: not asked yet).
    pub(crate) read_single: Option<bool>,
    pub(crate) write_single: Option<bool>,
    pub(crate) program: String,
    pub(crate) slide: Option<u64>,
    /// The module files the unwinder read.
    pub(crate) unwind: UnwindFiles,
}

/// Interrupts the running program from any thread: its stop, which
/// [`Target::wait`] returns, is [`StopKind::Interrupt`].
#[derive(Debug)]
pub struct Interrupter {
    inner: connection::Interrupter,
    asked: Arc<AtomicBool>,
}

impl Interrupter {
    /// Sends the interrupt.
    ///
    /// # Errors
    ///
    /// The operating system's, if the write fails.
    pub fn interrupt(&self) -> io::Result<()> {
        self.asked.store(true, Ordering::SeqCst);
        self.inner.interrupt()
    }
}

/// A resume that steps a thread off our breakpoints at its pc first
/// (gdbserver steps over its own breakpoints, not its client's): they are
/// out of the program until the step's stop.
#[derive(Debug)]
struct StepOver {
    /// The breakpoints taken out of the program, to put back.
    lifted: Vec<Breakpoint>,
    /// Whether the program continues after the step (`cont`), or the step
    /// is the resume (`step`).
    then_continue: bool,
}

impl Target {
    /// Launches `launch`'s program and connects: the handshake with this
    /// crate's features, the `vCont` actions, the signal policy, the target
    /// description, and the main image's slide; the program stopped at its
    /// first instruction ([`StopKind::Entry`]).
    ///
    /// # Errors
    ///
    /// [`Error::Launch`] if gdbserver could not start the program;
    /// [`Error::Unsupported`] if the stub lacks `vCont` with `c` and `s`,
    /// or target descriptions; else the connection's.
    pub fn launch(launch: &Launch, options: Options) -> Result<Self> {
        let mut launched = launch::launch(launch)?;
        launched.ready(options.timeout)?;
        let mut connection = Connection::new(launched.stream()?, MAX_PACKET);
        let handshake = match connection.handshake(&FEATURES, options.timeout) {
            Ok(handshake) => handshake,
            Err(Error::Lost) => {
                return Err(Error::Launch(format!(
                    "gdbserver ended: {}",
                    launched.server_log().trim()
                )));
            }
            Err(error) => return Err(error),
        };
        launched.connected();
        let entry = handshake.stop().to_vec();
        let binary = BinaryUpload::of(&handshake.features());
        let mut target = Self {
            connection,
            launched,
            handshake,
            timeout: options.timeout,
            actions: ResumeActions::default(),
            state: State::Running,
            generation: 0,
            stepping: false,
            step_over: None,
            interrupted: Arc::new(AtomicBool::new(false)),
            pending: None,
            policy: SignalPolicy::default(),
            pid: None,
            layout: Layout::default(),
            registers: RegisterCache::default(),
            memory: MemoryCache::default(),
            breakpoints: Breakpoints::default(),
            binary,
            write_binary: true,
            read_single: None,
            write_single: None,
            program: launch
                .argv
                .first()
                .map(|program| program.to_string_lossy().into_owned())
                .unwrap_or_default(),
            slide: None,
            unwind: UnwindFiles::default(),
        };
        target.negotiate()?;
        target.first_stop(&entry)?;
        target.slide = target.read_slide(options.static_entry)?;
        Ok(target)
    }

    /// `vCont?`, the signal policy, the target description.
    fn negotiate(&mut self) -> Result<()> {
        let reply = self.exchange(&Request::SupportedActions)?;
        self.actions = ResumeActions::parse(data("vCont?", &reply)?)
            .map_err(|error| Error::Protocol(format!("vCont? reply: {error}")))?;
        if !self.actions.supports(Action::Continue) || !self.actions.supports(Action::Step) {
            return Err(Error::Unsupported("vCont with continue and step"));
        }
        if self.supports("QPassSignals") {
            let reply = self.exchange(&Request::PassSignals(self.policy.numbers()))?;
            ok("QPassSignals", &reply)?;
        }
        if !self.supports("qXfer:features:read") {
            return Err(Error::Unsupported(
                "target descriptions (qXfer:features:read)",
            ));
        }
        let description = registers::fetch_description(self)?;
        self.layout = Layout::of(&description)?;
        Ok(())
    }

    /// The stop the handshake's `?` gave: the program at its entry.
    fn first_stop(&mut self, body: &[u8]) -> Result<()> {
        let reply = StopReply::parse(body)
            .map_err(|error| Error::Protocol(format!("the first stop: {error}")))?;
        let StopReply::Signal(signalled) = reply else {
            return Err(Error::Launch(format!(
                "the program ended before its first instruction ({}): {}",
                body.escape_ascii(),
                self.launched.server_log().trim()
            )));
        };
        self.pid = signalled
            .thread
            .and_then(|thread| thread.process)
            .and_then(|process| match process {
                Id::Is(pid) => Some(pid.get()),
                Id::All | Id::Any => None,
            });
        let stop = self.signal_stop(&signalled, true)?;
        self.state = State::Stopped(stop);
        Ok(())
    }

    /// Whether the stub said `name+` at the handshake.
    pub fn supports(&self, name: &str) -> bool {
        self.handshake.supports(name)
    }

    /// What the stub said at the handshake.
    pub fn handshake(&self) -> &Handshake {
        &self.handshake
    }

    /// The current stop, until the program resumes (none while it runs);
    /// the last, once it ended. Reading it does not consume it.
    pub fn stop(&self) -> Option<&Stop> {
        match &self.state {
            State::Stopped(stop) | State::Ended(stop) => Some(stop),
            State::Running => None,
        }
    }

    /// Whether the program runs: resumed, its stop not yet waited for.
    pub fn is_running(&self) -> bool {
        matches!(self.state, State::Running)
    }

    /// How many times the program has been resumed.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The program's process id, if the stub said it (`multiprocess`).
    pub fn pid(&self) -> Option<u64> {
        self.pid
    }

    /// gdbserver's process id.
    pub fn gdbserver_pid(&self) -> Option<u32> {
        self.launched.gdbserver_pid()
    }

    /// The program's input.
    pub fn stdin(&self) -> &Stdin {
        self.launched.stdin()
    }

    /// What the program has written so far.
    pub fn output(&self) -> Output {
        self.launched.output()
    }

    /// Resumes the program, the signal it stopped on delivered unless
    /// discarded ([`Self::discard_signal`]).
    ///
    /// # Errors
    ///
    /// [`Error::Running`], [`Error::Exited`]; [`Error::Unsupported`] if a
    /// signal is to be delivered and the stub lacks `vCont;C`; else the
    /// connection's.
    pub fn cont(&mut self) -> Result<()> {
        let thread = self.stopped()?.thread;
        let lifted = self.lift_breakpoints_at_pc()?;
        if !lifted.is_empty() {
            // Off our breakpoint first, then on: `wait` continues.
            let action = match self.pending {
                Some(signal) => Action::StepSignal(signal.0),
                None => Action::Step,
            };
            let actions = vec![ThreadAction { action, thread }];
            return self.resume_over(actions, false, lifted, true);
        }
        let mut actions = Vec::new();
        if let Some(signal) = self.pending {
            actions.push(ThreadAction {
                action: Action::ContinueSignal(signal.0),
                thread,
            });
        }
        if thread.is_some() || actions.is_empty() {
            actions.push(ThreadAction {
                action: Action::Continue,
                thread: None,
            });
        }
        self.resume(actions, false)
    }

    /// Steps `thread` one instruction (`vCont;s`), the others staying
    /// stopped; the signal it stopped on delivered unless discarded. Our
    /// breakpoints at the pc of the thread that stopped are out of the
    /// program for that instruction (gdbserver does not step over its
    /// client's).
    ///
    /// # Errors
    ///
    /// As [`Self::cont`]; [`Error::Misuse`] if a signal is pending for
    /// another thread than `thread`.
    pub fn step(&mut self, thread: ThreadId) -> Result<()> {
        let stopped = self.stopped()?.thread;
        let action = match self.pending {
            Some(_) if stopped.is_some_and(|stopped| stopped != thread) => {
                return Err(Error::Misuse(
                    "a signal is pending for the thread that stopped: step it, or discard the signal",
                ));
            }
            Some(signal) => Action::StepSignal(signal.0),
            None => Action::Step,
        };
        let actions = vec![ThreadAction {
            action,
            thread: Some(thread),
        }];
        if stopped != Some(thread) {
            return self.resume(actions, true);
        }
        let lifted = self.lift_breakpoints_at_pc()?;
        self.resume_over(actions, true, lifted, false)
    }

    /// Resumes with `actions`, our breakpoints in `lifted` out of the
    /// program until the stop: then put back, and the program continued
    /// if `then_continue` and the stop is the step's.
    fn resume_over(
        &mut self,
        actions: Vec<ThreadAction>,
        stepping: bool,
        lifted: Vec<Breakpoint>,
        then_continue: bool,
    ) -> Result<()> {
        if let Err(error) = self.resume(actions, stepping) {
            // Not resumed: back at once.
            self.put_back_breakpoints(&lifted)?;
            return Err(error);
        }
        if !lifted.is_empty() {
            self.step_over = Some(StepOver {
                lifted,
                then_continue,
            });
        }
        Ok(())
    }

    fn resume(&mut self, actions: Vec<ThreadAction>, stepping: bool) -> Result<()> {
        if let Some(missing) = actions
            .iter()
            .find(|action| !self.actions.supports(action.action))
        {
            return Err(Error::Unsupported(match missing.action {
                Action::ContinueSignal(_) => "vCont;C (continuing with a signal)",
                Action::StepSignal(_) => "vCont;S (stepping with a signal)",
                Action::Continue | Action::Step | Action::Stop | Action::RangeStep { .. } => {
                    "this vCont action"
                }
            }));
        }
        self.interrupted.store(false, Ordering::SeqCst);
        self.connection.resume(&Request::Resume(actions))?;
        self.new_generation();
        self.pending = None;
        self.stepping = stepping;
        self.state = State::Running;
        Ok(())
    }

    /// The program's stop, waited for up to `timeout`: `None` if it still
    /// runs then.
    ///
    /// # Errors
    ///
    /// [`Error::Misuse`] if it is not running; else the connection's.
    pub fn wait(&mut self, timeout: Duration) -> Result<Option<Stop>> {
        if !self.is_running() {
            return Err(Error::Misuse("the program is not running"));
        }
        let deadline = Instant::now().checked_add(timeout);
        loop {
            let left = deadline.map_or(timeout, |deadline| {
                deadline.saturating_duration_since(Instant::now())
            });
            let Some(body) = self.connection.wait_stop(left)? else {
                return Ok(None);
            };
            let Some(over) = self.step_over.take() else {
                return self.on_stop(&body).map(Some);
            };
            if stop::is_end(&body) {
                // Nothing left to put back into.
                return self.on_stop(&body).map(Some);
            }
            if let Err(error) = self.put_back_breakpoints(&over.lifted) {
                self.on_stop(&body)?;
                return Err(error);
            }
            if !(over.then_continue && stop::is_step(&body)) {
                return self.on_stop(&body).map(Some);
            }
            let on = Request::Resume(vec![ThreadAction {
                action: Action::Continue,
                thread: None,
            }]);
            if let Err(error) = self.connection.resume(&on) {
                self.on_stop(&body)?;
                return Err(error);
            }
        }
    }

    /// A handle that interrupts the running program from any thread.
    ///
    /// # Errors
    ///
    /// The operating system's, if the stream cannot be duplicated.
    pub fn interrupter(&self) -> Result<Interrupter> {
        Ok(Interrupter {
            inner: self.connection.interrupter()?,
            asked: Arc::clone(&self.interrupted),
        })
    }

    /// The signal the program stopped on, to be delivered when it
    /// resumes.
    pub fn pending_signal(&self) -> Option<Signal> {
        self.pending
    }

    /// Drops the signal the program stopped on: it resumes without it.
    pub fn discard_signal(&mut self) {
        self.pending = None;
    }

    /// The signal policy.
    pub fn signal_policy(&self) -> &SignalPolicy {
        &self.policy
    }

    /// Makes `signal` pass to the program without a stop, or stop it.
    ///
    /// # Errors
    ///
    /// [`Error::Misuse`] for `SIGTRAP`, `SIGINT` or no signal;
    /// [`Error::Unsupported`] if a signal is to pass and the stub lacks
    /// `QPassSignals`; [`Error::Running`], [`Error::Exited`]; else the
    /// connection's.
    pub fn set_pass(&mut self, signal: Signal, pass: bool) -> Result<()> {
        self.stopped()?;
        let mut policy = self.policy.clone();
        policy.set_pass(signal, pass).map_err(Error::Misuse)?;
        if self.supports("QPassSignals") {
            let reply = self.exchange(&Request::PassSignals(policy.numbers()))?;
            ok("QPassSignals", &reply)?;
        } else if pass {
            return Err(Error::Unsupported("passing signals (QPassSignals)"));
        }
        self.policy = policy;
        Ok(())
    }

    /// Kills the program (interrupting it first if it runs).
    ///
    /// # Errors
    ///
    /// [`Error::Timeout`] if a running program did not stop in time;
    /// [`Error::Refused`] if the stub refused; else the connection's.
    pub fn kill(&mut self) -> Result<()> {
        match self.state {
            State::Ended(_) => return Ok(()),
            State::Running => {
                self.interrupter()?.interrupt()?;
                if self.wait(self.timeout)?.is_none() {
                    return Err(Error::Timeout);
                }
                if matches!(self.state, State::Ended(_)) {
                    return Ok(());
                }
            }
            State::Stopped(_) => {}
        }
        let request = match self.pid {
            Some(pid) if self.supports("multiprocess") => Request::KillProcess(pid),
            Some(_) | None => Request::Kill,
        };
        match self.exchange(&request) {
            Ok(reply) => ok("vKill", &reply)?,
            // `k` has no reply: gdbserver goes with the program.
            Err(Error::Lost) => {}
            Err(error) => return Err(error),
        }
        self.new_generation();
        self.end(StopKind::Terminated {
            signal: Signal::KILL,
        });
        Ok(())
    }

    /// Ends it all: our breakpoints removed if the program is stopped,
    /// the connection closed, then gdbserver and the program ended and
    /// reaped ([`Launched::finish`]). The program's output.
    pub fn finish(mut self) -> Output {
        if matches!(self.state, State::Stopped(_)) {
            // The program goes next, and a breakpoint left with it: a
            // removal the stub refuses changes nothing.
            let _ = self.remove_all_breakpoints();
        }
        let Self {
            connection,
            launched,
            ..
        } = self;
        drop(connection);
        launched.finish()
    }

    /// Sends `request` and returns its reply, whatever the state (the
    /// connection refuses while the program runs).
    pub(crate) fn exchange(&mut self, request: &Request<'_>) -> Result<Vec<u8>> {
        self.connection.request(request, self.timeout)
    }

    /// Reads `qXfer` object `object`'s `annex`, up to `limit` bytes.
    pub(crate) fn read_xfer(&mut self, object: &str, annex: &str, limit: usize) -> Result<Vec<u8>> {
        self.connection
            .read_xfer(object, annex, limit, self.timeout)
    }

    /// The longest packet body the stub may send.
    pub(crate) fn packet_limit(&self) -> usize {
        self.connection.limit()
    }

    /// The current stop.
    ///
    /// # Errors
    ///
    /// [`Error::Running`], or [`Error::Exited`].
    pub(crate) fn stopped(&self) -> Result<&Stop> {
        match &self.state {
            State::Stopped(stop) => Ok(stop),
            State::Running => Err(Error::Running),
            State::Ended(_) => Err(Error::Exited),
        }
    }

    fn new_generation(&mut self) {
        self.generation += 1;
        self.registers = RegisterCache::default();
        self.memory = MemoryCache::default();
    }

    /// The stop in `body`, which ended a run.
    fn on_stop(&mut self, body: &[u8]) -> Result<Stop> {
        let reply = StopReply::parse(body)
            .map_err(|error| Error::Protocol(format!("stop reply: {error}")))?;
        let stop = match reply {
            StopReply::Signal(signalled) => {
                let stop = self.signal_stop(&signalled, false)?;
                self.state = State::Stopped(stop.clone());
                stop
            }
            StopReply::Exited { status, .. } => self.end(StopKind::Exited { code: status }),
            StopReply::Terminated { signal, .. } => self.end(StopKind::Terminated {
                signal: Signal(signal),
            }),
            StopReply::ThreadExited { .. } | StopReply::NoResumed | StopReply::Output(_) => {
                return Err(Error::Protocol(format!(
                    "a stop reply all-stop mode without thread events does not send: `{}`",
                    body.escape_ascii()
                )));
            }
        };
        Ok(stop)
    }

    /// The stop a signal made: its registers seeding the cache, its kind
    /// attributed, a fault read, its signal pending.
    fn signal_stop(&mut self, signalled: &Signalled<'_>, entry: bool) -> Result<Stop> {
        self.registers.seed(&signalled.registers);
        let pc = self.read_pc()?;
        let context = Context {
            stepping: self.stepping,
            interrupted: self.interrupted.swap(false, Ordering::SeqCst),
        };
        let mut kind = if entry {
            StopKind::Entry
        } else {
            stop::kind_of(signalled, pc, &self.breakpoints, context)
        };
        if let StopKind::Signal { signal, fault } = &mut kind {
            if stop::faults(*signal) {
                *fault = self.read_fault()?;
            }
            self.pending = signals::delivered(*signal).then_some(*signal);
        }
        Ok(Stop {
            kind,
            thread: signalled.thread,
            pc,
            generation: self.generation,
        })
    }

    /// The program ended with `kind`.
    fn end(&mut self, kind: StopKind) -> Stop {
        let stop = Stop {
            kind,
            thread: None,
            pc: None,
            generation: self.generation,
        };
        self.breakpoints.clear();
        self.pending = None;
        self.state = State::Ended(stop.clone());
        stop
    }

    /// The fault in the stop's `siginfo_t`, if the stub gives it.
    fn read_fault(&mut self) -> Result<Option<stop::Fault>> {
        if !self.supports("qXfer:siginfo:read") {
            return Ok(None);
        }
        match self.read_xfer("siginfo", "", SIGINFO_LIMIT) {
            Ok(siginfo) => Ok(stop::decode_fault(&siginfo)),
            // The stub has none for this stop.
            Err(Error::Protocol(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The main image's slide: where the auxiliary vector says its entry
    /// is, less where its file does.
    pub(crate) fn read_slide(&mut self, static_entry: Option<u64>) -> Result<Option<u64>> {
        let Some(static_entry) = static_entry else {
            return Ok(None);
        };
        if !self.supports("qXfer:auxv:read") {
            return Ok(None);
        }
        let auxv = self.read_xfer("auxv", "", AUXV_LIMIT)?;
        let width = self.layout.word_size();
        let auxv = Auxv::parse(&auxv, width, false)
            .map_err(|error| Error::Protocol(format!("auxv: {error}")))?;
        Ok(modules::slide(&auxv, static_entry))
    }
}

/// The most bytes of a `siginfo_t` read.
const SIGINFO_LIMIT: usize = 4096;
/// The most bytes of the auxiliary vector read.
const AUXV_LIMIT: usize = 64 << 10;

/// `reply`, the data of the request `what`, not a status.
pub(crate) fn data<'r>(what: &'static str, reply: &'r [u8]) -> Result<&'r [u8]> {
    match Status::parse(reply) {
        None => Ok(reply),
        Some(Status::Ok) => Err(Error::Protocol(format!("{what}: `OK` where data belonged"))),
        Some(Status::Error(code)) => Err(refused(what, code)),
        Some(Status::Unsupported) => Err(Error::Unsupported(what)),
    }
}

/// `reply` checked as `OK` to the request `what`.
pub(crate) fn ok(what: &'static str, reply: &[u8]) -> Result<()> {
    match Status::parse(reply) {
        Some(Status::Ok) => Ok(()),
        Some(Status::Error(code)) => Err(refused(what, code)),
        Some(Status::Unsupported) => Err(Error::Unsupported(what)),
        None => Err(Error::Protocol(format!(
            "{what}: `{}` where `OK` belonged",
            reply.escape_ascii()
        ))),
    }
}

/// The stub refused `what` with `code`.
pub(crate) fn refused(what: &str, code: ErrorCode<'_>) -> Error {
    Error::Refused(format!("{what}: {}", Code(code)))
}

/// An error code as the stub sent it.
struct Code<'a>(ErrorCode<'a>);

impl fmt::Display for Code<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            ErrorCode::Number(number) => write!(f, "E{number:02x}"),
            ErrorCode::Text(text) => write!(f, "{}", text.escape_ascii()),
        }
    }
}
