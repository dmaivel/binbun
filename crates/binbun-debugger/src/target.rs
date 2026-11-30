//! The target: a program launched under gdbserver, or a stub's someone
//! else started ([`Target::connect`]), stopped or running, in live
//! addresses. It owns the launch (if it launched) and the connection;
//! every resume starts a new generation, and what was read in the one
//! before (its registers, memory and mappings) is dropped.
//!
//! Requests while the program runs are [`Error::Running`]; once it ended,
//! [`Error::Exited`]. While it runs, [`Target::wait`] waits for its stop,
//! and an [`Interrupter`] (from any thread) stops it. A launched program
//! is killed at the end; a connected one is detached from (`D`), left to
//! run, unless [`Target::kill`] was asked.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use gdb_remote::Request;
use gdb_remote::features::{Feature, Support};
use gdb_remote::reply::{BinaryUpload, ErrorCode, Expect, Probe, ResumeActions, Unexpected};
use gdb_remote::request::{Action, ThreadAction, ThreadOp};
use gdb_remote::signal::Signal;
use gdb_remote::stop::{Signalled, StopReply};
use gdb_remote::thread::{Id, ThreadId};
use gdb_remote::xfer::Auxv;

use crate::breakpoints::{Breakpoint, BreakpointKind, Breakpoints};
use crate::connection::{self, Connection, Handshake, MAX_PACKET};
use crate::frames::UnwindFiles;
use crate::launch::{self, Launch, Launched, Output, Stdin};
use crate::memory::MemoryCache;
use crate::registers::{self, Layout, RegisterCache};
use crate::signals::{self, SignalPolicy};
use crate::stop::{self, Context, Stop, StopKind};
use crate::symbols::SymbolTable;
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

/// Where the program came from, which says how it ends.
#[derive(Debug)]
enum Origin {
    /// Launched here: killed and reaped at the end.
    Launched(Launched),
    /// A stub's someone else started: detached from at the end.
    Connected,
    /// Finished: nothing is left to do.
    Finished,
}

/// A program under gdbserver.
#[derive(Debug)]
pub struct Target {
    // Declared first, so dropped first: gdbserver goes only once every
    // handle of the pty's master is closed.
    connection: Connection<File>,
    origin: Origin,
    handshake: Handshake,
    timeout: Duration,
    actions: ResumeActions,
    state: State,
    generation: u64,
    stepping: bool,
    step_over: Option<StepOver>,
    /// The threads stopped at one of our instruction breakpoints and not
    /// moved since, with the pc they stopped at: a resume of every thread
    /// steps each off it alone first (else it traps again at once, a
    /// stop at the same place), as GDB does.
    parked: HashMap<ThreadId, u64>,
    interrupted: Arc<AtomicBool>,
    /// An interrupt was answered by another stop (a step out of a blocking
    /// system call traps before the `SIGINT` it got is reported): that
    /// `SIGINT`, pending still, is gdbserver's, and the first stop after
    /// the next resume if it comes.
    stray_interrupt: bool,
    /// The last resume's actions, to send again past a stray `SIGINT`.
    last_resume: Vec<ThreadAction>,
    pending: Option<Signal>,
    policy: SignalPolicy,
    pub(crate) pid: Option<u64>,
    pub(crate) layout: Layout,
    pub(crate) registers: RegisterCache,
    pub(crate) memory: MemoryCache,
    pub(crate) breakpoints: Breakpoints,
    /// How memory is read: `x` in this dialect, else `m`.
    pub(crate) binary: Option<BinaryUpload>,
    /// Whether the stub answers `X` (memory is written with it until the
    /// stub says it lacks it), `p` and `P`.
    pub(crate) write_binary: Probe,
    pub(crate) read_single: Probe,
    pub(crate) write_single: Probe,
    pub(crate) program: String,
    pub(crate) slide: Option<u64>,
    /// The module files the unwinder read.
    pub(crate) unwind: UnwindFiles,
    /// The symbol tables of the files read for addresses' symbols, by
    /// path (none: it did not read).
    pub(crate) symbol_tables: HashMap<String, Option<Arc<SymbolTable>>>,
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

/// A resume that steps threads off our breakpoints at their pcs first
/// (gdbserver steps over its own breakpoints, not its client's), one at a
/// time, the others held: the breakpoints are out of the program until
/// the last step's stop.
#[derive(Debug)]
struct StepOver {
    /// The breakpoints taken out of the program, to put back.
    lifted: Vec<Breakpoint>,
    /// Whether the program continues after the step (`cont`), or the step
    /// is the resume (`step`).
    then_continue: bool,
    /// The steps still to make after this one's, each of a thread alone.
    queue: Vec<ThreadAction>,
    /// What resumes the program once every step is made (`cont`'s).
    finally: Vec<ThreadAction>,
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
        let program = launch
            .argv
            .first()
            .map(|program| program.to_string_lossy().into_owned())
            .unwrap_or_default();
        Self::start(
            connection,
            handshake,
            Origin::Launched(launched),
            program,
            options,
        )
    }

    /// Connects to a stub someone else started, over `stream` (a socket's,
    /// [`crate::remote::open`]): the same handshake and setup as
    /// [`Self::launch`], the program stopped where the stub has it (its
    /// first stop is [`StopKind::Entry`] still). `program` is the main
    /// image's file here, if there is one (else the path the stub says,
    /// which may not exist here); the libraries' files are the paths the
    /// stub names, read here if they exist (on a virtual machine they may
    /// not: frames then unwind by the frame pointer). There is no stdin and
    /// no output; at the end the program is detached from, not killed.
    ///
    /// # Errors
    ///
    /// [`Error::Connect`] if the stub hangs up or does not answer the
    /// handshake in time; [`Error::Unsupported`] as [`Self::launch`]; else
    /// the connection's.
    pub fn connect(stream: File, program: Option<String>, options: Options) -> Result<Self> {
        let mut connection = Connection::new(stream, MAX_PACKET);
        let handshake = match connection.handshake(&FEATURES, options.timeout) {
            Ok(handshake) => handshake,
            Err(Error::Lost) => {
                return Err(Error::Connect(
                    "the stub hung up at the handshake".to_owned(),
                ));
            }
            Err(Error::Timeout) => {
                return Err(Error::Connect(
                    "the stub did not answer the handshake in time".to_owned(),
                ));
            }
            Err(error) => return Err(error),
        };
        let mut target = Self::start(
            connection,
            handshake,
            Origin::Connected,
            program.unwrap_or_default(),
            options,
        )?;
        if target.program.is_empty() {
            target.program = target.exec_file()?;
        }
        Ok(target)
    }

    /// The target after the handshake: the `vCont` actions, the signal
    /// policy, the target description, the first stop and the slide.
    fn start(
        connection: Connection<File>,
        handshake: Handshake,
        origin: Origin,
        program: String,
        options: Options,
    ) -> Result<Self> {
        let entry = handshake.stop().to_vec();
        let binary = BinaryUpload::of(handshake.features());
        let mut target = Self {
            connection,
            origin,
            handshake,
            timeout: options.timeout,
            actions: ResumeActions::default(),
            state: State::Running,
            generation: 0,
            stepping: false,
            step_over: None,
            parked: HashMap::new(),
            interrupted: Arc::new(AtomicBool::new(false)),
            stray_interrupt: false,
            last_resume: Vec::new(),
            pending: None,
            policy: SignalPolicy::default(),
            pid: None,
            layout: Layout::default(),
            registers: RegisterCache::default(),
            memory: MemoryCache::default(),
            breakpoints: Breakpoints::default(),
            binary,
            write_binary: Probe::Unknown,
            read_single: Probe::Unknown,
            write_single: Probe::Unknown,
            program,
            slide: None,
            unwind: UnwindFiles::default(),
            symbol_tables: HashMap::new(),
        };
        target.negotiate()?;
        target.first_stop(&entry)?;
        target.slide = target.read_slide(options.static_entry)?;
        Ok(target)
    }

    /// The main image's path as the stub says it (`qXfer:exec-file:read`);
    /// empty if it does not.
    fn exec_file(&mut self) -> Result<String> {
        if !self.supports("qXfer:exec-file:read") {
            return Ok(String::new());
        }
        match self.read_xfer("exec-file", "", EXEC_FILE_LIMIT) {
            Ok(path) => Ok(String::from_utf8_lossy(&path).into_owned()),
            // The stub has none to say.
            Err(Error::Protocol(_)) => Ok(String::new()),
            Err(error) => Err(error),
        }
    }

    /// gdbserver's own lines, if it was launched here.
    fn server_log(&self) -> String {
        self.launched()
            .map(|launched| launched.server_log().trim().to_owned())
            .unwrap_or_default()
    }

    /// The launch, if it was launched here and not finished.
    fn launched(&self) -> Option<&Launched> {
        match &self.origin {
            Origin::Launched(launched) => Some(launched),
            Origin::Connected | Origin::Finished => None,
        }
    }

    /// `vCont?`, the signal policy, the target description.
    fn negotiate(&mut self) -> Result<()> {
        let reply = self.ask(&Request::SupportedActions)?;
        self.actions = ResumeActions::parse(&reply)
            .map_err(|error| Error::Protocol(format!("vCont? reply: {error}")))?;
        if !self.actions.supports(Action::Continue) || !self.actions.supports(Action::Step) {
            return Err(Error::Unsupported("vCont with continue and step"));
        }
        if self.supports("QPassSignals") {
            self.ask(&Request::PassSignals(self.policy.numbers()))?;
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
                self.server_log()
            )));
        };
        self.pid = signalled
            .thread
            .and_then(|thread| thread.process)
            .and_then(Id::number);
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

    /// How long a request waits for its reply.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// The program's process id, if the stub said it (`multiprocess`).
    pub fn pid(&self) -> Option<u64> {
        self.pid
    }

    /// gdbserver's process id, if it was launched here.
    pub fn gdbserver_pid(&self) -> Option<u32> {
        self.launched().and_then(Launched::gdbserver_pid)
    }

    /// Whether it was launched here (else connected to: [`Self::connect`]).
    pub fn is_launched(&self) -> bool {
        self.launched().is_some()
    }

    /// The program's input, if it was launched here.
    pub fn stdin(&self) -> Option<&Stdin> {
        self.launched().map(Launched::stdin)
    }

    /// What the program has written so far (nothing, connected to); once
    /// it has ended, all of it ([`Launched::settle`]).
    pub fn output(&self) -> Output {
        let Some(launched) = self.launched() else {
            return Output::default();
        };
        if self.stop().is_some_and(|stop| stop.kind.is_end()) {
            launched.settle();
        }
        launched.output()
    }

    /// Resumes the program, the signal it stopped on delivered unless
    /// discarded ([`Self::discard_signal`]). Each thread stopped at one of
    /// our breakpoints and not moved since (the thread that stopped, and
    /// any parked at an earlier stop) is first stepped off it alone, the
    /// breakpoint out of the program for that instruction: else it would
    /// trap there again at once.
    ///
    /// # Errors
    ///
    /// [`Error::Running`], [`Error::Exited`]; [`Error::Refused`] or
    /// [`Error::Unsupported`] if a signal is to be delivered, the stub
    /// lacks `vCont;C` and refuses or lacks `Hc`; else the connection's.
    pub fn cont(&mut self) -> Result<()> {
        let thread = self.stopped()?.thread;
        let others = self.parked_others(thread)?;
        let lifted = self.lift_breakpoints_at_pc()?;
        let mut steps = Vec::new();
        let mut finally = Vec::new();
        if lifted.is_empty() {
            if let Some(signal) = self.pending {
                finally.push(ThreadAction {
                    action: Action::ContinueSignal(signal.0),
                    thread,
                });
            }
        } else {
            // The thread that stopped off its breakpoint first, its signal
            // delivered with the step.
            let action = match self.pending {
                Some(signal) => Action::StepSignal(signal.0),
                None => Action::Step,
            };
            steps.push(ThreadAction { action, thread });
        }
        if thread.is_some() || finally.is_empty() {
            finally.push(ThreadAction {
                action: Action::Continue,
                thread: None,
            });
        }
        if others.is_empty() && steps.is_empty() {
            return self.resume(finally, false);
        }
        let mut lifted = lifted;
        for (other, places) in others {
            let places: Vec<Breakpoint> = places
                .into_iter()
                .filter(|place| !lifted.contains(place))
                .collect();
            if let Err(error) = self.lift(&places) {
                self.put_back_breakpoints(&lifted)?;
                return Err(error);
            }
            lifted.extend(places);
            steps.push(ThreadAction {
                action: Action::Step,
                thread: Some(other),
            });
        }
        // Off our breakpoints first, then on: `wait` makes the other steps
        // and continues.
        let first = steps.remove(0);
        self.resume_over(vec![first], false, lifted, true)?;
        if let Some(over) = &mut self.step_over {
            over.queue = steps;
            over.finally = finally;
        }
        Ok(())
    }

    /// The threads other than `stopped` parked at our breakpoints (at the
    /// pc they stopped at, a breakpoint of ours still there), with those
    /// breakpoints.
    fn parked_others(
        &mut self,
        stopped: Option<ThreadId>,
    ) -> Result<Vec<(ThreadId, Vec<Breakpoint>)>> {
        let mut parked: Vec<(ThreadId, u64)> = self
            .parked
            .iter()
            .filter(|&(&thread, _)| Some(thread) != stopped)
            .map(|(&thread, &pc)| (thread, pc))
            .collect();
        parked.sort_unstable_by_key(|&(thread, _)| thread.thread.number());
        let mut found = Vec::new();
        for (thread, at) in parked {
            let pc = match self.with_thread(thread, Self::read_pc) {
                Ok(pc) => pc,
                // Gone since (it exited): nothing to step.
                Err(Error::Refused(_)) => None,
                Err(error) => return Err(error),
            };
            let places = self.breakpoints.places_at(at);
            if pc == Some(at) && !places.is_empty() {
                found.push((thread, places));
            } else {
                self.parked.remove(&thread);
            }
        }
        Ok(found)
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
            // Parked at our breakpoint at an earlier stop: off it.
            let places = self
                .parked_others(stopped)?
                .into_iter()
                .find(|&(other, _)| other == thread)
                .map(|(_, places)| places)
                .unwrap_or_default();
            self.lift(&places)?;
            return self.resume_over(actions, true, places, false);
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
                queue: Vec::new(),
                finally: Vec::new(),
            });
        }
        Ok(())
    }

    fn resume(&mut self, actions: Vec<ThreadAction>, stepping: bool) -> Result<()> {
        let request = if actions
            .iter()
            .all(|action| self.actions.supports(action.action))
        {
            Request::Resume(actions.clone())
        } else {
            self.with_signal(&actions)?
        };
        self.interrupted.store(false, Ordering::SeqCst);
        self.connection.resume(&request)?;
        self.moved(&actions);
        self.last_resume = actions;
        self.new_generation();
        self.pending = None;
        self.stepping = stepping;
        self.state = State::Running;
        Ok(())
    }

    /// `C` or `S` in place of `actions`, which deliver a signal with a
    /// `vCont` action the stub lacks (`vCont?` has `c` and `s`, checked at
    /// the start): the signal goes to the stub's current thread, the
    /// thread that stopped (register reads switch back to it), and `Hc`
    /// says which threads resume: all for a continue (`-1`), the stepping
    /// one alone for a step, as `vCont` would have.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for actions `C` and `S` cannot say;
    /// [`Error::Refused`] if the stub refuses `Hc`; else the connection's.
    fn with_signal(&mut self, actions: &[ThreadAction]) -> Result<Request<'static>> {
        let all = ThreadId {
            process: None,
            thread: Id::All,
        };
        let (request, resumed) = match *actions {
            [
                ThreadAction {
                    action: Action::ContinueSignal(signal),
                    ..
                },
            ]
            | [
                ThreadAction {
                    action: Action::ContinueSignal(signal),
                    ..
                },
                ThreadAction {
                    action: Action::Continue,
                    thread: None,
                },
            ] => (
                Request::ContinueSignal {
                    signal,
                    address: None,
                },
                all,
            ),
            [
                ThreadAction {
                    action: Action::StepSignal(signal),
                    thread,
                },
            ] => (
                Request::StepSignal {
                    signal,
                    address: None,
                },
                thread.unwrap_or(all),
            ),
            _ => return Err(Error::Unsupported("these vCont actions")),
        };
        self.ask(&Request::SetThread {
            op: ThreadOp::Resume,
            thread: resumed,
        })?;
        Ok(request)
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
            if std::mem::take(&mut self.stray_interrupt) && stop::is_interrupt(&body) {
                // Not the program's, and before it ran: the resume it cut
                // short goes on, its signal (delivered already) left out.
                let again = Request::Resume(
                    self.last_resume
                        .iter()
                        .map(|action| ThreadAction {
                            action: action.action.without_signal(),
                            thread: action.thread,
                        })
                        .collect(),
                );
                if let Err(error) = self.connection.resume(&again) {
                    self.on_stop(&body)?;
                    return Err(error);
                }
                continue;
            }
            let Some(mut over) = self.step_over.take() else {
                return self.on_stop(&body).map(Some);
            };
            if StopReply::parse(&body).is_ok_and(|reply| reply.is_end()) {
                // Nothing left to put back into.
                return self.on_stop(&body).map(Some);
            }
            if over.then_continue && stop::is_step(&body) && !over.queue.is_empty() {
                // The next thread off its breakpoint, alone.
                let next = vec![over.queue.remove(0)];
                let request = Request::Resume(next.clone());
                self.step_over = Some(over);
                if let Err(error) = self.connection.resume(&request) {
                    if let Some(over) = self.step_over.take() {
                        self.put_back_breakpoints(&over.lifted)?;
                    }
                    self.on_stop(&body)?;
                    return Err(error);
                }
                self.moved(&next);
                self.last_resume = next;
                continue;
            }
            if let Err(error) = self.put_back_breakpoints(&over.lifted) {
                self.on_stop(&body)?;
                return Err(error);
            }
            if !(over.then_continue && stop::is_step(&body)) {
                // Another stop on the way: the threads not stepped yet stay
                // parked.
                return self.on_stop(&body).map(Some);
            }
            let on = if over.finally.is_empty() {
                vec![ThreadAction {
                    action: Action::Continue,
                    thread: None,
                }]
            } else {
                over.finally
            };
            let request = if on.iter().all(|action| self.actions.supports(action.action)) {
                Ok(Request::Resume(on.clone()))
            } else {
                self.with_signal(&on)
            };
            if let Err(error) = request.and_then(|request| self.connection.resume(&request)) {
                self.on_stop(&body)?;
                return Err(error);
            }
            self.moved(&on);
            self.last_resume = on;
        }
    }

    /// The threads `actions` resume are not parked any more: every one
    /// for an action of all threads.
    fn moved(&mut self, actions: &[ThreadAction]) {
        for action in actions {
            match action.thread {
                Some(thread) => {
                    self.parked.remove(&thread);
                }
                None => self.parked.clear(),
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
            self.ask(&Request::PassSignals(policy.numbers()))?;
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
            // `OK` to `k` too (gdb-remote expects nothing of it): what
            // gdbserver would answer if it stayed.
            Ok(reply) => {
                check(request.name(), Expect::Ok, &reply)?;
            }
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

    /// Ends it all. Launched: our breakpoints removed if the program is
    /// stopped, the connection closed, then gdbserver and the program
    /// ended and reaped ([`Launched::finish`]); the program's output.
    /// Connected to: the program detached from ([`Self::detach`]) unless
    /// it ended or was killed, the connection closed; no output.
    pub fn finish(mut self) -> Output {
        let origin = std::mem::replace(&mut self.origin, Origin::Finished);
        match origin {
            Origin::Connected => self.detach(),
            Origin::Launched(_) if matches!(self.state, State::Stopped(_)) => {
                // The program goes next, and a breakpoint left with it: a
                // removal the stub refuses changes nothing.
                let _ = self.remove_all_breakpoints();
            }
            Origin::Launched(_) | Origin::Finished => {}
        }
        // The connection closed first: gdbserver goes only then.
        drop(self);
        match origin {
            Origin::Launched(launched) => launched.finish(),
            Origin::Connected | Origin::Finished => Output::default(),
        }
    }

    /// Lets a connected program go on without us: interrupted if it runs,
    /// our breakpoints removed, then `D`. Nothing once it ended. What fails
    /// is left: the connection closes next either way.
    fn detach(&mut self) {
        if self.is_running() {
            let stopped = self
                .interrupter()
                .and_then(|interrupter| interrupter.interrupt().map_err(Error::Io))
                .and_then(|()| self.wait(self.timeout));
            if !matches!(stopped, Ok(Some(_))) {
                return;
            }
        }
        if !matches!(self.state, State::Stopped(_)) {
            return;
        }
        let _ = self.remove_all_breakpoints();
        let process = self
            .pid
            .filter(|_| self.supports("multiprocess"))
            .and_then(NonZeroU64::new)
            .map(Id::Is);
        let _ = self.exchange(&Request::Detach(process));
    }

    /// Sends `request` and returns its reply, whatever the state (the
    /// connection refuses while the program runs).
    pub(crate) fn exchange(&mut self, request: &Request<'_>) -> Result<Vec<u8>> {
        self.connection.request(request, self.timeout)
    }

    /// Sends `request` and returns its reply, checked against what the
    /// request expects ([`Request::expects`]: `OK`, or data); errors name
    /// it ([`Request::name`]).
    pub(crate) fn ask(&mut self, request: &Request<'_>) -> Result<Vec<u8>> {
        let reply = self.exchange(request)?;
        check(request.name(), request.expects(), &reply)?;
        Ok(reply)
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

    /// The current stop said again as `kind` (a run-to's breakpoint hit as
    /// the step it ends).
    pub(crate) fn restop(&mut self, kind: StopKind) -> Stop {
        if let State::Stopped(stop) = &mut self.state {
            stop.kind = kind;
            return stop.clone();
        }
        Stop {
            kind,
            thread: None,
            pc: None,
            generation: self.generation,
        }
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
            _ => {
                return Err(Error::Protocol(format!(
                    "a stop reply binbun does not know: `{}`",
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
        let interrupted = self.interrupted.swap(false, Ordering::SeqCst);
        let context = Context {
            stepping: self.stepping,
            interrupted,
        };
        let mut kind = if entry {
            StopKind::Entry
        } else {
            stop::kind_of(signalled, pc, &self.breakpoints, context)
        };
        self.stray_interrupt = interrupted && kind != StopKind::Interrupt;
        if let (StopKind::Breakpoint { id }, Some(thread), Some(pc)) = (&kind, signalled.thread, pc)
            && self
                .breakpoints
                .get(*id)
                .is_some_and(|breakpoint| !matches!(breakpoint.kind, BreakpointKind::Watch { .. }))
        {
            self.parked.insert(thread, pc);
        }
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
        self.parked.clear();
        self.pending = None;
        self.stray_interrupt = false;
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
        Ok(self
            .read_auxv()?
            .and_then(|auxv| modules::slide(&auxv, static_entry)))
    }

    /// The live address of the main image's entry (`AT_ENTRY`), if the
    /// stub gives the auxiliary vector: where the dynamic linker jumps once
    /// it has loaded the libraries.
    ///
    /// # Errors
    ///
    /// [`Error::Protocol`] if the vector does not read;
    /// [`Error::Running`], [`Error::Exited`]; else the connection's.
    pub fn entry(&mut self) -> Result<Option<u64>> {
        self.stopped()?;
        Ok(self.read_auxv()?.and_then(|auxv| auxv.get(Auxv::ENTRY)))
    }

    /// The auxiliary vector, if the stub gives it.
    fn read_auxv(&mut self) -> Result<Option<Auxv>> {
        if !self.supports("qXfer:auxv:read") {
            return Ok(None);
        }
        let auxv = self.read_xfer("auxv", "", AUXV_LIMIT)?;
        let width = self.layout.word_size();
        Auxv::parse(&auxv, width, false)
            .map(Some)
            .map_err(|error| Error::Protocol(format!("auxv: {error}")))
    }
}

impl Drop for Target {
    /// A connected program is detached from, left to run, as
    /// [`Target::finish`] does; a launched one goes with its launch.
    fn drop(&mut self) {
        if matches!(self.origin, Origin::Connected) {
            self.detach();
        }
    }
}

/// The most bytes of a `siginfo_t` read.
const SIGINFO_LIMIT: usize = 4096;
/// The most bytes of the main image's path read.
const EXEC_FILE_LIMIT: usize = 4096;
/// The most bytes of the auxiliary vector read.
const AUXV_LIMIT: usize = 64 << 10;

/// `reply` checked as `expect` says the request `what` is answered: its
/// data (nothing for `OK`).
pub(crate) fn check<'r>(what: &'static str, expect: Expect, reply: &'r [u8]) -> Result<&'r [u8]> {
    expect
        .check(reply)
        .map_err(|unexpected| unexpected_reply(what, unexpected))
}

/// The error of a reply to `what` that is not what it expects: an error is
/// [`Error::Refused`], the empty reply [`Error::Unsupported`], the rest
/// [`Error::Protocol`].
pub(crate) fn unexpected_reply(what: &'static str, unexpected: Unexpected<'_>) -> Error {
    match unexpected {
        Unexpected::Error(code) => refused(what, code),
        Unexpected::Unsupported => Error::Unsupported(what),
        Unexpected::Ok => Error::Protocol(format!("{what}: `OK` where data belonged")),
        Unexpected::Data(body) => Error::Protocol(format!(
            "{what}: `{}` where `OK` belonged",
            body.escape_ascii()
        )),
        _ => Error::Protocol(format!("{what}: {unexpected}")),
    }
}

/// The stub refused `what` with `code`.
pub(crate) fn refused(what: &str, code: ErrorCode<'_>) -> Error {
    Error::Refused(format!("{what}: {code}"))
}
