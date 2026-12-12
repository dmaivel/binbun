//! The debugger's thread: it owns the target, takes requests (run control
//! and breakpoint changes ahead of reads), waits for the running program's
//! stop a slice at a time between them, and tells what happened.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use binbun::decompile::Assumptions;
use binbun_debugger::Error as TargetError;
use binbun_debugger::breakpoints::{BreakpointId, BreakpointKind};
use binbun_debugger::chain::{self, Content};
use binbun_debugger::frames::{self, StackOffsets};
use binbun_debugger::helper;
use binbun_debugger::launch::{Launch, Stdio};
use binbun_debugger::memory::{Kind, real_path};
use binbun_debugger::modules::Linked;
use binbun_debugger::remote::{self, Address};
use binbun_debugger::steps::RunTo;
use binbun_debugger::stop::{Stop, StopKind};
use binbun_debugger::target::{self, Target};
use binbun_x86::Mode;
use gdb_remote::thread::ThreadId;

use super::code;
use super::file::hex;
use super::module::{self, Verdict};
use super::{
    Binding, Breakpoint, Chain, ChainContent, ChainLink, Debug, DebuggerFile, Fault, Frame, How,
    Input, LineRef, LoadedModule, MEMORY_LIMIT, Matched, Message, ModuleId, ModuleMap, Options,
    Read, Reason, Region, Register, Reply, Request, RunConfig, SavedBreakpoint, Shared, ShownValue,
    ShownVariable, Signal, StackWord, Started, State, Stopped, Thread, ThreadState, identity,
};
use crate::{Error, Session, debug, project};

/// How long the thread waits for the running program's stop before it
/// looks at its requests again.
const SLICE: Duration = Duration::from_millis(20);

/// The most frames read at a stop.
const FRAMES: usize = 256;

/// The most stack words one read gives.
const STACK_WORDS: usize = 4096;

/// The most bytes of the program's output kept, on pipes.
const OUTPUT_LIMIT: usize = 1 << 20;

/// Starts the debugger's thread.
pub(super) fn start(
    session: Arc<Session>,
    options: Options,
    shared: Arc<Shared>,
    received: Receiver<Message>,
) -> Result<JoinHandle<()>, Error> {
    let path = options
        .file
        .clone()
        .or_else(|| session.project().map(project::Project::debugger));
    let (file, writable) = match &path {
        Some(path) => match DebuggerFile::load(path) {
            Ok(file) => (file, true),
            Err(error) => {
                shared.emit(Debug::State(State::Failed(error)));
                (DebuggerFile::default(), false)
            }
        },
        None => (DebuggerFile::default(), false),
    };
    shared.set_file(&file);
    let module = identity(&session);
    let mut actor = Actor {
        breakpoints: Vec::new(),
        next_breakpoint: 0,
        module,
        session,
        options,
        shared,
        path: path.filter(|_| writable),
        file,
        run: None,
        generation: 0,
        last: None,
        queue: VecDeque::new(),
    };
    for saved in actor.file.breakpoints.clone() {
        actor.keep(saved);
    }
    actor.tell_breakpoints();
    thread::Builder::new()
        .name("binbun-debugger".to_owned())
        .spawn(move || actor.run(&received))
        .map_err(|error| Error::Project(format!("cannot start the debugger: {error}")))
}

/// A breakpoint and the program's breakpoints it is bound to.
struct Kept {
    public: Breakpoint,
    /// The program's breakpoints, one per address, once bound.
    live: Vec<BreakpointId>,
}

/// Where the project's binary is in the process.
#[derive(Clone, Debug)]
enum Located {
    /// Not looked for yet at a stop.
    Unknown,
    /// Not loaded (yet): looked for again at each stop. Why.
    Absent(String),
    /// At this slide (live less static); `checked` if by build-id (else
    /// the bytes at each address decide).
    At { slide: u64, checked: bool },
    /// Another build is where it would be: why.
    Other(String),
}

/// What the running program was resumed for.
#[derive(Clone, Copy, Debug)]
enum Going {
    /// A continue.
    Continue,
    /// One instruction of this thread.
    Step(ThreadId),
    /// A run to an address (a step over a call, a step out, a run to the
    /// cursor): its own stop is `reason`, when `thread` (if one is named:
    /// its number) reaches it; another thread's is passed.
    RunTo {
        run: RunTo,
        reason: ReasonOf,
        thread: Option<u64>,
    },
    /// A statement step ([`Run::statement`]).
    Statement,
}

/// What a run to an address's own stop is told as.
#[derive(Clone, Copy, Debug)]
enum ReasonOf {
    Step,
    Cursor,
}

/// A program the debugger has.
struct Run {
    target: Target,
    /// The stop told last, while the program is stopped there.
    stopped: Option<Arc<Stopped>>,
    /// While it runs: what for.
    going: Option<Going>,
    /// The person asked for a pause not yet answered.
    pausing: bool,
    /// The person asked to terminate it.
    terminating: bool,
    located: Located,
    /// The frames read at this stop, by thread (none: the one that
    /// stopped).
    frames: HashMap<Option<u64>, Vec<frames::Frame>>,
    /// The program's breakpoints by the debugger's they are bound for.
    placed: HashMap<BreakpointId, u64>,
    /// The statement step under way, or ending at this stop.
    statement: Option<Statement>,
    /// The registers each function of the binary uses, by its entry.
    used: HashMap<u64, Arc<HashSet<String>>>,
}

/// A statement step under way ([`Request::StepStatement`]): the live
/// addresses it may stop at, each with what it is, and its temporary
/// breakpoints there.
#[derive(Debug)]
struct Statement {
    over: bool,
    assume: Assumptions,
    /// The thread stepped: another thread's hits are passed.
    thread: ThreadId,
    /// The stop's frame's canonical frame address.
    cfa: u64,
    /// The binary's slide.
    slide: u64,
    marks: HashMap<u64, Mark>,
    /// The temporary breakpoints at the marks.
    placed: Vec<BreakpointId>,
    /// A call is being stepped into (one instruction).
    entering: bool,
    /// A call into code without C being run whole: the return it waits
    /// for.
    returning: Option<Back>,
    /// It reached where it stops: told as [`Reason::Step`].
    arrived: bool,
    /// It stepped into a function at one of the person's breakpoints: told
    /// as that breakpoint.
    breakpoint: Option<u64>,
}

/// What a statement step's address is.
#[derive(Clone, Copy, Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "an address can be each of them at once"
)]
struct Mark {
    /// An entry instruction of another line of the stop's function.
    line: bool,
    /// An entry instruction of a line of a function stepped into.
    callee: bool,
    /// A call instruction of the stop's function (into only).
    call: bool,
    /// Where the stop's function returns to.
    ret: bool,
}

/// The return from a call run whole.
#[derive(Clone, Copy, Debug)]
struct Back {
    address: u64,
    /// The least stack pointer it is taken at (a deeper hit is passed).
    sp_above: u64,
    breakpoint: BreakpointId,
}

struct Actor {
    session: Arc<Session>,
    options: Options,
    shared: Arc<Shared>,
    /// `debugger.toml`, if it is written.
    path: Option<PathBuf>,
    file: DebuggerFile,
    /// The binary's identity.
    module: ModuleId,
    breakpoints: Vec<Kept>,
    next_breakpoint: u64,
    run: Option<Run>,
    /// The last stop's generation.
    generation: u64,
    /// The last launch, for a restart.
    last: Option<(RunConfig, Option<PathBuf>)>,
    /// The requests taken and not yet answered.
    queue: VecDeque<(u64, Request)>,
}

impl Actor {
    /// Serves requests until the handle is dropped, then ends the program.
    fn run(mut self, received: &Receiver<Message>) {
        'serve: loop {
            loop {
                match received.try_recv() {
                    Ok(message) => self.take(message),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => break 'serve,
                }
            }
            if self.queue.is_empty() && !self.running() {
                match received.recv() {
                    Ok(message) => self.take(message),
                    Err(_) => break 'serve,
                }
                continue;
            }
            if let Some((number, request)) = self.next() {
                let result = self.handle(request);
                self.reply(number, result);
                continue;
            }
            self.poll();
        }
        if let Some(run) = self.run.take() {
            run.target.finish();
        }
    }

    fn take(&mut self, message: Message) {
        match message {
            Message::Request(number, request) => self.queue.push_back((number, request)),
            Message::Session(session) => {
                self.session = session;
                if let Some(run) = &mut self.run {
                    run.frames.clear();
                    run.used.clear();
                }
            }
        }
    }

    /// The next request: the first that is not a read, else the first.
    fn next(&mut self) -> Option<(u64, Request)> {
        let at = self
            .queue
            .iter()
            .position(|(_, request)| !matches!(request, Request::Read { .. }))
            .unwrap_or(0);
        self.queue.remove(at)
    }

    fn reply(&self, request: u64, result: Result<Reply, String>) {
        self.shared.emit(Debug::Reply { request, result });
    }

    fn running(&self) -> bool {
        self.run.as_ref().is_some_and(|run| run.going.is_some())
    }

    fn handle(&mut self, request: Request) -> Result<Reply, String> {
        match request {
            Request::Launch { config, terminal } => {
                self.remember(&config);
                self.launch(&config, terminal)
            }
            Request::Connect {
                address,
                program,
                allow_remote,
            } => self.connect(&address, program, allow_remote),
            Request::Continue => self.resume(Resume::Continue),
            Request::StepInto { thread } => self.resume(Resume::Step(thread)),
            Request::StepOver { thread } => self.resume(Resume::Over(thread)),
            Request::StepOut { thread } => self.resume(Resume::Out(thread)),
            Request::StepStatement {
                over,
                assume,
                thread,
            } => self.resume(Resume::Statement {
                over,
                assume,
                thread,
            }),
            Request::RunToCursor { address, thread } => self.resume(Resume::To { address, thread }),
            Request::Pause => self.pause(),
            Request::Terminate => self.terminate(),
            Request::Detach => self.detach(),
            Request::Restart { terminal } => self.restart(terminal),
            Request::AddBreakpoint(address) => self.add(vec![address], None),
            Request::AddLineBreakpoint {
                function,
                assume,
                line,
            } => {
                let entry = self
                    .session
                    .database()
                    .and_then(|database| database.function(function))
                    .map(|function| function.entry)
                    .ok_or("the function is not in the binary's analysis")?;
                let addresses = debug::line_entries(&self.session, function, assume, line);
                self.add(
                    addresses,
                    Some(LineRef {
                        function: entry,
                        assume,
                        line,
                    }),
                )
            }
            Request::RemoveBreakpoint(id) => self.remove(id),
            Request::EnableBreakpoint { id, enabled } => self.enable(id, enabled),
            Request::Configure(config) => {
                self.file.configs.retain(|kept| kept.name != config.name);
                self.file.configs.push(config);
                self.save()
            }
            Request::SetWatches(watches) => {
                self.file.watches = watches;
                self.save()
            }
            Request::Read { generation, read } => self.read(generation, read),
        }
    }

    // --- Lifecycle.

    /// Keeps `config` as the one run last.
    fn remember(&mut self, config: &RunConfig) {
        self.file.remember(config);
        // A file that cannot be written leaves the launch be.
        let _ = self.save();
    }

    fn launch(&mut self, config: &RunConfig, terminal: Option<PathBuf>) -> Result<Reply, String> {
        self.end_quietly();
        self.shared.emit(Debug::State(State::Starting));
        self.last = Some((config.clone(), terminal.clone()));
        let argv: Vec<OsString> = std::iter::once(config.program.clone().into_os_string())
            .chain(config.args.iter().map(OsString::from))
            .collect();
        let (stdio, feed) = match (terminal, &config.input) {
            (Some(slave), Input::Terminal) => (Stdio::Terminal { slave, input: None }, None),
            (Some(slave), Input::File(file)) => (
                Stdio::Terminal {
                    slave,
                    input: Some(file.clone()),
                },
                None,
            ),
            (None, Input::Terminal) => (Stdio::Pipes, Some(None)),
            (None, Input::File(file)) => (Stdio::Pipes, Some(Some(file.clone()))),
        };
        let launch = Launch {
            argv,
            cwd: config.cwd.clone(),
            env: config
                .env
                .iter()
                .map(|change| {
                    (
                        OsString::from(&change.name),
                        change.value.as_ref().map(OsString::from),
                    )
                })
                .collect(),
            aslr: config.aslr,
            gdbserver: self.options.gdbserver.clone(),
            helper: helper::Helper::new(
                self.options.helper.program.clone(),
                self.options.helper.args.clone(),
            ),
            output_limit: OUTPUT_LIMIT,
            stdio,
        };
        let target = match Target::launch(&launch, self.target_options()) {
            Ok(target) => target,
            Err(error) => return Err(self.failed(&error)),
        };
        if let Some(file) = feed
            && let Err(error) = feed_input(&target, file.as_deref())
        {
            target.finish();
            return Err(self.failed_with(error));
        }
        let started = Started {
            program: config.program.display().to_string(),
            args: config.args.clone(),
            pid: target.pid(),
            launched: true,
        };
        self.begin(target, started, config.stop_at_entry)
    }

    fn connect(
        &mut self,
        address: &str,
        program: Option<PathBuf>,
        allow_remote: bool,
    ) -> Result<Reply, String> {
        self.end_quietly();
        self.shared.emit(Debug::State(State::Starting));
        self.last = None;
        let connected = Address::parse(address)
            .and_then(|address| remote::open(&address, allow_remote, self.options.timeout))
            .and_then(|stream| {
                Target::connect(
                    stream,
                    program
                        .as_ref()
                        .map(|program| program.display().to_string()),
                    self.target_options(),
                )
            });
        let target = match connected {
            Ok(target) => target,
            Err(error) => return Err(self.failed(&error)),
        };
        let started = Started {
            program: program.map_or_else(
                || address.to_owned(),
                |program| program.display().to_string(),
            ),
            args: Vec::new(),
            pid: target.pid(),
            launched: false,
        };
        self.begin(target, started, true)
    }

    fn target_options(&self) -> target::Options {
        target::Options {
            static_entry: self.session.image().and_then(|image| image.entry),
            timeout: self.options.timeout,
        }
    }

    /// The program started: told, its breakpoints bound at its first stop,
    /// then stopped there or continued.
    fn begin(&mut self, target: Target, started: Started, stop: bool) -> Result<Reply, String> {
        self.shared.emit(Debug::Started(Arc::new(started)));
        self.run = Some(Run {
            target,
            stopped: None,
            going: None,
            pausing: false,
            terminating: false,
            located: Located::Unknown,
            frames: HashMap::new(),
            placed: HashMap::new(),
            statement: None,
            used: HashMap::new(),
        });
        let first = self
            .target()
            .and_then(|target| target.stop().cloned())
            .ok_or("the program has no first stop")?;
        if stop {
            self.stopped(&first, None);
            return Ok(Reply::Done);
        }
        if let Err(error) = self.bind() {
            return Err(self.lost_or(&error));
        }
        self.tell_breakpoints();
        self.resume(Resume::Continue)
    }

    /// Why launching or connecting failed: told, and said.
    fn failed(&self, error: &TargetError) -> String {
        self.failed_with(error.to_string())
    }

    fn failed_with(&self, message: String) -> String {
        self.shared
            .emit(Debug::State(State::Failed(message.clone())));
        message
    }

    /// Ends the program without telling (a launch or restart follows).
    fn end_quietly(&mut self) {
        if let Some(mut run) = self.run.take() {
            if run.target.is_launched() {
                let _ = run.target.kill();
            }
            run.target.finish();
        }
        self.unbind_all();
    }

    /// The program ended as `state`: the target finished, the breakpoints
    /// unbound, told.
    fn end(&mut self, state: State) {
        if let Some(run) = self.run.take() {
            run.target.finish();
        }
        self.unbind_all();
        self.tell_breakpoints();
        self.shared.emit(Debug::State(state));
    }

    fn terminate(&mut self) -> Result<Reply, String> {
        let run = self.run.as_mut().ok_or("no program runs")?;
        run.terminating = true;
        match run.target.kill() {
            Ok(()) => {
                self.end(State::Terminated);
                Ok(Reply::Done)
            }
            Err(error) => Err(self.lost_or(&error)),
        }
    }

    fn detach(&mut self) -> Result<Reply, String> {
        let run = self.run.as_ref().ok_or("no program runs")?;
        if run.target.is_launched() {
            return Err("a program launched here is terminated, not detached from".to_owned());
        }
        // Finishing a target connected to detaches from it.
        self.end(State::Detached);
        Ok(Reply::Done)
    }

    /// The last launch again, on `terminal` if given, else on its own.
    fn restart(&mut self, terminal: Option<PathBuf>) -> Result<Reply, String> {
        if self
            .run
            .as_ref()
            .is_some_and(|run| !run.target.is_launched())
        {
            return Err("a program connected to cannot be restarted".to_owned());
        }
        let (config, last) = self.last.clone().ok_or("no program was run")?;
        self.launch(&config, terminal.or(last))
    }

    /// `error`, the stub lost told as [`State::Lost`].
    fn lost_or(&mut self, error: &TargetError) -> String {
        let message = error.to_string();
        if matches!(error, TargetError::Lost) {
            self.end(State::Lost(message.clone()));
        }
        message
    }

    // --- Run control.

    fn target(&mut self) -> Option<&mut Target> {
        self.run.as_mut().map(|run| &mut run.target)
    }

    fn resume(&mut self, resume: Resume) -> Result<Reply, String> {
        let session = Arc::clone(&self.session);
        let run = self.run.as_mut().ok_or("no program runs")?;
        if run.going.is_some() {
            return Err("the program is running".to_owned());
        }
        let stop = run.target.stop().cloned().ok_or("the program has ended")?;
        if stop.kind.is_end() {
            return Err("the program has ended".to_owned());
        }
        match run.start(&session, resume) {
            Ok(going) => {
                run.going = Some(going);
                run.stopped = None;
                run.frames.clear();
                self.shared.emit(Debug::State(State::Running));
                Ok(Reply::Done)
            }
            Err(Failure::Target(error)) => Err(self.lost_or(&error)),
            Err(Failure::Said(message)) => Err(message),
        }
    }

    fn pause(&mut self) -> Result<Reply, String> {
        let run = self.run.as_mut().ok_or("no program runs")?;
        if run.going.is_none() {
            return Err("the program is not running".to_owned());
        }
        let interrupted = run
            .target
            .interrupter()
            .and_then(|interrupter| interrupter.interrupt().map_err(TargetError::Io));
        match interrupted {
            Ok(()) => {
                run.pausing = true;
                Ok(Reply::Done)
            }
            Err(error) => Err(self.lost_or(&error)),
        }
    }

    /// Waits a slice for the running program's stop.
    fn poll(&mut self) {
        let Some(run) = &mut self.run else {
            return;
        };
        let waited = match run.going {
            Some(Going::RunTo { run: to, .. }) => run.target.wait_run_to(&to, SLICE),
            Some(Going::Continue | Going::Step(_) | Going::Statement) => run.target.wait(SLICE),
            None => return,
        };
        match waited {
            Ok(None) => {}
            Ok(Some(stop)) => {
                let going = self.run.as_mut().and_then(|run| run.going.take());
                self.arrived(&stop, going);
            }
            Err(error) => {
                let message = error.to_string();
                self.end(State::Lost(message));
            }
        }
    }

    /// The program stopped with `stop`, resumed for `going`: a statement
    /// step goes on if the stop is not where it ends, a run to an address
    /// if another thread than its own reached it; else the stop is
    /// [`Self::stopped`]'s.
    fn arrived(&mut self, stop: &Stop, going: Option<Going>) {
        // A signal the policy passes (`SIGWINCH` as the terminal resizes,
        // `SIGALRM`): the stub passes it while the program runs, but tells
        // it during a step. Delivered, and the program goes on as it went.
        if let (Some(going), StopKind::Signal { signal, .. }) = (going, &stop.kind)
            && let Some(run) = &mut self.run
            && run.target.signal_policy().passes(*signal)
        {
            let entering = run
                .statement
                .as_ref()
                .filter(|statement| statement.entering)
                .map(|statement| statement.thread);
            let resumed = match (going, entering) {
                (Going::Step(thread), _) | (Going::Statement, Some(thread)) => {
                    run.target.step(thread)
                }
                (Going::Continue | Going::RunTo { .. } | Going::Statement, _) => run.target.cont(),
            };
            match resumed {
                Ok(()) => {
                    run.going = Some(going);
                    return;
                }
                Err(error) if matches!(error, TargetError::Lost) => {
                    self.lost_or(&error);
                    return;
                }
                // The program is stopped where it is: told so.
                Err(_) => {}
            }
        }
        if let Some(Going::RunTo {
            thread: Some(thread),
            ..
        }) = going
            && stop.kind == StopKind::Step
            && stop.thread.and_then(|stopped| stopped.thread.number()) != Some(thread)
            && let Some(run) = &mut self.run
        {
            match run.target.cont() {
                Ok(()) => {
                    run.going = going;
                    return;
                }
                Err(error) if matches!(error, TargetError::Lost) => {
                    self.lost_or(&error);
                    return;
                }
                // The program is stopped where it is: told so.
                Err(_) => {}
            }
        }
        if matches!(going, Some(Going::Statement)) {
            let session = Arc::clone(&self.session);
            let Some(run) = &mut self.run else {
                return;
            };
            match run.statement_goes_on(&session, stop) {
                Ok(true) => {
                    run.going = going;
                    return;
                }
                Ok(false) => {}
                Err(error) => {
                    if matches!(error, TargetError::Lost) {
                        self.lost_or(&error);
                        return;
                    }
                    // The program is stopped where it is: told so.
                }
            }
        }
        self.stopped(stop, going);
    }

    /// The program stopped with `stop`, resumed for `going`: its run to an
    /// address ended, its end told, or the stop told and the breakpoints
    /// bound where its module has appeared.
    #[expect(clippy::too_many_lines, reason = "each kind of stop in turn")]
    fn stopped(&mut self, stop: &Stop, going: Option<Going>) {
        let Some(run) = &mut self.run else {
            return;
        };
        if let Some(Going::RunTo { run: to, .. }) = going
            && let Err(error) = run.target.end_run_to(&to)
        {
            self.lost_or(&error);
            return;
        }
        let statement = run.statement.take();
        if let Some(statement) = &statement
            && let Err(error) = run.end_statement(statement)
        {
            self.lost_or(&error);
            return;
        }
        run.pausing = false;
        let reason = match &stop.kind {
            StopKind::Exited { code } => {
                self.end(State::Exited { code: *code });
                return;
            }
            StopKind::Terminated { signal } => {
                let state = if run.terminating {
                    State::Terminated
                } else {
                    State::Killed {
                        signal: signal_of(signal.0, signal.name()),
                    }
                };
                self.end(state);
                return;
            }
            StopKind::Entry => Reason::Entry,
            StopKind::Breakpoint { id } | StopKind::Watch { id, .. } => {
                match run
                    .placed
                    .get(id)
                    .copied()
                    .or_else(|| run.ours_at(stop.pc?))
                {
                    Some(ours) => Reason::Breakpoint { id: ours },
                    None => Reason::Pause,
                }
            }
            StopKind::Signal { signal, fault } => Reason::Signal {
                signal: signal_of(signal.0, signal.name()),
                fault: fault.map(|fault| Fault {
                    code: fault.code,
                    address: fault.address,
                }),
            },
            StopKind::Step => match going {
                Some(Going::RunTo {
                    reason: ReasonOf::Cursor,
                    ..
                }) => Reason::Cursor,
                Some(
                    Going::RunTo {
                        reason: ReasonOf::Step,
                        ..
                    }
                    | Going::Step(_)
                    | Going::Continue
                    | Going::Statement,
                )
                | None => Reason::Step,
            },
            StopKind::Interrupt => Reason::Pause,
        };
        // A statement step's own end, or a function it stepped into at a
        // breakpoint of the person's.
        let reason = match &statement {
            Some(statement) if statement.arrived => Reason::Step,
            Some(Statement {
                breakpoint: Some(id),
                ..
            }) => Reason::Breakpoint { id: *id },
            Some(_) | None => reason,
        };
        if let Reason::Breakpoint { id } = reason
            && let Some(kept) = self
                .breakpoints
                .iter_mut()
                .find(|kept| kept.public.id == id)
        {
            kept.public.hits += 1;
        }
        // A module loaded since may hold breakpoints not bound yet.
        if let Err(error) = self.bind() {
            self.lost_or(&error);
            return;
        }
        let Some(run) = &mut self.run else {
            return;
        };
        let pc = stop.pc.unwrap_or_default();
        let address = run.static_of(&self.session, pc);
        let place = match address {
            Some(_) => None,
            None => run.target.file_symbol(pc).ok().flatten().map(|symbol| {
                let module = project::file_name(Path::new(&symbol.path));
                format!("{} in {module}", symbol_text(&symbol.name, symbol.offset))
            }),
        };
        self.generation += 1;
        let stopped = Arc::new(Stopped {
            generation: self.generation,
            thread: stop.thread.and_then(|thread| thread.thread.number()),
            pc,
            address,
            place,
            reason,
        });
        run.stopped = Some(Arc::clone(&stopped));
        run.frames.clear();
        self.tell_breakpoints();
        self.shared.emit(Debug::State(State::Stopped(stopped)));
    }

    /// Runs `change` with the program stopped: interrupted first if it
    /// runs, and resumed after as it was going, the interrupt never told.
    /// A stop of its own that comes first is told as it is (the program is
    /// not resumed then).
    fn while_stopped(
        &mut self,
        change: impl FnOnce(&mut Self) -> Result<Reply, String>,
    ) -> Result<Reply, String> {
        if !self.running() {
            return change(self);
        }
        let run = self.run.as_mut().ok_or("no program runs")?;
        let going = run.going;
        let interrupted = run
            .target
            .interrupter()
            .and_then(|interrupter| interrupter.interrupt().map_err(TargetError::Io));
        if let Err(error) = interrupted {
            return Err(self.lost_or(&error));
        }
        let deadline = Instant::now() + self.options.timeout;
        let stop = loop {
            let Some(run) = &mut self.run else {
                return Err("the program has ended".to_owned());
            };
            let waited = match going {
                Some(Going::RunTo { run: to, .. }) => run.target.wait_run_to(&to, SLICE),
                Some(Going::Continue | Going::Step(_) | Going::Statement) | None => {
                    run.target.wait(SLICE)
                }
            };
            match waited {
                Ok(Some(stop)) => break stop,
                Ok(None) if Instant::now() < deadline => {}
                Ok(None) => return Err(TargetError::Timeout.to_string()),
                Err(error) => {
                    let message = error.to_string();
                    self.end(State::Lost(message.clone()));
                    return Err(message);
                }
            }
        };
        let ours =
            stop.kind == StopKind::Interrupt && !self.run.as_ref().is_some_and(|run| run.pausing);
        if !ours {
            // The program stopped of its own: the change, then its stop.
            if let Some(run) = &mut self.run {
                run.going = None;
            }
            let changed = change(self);
            self.arrived(&stop, going);
            return changed;
        }
        let changed = change(self);
        let Some(run) = &mut self.run else {
            return changed;
        };
        let entering = run
            .statement
            .as_ref()
            .filter(|statement| statement.entering)
            .map(|statement| statement.thread);
        let resumed = match (going, entering) {
            (Some(Going::Step(thread)), _) | (Some(Going::Statement), Some(thread)) => {
                run.target.step(thread)
            }
            (Some(Going::Continue | Going::RunTo { .. } | Going::Statement) | None, _) => {
                run.target.cont()
            }
        };
        if let Err(error) = resumed {
            let message = self.lost_or(&error);
            return changed.and(Err(message));
        }
        changed
    }

    // --- Breakpoints.

    /// Keeps `saved` as a breakpoint, unbound.
    fn keep(&mut self, saved: SavedBreakpoint) -> u64 {
        self.next_breakpoint += 1;
        let id = self.next_breakpoint;
        self.breakpoints.push(Kept {
            public: Breakpoint {
                id,
                module: saved.module,
                addresses: saved.addresses,
                line: saved.line,
                enabled: saved.enabled,
                binding: Binding::Idle,
                hits: 0,
            },
            live: Vec::new(),
        });
        id
    }

    fn add(&mut self, addresses: Vec<u64>, line: Option<LineRef>) -> Result<Reply, String> {
        let saved = SavedBreakpoint {
            module: self.module.clone(),
            addresses,
            line,
            enabled: true,
        };
        let id = self.keep(saved);
        self.changed_breakpoints().map(|_| Reply::Breakpoint(id))
    }

    fn remove(&mut self, id: u64) -> Result<Reply, String> {
        let at = self.find(id)?;
        let kept = self.breakpoints.remove(at);
        if let Some(run) = &mut self.run {
            for live in &kept.live {
                run.placed.remove(live);
            }
        }
        let live = kept.live;
        self.while_stopped(|actor| {
            let Some(run) = &mut actor.run else {
                return Ok(Reply::Done);
            };
            for live in live {
                if let Err(error) = run.target.remove_breakpoint(live) {
                    return Err(actor.lost_or(&error));
                }
            }
            Ok(Reply::Done)
        })?;
        self.changed_breakpoints()
    }

    fn enable(&mut self, id: u64, enabled: bool) -> Result<Reply, String> {
        let at = self.find(id)?;
        if let Some(kept) = self.breakpoints.get_mut(at) {
            kept.public.enabled = enabled;
        }
        self.changed_breakpoints()
    }

    fn find(&self, id: u64) -> Result<usize, String> {
        self.breakpoints
            .iter()
            .position(|kept| kept.public.id == id)
            .ok_or_else(|| format!("no breakpoint {id}"))
    }

    /// The breakpoints changed: bound as they are now (the program
    /// interrupted for it if it runs), saved and told.
    fn changed_breakpoints(&mut self) -> Result<Reply, String> {
        let bound = if self.run.is_some() {
            self.while_stopped(|actor| match actor.bind() {
                Ok(()) => Ok(Reply::Done),
                Err(error) => Err(actor.lost_or(&error)),
            })
        } else {
            Ok(Reply::Done)
        };
        self.file.breakpoints = self
            .breakpoints
            .iter()
            .map(|kept| SavedBreakpoint {
                module: kept.public.module.clone(),
                addresses: kept.public.addresses.clone(),
                line: kept.public.line,
                enabled: kept.public.enabled,
            })
            .collect();
        let saved = self.save();
        self.tell_breakpoints();
        bound.and(saved)
    }

    /// Every breakpoint unbound: no program.
    fn unbind_all(&mut self) {
        for kept in &mut self.breakpoints {
            kept.live.clear();
            kept.public.binding = Binding::Idle;
        }
    }

    /// Each breakpoint in the stopped program as it should be: an enabled
    /// one written at each address once its module is found and checked,
    /// a disabled one taken out.
    fn bind(&mut self) -> Result<(), TargetError> {
        let Some(run) = &mut self.run else {
            return Ok(());
        };
        if run.target.stop().is_none_or(|stop| stop.kind.is_end()) {
            return Ok(());
        }
        if matches!(run.located, Located::Unknown | Located::Absent(_)) {
            run.located = locate(&self.session, &mut run.target, &self.module.name)?;
        }
        let located = run.located.clone();
        for kept in &mut self.breakpoints {
            if !kept.public.enabled {
                for live in kept.live.drain(..) {
                    run.placed.remove(&live);
                    run.target.remove_breakpoint(live)?;
                }
                kept.public.binding = Binding::Idle;
                continue;
            }
            if !kept.live.is_empty() {
                continue;
            }
            kept.public.binding = if kept.public.module != self.module {
                Binding::Unbound(format!(
                    "set in another build of {}",
                    kept.public.module.name
                ))
            } else if kept.public.addresses.is_empty() {
                Binding::Unbound(
                    "no instruction of this line is entered from outside it".to_owned(),
                )
            } else {
                match &located {
                    Located::Unknown => Binding::Idle,
                    Located::Absent(why) | Located::Other(why) => Binding::Unbound(why.clone()),
                    &Located::At { slide, checked } => {
                        place(&self.session, run, kept, slide, checked)?
                    }
                }
            };
        }
        Ok(())
    }

    /// Tells the breakpoints as they are now.
    fn tell_breakpoints(&self) {
        let breakpoints: Arc<[Breakpoint]> = self
            .breakpoints
            .iter()
            .map(|kept| kept.public.clone())
            .collect();
        self.shared.emit(Debug::Breakpoints(breakpoints));
    }

    /// Writes `debugger.toml`, if it is written.
    fn save(&self) -> Result<Reply, String> {
        self.shared.set_file(&self.file);
        if let Some(path) = &self.path {
            self.file.save(path)?;
        }
        Ok(Reply::Done)
    }

    // --- Reads.

    fn read(&mut self, generation: u64, read: Read) -> Result<Reply, String> {
        let session = Arc::clone(&self.session);
        let Some(run) = &mut self.run else {
            return Ok(Reply::Stale);
        };
        if run
            .stopped
            .as_ref()
            .is_none_or(|stopped| stopped.generation != generation)
        {
            return Ok(Reply::Stale);
        }
        let result = run.read(&session, read);
        match result {
            Ok(reply) => Ok(reply),
            Err(Failure::Target(error)) => Err(self.lost_or(&error)),
            Err(Failure::Said(message)) => Err(message),
        }
    }
}

/// How a resume goes.
#[derive(Clone, Copy, Debug)]
enum Resume {
    Continue,
    Step(Option<u64>),
    Over(Option<u64>),
    Out(Option<u64>),
    Statement {
        over: bool,
        assume: Assumptions,
        thread: Option<u64>,
    },
    To {
        address: u64,
        thread: Option<u64>,
    },
}

/// Why a read failed.
enum Failure {
    /// The target's (the stub lost among them).
    Target(TargetError),
    /// Said in words.
    Said(String),
}

impl From<TargetError> for Failure {
    fn from(error: TargetError) -> Self {
        Self::Target(error)
    }
}

impl From<debug::Error> for Failure {
    fn from(error: debug::Error) -> Self {
        match error {
            debug::Error::Target(error) => Self::Target(error),
            other @ (debug::Error::NotLive(_)
            | debug::Error::Stale
            | debug::Error::Memory { .. }
            | debug::Error::Type(_)
            | debug::Error::NoMember(_)
            | debug::Error::Index(_)
            | debug::Error::Scope(_)) => Self::Said(other.to_string()),
        }
    }
}

impl Run {
    /// The static address of the live `pc` in the binary, if it is in it.
    fn static_of(&self, session: &Session, pc: u64) -> Option<u64> {
        let Located::At { slide, .. } = self.located else {
            return None;
        };
        let address = pc.checked_sub(slide)?;
        session
            .image()?
            .segment(address)
            .is_some()
            .then_some(address)
    }

    /// The person's breakpoint at the live `pc`, if one is placed there.
    fn ours_at(&self, pc: u64) -> Option<u64> {
        self.placed.iter().find_map(|(&live, &ours)| {
            self.target
                .breakpoint(live)
                .is_some_and(|breakpoint| breakpoint.address == pc)
                .then_some(ours)
        })
    }

    /// Thread `thread` ([`super::Thread::id`]; none, the one that
    /// stopped) as the stub names it, and its number.
    fn thread_id(&mut self, thread: Option<u64>) -> Result<(ThreadId, Option<u64>), Failure> {
        let stopped = self.target.stop().and_then(|stop| stop.thread);
        match (thread, stopped) {
            (None, Some(stopped)) => Ok((stopped, stopped.thread.number())),
            (None, None) => Err(Failure::Said(
                "the stub did not say which thread stopped".to_owned(),
            )),
            (Some(number), Some(stopped)) if stopped.thread.number() == Some(number) => {
                Ok((stopped, Some(number)))
            }
            (Some(number), _) => self
                .target
                .threads()?
                .into_iter()
                .find(|found| found.id.thread.number() == Some(number))
                .map(|found| (found.id, Some(number)))
                .ok_or_else(|| Failure::Said(format!("no thread {number}"))),
        }
    }

    /// Thread `thread` if it is another than the one that stopped (whose
    /// registers are read without selecting it).
    fn other_thread(&mut self, thread: Option<u64>) -> Result<Option<ThreadId>, Failure> {
        if thread.is_none() {
            return Ok(None);
        }
        let (id, _) = self.thread_id(thread)?;
        let stopped = self.target.stop().and_then(|stop| stop.thread);
        Ok((Some(id) != stopped).then_some(id))
    }

    /// Runs `read` with the target's registers `thread`'s (none: the one
    /// that stopped's).
    fn on_thread<T>(
        &mut self,
        thread: Option<ThreadId>,
        read: impl FnOnce(&mut Target) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        match thread {
            Some(thread) => self.target.with_thread(thread, read),
            None => read(&mut self.target),
        }
    }

    /// Resumes the stopped program for `resume`: what it goes for.
    fn start(&mut self, session: &Session, resume: Resume) -> Result<Going, Failure> {
        let run_to = |run, reason, thread| Going::RunTo {
            run,
            reason,
            thread,
        };
        match resume {
            Resume::Continue => {
                self.target.cont()?;
                Ok(Going::Continue)
            }
            Resume::Step(thread) => {
                let (id, _) = self.thread_id(thread)?;
                self.target.step(id)?;
                Ok(Going::Step(id))
            }
            Resume::Over(thread) => {
                let (id, number) = self.thread_id(thread)?;
                Ok(match self.target.begin_step_over_of(id)? {
                    Some(run) => run_to(run, ReasonOf::Step, number),
                    None => Going::Step(id),
                })
            }
            Resume::Out(thread) => {
                let (id, number) = self.thread_id(thread)?;
                let offsets = debug::Offsets::new(session);
                let frames =
                    self.target
                        .frames(Some(id), 2, Some(&offsets as &dyn StackOffsets))?;
                let [frame, caller] = frames.as_slice() else {
                    return Err(Failure::Said(
                        "the caller is unknown: no frame unwinds past this one".to_owned(),
                    ));
                };
                let run = self.target.begin_run_to(caller.pc, Some(frame.cfa))?;
                Ok(run_to(run, ReasonOf::Step, number))
            }
            Resume::Statement {
                over,
                assume,
                thread,
            } => {
                self.begin_statement(session, over, assume, thread)?;
                Ok(Going::Statement)
            }
            Resume::To { address, thread } => {
                let Located::At { slide, .. } = self.located else {
                    return Err(Failure::Said(
                        "the binary is not in this process at a known place".to_owned(),
                    ));
                };
                let number = match thread {
                    Some(_) => self.thread_id(thread)?.1,
                    None => None,
                };
                let run = self
                    .target
                    .begin_run_to(address.wrapping_add(slide), None)?;
                Ok(run_to(run, ReasonOf::Cursor, number))
            }
        }
    }

    /// Starts a statement step of `thread` ([`Request::StepStatement`]):
    /// its temporary breakpoints placed, the program resumed (a call at
    /// the thread's pc, into, stepped into).
    fn begin_statement(
        &mut self,
        session: &Session,
        over: bool,
        assume: Assumptions,
        thread: Option<u64>,
    ) -> Result<(), Failure> {
        let Located::At { slide, .. } = self.located else {
            return Err(Failure::Said(
                "the binary is not in this process at a known place".to_owned(),
            ));
        };
        let (id, _) = self.thread_id(thread)?;
        let offsets = debug::Offsets::new(session);
        let frames = self
            .target
            .frames(Some(id), 2, Some(&offsets as &dyn StackOffsets))?;
        let (pc, cfa) = frames
            .first()
            .map(|frame| (frame.pc, frame.cfa))
            .ok_or_else(|| Failure::Said("the thread's frame does not unwind".to_owned()))?;
        let address = self.static_of(session, pc).ok_or_else(|| {
            Failure::Said("the pc is outside the binary: no C line to step".to_owned())
        })?;
        let lines = code::statement(session, assume, address).map_err(Failure::Said)?;
        let mut marks: HashMap<u64, Mark> = HashMap::new();
        for entry in lines.entries {
            marks.entry(entry.wrapping_add(slide)).or_default().line = true;
        }
        if !over {
            for call in lines.calls {
                marks.entry(call.wrapping_add(slide)).or_default().call = true;
            }
        }
        if let Some(caller) = frames.get(1) {
            marks.entry(caller.pc).or_default().ret = true;
        }
        let mut statement = Statement {
            over,
            assume,
            thread: id,
            cfa,
            slide,
            marks,
            placed: Vec::new(),
            entering: false,
            returning: None,
            arrived: false,
            breakpoint: None,
        };
        let live: Vec<u64> = statement.marks.keys().copied().collect();
        let started = live
            .into_iter()
            .try_for_each(|live| {
                let id = self.target.add_breakpoint(live, BreakpointKind::Software)?;
                statement.placed.push(id);
                Ok(())
            })
            .and_then(|()| {
                if statement.marks.get(&pc).is_some_and(|mark| mark.call) {
                    statement.entering = true;
                    self.target.step(id)
                } else {
                    self.target.cont()
                }
            });
        if let Err(error) = started {
            self.end_statement(&statement)?;
            return Err(error.into());
        }
        self.statement = Some(statement);
        Ok(())
    }

    /// Takes a statement step's temporary breakpoints out (nothing to do
    /// once the program ended).
    fn end_statement(&mut self, statement: &Statement) -> Result<(), TargetError> {
        if self.target.stop().is_none_or(|stop| stop.kind.is_end()) {
            return Ok(());
        }
        let back = statement.returning.map(|back| back.breakpoint);
        for &id in statement.placed.iter().chain(back.as_ref()) {
            match self.target.remove_breakpoint(id) {
                Ok(()) | Err(TargetError::Misuse(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Whether the statement step under way goes on past `stop` (the
    /// program resumed), else it ends there: arrived where it stops, or
    /// stopped by something else on the way.
    fn statement_goes_on(&mut self, session: &Session, stop: &Stop) -> Result<bool, TargetError> {
        let Some(mut statement) = self.statement.take() else {
            return Ok(false);
        };
        let goes_on = self.statement_next(session, &mut statement, stop);
        self.statement = Some(statement);
        goes_on
    }

    fn statement_next(
        &mut self,
        session: &Session,
        statement: &mut Statement,
        stop: &Stop,
    ) -> Result<bool, TargetError> {
        let Some(pc) = stop.pc.filter(|_| !stop.kind.is_end()) else {
            return Ok(false);
        };
        if statement.entering {
            statement.entering = false;
            if stop.kind != StopKind::Step {
                return Ok(false);
            }
            return self.entered(session, statement, pc);
        }
        // Another stop (a signal, a pause), or a breakpoint of the
        // person's here: the step ends as it.
        if !matches!(stop.kind, StopKind::Breakpoint { .. }) || self.ours_at(pc).is_some() {
            return Ok(false);
        }
        if stop.thread != Some(statement.thread) {
            // Another thread at the step's places: it goes on.
            self.target.cont()?;
            return Ok(true);
        }
        let sp = self
            .target
            .register("rsp")?
            .and_then(|value| value.to_u64());
        let high = |above: u64| sp.is_none_or(|sp| sp >= above);
        if let Some(back) = statement.returning
            && back.address == pc
        {
            if high(back.sp_above) {
                // Back from the call run whole: on as from the instruction
                // after it.
                self.target.remove_breakpoint(back.breakpoint)?;
                statement.returning = None;
                return self.at(session, statement, pc, sp);
            }
            if !statement.marks.contains_key(&pc) {
                self.target.cont()?;
                return Ok(true);
            }
        }
        self.at(session, statement, pc, sp)
    }

    /// The statement step at the live `pc` (a mark's, or one it came back
    /// to), the stack pointer `sp`: arrived, else resumed.
    fn at(
        &mut self,
        session: &Session,
        statement: &mut Statement,
        pc: u64,
        sp: Option<u64>,
    ) -> Result<bool, TargetError> {
        let mark = statement.marks.get(&pc).copied().unwrap_or_default();
        let arrived = mark.callee
            || (mark.ret && sp.is_none_or(|sp| sp >= statement.cfa))
            || (mark.line && (!statement.over || self.cfa(session)? >= statement.cfa));
        if arrived {
            statement.arrived = true;
            return Ok(false);
        }
        if mark.call {
            statement.entering = true;
            self.target.step(statement.thread)?;
        } else {
            self.target.cont()?;
        }
        Ok(true)
    }

    /// The innermost frame's canonical frame address (none unwinds: the
    /// least, so a step over takes the line).
    fn cfa(&mut self, session: &Session) -> Result<u64, TargetError> {
        let offsets = debug::Offsets::new(session);
        Ok(self
            .target
            .frames(None, 1, Some(&offsets as &dyn StackOffsets))?
            .first()
            .map_or(u64::MAX, |frame| frame.cfa))
    }

    /// A call stepped into, the pc at the live `pc`: a function of the
    /// binary with C runs to its first line past the signature; other code
    /// runs back to the call's return.
    fn entered(
        &mut self,
        session: &Session,
        statement: &mut Statement,
        pc: u64,
    ) -> Result<bool, TargetError> {
        if let Some(ours) = self.ours_at(pc) {
            statement.breakpoint = Some(ours);
            return Ok(false);
        }
        let callee = self
            .static_of(session, pc)
            .and_then(|address| Some((address, code::callee(session, statement.assume, address)?)));
        if let Some((address, entries)) = callee {
            if entries.contains(&address) {
                statement.arrived = true;
                return Ok(false);
            }
            for entry in entries {
                let live = entry.wrapping_add(statement.slide);
                let mark = statement.marks.entry(live).or_default();
                let new = !(mark.line || mark.callee || mark.call || mark.ret);
                mark.callee = true;
                if new {
                    let id = self.target.add_breakpoint(live, BreakpointKind::Software)?;
                    statement.placed.push(id);
                }
            }
            self.target.cont()?;
            return Ok(true);
        }
        // No C: the call is run whole, to the return address it pushed.
        let Some(sp) = self
            .target
            .register("rsp")?
            .and_then(|value| value.to_u64())
        else {
            statement.arrived = true;
            return Ok(false);
        };
        let mut word = [0; 8];
        if self.target.read_memory(sp, &mut word)? < word.len() {
            statement.arrived = true;
            return Ok(false);
        }
        let address = u64::from_le_bytes(word);
        let breakpoint = self
            .target
            .add_breakpoint(address, BreakpointKind::Software)?;
        statement.returning = Some(Back {
            address,
            sp_above: sp.wrapping_add(8),
            breakpoint,
        });
        self.target.cont()?;
        Ok(true)
    }

    /// `thread`'s frames at this stop (none: the thread that stopped),
    /// read once.
    fn frames(
        &mut self,
        session: &Session,
        thread: Option<u64>,
    ) -> Result<&[frames::Frame], Failure> {
        let other = self.other_thread(thread)?;
        let key = other.and(thread);
        if !self.frames.contains_key(&key) {
            let offsets = debug::Offsets::new(session);
            let frames = self
                .target
                .frames(other, FRAMES, Some(&offsets as &dyn StackOffsets))?;
            self.frames.insert(key, frames);
        }
        Ok(self.frames.get(&key).map(Vec::as_slice).unwrap_or_default())
    }

    /// `thread`'s frame `index` at this stop.
    fn frame(
        &mut self,
        session: &Session,
        thread: Option<u64>,
        index: usize,
    ) -> Result<frames::Frame, Failure> {
        self.frames(session, thread)?
            .get(index)
            .cloned()
            .ok_or_else(|| Failure::Said(format!("no frame {index} at this stop")))
    }

    #[expect(clippy::too_many_lines, reason = "one arm per read")]
    fn read(&mut self, session: &Session, read: Read) -> Result<Reply, Failure> {
        match read {
            Read::Frames { thread, limit } => {
                let frames: Vec<frames::Frame> = self
                    .frames(session, thread)?
                    .iter()
                    .take(limit)
                    .cloned()
                    .collect();
                let rows: Result<Arc<[Frame]>, Failure> = frames
                    .iter()
                    .enumerate()
                    .map(|(index, frame)| self.row(session, index, frame))
                    .collect();
                rows.map(Reply::Frames)
            }
            Read::Threads => {
                let stopped = self.stopped.as_ref().and_then(|stopped| stopped.thread);
                Ok(Reply::Threads(
                    self.target
                        .threads()?
                        .into_iter()
                        .filter_map(|thread| {
                            let id = thread.id.thread.number()?;
                            Some(Thread {
                                id,
                                name: thread.name,
                                core: thread.core,
                                state: if Some(id) == stopped {
                                    ThreadState::Stopped
                                } else {
                                    ThreadState::Held
                                },
                            })
                        })
                        .collect(),
                ))
            }
            Read::Modules => Ok(Reply::Modules(Arc::new(self.modules(session)?))),
            Read::Memory { address, size } => Ok(Reply::Memory(self.memory(address, size)?)),
            Read::Chain {
                thread,
                value,
                assume,
            } => {
                let other = self.other_thread(thread)?;
                let chain =
                    self.on_thread(other, |target| Self::chain(target, session, value, assume))?;
                Ok(Reply::Chain(Arc::new(chain)))
            }
            Read::Variables { thread, frame } => {
                let frame = self.frame(session, thread, frame)?;
                let other = self.other_thread(thread)?;
                self.on_thread(other, |target| {
                    let variables = debug::variables(session, target, &frame)?;
                    Ok(Reply::Variables(
                        variables
                            .into_iter()
                            .map(|variable| {
                                let text = variable
                                    .value
                                    .text(target)
                                    .map_err(|error| error.to_string());
                                let bytes = variable.value.bytes(target).ok();
                                ShownVariable {
                                    variable,
                                    text,
                                    bytes,
                                }
                            })
                            .collect(),
                    ))
                })
            }
            Read::Children(value) => {
                let children = value.children(&mut self.target)?;
                Ok(Reply::Children(
                    children
                        .into_iter()
                        .map(|value| {
                            let text = value
                                .text(&mut self.target)
                                .map_err(|error| error.to_string());
                            let bytes = value.bytes(&mut self.target).ok();
                            ShownValue { value, text, bytes }
                        })
                        .collect(),
                ))
            }
            Read::Registers {
                thread,
                frame: index,
            } => {
                let frame = self.frame(session, thread, index)?;
                let used = self.used(session, index, &frame);
                let other = self.other_thread(thread)?;
                self.on_thread(other, |target| Self::registers(target, &frame, &used))
                    .map(Reply::Registers)
            }
            Read::Stack {
                thread,
                frame,
                words,
            } => {
                let frame = self.frame(session, thread, frame)?;
                self.stack(&frame, words).map(Reply::Stack)
            }
            Read::Describe { address, assume } => Ok(Reply::Address(Arc::new(debug::describe(
                Some(session),
                &mut self.target,
                assume,
                address,
            )?))),
            Read::Triage { assume } => Ok(Reply::Triage(
                debug::triage(Some(session), &mut self.target, assume)?.map(Arc::new),
            )),
        }
    }

    /// Frame `frame` as the Frames panel lists it; outside the binary, named
    /// by its module's file symbols.
    fn row(
        &mut self,
        session: &Session,
        index: usize,
        frame: &frames::Frame,
    ) -> Result<Frame, Failure> {
        let address = self.static_of(session, frame.pc);
        // A caller's pc is a return address: the call is before it (and a
        // call ending a function is its own function's, not the next one's).
        let before = u64::from(index != 0);
        let inside = address.map(|address| address - before);
        let function = inside.and_then(|inside| debug::function_holding(session, inside));
        let symbol = if address.is_none() {
            let looked = frame.pc.wrapping_sub(before);
            self.target
                .file_symbol(looked)?
                .map(|symbol| symbol_text(&symbol.name, symbol.offset + before))
        } else {
            None
        };
        Ok(Frame {
            pc: frame.pc,
            address,
            function: function.as_ref().map(|function| function.entry),
            name: function.map(|function| function.name),
            symbol,
            cfa: frame.cfa,
            return_address: frame.return_address,
            module: frame.module.clone(),
            how: match frame.how {
                frames::How::Registers => How::Registers,
                frames::How::Cfi => How::Cfi,
                frames::How::Analysis => How::Analysis,
                frames::How::FramePointer => How::FramePointer,
            },
        })
    }

    /// Every register of the target description at `frame`: the target's
    /// at the innermost, what the unwinder recovered at a caller; `used`
    /// those its function reads or writes.
    fn registers(
        target: &mut Target,
        frame: &frames::Frame,
        used: &HashSet<String>,
    ) -> Result<Arc<[Register]>, Failure> {
        let slots = target.register_infos().to_vec();
        let mut registers = Vec::with_capacity(slots.len());
        for slot in slots {
            let value = if frame.how == frames::How::Registers {
                target
                    .register(slot.name.as_str())?
                    .map(|value| value.bytes)
            } else {
                frame
                    .registers
                    .get(&slot.name)
                    .map(|value| value.to_le_bytes().to_vec())
            };
            registers.push(Register {
                used: used.contains(&slot.name),
                name: slot.name,
                group: slot.group,
                value,
            });
        }
        Ok(registers.into())
    }

    /// The registers the function of frame `index` (at `frame`) reads or
    /// writes, read once per function; none outside the binary.
    fn used(
        &mut self,
        session: &Session,
        index: usize,
        frame: &frames::Frame,
    ) -> Arc<HashSet<String>> {
        // A caller's pc is a return address: its call is before it.
        let function = self
            .static_of(session, frame.pc)
            .map(|address| address - u64::from(index != 0))
            .and_then(|inside| debug::function_holding(session, inside));
        let Some(function) = function else {
            return Arc::default();
        };
        Arc::clone(
            self.used
                .entry(function.entry)
                .or_insert_with(|| Arc::new(code::used_registers(session, function.id))),
        )
    }

    /// `size` bytes from the live `address` (at most [`MEMORY_LIMIT`]),
    /// none for each that does not read.
    fn memory(&mut self, address: u64, size: usize) -> Result<Arc<[Option<u8>]>, Failure> {
        let size = size.min(MEMORY_LIMIT);
        let mut buffer = vec![0; size];
        let mut bytes = vec![None; size];
        let mut at = 0;
        while let Some(rest) = buffer.get_mut(at..).filter(|rest| !rest.is_empty()) {
            // Up to the first byte that does not read; the pages read are
            // kept for the stop, so going on past it a byte at a time asks
            // the stub nothing again.
            let read = self
                .target
                .read_memory(address.wrapping_add(at as u64), rest)?;
            for (slot, &byte) in bytes.iter_mut().skip(at).zip(rest.iter().take(read)) {
                *slot = Some(byte);
            }
            at += read + 1;
        }
        Ok(bytes.into())
    }

    /// The chain of dereferences from `value`, each place described with
    /// its C line under `assume` (a stack place by the frames of the thread
    /// `target` reads).
    fn chain(
        target: &mut Target,
        session: &Session,
        value: u64,
        assume: Assumptions,
    ) -> Result<Chain, Failure> {
        let found = target.chain(value, chain::DEPTH)?;
        let mut describer = debug::Describer::new(assume);
        let mut links = Vec::with_capacity(found.links.len());
        for link in found.links {
            let place = describer
                .describe(Some(session), target, link.address)?
                .short();
            let content = match link.content {
                Content::Word(word) => ChainContent::Word(word),
                Content::Code(bytes) => ChainContent::Code(bytes.and_then(|bytes| {
                    let instruction = binbun_x86::decode(&bytes, Mode::Bits64).ok()?;
                    Some(instruction.intel(link.address).to_string())
                })),
                Content::String { text, more } => ChainContent::String {
                    text: String::from_utf8_lossy(&text).into_owned(),
                    more,
                },
            };
            links.push(ChainLink {
                address: link.address,
                place,
                content,
            });
        }
        Ok(Chain {
            links,
            cycle: found.cycle,
        })
    }

    /// The modules loaded and the memory map, each region under the
    /// module whose file it maps.
    fn modules(&mut self, session: &Session) -> Result<ModuleMap, Failure> {
        let listed = self.target.modules()?;
        let unlisted = match listed.linked {
            Linked::Listed => None,
            Linked::NotYet => {
                Some("the dynamic linker has not listed the libraries yet".to_owned())
            }
            Linked::Unknown => Some("the stub gives no library list".to_owned()),
        };
        let has_main = listed.main.is_some();
        let loaded: Vec<binbun_debugger::modules::Module> = listed
            .main
            .into_iter()
            .chain(
                listed
                    .libraries
                    .into_iter()
                    .filter(|library| !library.name.is_empty()),
            )
            .collect();
        let reals: Vec<_> = loaded
            .iter()
            .map(|module| real_path(&module.name))
            .collect();
        let regions = match self.target.regions()? {
            Some(regions) => Ok(regions
                .into_iter()
                .map(|(mapping, kind)| {
                    let module = if kind == Kind::Image && has_main {
                        Some(0)
                    } else if mapping.path.as_deref() == Some("[vdso]") {
                        // The vDSO's own page; `[vsyscall]` (of the same
                        // kind) and `[vvar]` are no module's.
                        loaded
                            .iter()
                            .position(|module| module.name.contains("vdso"))
                    } else {
                        mapping.file().and_then(|file| {
                            let real = real_path(file);
                            reals.iter().position(|module| *module == real)
                        })
                    };
                    region(mapping, kind, module)
                })
                .collect::<Vec<_>>()),
            None if self.target.pid().is_none() => {
                Err("the stub does not say the process id: no memory map".to_owned())
            }
            None => Err("the stub has no host I/O (vFile): no memory map".to_owned()),
        };
        let project = identity(session);
        let mut modules = Vec::with_capacity(loaded.len());
        for (index, module) in loaded.into_iter().enumerate() {
            let mapped = regions
                .as_deref()
                .unwrap_or_default()
                .iter()
                .filter(|region| region.module == Some(index));
            let main = (index == 0 && has_main).then(|| session.image()).flatten();
            modules.push(self.loaded_module(
                module,
                mapped,
                main.map(|image| image.base),
                &project,
            )?);
        }
        Ok(ModuleMap {
            modules,
            unlisted,
            regions,
        })
    }

    /// `module` as the Modules panel lists it: its `mapped` regions'
    /// span, its identity from its live headers against `project`'s.
    /// `main`: the binary's static base, if it is the main image.
    fn loaded_module<'r>(
        &mut self,
        module: binbun_debugger::modules::Module,
        mapped: impl Iterator<Item = &'r Region>,
        main: Option<u64>,
        project: &ModuleId,
    ) -> Result<LoadedModule, TargetError> {
        let (start, end, header) =
            mapped.fold((None, None, None), |(start, end, header), region| {
                (
                    Some(start.map_or(region.start, |start: u64| start.min(region.start))),
                    Some(end.map_or(region.end, |end: u64| end.max(region.end))),
                    header.or((region.offset == 0).then_some(region.start)),
                )
            });
        let name = project::file_name(Path::new(&module.name));
        // Where its ELF header is: its mapping of the file's start, its slide
        // then from its headers (the main image's from the entry is the
        // binary's, wrong for another build); without the map, the main
        // image's where the binary has it, a library's at its base.
        let image = if let Some(header) = header {
            module::live_image(&mut self.target, header, None)?
        } else {
            let header = main.map_or(module.base, |base| base.wrapping_add(module.base));
            module::live_image(&mut self.target, header, Some(module.base))?
        };
        let (slide, build_id) = image.map_or((module.base, None), |(slide, id)| {
            (slide, id.map(|id| hex(&id)))
        });
        let matched = if name != project.name {
            Matched::Other
        } else if let (Some(theirs), Some(ours)) = (&build_id, &project.build_id)
            && theirs != ours
        {
            Matched::AnotherBuild
        } else {
            Matched::Project
        };
        Ok(LoadedModule {
            path: module.name,
            name,
            base: start.unwrap_or(module.base),
            size: start.zip(end).map(|(start, end)| end - start),
            slide,
            build_id,
            matched,
        })
    }

    /// `words` words of the stack from `frame`'s stack pointer up, with
    /// the frame's registers pointing at each.
    fn stack(&mut self, frame: &frames::Frame, words: usize) -> Result<Arc<[StackWord]>, Failure> {
        let sp = frame
            .registers
            .get("rsp")
            .ok_or_else(|| Failure::Said("the frame's stack pointer is unknown".to_owned()))?;
        let mut bytes = vec![0; words.min(STACK_WORDS) * 8];
        let read = self.target.read_memory(sp, &mut bytes)?;
        let pointing: Vec<(&'static str, u64)> = frame
            .registers
            .iter()
            .filter_map(|(name, value)| Some((name, value?)))
            .collect();
        Ok(bytes
            .as_chunks::<8>()
            .0
            .iter()
            .enumerate()
            .map(|(index, word)| {
                let address = sp.wrapping_add(index as u64 * 8);
                StackWord {
                    address,
                    value: (index * 8 + 8 <= read).then(|| u64::from_le_bytes(*word)),
                    registers: pointing
                        .iter()
                        .filter(|&&(_, value)| value == address)
                        .map(|&(name, _)| name.to_owned())
                        .collect(),
                }
            })
            .collect())
    }
}

/// Writes `kept`'s addresses into the program at `slide`, each checked
/// against the file's bytes first unless the module's build-id was: its
/// binding.
fn place(
    session: &Session,
    run: &mut Run,
    kept: &mut Kept,
    slide: u64,
    checked: bool,
) -> Result<Binding, TargetError> {
    let mut live = Vec::new();
    let mut binding = Binding::Bound;
    for &address in &kept.public.addresses {
        if !checked {
            match module::same_bytes(session, &mut run.target, slide, address)? {
                Some(true) => {}
                Some(false) => {
                    binding = Binding::Unbound(format!(
                        "{}: its bytes at {address:#x} differ from the file's",
                        module::another_build(session)
                    ));
                    break;
                }
                None => {
                    binding =
                        Binding::Unbound(format!("{address:#x} has no bytes in the binary's file"));
                    break;
                }
            }
        }
        match run
            .target
            .add_breakpoint(address.wrapping_add(slide), BreakpointKind::Software)
        {
            Ok(id) => live.push(id),
            Err(TargetError::Lost) => return Err(TargetError::Lost),
            Err(error) => {
                binding = Binding::Unbound(error.to_string());
                break;
            }
        }
    }
    if binding != Binding::Bound {
        for id in live.drain(..) {
            run.target.remove_breakpoint(id)?;
        }
    }
    for &id in &live {
        run.placed.insert(id, kept.public.id);
    }
    kept.live = live;
    Ok(binding)
}

/// Where the binary named `name` is in the stopped program: the main
/// image, checked by build-id (or left to the bytes); else a library of
/// its name.
fn locate(session: &Session, target: &mut Target, name: &str) -> Result<Located, TargetError> {
    let mut other = false;
    if let Some(slide) = target.slide() {
        match module::verdict(session, target, slide)? {
            Verdict::Same => {
                return Ok(Located::At {
                    slide,
                    checked: true,
                });
            }
            Verdict::Unknown => {
                return Ok(Located::At {
                    slide,
                    checked: false,
                });
            }
            Verdict::Other => other = true,
        }
    }
    let modules = target.modules()?;
    for library in &modules.libraries {
        if project::file_name(Path::new(&library.name)) != name {
            continue;
        }
        return Ok(match module::verdict(session, target, library.base)? {
            Verdict::Same => Located::At {
                slide: library.base,
                checked: true,
            },
            Verdict::Unknown => Located::At {
                slide: library.base,
                checked: false,
            },
            Verdict::Other => Located::Other(module::another_build(session)),
        });
    }
    Ok(if other {
        Located::Other(module::another_build(session))
    } else {
        Located::Absent(format!("{name} is not loaded"))
    })
}

/// `mapping`, of `kind`, as a region of the memory map, of the module of
/// that index.
fn region(mapping: binbun_debugger::memory::Mapping, kind: Kind, module: Option<usize>) -> Region {
    let flag = |on: bool, letter: char| if on { letter } else { '-' };
    Region {
        start: mapping.start,
        end: mapping.end,
        permissions: [
            flag(mapping.permissions.read, 'r'),
            flag(mapping.permissions.write, 'w'),
            flag(mapping.permissions.execute, 'x'),
        ]
        .iter()
        .collect(),
        offset: mapping.offset,
        path: mapping.path,
        kind,
        module,
    }
}

/// Feeds a program on pipes its input: `file`'s bytes, then the end.
fn feed_input(target: &Target, file: Option<&Path>) -> Result<(), String> {
    let Some(stdin) = target.stdin() else {
        return Ok(());
    };
    if let Some(file) = file {
        let mut bytes = Vec::new();
        File::open(file)
            .and_then(|mut opened| opened.read_to_end(&mut bytes))
            .and_then(|_| stdin.write(&bytes))
            .map_err(|error| format!("{}: {error}", file.display()))?;
    }
    stdin.close();
    Ok(())
}

/// An address named by symbol `name` and its `offset` from it
/// (`read+0x9d`; the name alone at the symbol).
fn symbol_text(name: &str, offset: u64) -> String {
    match offset {
        0 => name.to_owned(),
        offset => format!("{name}+{offset:#x}"),
    }
}

/// The signal of GDB's number `number`, named `name`, as told.
fn signal_of(number: u8, name: Option<&str>) -> Signal {
    Signal {
        number,
        name: name.map(str::to_owned),
    }
}
