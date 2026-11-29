//! The person's own debugging session ([`Debugger`]), beside a binary's
//! sessions: one thread owns a [`binbun_debugger::target::Target`]
//! (launched under gdbserver, or a stub connected to), takes
//! [`Request`]s on a channel and tells what happened as
//! [`Event::Debug`]s ([`Debug`]): the program started, running, stopped
//! (each stop a generation, its live and static place and its reason),
//! exited, killed, terminated, detached or lost; the breakpoints changed;
//! the replies to requests.
//!
//! - **Run control first.** A resume or a pause waiting goes ahead of the
//!   reads waiting before it, and those reads, of a generation that is
//!   gone then, are answered [`Reply::Stale`]: a panel never waits behind
//!   a read the next stop makes useless.
//! - **Breakpoints** are kept by module identity and static address
//!   ([`Breakpoint`]), set on an instruction or a C line (bound to each of
//!   the line's entry instructions), and written into a module only once
//!   it is checked to be the project's build: its build-id from its live
//!   headers against the binary's, else the bytes at the address against
//!   the file's; another build leaves them unbound, saying why. Set or
//!   removed while the program runs, the program is interrupted, the
//!   change made and the program resumed, the interrupt never told as a
//!   stop.
//! - **Reads** for the panels ([`Read`]): frames (unwound with the
//!   analysis's stack offsets where call frame information is missing),
//!   a frame's variables, registers and stack words, an address described,
//!   the stop triaged; each named by the generation it is for.
//! - **`debugger.toml`** ([`DebuggerFile`]): the run configurations, the
//!   breakpoints and the watches, beside the project's other private
//!   files; read when the debugger starts, written as they change.
//!
//! Linux only, as `binbun-debugger` is: elsewhere the debugger exists and
//! refuses every request, saying debugging needs Linux.

mod file;

#[cfg(target_os = "linux")]
mod actor;
#[cfg(target_os = "linux")]
mod module;

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use binbun::cfg::FunctionId;
use binbun::decompile::View;

#[cfg(target_os = "linux")]
use crate::debug;
use crate::worker::Callback;
use crate::{Error, Event, Session, Wake};

pub use file::{DebuggerFile, EnvChange, Input, LineRef, ModuleId, RunConfig, SavedBreakpoint};

/// What every request is refused with off Linux.
#[cfg(not(target_os = "linux"))]
const UNSUPPORTED: &str = "debugging needs Linux for now";

/// How a host runs the exec helper (`binbun_debugger::helper`): a program
/// and the arguments before the helper's mode (the GUI's own binary and
/// its hidden subcommand; `python -m binbun._exec`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Helper {
    /// The executable.
    pub program: PathBuf,
    /// Its arguments before the mode's.
    pub args: Vec<OsString>,
}

/// How a debugger runs programs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// The exec helper.
    pub helper: Helper,
    /// gdbserver, if not the one on `PATH`.
    pub gdbserver: Option<PathBuf>,
    /// How long one request to the stub may take (and a launch, a
    /// connection, an interrupt's stop).
    pub timeout: Duration,
    /// Where `debugger.toml` is: by default the session's project's
    /// ([`crate::Project::debugger`]); `None` there (an ephemeral
    /// session), nothing is read or written.
    pub file: Option<PathBuf>,
}

impl Options {
    /// The options with `helper`: gdbserver from `PATH`, 10 s per request,
    /// the project's `debugger.toml`.
    pub fn new(helper: Helper) -> Self {
        Self {
            helper,
            gdbserver: None,
            timeout: Duration::from_secs(10),
            file: None,
        }
    }
}

/// What a debugger is asked ([`Debugger::request`]). Each is answered by
/// one [`Debug::Reply`] with its number; what run control does is told
/// as [`Debug::State`]s.
#[derive(Clone, Debug)]
pub enum Request {
    /// Runs `config` (kept as the configuration run last), ending a
    /// program running first; its output (and its input, unless the
    /// configuration's is a file) on `terminal`, a pty's slave the caller
    /// owns, else on pipes this process drains (the input then empty, or
    /// the file's).
    Launch {
        /// What to run.
        config: RunConfig,
        /// The terminal's slave, if any.
        terminal: Option<PathBuf>,
    },
    /// Connects to a stub at `address` (`host:port`), ending a program
    /// running first: a host other than this one only if `allow_remote`.
    Connect {
        /// `host:port`.
        address: String,
        /// The main image's file here, if the stub's is here too.
        program: Option<PathBuf>,
        /// Whether a host other than this one may be reached.
        allow_remote: bool,
    },
    /// Resumes the program, the signal it stopped on delivered.
    Continue,
    /// Stops the running program ([`Reason::Pause`]).
    Pause,
    /// Steps one instruction of the thread that stopped.
    StepInto,
    /// Steps one instruction of the thread that stopped, a call run whole.
    StepOver,
    /// Runs until the current function returns to its caller.
    StepOut,
    /// Runs to the static address in the project's binary
    /// ([`Reason::Cursor`]), or what stops the program first.
    RunToCursor(u64),
    /// Kills the program ([`State::Terminated`]).
    Terminate,
    /// Lets a program connected to run on without the debugger
    /// ([`State::Detached`]); refused for one launched here.
    Detach,
    /// Runs the configuration run last again, ending this run first: on
    /// `terminal`, a new pty's slave the caller owns (a terminal is one
    /// run's), else on the last launch's own (its terminal, or pipes).
    Restart {
        /// The new terminal's slave, if any.
        terminal: Option<PathBuf>,
    },
    /// A breakpoint at the static address in the project's binary.
    AddBreakpoint(u64),
    /// A breakpoint on line `line` (from 0) of `function`'s document in
    /// `view`, bound to each of the line's entry instructions.
    AddLineBreakpoint {
        /// The function.
        function: FunctionId,
        /// The view its document is in.
        view: View,
        /// The line, from 0.
        line: usize,
    },
    /// Removes breakpoint `id`.
    RemoveBreakpoint(u64),
    /// Enables or disables breakpoint `id`.
    EnableBreakpoint {
        /// The breakpoint.
        id: u64,
        /// Whether it is enabled.
        enabled: bool,
    },
    /// Keeps `config` in `debugger.toml` (in place of one of its name)
    /// without running it.
    Configure(RunConfig),
    /// Keeps these watches in `debugger.toml`.
    SetWatches(Vec<String>),
    /// A read for the stop of generation `generation`: answered
    /// [`Reply::Stale`] if the program is no longer stopped there.
    Read {
        /// The generation it is for ([`Stopped::generation`]).
        generation: u64,
        /// What to read.
        read: Read,
    },
}

/// What a panel reads at a stop.
#[derive(Clone, Debug)]
pub enum Read {
    /// The stopped thread's frames, innermost first, at most `limit`.
    Frames {
        /// The most frames.
        limit: usize,
    },
    /// Frame `frame`'s variables (from 0, the innermost).
    Variables {
        /// The frame.
        frame: usize,
    },
    /// What expanding a value shows, one level ([`debug::Value::children`]).
    #[cfg(target_os = "linux")]
    Children(debug::Value),
    /// Frame `frame`'s registers: the target's, at frame 0; in a caller,
    /// those the unwinder recovered, the rest unknown.
    Registers {
        /// The frame.
        frame: usize,
    },
    /// `words` words of the stack from frame `frame`'s stack pointer up.
    Stack {
        /// The frame.
        frame: usize,
        /// How many words.
        words: usize,
    },
    /// What the live address is (`xinfo`), its C line in `view`.
    Describe {
        /// The live address.
        address: u64,
        /// The view its C line is told in.
        view: View,
    },
    /// The stop's fault, triaged, its C line in `view`; none if the stop
    /// is no signal.
    Triage {
        /// The view its C line is told in.
        view: View,
    },
}

/// A request's answer.
#[derive(Clone, Debug)]
pub enum Reply {
    /// It was done (what it did is told as [`Debug::State`]s and
    /// [`Debug::Breakpoints`]).
    Done,
    /// The breakpoint added.
    Breakpoint(u64),
    /// The program is no longer stopped at the generation the read is for.
    Stale,
    /// The frames ([`Read::Frames`]).
    Frames(Arc<[Frame]>),
    /// The registers ([`Read::Registers`]).
    Registers(Arc<[Register]>),
    /// The stack words ([`Read::Stack`]).
    Stack(Arc<[StackWord]>),
    /// A frame's variables ([`Read::Variables`]).
    #[cfg(target_os = "linux")]
    Variables(Arc<[ShownVariable]>),
    /// A value's parts ([`Read::Children`]).
    #[cfg(target_os = "linux")]
    Children(Arc<[ShownValue]>),
    /// What an address is ([`Read::Describe`]).
    #[cfg(target_os = "linux")]
    Address(Arc<debug::AddressInfo>),
    /// The stop's fault triaged ([`Read::Triage`]); none if it is none.
    #[cfg(target_os = "linux")]
    Triage(Option<Arc<debug::Triage>>),
}

/// A frame's variable with its value's text, read with it.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub struct ShownVariable {
    /// The variable.
    pub variable: debug::Variable,
    /// Its value's text ([`debug::Value::text`]), or why it does not read.
    pub text: Result<String, String>,
}

/// A value with its text, read with it.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub struct ShownValue {
    /// The value.
    pub value: debug::Value,
    /// Its text ([`debug::Value::text`]), or why it does not read.
    pub text: Result<String, String>,
}

/// What a debugger tells, as [`Event::Debug`].
#[derive(Clone, Debug)]
pub enum Debug {
    /// The session's state changed. A new subscriber hears the program
    /// started (if one did) and the state now first.
    State(State),
    /// A program started: launched here, or connected to.
    Started(Arc<Started>),
    /// The breakpoints now (added, removed, enabled, bound, unbound, hit).
    /// A new subscriber hears them first.
    Breakpoints(Arc<[Breakpoint]>),
    /// The answer to request `request` ([`Debugger::request`]).
    Reply {
        /// The request.
        request: u64,
        /// Its answer, or why it was refused.
        result: Result<Reply, String>,
    },
}

/// Where a debugging session is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// No program: none was run yet, or it was ended and its end told.
    Idle,
    /// A program is being launched or connected to.
    Starting,
    /// The program runs.
    Running,
    /// The program is stopped.
    Stopped(Arc<Stopped>),
    /// The program exited with this status.
    Exited {
        /// Its exit status.
        code: u8,
    },
    /// A signal ended the program.
    Killed {
        /// The signal.
        signal: Signal,
    },
    /// The program was terminated ([`Request::Terminate`]).
    Terminated,
    /// The program was detached from ([`Request::Detach`]).
    Detached,
    /// The stub went away without saying the program ended: why.
    Lost(String),
    /// The program could not be launched or connected to: why.
    Failed(String),
}

/// A program started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Started {
    /// Its main image's path.
    pub program: String,
    /// Its arguments (`argv[1..]`; none for a program connected to).
    pub args: Vec<String>,
    /// Its process id, if the stub says it.
    pub pid: Option<u64>,
    /// Whether it was launched here (else connected to).
    pub launched: bool,
}

/// A stop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stopped {
    /// Its generation: a read names it ([`Request::Read`]). Every stop told
    /// has a new one, across runs too.
    pub generation: u64,
    /// The thread that stopped, if the stub says.
    pub thread: Option<u64>,
    /// The live program counter.
    pub pc: u64,
    /// The static address of the pc in the project's binary, if it is in
    /// the binary (and the module is its build).
    pub address: Option<u64>,
    /// Where the pc is outside the binary, if it is: its symbol and module
    /// (`read+0x9d in libc.so.6`) where known.
    pub place: Option<String>,
    /// Why it stopped.
    pub reason: Reason,
}

/// Why the program stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    /// At its first instruction, as launched; where the stub had it,
    /// connected to.
    Entry,
    /// At breakpoint `id` (ours: [`Breakpoint::id`]).
    Breakpoint {
        /// Which.
        id: u64,
    },
    /// A step ended ([`Request::StepInto`], [`Request::StepOver`],
    /// [`Request::StepOut`]).
    Step,
    /// At the address of a [`Request::RunToCursor`].
    Cursor,
    /// Paused ([`Request::Pause`]).
    Pause,
    /// A signal: the program's own, or a fault.
    Signal {
        /// The signal.
        signal: Signal,
        /// The fault, if the stub gives the signal's information.
        fault: Option<Fault>,
    },
}

/// A signal, by GDB's number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signal {
    /// GDB's number.
    pub number: u8,
    /// Its name (`SIGSEGV`), if GDB names it.
    pub name: Option<String>,
}

/// What a fault's `siginfo_t` says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    /// `si_code` (`SEGV_MAPERR` is 1, `SEGV_ACCERR` 2).
    pub code: i32,
    /// The address that faulted.
    pub address: u64,
}

/// A breakpoint: kept by module identity and static addresses (a C
/// line's entry instructions, or one instruction), each bound to a
/// breakpoint in the program once its module is checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Breakpoint {
    /// Its id, for this debugger's life.
    pub id: u64,
    /// The module its addresses are in.
    pub module: ModuleId,
    /// Its static addresses.
    pub addresses: Vec<u64>,
    /// The C line it was set on, if it was.
    pub line: Option<LineRef>,
    /// Whether it is enabled.
    pub enabled: bool,
    /// Whether it is in the program.
    pub binding: Binding,
    /// How many times the program stopped at it, this debugger's life.
    pub hits: u64,
}

/// Whether a breakpoint is in the program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Binding {
    /// No program is stopped or running, or the breakpoint is disabled.
    Idle,
    /// Each of its addresses is in the program.
    Bound,
    /// It is not in the program: why (its module is not loaded, the
    /// process runs another build, a line without instructions).
    Unbound(String),
}

/// A call frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Its live pc: the thread's for frame 0, a return address after.
    pub pc: u64,
    /// The pc's static address in the project's binary, if it is in it.
    pub address: Option<u64>,
    /// The entry of the binary's function holding it, if one does.
    pub function: Option<u64>,
    /// That function's name.
    pub name: Option<String>,
    /// Outside the binary (no [`Self::address`]): the pc named by its
    /// module's file symbols (`read+0x9d`), the offset from the pc; at a
    /// caller, the symbol holding the call (`pc - 1`), so a call that ends
    /// a function names that function. None where no symbol is known.
    pub symbol: Option<String>,
    /// Its canonical frame address.
    pub cfa: u64,
    /// Where it returns to, if known.
    pub return_address: Option<u64>,
    /// The path of the module its pc is in, if known.
    pub module: Option<String>,
    /// How it was unwound.
    pub how: How,
}

/// How a frame was unwound.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum How {
    /// The innermost: the thread's registers.
    Registers,
    /// The module's call frame information.
    Cfi,
    /// The analysis's stack offsets.
    Analysis,
    /// The frame pointer chain.
    FramePointer,
}

/// A register at a frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Register {
    /// Its name.
    pub name: String,
    /// Its group in the target description, if given.
    pub group: Option<String>,
    /// Its value's bytes, little-endian; none where unknown (the stub has
    /// it unavailable, or a caller frame's unwinder did not recover it).
    pub value: Option<Vec<u8>>,
}

impl Register {
    /// Its value as a number, if known and at most 8 bytes.
    pub fn to_u64(&self) -> Option<u64> {
        let bytes = self.value.as_deref()?;
        let mut word = [0; 8];
        word.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(u64::from_le_bytes(word))
    }
}

/// A word of the stack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackWord {
    /// Its live address.
    pub address: u64,
    /// Its value, if it could be read.
    pub value: Option<u64>,
    /// The frame's registers pointing at it (`rsp`, `rbp`).
    pub registers: Vec<String>,
}

/// What the debugger's thread is sent.
#[cfg_attr(
    not(target_os = "linux"),
    expect(dead_code, reason = "no thread takes requests off Linux")
)]
enum Message {
    /// Request `.0`.
    #[cfg(target_os = "linux")]
    Request(u64, Request),
    /// The session to read the binary's analysis from now.
    Session(Arc<Session>),
}

/// The subscribers, and what a new one hears first.
struct Hub {
    subscribers: Vec<Callback>,
    started: Option<Arc<Started>>,
    state: State,
    breakpoints: Arc<[Breakpoint]>,
    file: DebuggerFile,
}

/// What the debugger's thread and its handle share.
pub(crate) struct Shared {
    hub: Mutex<Hub>,
}

impl Shared {
    fn hub(&self) -> MutexGuard<'_, Hub> {
        self.hub.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tells every subscriber `debug`, remembering what a new one hears
    /// first.
    fn emit(&self, debug: Debug) {
        let subscribers = {
            let mut hub = self.hub();
            match &debug {
                Debug::State(state) => hub.state = state.clone(),
                Debug::Started(started) => hub.started = Some(Arc::clone(started)),
                Debug::Breakpoints(breakpoints) => hub.breakpoints = Arc::clone(breakpoints),
                Debug::Reply { .. } => {}
            }
            hub.subscribers.clone()
        };
        let event = Event::Debug(Arc::new(debug));
        let gone: Vec<Callback> = subscribers
            .into_iter()
            .filter(|subscriber| !subscriber(&event))
            .collect();
        if !gone.is_empty() {
            self.hub()
                .subscribers
                .retain(|subscriber| !gone.iter().any(|gone| Arc::ptr_eq(gone, subscriber)));
        }
    }

    /// Keeps `file` as `debugger.toml` holds it now.
    #[cfg(target_os = "linux")]
    fn set_file(&self, file: &DebuggerFile) {
        self.hub().file.clone_from(file);
    }
}

/// The person's debugging session: see [the module](self).
pub struct Debugger {
    shared: Arc<Shared>,
    messages: Option<Sender<Message>>,
    thread: Option<JoinHandle<()>>,
    next: AtomicU64,
}

impl std::fmt::Debug for Debugger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Debugger")
            .field("state", &self.shared.hub().state)
            .finish_non_exhaustive()
    }
}

impl Debugger {
    /// A debugger for `session`'s binary, no program yet
    /// ([`State::Idle`]): its breakpoints and configurations read from
    /// `debugger.toml` (a file that cannot be read is told as
    /// [`State::Failed`], and not written over).
    ///
    /// # Errors
    ///
    /// Its thread cannot be started.
    pub fn new(session: Arc<Session>, options: Options) -> Result<Self, Error> {
        let shared = Arc::new(Shared {
            hub: Mutex::new(Hub {
                subscribers: Vec::new(),
                started: None,
                state: State::Idle,
                breakpoints: Arc::from([]),
                file: DebuggerFile::default(),
            }),
        });
        let (messages, received) = mpsc::channel();
        #[cfg(target_os = "linux")]
        let thread = Some(actor::start(
            session,
            options,
            Arc::clone(&shared),
            received,
        )?);
        #[cfg(not(target_os = "linux"))]
        let thread = {
            let _ = (session, options, received);
            None
        };
        Ok(Self {
            shared,
            messages: Some(messages),
            thread,
            next: AtomicU64::new(0),
        })
    }

    /// Every event from now on, on a channel, `wake` called after each is
    /// sent: first the program started (if one did), the state now and the
    /// breakpoints. Dropping the receiver unsubscribes.
    pub fn subscribe(&self, wake: Option<Wake>) -> Receiver<Event> {
        let (sender, receiver) = mpsc::channel();
        self.subscribe_with(Arc::new(move |event: &Event| {
            let listening = sender.send(event.clone()).is_ok();
            if listening && let Some(wake) = &wake {
                wake();
            }
            listening
        }));
        receiver
    }

    /// Calls `callback` with every event from now on, on the debugger's
    /// thread (the first ones, as [`Self::subscribe`]'s, on this one). It
    /// must not call the debugger, and it holds the debugger's thread up
    /// while it runs.
    pub fn on_event(&self, callback: impl Fn(&Event) + Send + Sync + 'static) {
        self.subscribe_with(Arc::new(move |event: &Event| {
            callback(event);
            true
        }));
    }

    fn subscribe_with(&self, subscriber: Callback) {
        let mut hub = self.shared.hub();
        let first = hub.started.clone().map(Debug::Started).into_iter().chain([
            Debug::State(hub.state.clone()),
            Debug::Breakpoints(Arc::clone(&hub.breakpoints)),
        ]);
        let mut listening = true;
        for debug in first {
            listening = subscriber(&Event::Debug(Arc::new(debug)));
            if !listening {
                break;
            }
        }
        if listening {
            hub.subscribers.push(subscriber);
        }
    }

    /// Sends `request`; its number, which its [`Debug::Reply`] carries.
    pub fn request(&self, request: Request) -> u64 {
        let number = self.next.fetch_add(1, Ordering::Relaxed);
        #[cfg(not(target_os = "linux"))]
        {
            drop(request);
            self.shared.emit(Debug::Reply {
                request: number,
                result: Err(UNSUPPORTED.to_owned()),
            });
        }
        #[cfg(target_os = "linux")]
        if let Some(messages) = &self.messages
            && messages.send(Message::Request(number, request)).is_err()
        {
            self.shared.emit(Debug::Reply {
                request: number,
                result: Err("the debugger stopped".to_owned()),
            });
        }
        number
    }

    /// Reads the binary's analysis from `session` from now (the session in
    /// use after a reanalysis: [`crate::Lineage::swap`]). Breakpoints are
    /// kept by static address, so they stay.
    pub fn set_session(&self, session: Arc<Session>) {
        if let Some(messages) = &self.messages {
            let _ = messages.send(Message::Session(session));
        }
    }

    /// What `debugger.toml` holds now (as read, and as the debugger wrote
    /// it since).
    pub fn file(&self) -> DebuggerFile {
        self.shared.hub().file.clone()
    }

    /// The state now.
    pub fn state(&self) -> State {
        self.shared.hub().state.clone()
    }
}

impl Drop for Debugger {
    /// Ends the program (a launched one killed, one connected to detached
    /// from) and the thread, waiting for both.
    fn drop(&mut self) {
        // The thread ends when its channel closes.
        drop(self.messages.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
