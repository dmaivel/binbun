//! The person's debugging session as the window shows it, folded from
//! the session `Debugger`'s events ([`DebugView::apply`]): the state and
//! its chip, which run controls it allows and why not, the stop and its
//! threads and their frames, the breakpoints as glyphs by static address
//! and C line; the requests the run controls and the code's debug column
//! send.
//!
//! Places are static (in the project's binary) wherever a view draws
//! them: a stop outside the binary (the loader, libc) is drawn at the
//! innermost frame inside it, as a caller line, the chip naming where the
//! program really is.
//!
//! The selected thread (another's frame selected in Frames) is the one
//! the panels read and the steps step; its frames stand in for the stop's
//! ([`DebugView::frames`]) until the next stop, which selects its own
//! thread again.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;

use binbun::cfg::FunctionId;
use binbun::decompile::Assumptions;
use binbun_session::debugger::{
    Binding, Breakpoint, Debug, Frame, How, LineRef, Read, Reason, Reply, Request, Started, State,
    Stopped, Thread, ThreadState,
};

use crate::debug_modules::Modules;
use crate::debug_values::{FrameKey, Values};

/// What every debugging command says off Linux.
pub const NEEDS_LINUX: &str = "Debugging needs Linux for now";

/// The most frames read at a stop.
pub const FRAMES: usize = 64;

/// What F8 and F7 are called where they step a statement of the C.
pub const STEP_OVER_STATEMENT: &str = "Step Over (statement)";
/// F7's.
pub const STEP_INTO_STATEMENT: &str = "Step Into (statement)";

/// The step F8 (`over`) or F7 sends: a statement of the C in `c` (the
/// view of the C the focused pane shows), else an instruction; of
/// `thread` (none: the thread that stopped).
pub const fn step_request(over: bool, c: Option<Assumptions>, thread: Option<u64>) -> Request {
    match (c, over) {
        (Some(view), over) => Request::StepStatement {
            over,
            assume: view,
            thread,
        },
        (None, true) => Request::StepOver { thread },
        (None, false) => Request::StepInto { thread },
    }
}

/// What a step `request` is called (the chip names its stop so), if it
/// is one.
#[expect(clippy::wildcard_enum_match_arm, reason = "only the steps are named")]
pub const fn step_title(request: &Request) -> Option<&'static str> {
    Some(match request {
        Request::StepInto { .. } => "Step Into",
        Request::StepOver { .. } => "Step Over",
        Request::StepOut { .. } => "Step Out",
        Request::StepStatement { over: true, .. } => STEP_OVER_STATEMENT,
        Request::StepStatement { over: false, .. } => STEP_INTO_STATEMENT,
        _ => return None,
    })
}

/// Where the session is: the session's states, and `Pausing` (the
/// window's own, between sending a pause and the stop).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum DebugState {
    /// No program was run in this window yet.
    #[default]
    Idle,
    /// Launching or connecting.
    Starting,
    /// The program runs.
    Running,
    /// A pause was sent; the stop has not come yet.
    Pausing,
    /// The program is stopped ([`DebugView::stop`]).
    Stopped,
    /// The program exited with this status.
    Exited(u8),
    /// A signal ended the program: its name.
    Killed(String),
    /// The program was terminated.
    Terminated,
    /// The program was detached from.
    Detached,
    /// The stub went away: why.
    Lost(String),
    /// Launching or connecting failed: why.
    Failed(String),
}

impl DebugState {
    /// Whether a program is there (starting, running or stopped).
    pub const fn is_live(&self) -> bool {
        matches!(
            self,
            Self::Starting | Self::Running | Self::Pausing | Self::Stopped
        )
    }

    /// Whether the program has ended (its chip stays until the next run
    /// or its ×).
    pub const fn has_ended(&self) -> bool {
        matches!(
            self,
            Self::Exited(_)
                | Self::Killed(_)
                | Self::Terminated
                | Self::Detached
                | Self::Lost(_)
                | Self::Failed(_)
        )
    }
}

/// A chip's tone: the tag's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    /// Information (starting, running).
    Info,
    /// A plain state (stopped, ended).
    Muted,
    /// The program's own signal.
    Warning,
    /// A fault, a kill, the stub lost.
    Error,
}

/// What the chip's icon stands for (shown alone in a narrow window).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChipIcon {
    /// Starting, pausing: under way.
    Busy,
    /// Running.
    Running,
    /// Stopped (entry, a breakpoint, a step, paused).
    Stopped,
    /// A signal or a fault.
    Signal,
    /// The program ended.
    Ended,
    /// The stub lost, a failed start.
    Lost,
}

/// The title bar's state chip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chip {
    /// Its words (`Breakpoint 1 · hit 3`).
    pub text: String,
    /// Its tone.
    pub tone: Tone,
    /// Its icon.
    pub icon: ChipIcon,
}

/// A run control (the Debug menu's commands and the title bar's buttons).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Control {
    /// Run… (a configuration, asked), or F9 with no program.
    #[default]
    Run,
    /// Connect… to a stub.
    Connect,
    /// Continue.
    Continue,
    /// Pause.
    Pause,
    /// Step one instruction.
    StepInto,
    /// Step one instruction, a call run whole.
    StepOver,
    /// Run until the frame returns.
    StepOut,
    /// Run to the cursor.
    RunToCursor,
    /// Toggle a breakpoint.
    ToggleBreakpoint,
    /// Run the last launch again.
    Restart,
    /// Kill a launched program.
    Terminate,
    /// Leave a program connected to running.
    Detach,
}

impl Control {
    /// Every control.
    pub const ALL: [Self; 12] = [
        Self::Run,
        Self::Connect,
        Self::Continue,
        Self::Pause,
        Self::StepInto,
        Self::StepOver,
        Self::StepOut,
        Self::RunToCursor,
        Self::ToggleBreakpoint,
        Self::Restart,
        Self::Terminate,
        Self::Detach,
    ];
}

/// What the state allows, as the commands read it (a copy of
/// [`DebugView::allows`] for each control).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Allowed {
    refusals: [Option<Refusal>; Control::ALL.len()],
    /// What F9 does: Run with no program, else Continue (or Pause, while
    /// running).
    pub go: Control,
}

impl Allowed {
    /// Why `control` cannot be used now, if it cannot.
    pub fn refusal(&self, control: Control) -> Option<&'static str> {
        self.refusals
            .get(control as usize)
            .copied()
            .flatten()
            .map(Refusal::text)
    }
}

/// Why the state refuses a control: a byte, so the commands' facts stay
/// small.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Off Linux.
    NeedsLinux,
    /// No program is there.
    NoProgram,
    /// The program runs.
    Running,
    /// The program is stopped (Pause).
    Stopped,
    /// The program is being started.
    Starting,
    /// A pause was sent.
    Pausing,
    /// Terminate on a program connected to.
    Connected,
    /// Detach from a program launched here.
    NotConnected,
    /// Restart of a program connected to.
    NotLaunched,
    /// The stub went away.
    StubLost,
}

impl Refusal {
    /// What it says.
    pub const fn text(self) -> &'static str {
        match self {
            Self::NeedsLinux => NEEDS_LINUX,
            Self::NoProgram => "No program is running",
            Self::Running => "The program is running: pause it first",
            Self::Stopped => "The program is stopped",
            Self::Starting => "The program is starting",
            Self::Pausing => "The program is pausing",
            Self::Connected => "A program connected to is detached, not terminated",
            Self::NotConnected => "Only a program connected to is detached",
            Self::NotLaunched => "Only a program launched here restarts",
            Self::StubLost => "The stub was lost: run again",
        }
    }
}

/// A stop as the views draw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopView {
    /// Its generation: reads name it.
    pub generation: u64,
    /// The live pc.
    pub pc: u64,
    /// The pc's static address, if it is in the project's binary.
    pub address: Option<u64>,
    /// Where it is outside the binary (`read+0x9d in libc.so.6`).
    pub place: Option<String>,
    /// Why it stopped.
    pub reason: Reason,
    /// The thread that stopped.
    pub thread: Option<u64>,
}

impl From<&Stopped> for StopView {
    fn from(stopped: &Stopped) -> Self {
        Self {
            generation: stopped.generation,
            pc: stopped.pc,
            address: stopped.address,
            place: stopped.place.clone(),
            reason: stopped.reason.clone(),
            thread: stopped.thread,
        }
    }
}

/// A thread at a stop, as Frames heads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadView {
    /// Its id (the kernel's thread id under gdbserver).
    pub id: u64,
    /// Its name, if the stub gives it.
    pub name: Option<String>,
    /// The stop's own thread, or held with the program.
    pub state: ThreadState,
}

impl From<&Thread> for ThreadView {
    fn from(thread: &Thread) -> Self {
        Self {
            id: thread.id,
            name: thread.name.clone(),
            state: thread.state,
        }
    }
}

/// A thread's frames as read at a stop: as listed, and as the values'
/// panels know them; or why they did not read.
#[derive(Clone, Debug)]
struct ThreadFrames {
    generation: u64,
    read: Result<(Vec<FrameView>, Vec<FrameKey>), String>,
}

/// A frame as Frames lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameView {
    /// Its live pc (frame 0's the thread's; a caller's a return address).
    pub pc: u64,
    /// The pc's static address, if in the binary.
    pub address: Option<u64>,
    /// The static address of the call instruction a caller frame is at
    /// (the instruction before its return address); frame 0's pc itself.
    pub call: Option<u64>,
    /// The binary's function holding it: its entry.
    pub function: Option<u64>,
    /// That function's name, or the symbol outside the binary.
    pub name: Option<String>,
    /// Outside the binary: the pc named by its module's symbols
    /// (`read+0x9d`), if known.
    pub symbol: Option<String>,
    /// The module its pc is in (a path), if known.
    pub module: Option<String>,
    /// How it was unwound.
    pub how: How,
}

impl FrameView {
    /// Its place: `count_request+2Ch` in the binary, `libc.so.6!read`
    /// outside it, else the live pc.
    pub fn label(&self) -> String {
        let Some(address) = self.address else {
            let module = self.module.as_deref().map(file_name);
            return match (module, self.symbol.as_deref().map(offsets_written)) {
                (Some(module), Some(symbol)) => format!("{module}!{symbol}"),
                (Some(module), None) => format!("{module}!{:X}", self.pc),
                (None, Some(symbol)) => symbol,
                (None, None) => format!("{:X}", self.pc),
            };
        };
        match (&self.name, self.function) {
            (Some(name), Some(entry)) if address > entry => {
                format!("{name}+{:X}h", address - entry)
            }
            (Some(name), _) => name.clone(),
            (None, _) => format!("{address:X}"),
        }
    }

    /// Whether its pc is in the project's binary.
    pub const fn in_binary(&self) -> bool {
        self.address.is_some()
    }

    /// How it was unwound, in words.
    pub const fn how_text(&self) -> &'static str {
        match self.how {
            How::Registers => "registers",
            How::Cfi => "CFI",
            How::Analysis => "stack offsets",
            How::FramePointer => "frame pointer",
        }
    }
}

/// The last component of a path.
fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// `text` (a place the debugger names, `read+0x9d in libc.so.6`) with its
/// offsets written binbun's way (`read+9Dh in libc.so.6`).
pub fn offsets_written(text: &str) -> String {
    let mut written = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("+0x") {
        let (before, after) = rest.split_at(at);
        written.push_str(before);
        let hex = after.strip_prefix("+0x").unwrap_or_default();
        let end = hex
            .find(|c: char| !c.is_ascii_hexdigit())
            .unwrap_or(hex.len());
        let (digits, tail) = hex.split_at(end);
        if let Ok(offset) = u64::from_str_radix(digits, 16) {
            let _ = write!(written, "+{offset:X}h");
        } else {
            written.push_str("+0x");
            written.push_str(digits);
        }
        rest = tail;
    }
    written.push_str(rest);
    written
}

/// A breakpoint's glyph: its state, as `ui::breakpoint` draws it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Glyph {
    /// Set and bound: a filled dot.
    Enabled,
    /// Kept but off: a ring.
    Disabled,
    /// Stopping only when its condition holds: a filled dot with an `=`
    /// punched in it.
    Conditional,
    /// Bound to no instruction (its module not loaded, another build of
    /// it, a C line with no instruction): a ring struck through, in the
    /// muted text, not the red.
    Unbound,
    /// Set while the target refuses changes as it runs, written at the
    /// next stop: a dashed ring.
    Pending,
}

impl Glyph {
    /// Every state, as the gallery shows them.
    pub const ALL: [Self; 5] = [
        Self::Enabled,
        Self::Disabled,
        Self::Conditional,
        Self::Unbound,
        Self::Pending,
    ];
}

/// A breakpoint as the views draw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakpointView {
    /// Its id (the session's).
    pub id: u64,
    /// Its static addresses (a C line's entry instructions, or one).
    pub addresses: Vec<u64>,
    /// The C line it was set on: its function's entry, the view of the C
    /// it was set in (a line number is its view's) and the line (from 0).
    pub line: Option<(u64, Assumptions, usize)>,
    /// Its glyph.
    pub glyph: Glyph,
    /// Why it is unbound, if it is.
    pub reason: Option<String>,
    /// How many times the program stopped at it.
    pub hits: u64,
}

impl From<&Breakpoint> for BreakpointView {
    fn from(breakpoint: &Breakpoint) -> Self {
        let (glyph, reason) = match (&breakpoint.binding, breakpoint.enabled) {
            (_, false) => (Glyph::Disabled, None),
            (Binding::Unbound(why), true) => (Glyph::Unbound, Some(why.clone())),
            (Binding::Idle | Binding::Bound, true) => (Glyph::Enabled, None),
        };
        Self {
            id: breakpoint.id,
            addresses: breakpoint.addresses.clone(),
            line: breakpoint.line.map(
                |LineRef {
                     function,
                     assume: view,
                     line,
                 }| (function, view, line),
            ),
            glyph,
            reason,
            hits: breakpoint.hits,
        }
    }
}

/// What a request sent was, for its reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    /// A launch (Run…, F9, Restart).
    Launch,
    /// A connection (Connect…).
    Connect,
    /// The frames at stop `.0`.
    Frames(u64),
    /// Thread `.1`'s frames at stop `.0` (another thread than the stop's).
    ThreadFrames(u64, u64),
    /// The threads at stop `.0`.
    Threads(u64),
    /// The modules at stop `.0`.
    Modules(u64),
    /// Anything else (run control, breakpoints, configurations).
    Other,
}

impl Sent {
    /// What `request` is.
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "every other request is answered alike"
    )]
    pub const fn of(request: &Request) -> Self {
        match request {
            Request::Launch { .. } | Request::Restart { .. } => Self::Launch,
            Request::Connect { .. } => Self::Connect,
            Request::Read {
                generation,
                read: Read::Frames { thread: None, .. },
            } => Self::Frames(*generation),
            Request::Read {
                generation,
                read:
                    Read::Frames {
                        thread: Some(thread),
                        ..
                    },
            } => Self::ThreadFrames(*generation, *thread),
            Request::Read {
                generation,
                read: Read::Threads,
            } => Self::Threads(*generation),
            Request::Read {
                generation,
                read: Read::Modules,
            } => Self::Modules(*generation),
            _ => Self::Other,
        }
    }
}

/// What folding an event changed, for the window to act on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fold {
    /// Nothing the window acts on (redraw only).
    Changed,
    /// A program started (launched, or connected to).
    Started,
    /// The program stopped: read its frames ([`DebugView::frames_request`]),
    /// move the synced panes to [`DebugView::pc_address`].
    Stopped,
    /// The program resumed.
    Running,
    /// The stop's frames came: a stop outside the binary now has a place
    /// in it.
    Frames,
    /// Another thread's frames came (its header opened in Frames).
    ThreadFrames,
    /// The program ended (exited, killed, terminated, detached, lost).
    Ended,
    /// A request was refused: what it was and why.
    Refused(Sent, String),
}

/// The person's debugging session as the window shows it.
#[derive(Clone, Debug, Default)]
pub struct DebugView {
    /// Where the session is.
    pub state: DebugState,
    /// The program started last, if one did.
    pub started: Option<Arc<Started>>,
    /// The stop, while stopped.
    pub stop: Option<StopView>,
    /// The last stop's frames, innermost first: read at each stop, kept
    /// (greyed: [`Self::frames_live`]) while running, after the end and
    /// until the next stop's replace them; cleared by a new run.
    /// Another thread's while one of its frames is selected.
    pub frames: Vec<FrameView>,
    /// The generation of the stop [`Self::frames`] were read at.
    pub frames_generation: Option<u64>,
    /// The thread [`Self::frames`] were read on (the stop's, or the one
    /// selected), if known: the one the panels read and the steps step.
    pub frames_thread: Option<u64>,
    /// The frame the views show (0, the innermost).
    pub selected_frame: usize,
    /// The threads at the last stop (`Read::Threads`), as the stub lists
    /// them; kept as the frames are.
    pub threads: Vec<ThreadView>,
    /// Each thread's frames read at a stop, by id: the stop's thread's,
    /// and those of the others opened in Frames.
    thread_frames: HashMap<u64, ThreadFrames>,
    /// Each thread's number in this run, as first seen (the program's
    /// own thread 1).
    numbers: HashMap<u64, usize>,
    /// The breakpoints, in the order set.
    pub breakpoints: Vec<BreakpointView>,
    /// The Modules panel's reads and the modules it opened.
    pub modules: Modules,
    /// The Variables, Registers and Stack panels' reads, what changed and
    /// what they opened.
    pub values: Values,
    /// Whether the ended session's chip was closed.
    pub dismissed: bool,
    /// The step sent last, as [`step_title`] calls it: the chip names a
    /// step's stop by it.
    stepped: Option<&'static str>,
    /// The requests sent and not answered yet, by number.
    sent: HashMap<u64, Sent>,
}

impl DebugView {
    /// Folds one of the debugger's events in.
    pub fn apply(&mut self, debug: &Debug) -> Fold {
        match debug {
            Debug::State(state) => self.apply_state(state),
            Debug::Started(started) => {
                self.started = Some(Arc::clone(started));
                Fold::Started
            }
            Debug::Breakpoints(breakpoints) => {
                self.breakpoints = breakpoints.iter().map(BreakpointView::from).collect();
                Fold::Changed
            }
            Debug::Reply { request, result } => {
                if let Some((generation, pending)) = self.values.take(*request) {
                    return self.values_replied(generation, &pending, result);
                }
                let sent = self.sent.remove(request).unwrap_or(Sent::Other);
                match (sent, result) {
                    (Sent::Frames(generation), Ok(Reply::Frames(frames))) => {
                        if self.stop.as_ref().map(|stop| stop.generation) != Some(generation) {
                            return Fold::Changed;
                        }
                        self.frames = frames.iter().map(frame_view).collect();
                        self.values.frames(generation, frames);
                        self.frames_generation = Some(generation);
                        self.frames_thread = self.stop.as_ref().and_then(|stop| stop.thread);
                        self.selected_frame = 0;
                        self.thread_frames
                            .retain(|_, read| read.generation == generation);
                        if let Some(thread) = self.frames_thread {
                            let keys = frames.iter().map(FrameKey::from).collect();
                            self.thread_frames.insert(
                                thread,
                                ThreadFrames {
                                    generation,
                                    read: Ok((self.frames.clone(), keys)),
                                },
                            );
                        }
                        Fold::Frames
                    }
                    (Sent::ThreadFrames(generation, thread), result) => {
                        if self.stop.as_ref().map(|stop| stop.generation) != Some(generation) {
                            return Fold::Changed;
                        }
                        let (read, fold) = match result {
                            Ok(Reply::Frames(frames)) => (
                                Ok((
                                    frames.iter().map(frame_view).collect(),
                                    frames.iter().map(FrameKey::from).collect(),
                                )),
                                Fold::ThreadFrames,
                            ),
                            Ok(_) => return Fold::Changed,
                            Err(why) => (Err(why.clone()), Fold::Changed),
                        };
                        self.thread_frames
                            .insert(thread, ThreadFrames { generation, read });
                        fold
                    }
                    (Sent::Threads(generation), Ok(Reply::Threads(threads))) => {
                        if self.stop.as_ref().map(|stop| stop.generation) == Some(generation) {
                            self.threads = threads.iter().map(ThreadView::from).collect();
                            for thread in threads.iter() {
                                self.number(thread.id);
                            }
                        }
                        Fold::Changed
                    }
                    (Sent::Modules(generation), result) => {
                        self.modules.replied(generation, result);
                        Fold::Changed
                    }
                    (Sent::Frames(_) | Sent::Threads(_), _) | (_, Ok(_)) => Fold::Changed,
                    (sent, Err(why)) => Fold::Refused(sent, why.clone()),
                }
            }
        }
    }

    /// Numbers thread `id`, if it is not yet: the program's own thread
    /// (its id the process's) 1, the others in the order seen.
    fn number(&mut self, id: u64) {
        if self.numbers.is_empty()
            && let Some(pid) = self.started.as_ref().and_then(|started| started.pid)
        {
            self.numbers.insert(pid, 1);
        }
        let next = self.numbers.len() + 1;
        self.numbers.entry(id).or_insert(next);
    }

    /// Thread `id`'s number in this run (as `Thread 2` names it), if seen.
    pub fn thread_number(&self, id: u64) -> Option<usize> {
        self.numbers.get(&id).copied()
    }

    /// Thread `id` as said in a sentence: `thread 2`, else by its id.
    fn thread_said(&self, id: u64) -> String {
        match self.thread_number(id) {
            Some(number) => format!("thread {number}"),
            None => format!("thread {id}"),
        }
    }

    fn apply_state(&mut self, state: &State) -> Fold {
        let (next, fold) = match state {
            State::Idle => (DebugState::Idle, Fold::Changed),
            State::Starting => {
                self.dismissed = false;
                self.frames.clear();
                self.frames_generation = None;
                self.frames_thread = None;
                self.selected_frame = 0;
                self.threads.clear();
                self.thread_frames.clear();
                self.numbers.clear();
                self.modules.forget();
                self.values.started();
                (DebugState::Starting, Fold::Changed)
            }
            State::Running => (DebugState::Running, Fold::Running),
            State::Stopped(stopped) => {
                self.stop = Some(StopView::from(&**stopped));
                if let Some(thread) = stopped.thread {
                    self.number(thread);
                }
                self.values.stopped(stopped.generation);
                self.state = DebugState::Stopped;
                return Fold::Stopped;
            }
            State::Exited { code } => (DebugState::Exited(*code), Fold::Ended),
            State::Killed { signal } => (
                DebugState::Killed(signal_name(signal.name.as_deref(), signal.number)),
                Fold::Ended,
            ),
            State::Terminated => (DebugState::Terminated, Fold::Ended),
            State::Detached => (DebugState::Detached, Fold::Ended),
            State::Lost(why) => (DebugState::Lost(why.clone()), Fold::Ended),
            State::Failed(why) => {
                self.dismissed = false;
                (DebugState::Failed(why.clone()), Fold::Ended)
            }
        };
        self.state = next;
        self.stop = None;
        fold
    }

    /// Whether [`Self::frames`] are the stop's now (else the last stop's,
    /// shown greyed).
    pub fn frames_live(&self) -> bool {
        self.stop
            .as_ref()
            .is_some_and(|stop| Some(stop.generation) == self.frames_generation)
    }

    /// The frames, if they are the stop's now.
    fn live_frames(&self) -> &[FrameView] {
        if self.frames_live() {
            &self.frames
        } else {
            &[]
        }
    }

    /// Whether another thread than the stop's is selected (one of its
    /// frames, in Frames).
    fn other_thread(&self) -> bool {
        self.frames_thread.is_some()
            && self.frames_thread != self.stop.as_ref().and_then(|stop| stop.thread)
    }

    /// The stop's thread's frames (the last stop's while not stopped):
    /// [`Self::frames`], unless another thread is selected.
    fn stop_frames(&self) -> &[FrameView] {
        if !self.other_thread() {
            return &self.frames;
        }
        self.stop
            .as_ref()
            .and_then(|stop| stop.thread)
            .and_then(|thread| self.frames_of(thread))
            .and_then(Result::ok)
            .unwrap_or(&[])
    }

    /// Thread `thread`'s frames read at the frames' stop, or why they did
    /// not read; none if they were not read.
    pub fn frames_of(&self, thread: u64) -> Option<Result<&[FrameView], &str>> {
        if Some(thread) == self.frames_thread {
            return Some(Ok(&self.frames));
        }
        let read = self.thread_frames.get(&thread)?;
        if Some(read.generation) != self.frames_generation {
            return None;
        }
        Some(match &read.read {
            Ok((frames, _)) => Ok(frames),
            Err(why) => Err(why),
        })
    }

    /// Every frame read at the frames' stop, of every thread read.
    pub fn all_frames(&self) -> impl Iterator<Item = &FrameView> {
        let generation = self.frames_generation;
        self.frames.iter().chain(
            self.thread_frames
                .iter()
                .filter(move |(thread, read)| {
                    Some(**thread) != self.frames_thread && Some(read.generation) == generation
                })
                .filter_map(|(_, read)| read.read.as_ref().ok())
                .flat_map(|(frames, _)| frames),
        )
    }

    /// Sends `request` by `send` (the debugger's, giving its number), noted
    /// for its reply; a pause marks the state `Pausing` until the stop.
    pub fn send(&mut self, request: Request, send: impl FnOnce(Request) -> u64) {
        let kind = Sent::of(&request);
        if matches!(request, Request::Pause) && self.state == DebugState::Running {
            self.state = DebugState::Pausing;
        }
        if matches!(kind, Sent::Launch | Sent::Connect) {
            self.dismissed = false;
        }
        // Only a step stops for `Reason::Step`: the last one sent named it.
        if let Some(title) = step_title(&request) {
            self.stepped = Some(title);
        }
        let number = send(request);
        self.sent.insert(number, kind);
    }

    /// The read of the stop's frames, if the program is stopped.
    pub fn frames_request(&self) -> Option<Request> {
        self.stop.as_ref().map(|stop| Request::Read {
            generation: stop.generation,
            read: Read::Frames {
                thread: None,
                limit: FRAMES,
            },
        })
    }

    /// The read of the stop's threads, if the program is stopped.
    pub fn threads_request(&self) -> Option<Request> {
        self.stop.as_ref().map(|stop| Request::Read {
            generation: stop.generation,
            read: Read::Threads,
        })
    }

    /// The read of another thread's frames at the stop, unless they are
    /// read or asked (the stop's own thread's come with the stop).
    pub fn thread_frames_request(&self, thread: u64) -> Option<Request> {
        let stop = self.stop.as_ref()?;
        if stop.thread == Some(thread)
            || self
                .thread_frames
                .get(&thread)
                .is_some_and(|read| read.generation == stop.generation)
            || self
                .sent
                .values()
                .any(|sent| *sent == Sent::ThreadFrames(stop.generation, thread))
        {
            return None;
        }
        Some(Request::Read {
            generation: stop.generation,
            read: Read::Frames {
                thread: Some(thread),
                limit: FRAMES,
            },
        })
    }

    /// Fills each caller frame's call instruction, in every thread's
    /// frames: `call_before(address)` is the static address of the
    /// instruction ending at `address` (a return address), if one does.
    pub fn locate_calls(&mut self, call_before: impl Fn(u64) -> Option<u64>) {
        let lists = std::iter::once(&mut self.frames).chain(
            self.thread_frames
                .values_mut()
                .filter_map(|read| read.read.as_mut().ok())
                .map(|(frames, _)| frames),
        );
        for frames in lists {
            for (index, frame) in frames.iter_mut().enumerate() {
                frame.call = match (index, frame.address) {
                    (_, None) => None,
                    (0, Some(address)) => Some(address),
                    (_, Some(address)) => call_before(address).or(Some(address)),
                };
            }
        }
    }

    /// The static address the views show the stop at: the stop's own,
    /// else the call of the innermost frame inside the binary (a stop in
    /// the loader or libc).
    pub fn pc_address(&self) -> Option<u64> {
        let stop = self.stop.as_ref()?;
        if !self.frames_live() {
            return stop.address;
        }
        stop.address.or_else(|| place_of(self.stop_frames(), 0))
    }

    /// The static address of the caller line, if one is drawn: the
    /// selected caller frame's call instruction, another thread's frame's
    /// place, or, at a stop outside the binary with the innermost frame
    /// selected, the innermost frame inside it.
    pub fn frame_line(&self) -> Option<u64> {
        let stop = self.stop.as_ref()?;
        if self.selected_frame > 0 || self.other_thread() {
            return place_of(self.live_frames(), self.selected_frame);
        }
        if stop.address.is_none() {
            return self.pc_address();
        }
        None
    }

    /// The static address the views move to for frame `index` of the
    /// selected thread, if it is in the binary; `index` selected. Nothing
    /// while the frames are not the stop's now.
    pub fn select_frame(&mut self, index: usize) -> Option<u64> {
        if index >= self.live_frames().len() {
            return None;
        }
        self.selected_frame = index;
        if index == 0 && !self.other_thread() {
            return self.pc_address();
        }
        place_of(&self.frames, index)
    }

    /// Selects frame `index` of thread `thread` (none: the selected
    /// thread's): another thread's frames, read, become
    /// [`Self::frames`], the panels reading its frame and the steps
    /// stepping it. The static address the views move to, as
    /// [`Self::select_frame`].
    pub fn select_thread_frame(&mut self, thread: Option<u64>, index: usize) -> Option<u64> {
        if let Some(thread) = thread.filter(|&thread| Some(thread) != self.frames_thread) {
            if !self.frames_live() {
                return None;
            }
            let Some(ThreadFrames {
                generation,
                read: Ok((frames, keys)),
            }) = self.thread_frames.get(&thread)
            else {
                return None;
            };
            if Some(*generation) != self.frames_generation || index >= frames.len() {
                return None;
            }
            self.frames = frames.clone();
            self.values.select_thread(keys.clone());
            self.frames_thread = Some(thread);
        }
        self.select_frame(index)
    }

    /// The thread the steps step: the selected one, while the frames are
    /// the stop's; else none (the one that stopped).
    pub fn step_thread(&self) -> Option<u64> {
        self.frames_thread.filter(|_| self.frames_live())
    }

    /// The selected thread as the steps' tooltips name it (`thread 2`),
    /// where it is not the one that stopped.
    pub fn step_thread_said(&self) -> Option<String> {
        let thread = self.step_thread()?;
        self.other_thread().then(|| self.thread_said(thread))
    }

    /// The glyph of the breakpoint at static `address`, if one is set
    /// there (an instruction's, or one of a C line's entries).
    pub fn glyph_at(&self, address: u64) -> Option<Glyph> {
        self.breakpoint_at(address)
            .map(|breakpoint| breakpoint.glyph)
    }

    /// The breakpoint at static `address`, if one is set there.
    pub fn breakpoint_at(&self, address: u64) -> Option<&BreakpointView> {
        self.breakpoints
            .iter()
            .find(|breakpoint| breakpoint.addresses.contains(&address))
    }

    /// The breakpoint set on line `line` of the C in `view` of the
    /// function at `entry`.
    pub fn breakpoint_on_line(
        &self,
        entry: u64,
        view: Assumptions,
        line: usize,
    ) -> Option<&BreakpointView> {
        self.breakpoints
            .iter()
            .find(|breakpoint| breakpoint.line == Some((entry, view, line)))
    }

    /// The glyph of the breakpoint set on line `line` of the C in `view`
    /// of the function at `entry`.
    pub fn glyph_on_line(&self, entry: u64, view: Assumptions, line: usize) -> Option<Glyph> {
        self.breakpoint_on_line(entry, view, line)
            .map(|breakpoint| breakpoint.glyph)
    }

    /// Toggles a breakpoint at static `address`: removes the one there (an
    /// instruction's, or a C line's that binds it), else adds one.
    pub fn toggle_at(&self, address: u64) -> Request {
        match self.breakpoint_at(address) {
            Some(breakpoint) => Request::RemoveBreakpoint(breakpoint.id),
            None => Request::AddBreakpoint(address),
        }
    }

    /// Toggles the breakpoint on line `line` (from 0) of `function`'s
    /// document in `view`, the function's entry at `entry`.
    pub fn toggle_line(
        &self,
        function: FunctionId,
        entry: u64,
        view: Assumptions,
        line: usize,
    ) -> Request {
        match self.breakpoint_on_line(entry, view, line) {
            Some(breakpoint) => Request::RemoveBreakpoint(breakpoint.id),
            None => Request::AddLineBreakpoint {
                function,
                assume: view,
                line,
            },
        }
    }

    /// Whether the program was launched here (else connected to).
    pub fn launched(&self) -> bool {
        self.started.as_ref().is_none_or(|started| started.launched)
    }

    /// Whether the title bar shows the session: a program is there, or
    /// its end is, not closed.
    pub fn shown(&self) -> bool {
        self.state.is_live() || (self.state.has_ended() && !self.dismissed)
    }

    /// Closes an ended session's chip.
    pub const fn dismiss(&mut self) {
        self.dismissed = true;
    }

    /// The state chip, while the title bar shows the session.
    pub fn chip(&self) -> Option<Chip> {
        if !self.shown() {
            return None;
        }
        let chip = |text: String, tone, icon| Chip { text, tone, icon };
        Some(match &self.state {
            DebugState::Idle => return None,
            DebugState::Starting => chip("Starting…".into(), Tone::Info, ChipIcon::Busy),
            DebugState::Running => chip("Running".into(), Tone::Info, ChipIcon::Running),
            DebugState::Pausing => chip("Pausing…".into(), Tone::Info, ChipIcon::Busy),
            DebugState::Stopped => self.stop_chip()?,
            DebugState::Exited(code) => {
                chip(format!("Exited · {code}"), Tone::Muted, ChipIcon::Ended)
            }
            DebugState::Killed(signal) => {
                chip(format!("Killed by {signal}"), Tone::Error, ChipIcon::Ended)
            }
            DebugState::Terminated => chip("Terminated".into(), Tone::Muted, ChipIcon::Ended),
            DebugState::Detached => chip("Detached".into(), Tone::Muted, ChipIcon::Ended),
            DebugState::Lost(_) => chip("Stub lost".into(), Tone::Error, ChipIcon::Lost),
            DebugState::Failed(_) => chip("Failed to start".into(), Tone::Error, ChipIcon::Lost),
        })
    }

    fn stop_chip(&self) -> Option<Chip> {
        let stop = self.stop.as_ref()?;
        let (text, tone, icon) = match &stop.reason {
            Reason::Entry => ("Entry".to_owned(), Tone::Muted, ChipIcon::Stopped),
            Reason::Breakpoint { id } => {
                let hits = self
                    .breakpoints
                    .iter()
                    .find(|breakpoint| breakpoint.id == *id)
                    .map_or(0, |breakpoint| breakpoint.hits);
                (
                    format!("Breakpoint {id} · hit {hits}"),
                    Tone::Muted,
                    ChipIcon::Stopped,
                )
            }
            Reason::Step => (
                self.stepped.unwrap_or("Step").to_owned(),
                Tone::Muted,
                ChipIcon::Stopped,
            ),
            Reason::Cursor => ("Step".to_owned(), Tone::Muted, ChipIcon::Stopped),
            Reason::Pause => ("Paused".to_owned(), Tone::Muted, ChipIcon::Stopped),
            Reason::Signal { signal, fault } => {
                let name = signal_name(signal.name.as_deref(), signal.number);
                match fault {
                    Some(fault) => (
                        format!("{name} at {:#x}", fault.address),
                        Tone::Error,
                        ChipIcon::Signal,
                    ),
                    None if is_fault(&name) => (name, Tone::Error, ChipIcon::Signal),
                    None => (name, Tone::Warning, ChipIcon::Signal),
                }
            }
        };
        let text = match &stop.place {
            Some(place) => format!("{text} · {}", offsets_written(place)),
            None => text,
        };
        // A thread other than the program's own is named.
        let text = match stop.thread {
            Some(thread) if self.thread_number(thread).is_some_and(|number| number > 1) => {
                format!("{text} · {}", self.thread_said(thread))
            }
            _ => text,
        };
        Some(Chip { text, tone, icon })
    }

    /// The chip's tooltip: the program and its argv, then the full place
    /// (`c_line`, the stop's C line where the window knows it).
    pub fn tooltip(&self, c_line: Option<&str>) -> String {
        let mut lines = Vec::new();
        if let Some(started) = &self.started {
            let mut argv = vec![quote(&started.program)];
            argv.extend(started.args.iter().map(|arg| quote(arg)));
            lines.push(argv.join(" "));
        }
        if let DebugState::Lost(why) | DebugState::Failed(why) = &self.state {
            lines.push(why.clone());
        }
        if let Some(stop) = &self.stop {
            let mut place = Vec::new();
            let frames = self.stop_frames();
            match (frames.first(), &stop.place) {
                (_, Some(outside)) => place.push(offsets_written(outside)),
                (Some(frame), None) => place.push(frame.label()),
                (None, None) => place.push(format!("{:X}", stop.address.unwrap_or(stop.pc))),
            }
            if let Some(line) = c_line {
                place.push(line.to_owned());
            }
            if let Some(module) = frames.first().and_then(|frame| frame.module.as_deref()) {
                place.push(file_name(module).to_owned());
            }
            if let Some(thread) = stop.thread {
                place.push(match self.thread_number(thread) {
                    Some(number) => format!("thread {number} ({thread})"),
                    None => format!("thread {thread}"),
                });
            }
            lines.push(place.join(" · "));
        }
        lines.join("\n")
    }

    /// Whether `control` can be used now, else why not.
    ///
    /// # Errors
    ///
    /// Why the state refuses it (§5.2's table), or that debugging needs
    /// Linux.
    pub fn allows(&self, control: Control) -> Result<(), &'static str> {
        self.refusal(control)
            .map_or(Ok(()), |refusal| Err(refusal.text()))
    }

    /// Why the state refuses `control`, if it does.
    fn refusal(&self, control: Control) -> Option<Refusal> {
        let linux = cfg!(target_os = "linux");
        allows(&self.state, self.launched(), linux, control).err()
    }

    /// What the state allows, for the commands.
    pub fn allowed(&self) -> Allowed {
        Allowed {
            refusals: Control::ALL.map(|control| self.refusal(control)),
            go: self.go_control(),
        }
    }

    /// The control Continue's place shows: Run while no program is
    /// there, else Continue or (running) Pause.
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "the states not named have no program"
    )]
    pub const fn go_control(&self) -> Control {
        match self.state {
            DebugState::Running | DebugState::Pausing => Control::Pause,
            DebugState::Starting | DebugState::Stopped => Control::Continue,
            _ => Control::Run,
        }
    }
}

/// What `control` can do in `state` (a program `launched` here, else
/// connected to; on `linux`).
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "the states not named in an arm have no program, or ended"
)]
fn allows(
    state: &DebugState,
    launched: bool,
    linux: bool,
    control: Control,
) -> Result<(), Refusal> {
    if !linux {
        return Err(Refusal::NeedsLinux);
    }
    let stopped = *state == DebugState::Stopped;
    let live = state.is_live();
    match control {
        Control::Run | Control::Connect | Control::ToggleBreakpoint => Ok(()),
        Control::Continue
        | Control::StepInto
        | Control::StepOver
        | Control::StepOut
        | Control::RunToCursor => match state {
            DebugState::Stopped => Ok(()),
            DebugState::Running => Err(Refusal::Running),
            DebugState::Starting => Err(Refusal::Starting),
            DebugState::Pausing => Err(Refusal::Pausing),
            _ => Err(Refusal::NoProgram),
        },
        Control::Pause => match state {
            DebugState::Running => Ok(()),
            DebugState::Stopped => Err(Refusal::Stopped),
            DebugState::Starting => Err(Refusal::Starting),
            DebugState::Pausing => Err(Refusal::Pausing),
            _ => Err(Refusal::NoProgram),
        },
        Control::Terminate if !launched && live => Err(Refusal::Connected),
        Control::Terminate => match state {
            DebugState::Starting | DebugState::Running | DebugState::Pausing => Ok(()),
            _ if stopped => Ok(()),
            _ => Err(Refusal::NoProgram),
        },
        Control::Detach if launched && live => Err(Refusal::NotConnected),
        Control::Detach => match state {
            DebugState::Running | DebugState::Pausing | DebugState::Stopped => Ok(()),
            DebugState::Starting => Err(Refusal::Starting),
            _ => Err(Refusal::NoProgram),
        },
        Control::Restart => match state {
            _ if !launched => Err(Refusal::NotLaunched),
            DebugState::Idle | DebugState::Failed(_) => Err(Refusal::NoProgram),
            DebugState::Lost(_) => Err(Refusal::StubLost),
            DebugState::Starting => Err(Refusal::Starting),
            DebugState::Running | DebugState::Pausing => Err(Refusal::Running),
            _ => Ok(()),
        },
    }
}

/// A signal's name, else its number.
fn signal_name(name: Option<&str>, number: u8) -> String {
    name.map_or_else(|| format!("signal {number}"), str::to_owned)
}

/// Whether the signal is a fault's (the machine's, not the program's own).
fn is_fault(name: &str) -> bool {
    matches!(name, "SIGSEGV" | "SIGBUS" | "SIGFPE" | "SIGILL" | "SIGTRAP")
}

/// The static address the views show frame `index` of `frames` at: a
/// caller's call, the innermost frame's pc, or for an innermost frame
/// outside the binary the innermost frame inside it.
fn place_of(frames: &[FrameView], index: usize) -> Option<u64> {
    let frame = frames.get(index)?;
    if index == 0 && !frame.in_binary() {
        return frames
            .iter()
            .find(|frame| frame.in_binary())
            .and_then(|frame| frame.call.or(frame.address));
    }
    frame.call.or(frame.address)
}

/// A frame as listed.
fn frame_view(frame: &Frame) -> FrameView {
    FrameView {
        pc: frame.pc,
        address: frame.address,
        call: frame.address,
        function: frame.function,
        name: frame.name.clone(),
        symbol: frame.symbol.clone(),
        module: frame.module.clone(),
        how: frame.how,
    }
}

/// `word` as a POSIX shell would read it back.
pub fn quote(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"%+,-./:=@_^".contains(&byte));
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// `text` split into arguments as a POSIX shell splits words: blanks
/// separate, `'…'` keeps everything, `"…"` keeps all but `\` before `$`,
/// `` ` ``, `"`, `\` and a newline, and `\` outside quotes keeps the next
/// character. Nothing is expanded.
///
/// # Errors
///
/// A quote is not closed, or the text ends in a lone `\`.
pub fn split_args(text: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\n' => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            '\\' => {
                in_word = true;
                match chars.next() {
                    Some('\n') => {}
                    Some(next) => word.push(next),
                    None => return Err("the arguments end in a lone \\".to_owned()),
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(next) => word.push(next),
                        None => return Err("a ' is not closed".to_owned()),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(next @ ('$' | '`' | '"' | '\\')) => word.push(next),
                            Some('\n') => {}
                            Some(next) => {
                                word.push('\\');
                                word.push(next);
                            }
                            None => return Err("a \" is not closed".to_owned()),
                        },
                        Some(next) => word.push(next),
                        None => return Err("a \" is not closed".to_owned()),
                    }
                }
            }
            c => {
                in_word = true;
                word.push(c);
            }
        }
    }
    if in_word {
        words.push(word);
    }
    Ok(words)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debug_values::Shown;
    use binbun_semantics::core::Id as _;
    use binbun_session::debugger::{Fault, ModuleId, RunConfig, Signal};

    fn stopped(reason: Reason, address: Option<u64>, place: Option<&str>) -> Debug {
        stopped_at(7, reason, address, place)
    }

    fn stopped_at(
        generation: u64,
        reason: Reason,
        address: Option<u64>,
        place: Option<&str>,
    ) -> Debug {
        Debug::State(State::Stopped(Arc::new(Stopped {
            generation,
            thread: Some(1),
            pc: 0x5555_5555_54ed,
            address,
            place: place.map(str::to_owned),
            reason,
        })))
    }

    fn breakpoint(id: u64, addresses: &[u64], enabled: bool, binding: Binding) -> Breakpoint {
        Breakpoint {
            id,
            module: ModuleId {
                name: "debuggee".into(),
                build_id: None,
            },
            addresses: addresses.to_vec(),
            line: None,
            enabled,
            binding,
            hits: 3,
        }
    }

    fn launched(view: &mut DebugView, launched: bool) {
        view.apply(&Debug::Started(Arc::new(Started {
            program: "/bin/debuggee".into(),
            args: vec!["values".into()],
            pid: Some(1),
            launched,
        })));
    }

    fn chip(view: &DebugView) -> (String, Tone) {
        let chip = view.chip().expect("a chip");
        (chip.text, chip.tone)
    }

    fn enabled(view: &DebugView) -> Vec<Control> {
        Control::ALL
            .into_iter()
            .filter(|&control| allows(&view.state, view.launched(), true, control).is_ok())
            .collect()
    }

    const ALWAYS: [Control; 3] = [Control::Run, Control::Connect, Control::ToggleBreakpoint];

    fn with(extra: &[Control]) -> Vec<Control> {
        let mut all = ALWAYS.to_vec();
        all.extend_from_slice(extra);
        all.sort_by_key(|control| *control as u8);
        all
    }

    fn sorted(mut controls: Vec<Control>) -> Vec<Control> {
        controls.sort_by_key(|control| *control as u8);
        controls
    }

    #[test]
    fn idle_shows_no_chip_and_allows_running() {
        let view = DebugView::default();
        assert_eq!(view.chip(), None);
        assert_eq!(sorted(enabled(&view)), with(&[]));
        assert_eq!(view.go_control(), Control::Run);
    }

    #[test]
    fn starting_and_running_states() {
        let mut view = DebugView::default();
        launched(&mut view, true);
        view.apply(&Debug::State(State::Starting));
        assert_eq!(chip(&view), ("Starting…".into(), Tone::Info));
        assert_eq!(sorted(enabled(&view)), with(&[Control::Terminate]));

        assert_eq!(view.apply(&Debug::State(State::Running)), Fold::Running);
        assert_eq!(chip(&view), ("Running".into(), Tone::Info));
        assert_eq!(
            sorted(enabled(&view)),
            with(&[Control::Pause, Control::Terminate])
        );
        assert_eq!(view.go_control(), Control::Pause);

        view.send(Request::Pause, |_| 3);
        assert_eq!(view.state, DebugState::Pausing);
        assert_eq!(chip(&view).0, "Pausing…");
        assert_eq!(sorted(enabled(&view)), with(&[Control::Terminate]));
    }

    #[test]
    fn connected_programs_detach() {
        let mut view = DebugView::default();
        launched(&mut view, false);
        view.apply(&Debug::State(State::Running));
        assert_eq!(
            sorted(enabled(&view)),
            with(&[Control::Pause, Control::Detach])
        );
        view.apply(&stopped(Reason::Pause, Some(0x14ed), None));
        assert_eq!(
            sorted(enabled(&view)),
            with(&[
                Control::Continue,
                Control::StepInto,
                Control::StepOver,
                Control::StepOut,
                Control::RunToCursor,
                Control::Detach,
            ])
        );
        view.apply(&Debug::State(State::Detached));
        assert_eq!(chip(&view), ("Detached".into(), Tone::Muted));
        assert_eq!(sorted(enabled(&view)), with(&[]));
    }

    #[test]
    fn stopped_states_allow_everything() {
        let all = with(&[
            Control::Continue,
            Control::StepInto,
            Control::StepOver,
            Control::StepOut,
            Control::RunToCursor,
            Control::Restart,
            Control::Terminate,
        ]);
        let mut view = DebugView::default();
        launched(&mut view, true);
        view.apply(&Debug::Breakpoints(Arc::from([breakpoint(
            1,
            &[0x14ed],
            true,
            Binding::Bound,
        )])));
        let cases = [
            (Reason::Entry, "Entry", Tone::Muted),
            (
                Reason::Breakpoint { id: 1 },
                "Breakpoint 1 · hit 3",
                Tone::Muted,
            ),
            (Reason::Step, "Step", Tone::Muted),
            (Reason::Cursor, "Step", Tone::Muted),
            (Reason::Pause, "Paused", Tone::Muted),
            (
                Reason::Signal {
                    signal: Signal {
                        number: 14,
                        name: Some("SIGALRM".into()),
                    },
                    fault: None,
                },
                "SIGALRM",
                Tone::Warning,
            ),
            (
                Reason::Signal {
                    signal: Signal {
                        number: 11,
                        name: Some("SIGSEGV".into()),
                    },
                    fault: Some(Fault {
                        code: 1,
                        address: 0x10,
                    }),
                },
                "SIGSEGV at 0x10",
                Tone::Error,
            ),
        ];
        for (reason, text, tone) in cases {
            assert_eq!(
                view.apply(&stopped(reason, Some(0x14ed), None)),
                Fold::Stopped
            );
            assert_eq!(chip(&view), (text.to_owned(), tone));
            assert_eq!(sorted(enabled(&view)), all);
            assert_eq!(view.go_control(), Control::Continue);
        }
    }

    /// F7 and F8 step a statement where the focused pane shows C, an
    /// instruction elsewhere; the chip names a step's stop by the step
    /// sent last, reads and breakpoints between leaving it so.
    #[test]
    fn a_steps_stop_is_named_by_its_kind() {
        let mut view = DebugView::default();
        launched(&mut view, true);
        assert!(matches!(
            step_request(true, Some(Assumptions::ALL), None),
            Request::StepStatement {
                over: true,
                assume: Assumptions::ALL,
                thread: None
            }
        ));
        assert!(matches!(
            step_request(false, Some(Assumptions::ALL), None),
            Request::StepStatement { over: false, .. }
        ));
        assert!(matches!(
            step_request(true, None, Some(7)),
            Request::StepOver { thread: Some(7) }
        ));
        assert!(matches!(
            step_request(false, None, None),
            Request::StepInto { thread: None }
        ));
        let mut number = 0;
        let mut send = |view: &mut DebugView, request: Request| {
            view.send(request, |_| {
                number += 1;
                number
            });
        };
        view.apply(&stopped(Reason::Step, Some(0x14ed), None));
        assert_eq!(chip(&view).0, "Step");
        for (request, said) in [
            (
                step_request(true, Some(Assumptions::ALL), None),
                "Step Over (statement)",
            ),
            (
                step_request(false, Some(Assumptions::ALL), None),
                "Step Into (statement)",
            ),
            (step_request(true, None, None), "Step Over"),
            (step_request(false, None, None), "Step Into"),
            (Request::StepOut { thread: None }, "Step Out"),
        ] {
            send(&mut view, request);
            view.apply(&Debug::State(State::Running));
            view.apply(&stopped(Reason::Step, Some(0x14ed), None));
            // The stop's frames read, a breakpoint set: still the step's.
            let read = view.frames_request().unwrap();
            send(&mut view, read);
            send(&mut view, Request::AddBreakpoint(0x14ed));
            assert_eq!(chip(&view).0, said);
        }
    }

    #[test]
    fn ended_states_and_their_chip() {
        let mut view = DebugView::default();
        launched(&mut view, true);
        let cases = [
            (State::Exited { code: 3 }, "Exited · 3", Tone::Muted, true),
            (
                State::Killed {
                    signal: Signal {
                        number: 9,
                        name: Some("SIGKILL".into()),
                    },
                },
                "Killed by SIGKILL",
                Tone::Error,
                true,
            ),
            (State::Terminated, "Terminated", Tone::Muted, true),
            (State::Lost("gone".into()), "Stub lost", Tone::Error, false),
        ];
        for (state, text, tone, restarts) in cases {
            view.apply(&Debug::State(State::Starting));
            assert_eq!(view.apply(&Debug::State(state)), Fold::Ended);
            assert_eq!(chip(&view), (text.to_owned(), tone));
            let expected = if restarts {
                with(&[Control::Restart])
            } else {
                with(&[])
            };
            assert_eq!(sorted(enabled(&view)), expected);
            assert_eq!(view.go_control(), Control::Run);
        }
        view.dismiss();
        assert_eq!(view.chip(), None);
        view.send(Request::Restart { terminal: None }, |_| 9);
        view.apply(&Debug::State(State::Starting));
        assert_eq!(chip(&view).0, "Starting…");
    }

    #[test]
    fn off_linux_everything_is_disabled() {
        let view = DebugView::default();
        for control in [Control::Run, Control::Connect, Control::ToggleBreakpoint] {
            assert_eq!(
                allows(&view.state, true, false, control),
                Err(Refusal::NeedsLinux)
            );
        }
    }

    #[test]
    fn glyphs_by_address_and_line() {
        let mut view = DebugView::default();
        let mut line = breakpoint(2, &[0x14e0, 0x1510], true, Binding::Bound);
        line.line = Some(LineRef {
            function: 0x14cd,
            assume: Assumptions::ALL,
            line: 12,
        });
        view.apply(&Debug::Breakpoints(Arc::from([
            breakpoint(1, &[0x1400], false, Binding::Idle),
            line,
            breakpoint(3, &[0x1600], true, Binding::Unbound("not loaded".into())),
            breakpoint(4, &[0x1700], true, Binding::Idle),
        ])));
        assert_eq!(view.glyph_at(0x1400), Some(Glyph::Disabled));
        assert_eq!(view.glyph_at(0x1510), Some(Glyph::Enabled));
        assert_eq!(view.glyph_at(0x1600), Some(Glyph::Unbound));
        assert_eq!(view.glyph_at(0x1700), Some(Glyph::Enabled));
        assert_eq!(view.glyph_at(0x1401), None);
        assert_eq!(view.breakpoints[2].reason.as_deref(), Some("not loaded"));
        assert_eq!(
            view.glyph_on_line(0x14cd, Assumptions::ALL, 12),
            Some(Glyph::Enabled)
        );
        assert_eq!(view.glyph_on_line(0x14cd, Assumptions::ALL, 11), None);
        // A line number is its view's: line 12 under none is another.
        assert_eq!(view.glyph_on_line(0x14cd, Assumptions::NONE, 12), None);

        assert!(matches!(
            view.toggle_at(0x1510),
            Request::RemoveBreakpoint(2)
        ));
        assert!(matches!(
            view.toggle_at(0x1520),
            Request::AddBreakpoint(0x1520)
        ));
        let function = FunctionId::from_raw(0);
        assert!(matches!(
            view.toggle_line(function, 0x14cd, Assumptions::ALL, 12),
            Request::RemoveBreakpoint(2)
        ));
        assert!(matches!(
            view.toggle_line(function, 0x14cd, Assumptions::NONE, 12),
            Request::AddLineBreakpoint {
                assume: Assumptions::NONE,
                line: 12,
                ..
            }
        ));
    }

    fn frame(pc: u64, address: Option<u64>, name: &str, module: &str) -> Frame {
        let named = Some(name.to_owned());
        Frame {
            pc,
            address,
            function: address.map(|_| 0x14cd),
            name: address.and(named.clone()),
            symbol: if address.is_none() { named } else { None },
            cfa: 0,
            return_address: None,
            module: Some(module.into()),
            how: How::Cfi,
        }
    }

    #[test]
    fn a_stop_outside_the_binary_shows_its_innermost_frame_inside() {
        let mut view = DebugView::default();
        launched(&mut view, true);
        view.apply(&stopped(
            Reason::Pause,
            None,
            Some("read+0x9d in libc.so.6"),
        ));
        assert_eq!(chip(&view).0, "Paused · read+9Dh in libc.so.6");
        assert_eq!(view.pc_address(), None);
        let Some(Request::Read {
            generation: 7,
            read:
                Read::Frames {
                    thread: None,
                    limit: FRAMES,
                },
        }) = view.frames_request()
        else {
            panic!("a frames read at generation 7");
        };
        let read = view.frames_request().expect("stopped");
        view.send(read, |_| 5);
        let frames: Arc<[Frame]> = Arc::from([
            frame(0x7fff_f7e9_d1ad, None, "read", "/usr/lib/libc.so.6"),
            frame(
                0x7fff_f7e1_0000,
                None,
                "_IO_file_underflow",
                "/usr/lib/libc.so.6",
            ),
            frame(0x5555_5555_5531, Some(0x1531), "main", "/bin/debuggee"),
        ]);
        let fold = view.apply(&Debug::Reply {
            request: 5,
            result: Ok(Reply::Frames(frames)),
        });
        assert_eq!(fold, Fold::Frames);
        assert_eq!(view.pc_address(), Some(0x1531));
        view.locate_calls(|address| Some(address - 5));
        assert_eq!(view.pc_address(), Some(0x152c));
        assert_eq!(view.frame_line(), Some(0x152c));
        assert_eq!(view.frames[0].label(), "libc.so.6!read");
        assert_eq!(view.frames[2].label(), "main+64h");
        assert_eq!(view.select_frame(2), Some(0x152c));
        assert_eq!(view.selected_frame, 2);
    }

    #[test]
    fn a_stop_inside_the_binary_and_its_callers() {
        let mut view = DebugView::default();
        view.apply(&stopped(Reason::Step, Some(0x14ed), None));
        assert_eq!(view.pc_address(), Some(0x14ed));
        let read = view.frames_request().expect("stopped");
        view.send(read, |_| 1);
        view.apply(&Debug::Reply {
            request: 1,
            result: Ok(Reply::Frames(Arc::from([
                frame(
                    0x5555_5555_54ed,
                    Some(0x14ed),
                    "count_request",
                    "/bin/debuggee",
                ),
                frame(0x5555_5555_5531, Some(0x1531), "main", "/bin/debuggee"),
            ]))),
        });
        view.locate_calls(|address| Some(address - 5));
        assert_eq!(view.frame_line(), None);
        assert_eq!(view.select_frame(1), Some(0x152c));
        assert_eq!(view.frame_line(), Some(0x152c));
        assert_eq!(view.pc_address(), Some(0x14ed));
        // A reply for a stop gone is dropped.
        view.apply(&Debug::State(State::Running));
        assert_eq!(view.frames.len(), 2);
        assert!(!view.frames_live());
        assert_eq!(view.frame_line(), None);
        assert_eq!(view.select_frame(0), None);
        view.apply(&stopped_at(8, Reason::Step, Some(0x14f1), None));
        assert_eq!(view.frames.len(), 2);
        assert!(!view.frames_live());
        let read = Request::Read {
            generation: 6,
            read: Read::Frames {
                thread: None,
                limit: FRAMES,
            },
        };
        view.send(read, |_| 2);
        let fold = view.apply(&Debug::Reply {
            request: 2,
            result: Ok(Reply::Frames(Arc::from([]))),
        });
        assert_eq!(fold, Fold::Changed);
    }

    #[test]
    fn a_refused_launch_is_told() {
        let mut view = DebugView::default();
        let request = Request::Launch {
            config: RunConfig::new("values", "/bin/debuggee"),
            terminal: None,
        };
        view.send(request, |_| 4);
        let fold = view.apply(&Debug::Reply {
            request: 4,
            result: Err("gdbserver not found".into()),
        });
        assert_eq!(
            fold,
            Fold::Refused(Sent::Launch, "gdbserver not found".into())
        );
    }

    /// Frames of the threads fixture's two threads: main (thread 1) in
    /// `main_stop` and the worker (thread 2) in `worker_spin`, each on its
    /// own stack.
    fn thread_frames(thread: u64) -> Arc<[Frame]> {
        let at = |pc: u64, name: &str, cfa: u64| Frame {
            cfa,
            ..frame(pc, Some(pc - 0x5555_5555_4000), name, "/bin/threads")
        };
        if thread == 1 {
            Arc::from([
                at(0x5555_5555_51d0, "main_stop", 0x7ffd_0010),
                at(0x5555_5555_5260, "main", 0x7ffd_0050),
            ])
        } else {
            Arc::from([
                at(0x5555_5555_5190, "worker_spin", 0x7fff_f700_0010),
                at(0x5555_5555_51c0, "worker_main", 0x7fff_f700_0040),
            ])
        }
    }

    /// Stopped at `generation` by `thread` (`reason`), its frames and the
    /// threads read.
    fn threads_stopped(view: &mut DebugView, generation: u64, thread: u64, reason: Reason) {
        view.apply(&Debug::State(State::Stopped(Arc::new(Stopped {
            generation,
            thread: Some(thread),
            pc: thread_frames(thread)[0].pc,
            address: thread_frames(thread)[0].address,
            place: None,
            reason,
        }))));
        let number = generation * 100;
        view.send(view.frames_request().unwrap(), |_| number);
        view.apply(&Debug::Reply {
            request: number,
            result: Ok(Reply::Frames(thread_frames(thread))),
        });
        view.send(view.threads_request().unwrap(), |_| number + 1);
        let state = |id| {
            if id == thread {
                ThreadState::Stopped
            } else {
                ThreadState::Held
            }
        };
        view.apply(&Debug::Reply {
            request: number + 1,
            result: Ok(Reply::Threads(Arc::from([1, 2].map(|id| Thread {
                id,
                name: None,
                core: None,
                state: state(id),
            })))),
        });
        view.locate_calls(|address| Some(address - 5));
    }

    /// Another thread's frame selected: the views go to its place, the
    /// panels read its thread, the steps step it and their tooltips name
    /// it; a step of it makes it the stop's, named in the chip.
    #[test]
    fn selecting_another_threads_frame_reads_and_steps_that_thread() {
        let mut view = DebugView::default();
        launched(&mut view, true);
        threads_stopped(&mut view, 3, 1, Reason::Breakpoint { id: 1 });
        assert_eq!(view.step_thread(), Some(1));
        assert_eq!(view.step_thread_said(), None);
        assert_eq!(chip(&view).0, "Breakpoint 1 · hit 0");
        // Not read yet: nothing to select.
        assert_eq!(view.select_thread_frame(Some(2), 0), None);
        assert_eq!(view.frames_thread, Some(1));
        let read = view.thread_frames_request(2).expect("the worker's frames");
        assert!(view.thread_frames_request(1).is_none());
        view.send(read, |_| 50);
        assert!(view.thread_frames_request(2).is_none());
        let fold = view.apply(&Debug::Reply {
            request: 50,
            result: Ok(Reply::Frames(thread_frames(2))),
        });
        assert_eq!(fold, Fold::ThreadFrames);
        view.locate_calls(|address| Some(address - 5));
        // The worker's caller, at its call.
        assert_eq!(view.select_thread_frame(Some(2), 1), Some(0x11bb));
        assert_eq!(view.frames_thread, Some(2));
        assert_eq!(view.frames[0].name.as_deref(), Some("worker_spin"));
        assert_eq!(view.frame_line(), Some(0x11bb));
        // Its innermost frame is drawn as a caller line; the stop stays.
        assert_eq!(view.select_thread_frame(None, 0), Some(0x1190));
        assert_eq!(view.frame_line(), Some(0x1190));
        assert_eq!(view.pc_address(), Some(0x11d0));
        assert!(view.tooltip(None).contains("main_stop"));
        let mut reads = Vec::new();
        let shown = Shown {
            variables: true,
            registers: true,
            stack: false,
        };
        let mut number = 60;
        view.ask_values(shown, |request| {
            reads.push(request);
            number += 1;
            number
        });
        let threads: Vec<_> = reads
            .iter()
            .filter_map(|request| {
                if let Request::Read {
                    read: Read::Registers { thread, frame } | Read::Variables { thread, frame },
                    ..
                } = request
                {
                    Some((*thread, *frame))
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(threads, [(Some(2), 0), (Some(2), 0)]);
        assert_eq!(view.step_thread(), Some(2));
        assert_eq!(view.step_thread_said().as_deref(), Some("thread 2"));
        assert!(matches!(
            step_request(true, None, view.step_thread()),
            Request::StepOver { thread: Some(2) }
        ));
        // Back on main.
        assert_eq!(view.select_thread_frame(Some(1), 1), Some(0x125b));
        assert_eq!(view.step_thread_said(), None);
        assert_eq!(view.select_thread_frame(Some(2), 0), Some(0x1190));
        // The worker stepped: its stop, main held.
        view.send(step_request(true, None, view.step_thread()), |_| 70);
        view.apply(&Debug::State(State::Running));
        assert_eq!(view.step_thread(), None);
        threads_stopped(&mut view, 4, 2, Reason::Step);
        assert_eq!(chip(&view).0, "Step Over · thread 2");
        assert_eq!(view.frames_thread, Some(2));
        assert_eq!(view.step_thread_said(), None);
        assert_eq!(view.pc_address(), Some(0x1190));
        assert_eq!(view.frame_line(), None);
    }

    #[test]
    fn a_refused_thread_read_is_kept_not_told() {
        let mut view = DebugView::default();
        launched(&mut view, true);
        threads_stopped(&mut view, 3, 1, Reason::Pause);
        view.send(view.thread_frames_request(2).unwrap(), |_| 50);
        let fold = view.apply(&Debug::Reply {
            request: 50,
            result: Err("the stub lost the thread".into()),
        });
        // Said under its header, not in the status bar; not asked again.
        assert_eq!(fold, Fold::Changed);
        assert_eq!(view.frames_of(2), Some(Err("the stub lost the thread")));
        assert!(view.thread_frames_request(2).is_none());
        assert_eq!(view.select_thread_frame(Some(2), 0), None);
        assert_eq!(view.frames_thread, Some(1));
    }

    #[test]
    fn arguments_split_as_a_shell_splits_them() {
        assert_eq!(split_args("values").unwrap(), ["values"]);
        assert_eq!(
            split_args(r#"  a 'b c' "d \"e\" \$f \g" h\ i ''"#).unwrap(),
            ["a", "b c", r#"d "e" $f \g"#, "h i", ""]
        );
        assert_eq!(split_args("").unwrap(), Vec::<String>::new());
        assert!(split_args("'open").is_err());
        assert!(split_args("end\\").is_err());
        assert_eq!(quote("values"), "values");
        assert_eq!(quote("b c"), "'b c'");
        assert_eq!(quote("it's"), r"'it'\''s'");
    }

    #[test]
    fn offsets_are_written_binbuns_way() {
        assert_eq!(
            offsets_written("read+0x9d in libc.so.6"),
            "read+9Dh in libc.so.6"
        );
        assert_eq!(offsets_written("a+0x10+0xff"), "a+10h+FFh");
        assert_eq!(offsets_written("_start"), "_start");
        assert_eq!(offsets_written("x+0xg"), "x+0xg");
    }
}
