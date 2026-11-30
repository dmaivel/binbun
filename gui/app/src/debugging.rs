//! The person's debugging session in the window: one session `Debugger`
//! for the project's binary, made when the binary's functions are
//! recovered (its saved breakpoints drawn from then) or when a debugging
//! command first needs it, and dropped with the window or the binary.
//! Its events are folded into the window's [`DebugView`]; at each stop
//! the frames are read and the synced panes go to the stop.
//!
//! - **Run…** and **Connect…**: dialogs of setting rows, their errors in
//!   the row they concern (gdbserver missing in the program's), a refused
//!   launch or connection under them. Run… starts from the configuration
//!   run last (`debugger.toml`), and F9 with no program runs that one
//!   without asking.
//! - **The program's terminal**: each launch runs on a program terminal
//!   ([`Workspace::open_program_terminal`]; the same tab again for the
//!   next run), its slave the program's stdin, stdout and stderr (stdin a
//!   file's, if Run… says so); its end said there as the debugger tells
//!   it. Restart on the tab launches the configuration again on the new
//!   pseudo-terminal; closing the tab while the program runs terminates
//!   it.
//! - **The keys** (the Debug menu's): IDA's; F7 and F8 step a statement
//!   where the focused pane shows C, an instruction elsewhere.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::Receiver;

use binbun_gui_view::commands::Command;
use binbun_gui_view::debug::{
    Control, DebugState, DebugView, Fold, Sent, quote, split_args, step_request,
};
use binbun_gui_view::debug_presence::Stopped;
use binbun_gui_view::debug_values::Shown;
use binbun_gui_view::layout::PaneId;
use binbun_gui_view::listing::{LineKind, Listing};
use binbun_gui_view::terminal::{Exit, Program};
use binbun_session::Event as DebuggerEvent;
use binbun_session::debugger::{Debugger, EnvChange, Helper, Input, Options, Request, RunConfig};
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::switch::Switch;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, App, ClickEvent, Context, Div, Entity, FontWeight, Keystroke, SharedString,
    Stateful, Subscription, Task, WeakEntity, Window, div,
};

use crate::right_dock::Panel;
use crate::settings_pane::OS;
use crate::terminal_view::{ProgramRequest, ProgramTerminal};
use crate::theme::hsla;
use crate::ui::button::Kind;
use crate::ui::scale::{INSET, ROW_INSIDE, ROW_OUTSIDE, SMALL, space};
use crate::ui::switch::switch;
use crate::workspace::{TabKind, Workspace};

/// The first argument of `binbun`'s hidden subcommand running the exec
/// helper (`main.rs`).
pub const EXEC_HELPER: &str = "__exec";

/// The commands whose keys the debugger takes from a focused terminal
/// while a session shows.
const DEBUG_KEYS: [Command; 8] = [
    Command::ToggleBreakpoint,
    Command::RunToCursor,
    Command::StepInto,
    Command::StepOver,
    Command::DebugContinue,
    Command::DebugPause,
    Command::DebugTerminate,
    Command::StepOut,
];

/// The Run… dialog's width (logical).
const RUN_WIDTH: f32 = 600.0;

/// The width of its fields (logical).
const FIELD: f32 = 300.0;

/// What the program row says running means.
const RUNS_AS_YOU: &str = "Runs as you, with your files in reach. Debug programs that are not \
                           your own build in a VM, through Connect…";

/// What the program row says when gdbserver is missing.
const NO_GDBSERVER: &str = "gdbserver not found: install gdb's gdbserver";

/// Why a remote stub is allowed only on purpose.
const REMOTE_WHY: &str = "The stub's protocol has no password and no encryption: anyone who \
                          reaches its port can drive the program";

/// The signals' names, as a program's end is said (a terminal's
/// [`Exit::Signal`] takes a static name).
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

/// The window's debugger and what it shows of it beside the view model.
#[derive(Default)]
pub struct DebugUi {
    /// The debugger, once made.
    debugger: Option<Debugger>,
    /// Its events.
    events: Option<Receiver<DebuggerEvent>>,
    /// Takes its events whenever it tells one.
    poll: Option<Task<()>>,
    /// The program's terminal, while its tab is open.
    program: Option<ProgramSide>,
    /// The configuration launched last (Restart's, F9's with no program).
    last: Option<RunConfig>,
    /// Run… or Connect…, while open.
    dialog: Option<Dialog>,
}

impl std::fmt::Debug for DebugUi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DebugUi")
            .field("debugger", &self.debugger)
            .field("last", &self.last)
            .finish_non_exhaustive()
    }
}

/// The program's terminal as the debugger holds it.
struct ProgramSide {
    /// The terminal.
    id: u32,
    /// Its run now: the slave, and where the program's end is said.
    program: Program,
    /// Takes the person's Restart and closing of the tab.
    _requests: Task<()>,
}

/// A debugging dialog.
enum Dialog {
    /// Run…
    Run(RunDialog),
    /// Connect…
    Connect(ConnectDialog),
}

/// A row of Run… an error is said in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Row {
    Program,
    Arguments,
    Input,
    Environment,
    Directory,
}

/// Run…'s rows.
struct RunDialog {
    /// The configuration's name (kept as it was; the program's file name
    /// for a new one).
    name: String,
    program: Entity<InputState>,
    arguments: Entity<InputState>,
    /// The input file's path (input from a file).
    file: Entity<InputState>,
    environment: Entity<InputState>,
    directory: Entity<InputState>,
    /// Where the input comes from.
    source: Source,
    aslr: bool,
    stop_at_entry: bool,
    /// A row's value refused: which, and why.
    refused: Option<(Row, String)>,
    /// The launch refused: why.
    error: Option<String>,
    /// The launch was sent; its answer has not come.
    waiting: bool,
    _subscriptions: Vec<Subscription>,
}

/// Where Run…'s input comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    /// The program's terminal.
    Terminal,
    /// A file.
    File,
}

/// Connect…'s rows.
struct ConnectDialog {
    address: Entity<InputState>,
    /// A host other than this one allowed.
    remote: bool,
    /// The connection refused: why.
    error: Option<String>,
    waiting: bool,
    _subscriptions: Vec<Subscription>,
}

impl Workspace {
    /// Makes the window's debugger for the binary open, if it has none
    /// yet; whether it has one.
    pub fn ensure_debugger(&mut self, cx: &mut Context<Self>) -> bool {
        if self.debugging.debugger.is_some() {
            return true;
        }
        let Some(session) = &self.session else {
            return false;
        };
        let program = match std::env::current_exe() {
            Ok(program) => program,
            Err(error) => {
                self.error = Some(format!("the debugger's helper: {error}"));
                return false;
            }
        };
        let helper = Helper {
            program,
            args: vec![EXEC_HELPER.into()],
        };
        let debugger = match Debugger::new(session.core(), Options::new(helper)) {
            Ok(debugger) => debugger,
            Err(error) => {
                self.error = Some(error.to_string());
                return false;
            }
        };
        let (tell, told) = async_channel::unbounded::<()>();
        let events = debugger.subscribe(Some(Arc::new(move || {
            let _ = tell.try_send(());
        })));
        self.debugging.poll = Some(cx.spawn(async move |this, cx| {
            while told.recv().await.is_ok() {
                while told.try_recv().is_ok() {}
                if this.update(cx, Workspace::poll_debugger).is_err() {
                    break;
                }
            }
        }));
        let file = debugger.file();
        self.debugging.last = file
            .last
            .as_deref()
            .and_then(|name| file.config(name))
            .cloned();
        self.debugging.events = Some(events);
        self.debugging.debugger = Some(debugger);
        self.poll_debugger(cx);
        true
    }

    /// The binary closed: its debugger dropped (a program launched killed,
    /// one connected to detached from), what showed it forgotten.
    pub fn drop_debugger(&mut self) {
        self.debugging.dialog = None;
        self.debugging.poll = None;
        self.debugging.events = None;
        self.debugging.debugger = None;
        self.debugging.last = None;
        self.debug = DebugView::default();
    }

    /// The analysis swapped for a newer one ([`binbun_gui_view::session::Event::Reopened`]):
    /// the debugger reads it from now.
    pub fn debugger_reopened(&self) {
        if let (Some(debugger), Some(session)) = (&self.debugging.debugger, &self.session) {
            debugger.set_session(session.core());
        }
    }

    /// Sends `request` to the debugger (made first if it is not yet).
    pub fn send_debug(&mut self, request: Request, cx: &mut Context<Self>) {
        if !self.ensure_debugger(cx) {
            return;
        }
        let Some(debugger) = &self.debugging.debugger else {
            return;
        };
        self.debug
            .send(request, |request| debugger.request(request));
        cx.notify();
    }

    /// Takes the debugger's events.
    fn poll_debugger(&mut self, cx: &mut Context<Self>) {
        let events: Vec<DebuggerEvent> = self
            .debugging
            .events
            .as_ref()
            .map(|events| events.try_iter().collect())
            .unwrap_or_default();
        for event in events {
            let DebuggerEvent::Debug(debug) = event else {
                continue;
            };
            let fold = self.debug.apply(&debug);
            self.debug_folded(&fold, cx);
            self.frames_folded(&fold);
        }
        // The others see where this person's program stopped.
        let stop = self.debug.stop.as_ref().and_then(Stopped::of_own);
        self.publish_stop(stop);
        self.ask_debug_values();
        cx.notify();
    }

    /// Sends the reads the Variables, Registers and Stack panels shown
    /// need at this stop and have not asked, and Frames' threads opened
    /// (none without a debugger).
    pub fn ask_debug_values(&mut self) {
        let Some(debugger) = &self.debugging.debugger else {
            return;
        };
        if self.right_sidebar && self.right_dock.shows(Panel::Frames) {
            for read in self.frames_panel.reads(&self.debug) {
                self.debug.send(read, |request| debugger.request(request));
            }
        }
        let shown = Shown {
            variables: self.right_sidebar && self.right_dock.shows(Panel::Variables),
            registers: self.right_sidebar && self.right_dock.shows(Panel::Registers),
            stack: self.right_sidebar && self.right_dock.shows(Panel::Stack),
        };
        self.debug
            .ask_values(shown, |request| debugger.request(request));
    }

    /// What the window does as an event folds.
    fn debug_folded(&mut self, fold: &Fold, cx: &mut Context<Self>) {
        match fold {
            Fold::Changed | Fold::Running => {}
            Fold::Started => {
                if self.debugging.dialog.as_ref().is_some_and(Dialog::waiting) {
                    self.debugging.dialog = None;
                }
                self.unified_stop(None);
            }
            Fold::Stopped => {
                if let Some(read) = self.debug.frames_request() {
                    self.send_debug(read, cx);
                }
                if let Some(read) = self.debug.threads_request() {
                    self.send_debug(read, cx);
                }
                if let Some(address) = self.debug.pc_address() {
                    self.unified_stop(Some(address));
                    self.show_debug_address(address);
                }
            }
            Fold::Frames => {
                let listing = self.listing.clone();
                self.debug.locate_calls(|address| {
                    listing
                        .as_deref()
                        .and_then(|listing| call_before(listing, address))
                });
                // A stop outside the binary has a place in it now.
                if self
                    .debug
                    .stop
                    .as_ref()
                    .is_some_and(|stop| stop.address.is_none())
                    && let Some(address) = self.debug.pc_address()
                {
                    self.unified_stop(Some(address));
                    self.show_debug_address(address);
                }
            }
            Fold::ThreadFrames => {
                let listing = self.listing.clone();
                self.debug.locate_calls(|address| {
                    listing
                        .as_deref()
                        .and_then(|listing| call_before(listing, address))
                });
            }
            Fold::Ended => self.program_ended(),
            Fold::Refused(sent, why) => self.debug_refused(*sent, why),
        }
    }

    /// A request refused: a launch's or a connection's said in its dialog
    /// (Run… opened to say it, for a launch it did not start), anything
    /// else in the status bar.
    fn debug_refused(&mut self, sent: Sent, why: &str) {
        match (&mut self.debugging.dialog, sent) {
            (Some(Dialog::Run(dialog)), Sent::Launch) => {
                dialog.waiting = false;
                dialog.error = Some(why.to_owned());
            }
            (Some(Dialog::Connect(dialog)), Sent::Connect) => {
                dialog.waiting = false;
                dialog.error = Some(why.to_owned());
            }
            (_, Sent::Frames(_)) => {}
            _ => self.error = Some(why.to_owned()),
        }
    }

    /// The synced panes at static `address` (a stop's, a frame's), a third
    /// down; panes on their own keep their place.
    pub fn show_debug_address(&mut self, address: u64) {
        let synced: Vec<PaneId> = self
            .layout
            .panes()
            .filter(|pane| pane.synced)
            .map(|pane| pane.id)
            .collect();
        if synced.is_empty() {
            return;
        }
        self.shared = Some(address);
        for id in synced {
            self.set_cursor(id, address, false);
            // A graph shows the block holding it whole.
            if let Some(state) = self.panes.get_mut(&id) {
                state.graph.stop = true;
            }
        }
        self.ensure_documents();
    }

    /// Frame `index` of thread `thread` selected (Frames' row; another
    /// thread's makes it the one the panels read and the steps step): the
    /// synced panes go to it, the keys back in the focused pane.
    pub fn select_debug_frame(
        &mut self,
        thread: Option<u64>,
        index: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(address) = self.debug.select_thread_frame(thread, index) {
            self.show_debug_address(address);
        }
        self.ask_debug_values();
        let id = self.layout.focused();
        self.focus_pane(id, window, cx);
        cx.notify();
    }

    /// The program ended: its terminal says how.
    fn program_ended(&self) {
        let Some(side) = &self.debugging.program else {
            return;
        };
        if !self.debug.launched() {
            return;
        }
        let exit = match &self.debug.state {
            DebugState::Exited(code) => Exit::Code(u32::from(*code)),
            DebugState::Killed(name) => {
                Exit::Signal(SIGNALS.iter().find(|signal| **signal == name).copied())
            }
            DebugState::Terminated => Exit::Signal(Some("SIGKILL")),
            // A program connected to, or not ended: nothing to say there.
            DebugState::Idle
            | DebugState::Starting
            | DebugState::Running
            | DebugState::Pausing
            | DebugState::Stopped
            | DebugState::Detached
            | DebugState::Lost(_)
            | DebugState::Failed(_) => return,
        };
        side.program.ended(exit);
    }

    /// The Debug menu's commands; whether `command` was one.
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "the Debug menu's commands of the registry's; `run` the rest"
    )]
    pub fn debug_command(
        &mut self,
        command: Command,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        match command {
            Command::DebugRun => self.open_run_dialog(window, cx),
            Command::DebugConnect => self.open_connect_dialog(window, cx),
            Command::DebugContinue if self.debug.go_control() == Control::Run => {
                self.run_last(window, cx);
            }
            Command::DebugContinue => self.send_debug(Request::Continue, cx),
            Command::DebugPause => self.send_debug(Request::Pause, cx),
            Command::StepInto | Command::StepOver => {
                // In the C a statement, elsewhere an instruction.
                let c = match self.layout.active(self.layout.focused()) {
                    Some(TabKind::C { view, .. }) => Some(*view),
                    _ => None,
                };
                let thread = self.debug.step_thread();
                self.send_debug(step_request(command == Command::StepOver, c, thread), cx);
            }
            Command::StepOut => {
                let thread = self.debug.step_thread();
                self.send_debug(Request::StepOut { thread }, cx);
            }
            Command::RunToCursor => {
                if let Some(address) = self.current_address() {
                    self.send_debug(
                        Request::RunToCursor {
                            address,
                            thread: self.debug.step_thread(),
                        },
                        cx,
                    );
                }
            }
            Command::ToggleBreakpoint => {
                let id = self.layout.focused();
                self.toggle_breakpoint_in(id, cx);
            }
            Command::DebugRestart => self.restart_program(window, cx),
            Command::DebugTerminate => self.send_debug(Request::Terminate, cx),
            Command::DebugDetach => self.send_debug(Request::Detach, cx),
            Command::Variables => self.open_panel(Panel::Variables),
            Command::Frames => self.open_panel(Panel::Frames),
            Command::Registers => self.open_panel(Panel::Registers),
            Command::Stack => self.open_panel(Panel::Stack),
            Command::Breakpoints => self.open_panel(Panel::Breakpoints),
            Command::Modules => self.open_panel(Panel::Modules),
            _ => return false,
        }
        true
    }

    /// F2: the breakpoint on pane `id`'s cursor line (the listing's
    /// instruction, the C's line, as a click in the debug column toggles
    /// it), else at its cursor's address.
    fn toggle_breakpoint_in(&mut self, id: PaneId, cx: &mut Context<Self>) {
        let row = match self.layout.active(id) {
            Some(TabKind::Listing) if !self.shows_graph(id) && !self.shows_unified(id) => {
                self.panes.get(&id).map(|state| state.listing.cursor)
            }
            Some(TabKind::C { .. }) => self
                .panes
                .get(&id)
                .and_then(|state| u64::try_from(state.c.line).ok()),
            _ => None,
        };
        match row {
            Some(row) => self.toggle_breakpoint_row(id, row, cx),
            None => {
                if let Some(address) = self.cursor_address(id) {
                    let request = self.debug.toggle_at(address);
                    self.send_debug(request, cx);
                }
            }
        }
    }

    /// A debugger's key with a terminal focused (the program's or any
    /// other): while a session shows, the debugger takes F2, F4, F7, F8,
    /// F9, F12, Ctrl+F2 and Ctrl+F7 (as their bindings say) from the
    /// terminal, F2 and F4 acting at the code pane's cursor; else the
    /// terminal gets them. Whether it took `keystroke`.
    pub fn debugger_key(
        &mut self,
        keystroke: &Keystroke,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if !self.debug.shown() {
            return false;
        }
        let found = self
            .keymap
            .iter()
            .filter(|binding| DEBUG_KEYS.contains(&binding.command))
            .find(|binding| {
                Keystroke::parse_with_os(&binding.keys, OS).is_ok_and(|bound| {
                    bound.key == keystroke.key && bound.modifiers == keystroke.modifiers
                })
            })
            .map(|binding| binding.command);
        let Some(command) = found else {
            return false;
        };
        // F2 and F4 act at the code pane's cursor; the others need none.
        let pane = self.code_pane(None);
        if command == Command::ToggleBreakpoint {
            if let Some(id) = pane {
                self.toggle_breakpoint_in(id, cx);
            }
        } else if command == Command::RunToCursor {
            if self.debug.allows(Control::RunToCursor).is_ok()
                && let Some(address) = pane.and_then(|id| self.cursor_address(id))
            {
                self.send_debug(
                    Request::RunToCursor {
                        address,
                        thread: self.debug.step_thread(),
                    },
                    cx,
                );
            }
        } else {
            self.run(command, window, cx);
        }
        cx.notify();
        true
    }

    /// F9 with no program: the configuration run last, else Run….
    fn run_last(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.ensure_debugger(cx) {
            return;
        }
        match self.debugging.last.clone() {
            Some(config) => self.launch(config, window, cx),
            None => self.open_run_dialog(window, cx),
        }
    }

    /// Restart (the title bar's, the menu's, the terminal's): the
    /// configuration launched last again, on the program terminal's new
    /// pseudo-terminal (its tab run again, or opened anew).
    fn restart_program(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let terminal = match self.debugging.last.clone() {
            Some(config) => match self.program_terminal(&config, window, cx) {
                Ok(slave) => Some(slave),
                Err(why) => {
                    self.error = Some(why);
                    None
                }
            },
            None => None,
        };
        self.send_debug(Request::Restart { terminal }, cx);
    }

    /// Launches `config` on the program's terminal (made, or run again).
    pub(crate) fn launch(
        &mut self,
        config: RunConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.ensure_debugger(cx) {
            return;
        }
        let terminal = match self.program_terminal(&config, window, cx) {
            Ok(slave) => Some(slave),
            Err(why) => {
                self.error = Some(why);
                None
            }
        };
        self.debugging.last = Some(config.clone());
        self.send_debug(Request::Launch { config, terminal }, cx);
    }

    /// The slave of the program's terminal for a run of `config`: its tab
    /// run again if open, else a new one.
    fn program_terminal(
        &mut self,
        config: &RunConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Result<PathBuf, String> {
        let line = std::iter::once(config.program.display().to_string())
            .chain(config.args.iter().cloned())
            .map(|word| quote(&word))
            .collect::<Vec<_>>()
            .join(" ");
        if let Some(id) = self.debugging.program.as_ref().map(|side| side.id)
            && let Ok(program) = self.rerun_program_terminal(id, &line)
        {
            let slave = program.slave().to_path_buf();
            if let Some(side) = &mut self.debugging.program {
                side.program = program;
            }
            return Ok(slave);
        }
        let name = config.program.file_name().map_or_else(
            || config.name.clone(),
            |name| name.to_string_lossy().into_owned(),
        );
        let ProgramTerminal {
            id,
            program,
            requests,
        } = {
            let focused = self.layout.focused();
            let opened = self.open_program_terminal(&name, window, cx)?;
            // Input from a file: the keys stay where they were (the
            // program reads nothing from its terminal).
            if matches!(config.input, Input::File(_)) {
                self.focus_pane(focused, window, cx);
            }
            opened
        };
        let slave = program.slave().to_path_buf();
        let requests = cx.spawn_in(window, async move |this, cx| {
            while let Ok(request) = requests.recv().await {
                let taken = this.update_in(cx, |this, window, cx| {
                    this.program_asked(id, request, window, cx);
                });
                if taken.is_err() {
                    break;
                }
            }
        });
        self.debugging.program = Some(ProgramSide {
            id,
            program,
            _requests: requests,
        });
        Ok(slave)
    }

    /// The person asked `request` of the program in terminal `id`.
    fn program_asked(
        &mut self,
        id: u32,
        request: ProgramRequest,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.debugging.program.as_ref().map(|side| side.id) != Some(id) {
            return;
        }
        match request {
            ProgramRequest::Restart => self.restart_program(window, cx),
            ProgramRequest::Terminate => {
                self.debugging.program = None;
                if self.debug.state.is_live() && self.debug.launched() {
                    self.send_debug(Request::Terminate, cx);
                }
            }
            ProgramRequest::Closed => self.debugging.program = None,
        }
        cx.notify();
    }

    // ---- Run… and Connect… ----

    /// Opens Run…: the configuration run last (else the project's binary,
    /// no arguments).
    fn open_run_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(session) = &self.session else {
            return;
        };
        let binary = session.path().to_path_buf();
        self.ensure_debugger(cx);
        self.close_overlays(window, cx);
        let config = self.debugging.last.clone().unwrap_or_else(|| {
            let name = binary.file_name().map_or_else(
                || "program".to_owned(),
                |name| name.to_string_lossy().into_owned(),
            );
            RunConfig::new(name, binary)
        });
        let mut subscriptions = Vec::new();
        let mut field = |text: String, placeholder: &'static str, cx: &mut Context<Self>| {
            let input = cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(placeholder)
                    .default_value(text)
            });
            subscriptions.push(cx.subscribe_in(
                &input,
                window,
                |this, _, e: &InputEvent, window, cx| match e {
                    InputEvent::PressEnter { .. } => this.confirm_run(window, cx),
                    InputEvent::Change => {
                        if let Some(Dialog::Run(dialog)) = &mut this.debugging.dialog {
                            dialog.refused = None;
                        }
                        cx.notify();
                    }
                    InputEvent::Focus | InputEvent::Blur => {}
                },
            ));
            input
        };
        let program = field(
            config.program.display().to_string(),
            "the program's path",
            cx,
        );
        let arguments = field(
            config
                .args
                .iter()
                .map(|arg| quote(arg))
                .collect::<Vec<_>>()
                .join(" "),
            "none",
            cx,
        );
        let (source, file) = match &config.input {
            Input::Terminal => (Source::Terminal, String::new()),
            Input::File(path) => (Source::File, path.display().to_string()),
        };
        let file = field(file, "the input file's path", cx);
        let environment = field(
            config
                .env
                .iter()
                .map(|change| match &change.value {
                    Some(value) => quote(&format!("{}={value}", change.name)),
                    None => quote(&change.name),
                })
                .collect::<Vec<_>>()
                .join(" "),
            "none",
            cx,
        );
        let directory = field(
            config
                .cwd
                .as_ref()
                .map(|cwd| cwd.display().to_string())
                .unwrap_or_default(),
            "binbun's working directory",
            cx,
        );
        program.update(cx, |state, cx| state.focus(window, cx));
        self.debugging.dialog = Some(Dialog::Run(RunDialog {
            name: config.name,
            program,
            arguments,
            file,
            environment,
            directory,
            source,
            aslr: config.aslr,
            stop_at_entry: config.stop_at_entry,
            refused: None,
            error: None,
            waiting: false,
            _subscriptions: subscriptions,
        }));
        cx.notify();
    }

    /// Opens Connect…, its address focused.
    fn open_connect_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.session.is_none() {
            return;
        }
        self.ensure_debugger(cx);
        self.close_overlays(window, cx);
        let address = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("host:port")
                .default_value("localhost:1234")
        });
        let subscription = cx.subscribe_in(
            &address,
            window,
            |this, _, e: &InputEvent, window, cx| match e {
                InputEvent::PressEnter { .. } => this.confirm_connect(window, cx),
                InputEvent::Change => {
                    if let Some(Dialog::Connect(dialog)) = &mut this.debugging.dialog {
                        dialog.error = None;
                    }
                    cx.notify();
                }
                InputEvent::Focus | InputEvent::Blur => {}
            },
        );
        address.update(cx, |state, cx| state.focus(window, cx));
        self.debugging.dialog = Some(Dialog::Connect(ConnectDialog {
            address,
            remote: false,
            error: None,
            waiting: false,
            _subscriptions: vec![subscription],
        }));
        cx.notify();
    }

    /// Closes Run… or Connect…; whether one was open.
    pub fn close_debug_dialog(&mut self) -> bool {
        self.debugging.dialog.take().is_some()
    }

    /// Run…'s Run: the rows read (a refused one said in place), the
    /// configuration launched.
    fn confirm_run(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(Dialog::Run(dialog)) = &self.debugging.dialog else {
            return;
        };
        if dialog.waiting {
            return;
        }
        let config = read_run(dialog, cx);
        let Some(Dialog::Run(dialog)) = &mut self.debugging.dialog else {
            return;
        };
        match config {
            Ok(config) => {
                dialog.refused = None;
                dialog.error = None;
                dialog.waiting = true;
                self.launch(config, window, cx);
            }
            Err(refused) => dialog.refused = Some(refused),
        }
        cx.notify();
    }

    /// Connect…'s Connect.
    fn confirm_connect(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let program = self
            .session
            .as_ref()
            .map(|session| session.path().to_path_buf());
        let Some(Dialog::Connect(dialog)) = &mut self.debugging.dialog else {
            return;
        };
        if dialog.waiting {
            return;
        }
        let address = dialog.address.read(cx).value().trim().to_owned();
        if address.is_empty() {
            dialog.error = Some("Give the stub's host and port (localhost:1234)".to_owned());
            cx.notify();
            return;
        }
        dialog.error = None;
        dialog.waiting = true;
        let allow_remote = dialog.remote;
        self.send_debug(
            Request::Connect {
                address,
                program,
                allow_remote,
            },
            cx,
        );
    }

    /// The open debugging dialog's card and width, if one is open.
    pub fn render_debug_dialog(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Option<(f32, AnyElement)> {
        match self.debugging.dialog.as_ref()? {
            Dialog::Run(dialog) => Some((RUN_WIDTH, self.render_run(dialog, window, cx))),
            Dialog::Connect(dialog) => Some((RUN_WIDTH, self.render_connect(dialog, window, cx))),
        }
    }

    /// A dialog's title.
    fn dialog_title(&self, title: &'static str) -> Div {
        div()
            .px(self.z(space::S12))
            .pt(self.z(space::S12))
            .pb(self.z(space::S6))
            .font_weight(FontWeight::SEMIBOLD)
            .child(title)
    }

    /// Run…: the program (what running means, or gdbserver missing), the
    /// arguments (the argv they give), the input, the environment's
    /// changes, the working directory, ASLR, Stop at Entry; Run.
    fn render_run(
        &self,
        dialog: &RunDialog,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let ui = self.ui();
        let row = |row: Stateful<Div>| row.px(self.z(ROW_INSIDE));
        let field =
            |input: &Entity<InputState>, width: f32| ui.field(input, window, cx).w(self.z(width));
        let program_field = field(&dialog.program, FIELD);
        let arguments_field = field(&dialog.arguments, FIELD);
        let file_field = field(&dialog.file, FIELD - 140.0);
        let environment_field = field(&dialog.environment, FIELD);
        let directory_field = field(&dialog.directory, FIELD);
        let program = dialog.program.read(cx).value().to_string();
        let arguments = dialog.arguments.read(cx).value().to_string();
        let refused = |which: Row| {
            dialog
                .refused
                .as_ref()
                .filter(|(row, _)| *row == which)
                .map(|(_, why)| SharedString::from(why.clone()))
        };
        let described = |id: &'static str,
                         label: &'static str,
                         which: Row,
                         description: Option<String>,
                         control: Div| {
            match refused(which) {
                Some(why) => ui.setting_row_refused(id, label, why, control),
                None => ui.setting_row(id, label, description.map(Into::into), control),
            }
        };
        // gdbserver missing is said where the program is.
        let program_row = match (refused(Row::Program), gdbserver_found()) {
            (Some(why), _) => ui.setting_row_refused("run-program", "Program", why, program_field),
            (None, false) => {
                ui.setting_row_refused("run-program", "Program", NO_GDBSERVER.into(), program_field)
            }
            (None, true) => ui.setting_row(
                "run-program",
                "Program",
                Some(RUNS_AS_YOU.into()),
                program_field,
            ),
        };
        let argv = argv_text(&program, &arguments);
        let input = self.run_input(dialog.source, file_field, cx);
        let mut rows: Vec<Stateful<Div>> = vec![
            row(program_row),
            row(described(
                "run-arguments",
                "Arguments",
                Row::Arguments,
                Some(argv),
                arguments_field,
            )),
            row(described("run-input", "Input", Row::Input, None, input)),
            row(described(
                "run-environment",
                "Environment",
                Row::Environment,
                Some("NAME=value sets a variable, NAME alone removes it".to_owned()),
                environment_field,
            )),
            row(described(
                "run-directory",
                "Working directory",
                Row::Directory,
                None,
                directory_field,
            )),
        ];
        rows.extend(self.run_switches(dialog, cx).map(row));
        let go = ui
            .button("run-go", Kind::Primary)
            .label(if dialog.waiting { "Starting…" } else { "Run" })
            .enabled(!dialog.waiting)
            .build()
            .tooltip(ui.tooltip("Runs it under the debugger; F9 runs it again", None))
            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.confirm_run(window, cx)));
        self.dialog_card("Run", rows, dialog.error.clone(), go, cx)
    }

    /// Run…'s switches: ASLR, Stop at Entry.
    fn run_switches(&self, dialog: &RunDialog, cx: &Context<Self>) -> [Stateful<Div>; 2] {
        let ui = self.ui();
        let this = cx.entity().downgrade();
        [
            ui.setting_row(
                "run-aslr",
                "Randomize addresses (ASLR)",
                Some("Off: the program loads at the same addresses each run".into()),
                run_switch(
                    this.clone(),
                    "run-aslr-switch",
                    dialog.aslr,
                    |dialog, on| {
                        dialog.aslr = on;
                    },
                ),
            ),
            ui.setting_row(
                "run-entry",
                "Stop at entry",
                Some(
                    "Stops at the first instruction; else the program runs to a breakpoint".into(),
                ),
                run_switch(
                    this,
                    "run-entry-switch",
                    dialog.stop_at_entry,
                    |dialog, on| {
                        dialog.stop_at_entry = on;
                    },
                ),
            ),
        ]
    }

    /// A debugging dialog's card: `title`, its `rows`, its footer (`error`
    /// above Cancel and `go`).
    fn dialog_card(
        &self,
        title: &'static str,
        rows: Vec<Stateful<Div>>,
        error: Option<String>,
        go: Stateful<Div>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        div()
            .id(title)
            .flex()
            .flex_col()
            .child(self.dialog_title(title))
            .child(
                div()
                    .px(self.z(ROW_OUTSIDE))
                    .pb(self.z(space::S8))
                    .child(self.ui().rows(rows)),
            )
            .child(self.dialog_footer(error, go, cx))
            .into_any_element()
    }

    /// Run…'s Input: the file's field (input from a file), the choice of
    /// the terminal or a file.
    fn run_input(&self, source: Source, file_field: Div, cx: &mut Context<Self>) -> Div {
        let ui = self.ui();
        let choice = |label: &'static str, which: Source| {
            ui.segment(("run-input", which as usize), label, None, source == which)
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    if let Some(Dialog::Run(dialog)) = &mut this.debugging.dialog {
                        dialog.source = which;
                        dialog.refused = None;
                    }
                    cx.notify();
                }))
        };
        let choices = [
            choice("Terminal", Source::Terminal),
            choice("File", Source::File),
        ];
        div()
            .flex()
            .items_center()
            .gap(self.z(space::S6))
            .when(source == Source::File, |d| d.child(file_field))
            .child(ui.segmented(choices))
    }

    /// Connect…: the stub's address, and a host other than this one only
    /// with its switch on, saying why; Connect.
    fn render_connect(
        &self,
        dialog: &ConnectDialog,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let ui = self.ui();
        let this = cx.entity().downgrade();
        let row = |row: Stateful<Div>| row.px(self.z(ROW_INSIDE));
        let remote = switch("connect-remote-switch", dialog.remote).on_click(move |on, _, cx| {
            let _ = this.update(cx, |this, cx| {
                if let Some(Dialog::Connect(dialog)) = &mut this.debugging.dialog {
                    dialog.remote = *on;
                }
                cx.notify();
            });
        });
        let rows = vec![
            row(ui.setting_row(
                "connect-address",
                "Stub",
                Some("gdbserver's, QEMU's or another GDB stub's host:port".into()),
                ui.field(&dialog.address, window, cx).w(self.z(FIELD)),
            )),
            row(ui.setting_row(
                "connect-remote",
                "Allow another host",
                Some(REMOTE_WHY.into()),
                remote,
            )),
        ];
        let go = ui
            .button("connect-go", Kind::Primary)
            .label(if dialog.waiting {
                "Connecting…"
            } else {
                "Connect"
            })
            .enabled(!dialog.waiting)
            .build()
            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                this.confirm_connect(window, cx);
            }));
        self.dialog_card("Connect", rows, dialog.error.clone(), go, cx)
    }

    /// A debugging dialog's footer: why it was refused above; Cancel and
    /// its button.
    fn dialog_footer(
        &self,
        error: Option<String>,
        go: Stateful<Div>,
        cx: &mut Context<Self>,
    ) -> Div {
        let ui = self.ui();
        let theme = self.theme;
        let cancel = ui
            .button("debug-cancel", Kind::Secondary)
            .label("Cancel")
            .build()
            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                this.close_overlays(window, cx);
                cx.notify();
            }));
        div()
            .flex()
            .flex_col()
            .gap(self.z(space::S6))
            .p(self.z(INSET))
            .border_t_1()
            .border_color(hsla(theme.border_variant))
            .children(error.map(|error| {
                div()
                    .text_size(self.z(SMALL))
                    .text_color(hsla(theme.error))
                    .child(error)
            }))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(self.z(space::S6))
                    .child(div().flex_1())
                    .child(cancel)
                    .child(go),
            )
    }
}

impl Dialog {
    /// Whether its launch or connection was sent and not answered.
    const fn waiting(&self) -> bool {
        match self {
            Self::Run(dialog) => dialog.waiting,
            Self::Connect(dialog) => dialog.waiting,
        }
    }
}

/// Run…'s switch `id`, `on`, setting the dialog by `set`.
fn run_switch(
    this: WeakEntity<Workspace>,
    id: &'static str,
    on: bool,
    set: fn(&mut RunDialog, bool),
) -> Switch {
    switch(id, on).on_click(move |on, _, cx| {
        let _ = this.update(cx, |this, cx| {
            if let Some(Dialog::Run(dialog)) = &mut this.debugging.dialog {
                set(dialog, *on);
            }
            cx.notify();
        });
    })
}

/// The argv `arguments` give `program`, as Run…'s Arguments row says it
/// (`argv: debuggee values`), else why they do not split.
fn argv_text(program: &str, arguments: &str) -> String {
    match split_args(arguments) {
        Ok(args) => {
            let program = Path::new(program).file_name().map_or_else(
                || program.to_owned(),
                |name| name.to_string_lossy().into_owned(),
            );
            let words: Vec<String> = std::iter::once(program)
                .chain(args)
                .map(|word| quote(&word))
                .collect();
            format!("argv: {}", words.join(" "))
        }
        Err(why) => why,
    }
}

/// Run…'s rows as a configuration, or the row refused and why.
fn read_run(dialog: &RunDialog, cx: &App) -> Result<RunConfig, (Row, String)> {
    let text = |input: &Entity<InputState>| input.read(cx).value().trim().to_owned();
    let program = text(&dialog.program);
    if program.is_empty() {
        return Err((Row::Program, "Give the program's path".to_owned()));
    }
    let program = PathBuf::from(program);
    if !program.is_file() {
        return Err((Row::Program, "No file is at that path".to_owned()));
    }
    if !gdbserver_found() {
        return Err((Row::Program, NO_GDBSERVER.to_owned()));
    }
    let args = split_args(&text(&dialog.arguments)).map_err(|why| (Row::Arguments, why))?;
    let input = if dialog.source == Source::File {
        let file = PathBuf::from(text(&dialog.file));
        if !file.is_file() {
            return Err((Row::Input, "No file is at the input's path".to_owned()));
        }
        Input::File(file)
    } else {
        Input::Terminal
    };
    let env = split_args(&text(&dialog.environment))
        .map_err(|why| (Row::Environment, why))?
        .into_iter()
        .map(|word| match word.split_once('=') {
            Some((name, value)) => (name.to_owned(), Some(value.to_owned())),
            None => (word, None),
        })
        .map(|(name, value)| {
            if name.is_empty() {
                Err((Row::Environment, "A variable has no name".to_owned()))
            } else {
                Ok(EnvChange { name, value })
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    let directory = text(&dialog.directory);
    let cwd = if directory.is_empty() {
        None
    } else {
        let directory = PathBuf::from(directory);
        if !directory.is_dir() {
            return Err((Row::Directory, "No folder is at that path".to_owned()));
        }
        Some(directory)
    };
    Ok(RunConfig {
        name: dialog.name.clone(),
        program,
        args,
        input,
        env,
        cwd,
        aslr: dialog.aslr,
        stop_at_entry: dialog.stop_at_entry,
    })
}

/// Whether gdbserver is on `PATH` (where the debugger looks for it).
fn gdbserver_found() -> bool {
    std::env::var_os("PATH")
        .iter()
        .flat_map(std::env::split_paths)
        .any(|dir| dir.join("gdbserver").is_file())
}

/// The static address of the instruction before return address `address`
/// in `listing` (a caller frame's call), if one is near.
fn call_before(listing: &Listing, address: u64) -> Option<u64> {
    /// The most lines looked back (a comment's, a label's between).
    const LOOK: u64 = 64;
    let mut n = listing.line_of(address);
    for _ in 0..LOOK {
        n = n.checked_sub(1)?;
        let line = listing.line(n)?;
        if line.kind == LineKind::Instruction && line.address < address {
            return Some(line.address);
        }
    }
    None
}
