//! Terminals (Window › New Terminal, Ctrl+Shift+backtick): tabs of the
//! bottom dock unless moved (dragged as any tab), each running the
//! user's shell in the binary's folder through libghostty's emulator
//! ([`binbun_gui_view::terminal`]). A terminal's program runs while its
//! tab is shown, moved, in another window tab, or hidden by Ctrl+backtick
//! (which hides and brings back the console or the terminal used last);
//! closing its tab ends it, asked first while a program the shell started
//! runs; the shell ending without an error closes its tab. Keys go to the
//! program but binbun's: Ctrl+backtick, the Ctrl+Shift chords, the
//! platform's, and the debugger's while a debugging session shows (F2,
//! F4, F7, F8, F9, F12, Ctrl+F2, Ctrl+F7: `debugging.rs`); Ctrl+Shift+C
//! and Ctrl+Shift+V (Cmd+C and Cmd+V on macOS,
//! Shift+Insert elsewhere) copy the selection and paste. The mouse selects
//! (a drag; a word with two clicks, a line with three), or goes to a
//! program that asks for it (Shift held selects there); the wheel scrolls
//! back, or goes to the program. A saved layout's terminal comes back as a
//! fresh shell.
//!
//! A coding agent that says what it is (OSC 7501, `app=claude-code`) is
//! watched for its binbun server, which announces itself at its handshake
//! (`agents::announced`): none [`SERVER_AFTER`] after the agent started,
//! its harness does not run binbun, and a banner offers binbun's setup:
//! its harness's own `mcp add` command run (or Connect an Agent where a
//! config file takes it), or never again for it
//! (`binbun_paths::Place::QuietAgents`). One that announced a failure is
//! said with its reason.
//!
//! A program's terminal ([`Workspace::open_program_terminal`]) shows a
//! program its caller (the debugger) runs on the terminal's
//! pseudo-terminal: titled by the program, it stays after the program
//! ended, saying how, with Restart; closing it while the program runs
//! asks whether to terminate it.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use binbun_gui_view::agents::{self, Announced, Harness, Setup, Start, setup_rows};
use binbun_gui_view::banners::{Action, Banner, Button as BannerButton, Kind, Priority, Tone};
use binbun_gui_view::commands::{self, Command};
use binbun_gui_view::layout::PaneId;
use binbun_gui_view::scroll::Wheel;
use binbun_gui_view::terminal::{
    Button, Colors, Exit, Frame, Input, Launch, Mods, Pointer, Program, Run, Shape, Size, State,
    Terminal,
};
use binbun_paths::Place;
use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, App, BorderStyle, Bounds, ClickEvent, ClipboardItem, Context, DispatchPhase,
    FocusHandle, Font, FontStyle, FontWeight, Hsla, Keystroke, Modifiers, MouseButton,
    MouseDownEvent, MouseMoveEvent, MouseUpEvent, Pixels, Point, ScrollEvent, SharedString,
    StrikethroughStyle, Subscription, Task, TextAlign, TextRun, UnderlineStyle, Window, canvas,
    div, fill, outline, point, px, size,
};

use crate::context_menu::{Beside, OwnItem};
use crate::panes::measured;
use crate::scrolling::wheel;
use crate::serving;
use crate::theme::{hsla, solid};
use crate::ui::button::Kind as ButtonKind;
use crate::ui::scale::{CONTROL_INSET, space};
use crate::workspace::{ICON_BUTTON, TabKind, Workspace};

/// How long after a coding agent starts in a terminal its harness has to
/// start binbun's server before the agent is taken not to run it. Claude
/// Code 2.1.325's server announced itself 24 ms before to 57 ms after its
/// first status report, Pi 1.7.0's 25 to 51 ms after (three runs each);
/// this leaves several times that, and the reads' interval.
const SERVER_AFTER: Duration = Duration::from_millis(500);
/// How long the servers' announcements are read after an agent starts
/// (an interpreter failing says so once it has tried), and how often.
const WATCH: Duration = Duration::from_secs(15);
const WATCH_EVERY: Duration = Duration::from_millis(100);
/// How much earlier than its agent was seen a server may have started (a
/// harness starts its servers before it says what it is) and be its.
const SERVER_BEFORE: u64 = 10_000;
/// The width of the question asked when a terminal's tab closes while a
/// program runs in it.
const QUESTION_WIDTH: f32 = 320.0;

/// The window's terminals, by number.
#[derive(Default)]
pub struct TerminalsUi {
    list: BTreeMap<u32, TerminalUi>,
    /// The last number given.
    numbered: Cell<u32>,
    /// The terminal Ctrl+backtick shows and hides (the one used last), if
    /// not the console.
    pub last: Option<u32>,
    /// The terminal whose tab closed while a program runs in it: whether
    /// to end it, asked from its tab (brought back until answered).
    pub question: Option<u32>,
    /// The asked terminal's tab's close button, as last drawn: where the
    /// question hangs from.
    pub asked_at: Rc<Cell<Bounds<Pixels>>>,
    /// Wakes the window when a terminal shows something new.
    wake: Option<Arc<dyn Fn() + Send + Sync>>,
    poll: Option<Task<()>>,
    /// The keys taken while a terminal has the focus.
    keys: Option<Subscription>,
    /// The coding agents seen in terminals, by harness: binbun's setup
    /// offered to each that has not connected.
    offers: BTreeMap<&'static str, Offer>,
    /// The harnesses not to offer it to (Don't Ask Again), read once.
    quiet: Option<BTreeSet<String>>,
    /// The binbun servers announced, as last read while watching.
    announced: Vec<Announced>,
    /// Reads them while an agent has started lately.
    watching: Option<Task<()>>,
    /// The `PATH` the user's shell gives a terminal (the agents' programs
    /// are looked up on it), once read; reading it.
    login_path: Option<OsString>,
    reading_path: Option<Task<()>>,
    /// The agent picker starts the agent chosen (the robot's first start),
    /// rather than only making it the robot's.
    pub pick_launches: bool,
    /// The robot's agent focused last (its terminal), which the robot's
    /// click shows.
    pub last_agent: Option<u32>,
}

/// binbun's setup offered to a harness seen in a terminal: where it is,
/// since when.
struct Offer {
    progress: Progress,
    since: Instant,
}

/// Where an offer is.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Progress {
    /// Offered, once due.
    Offered,
    /// Its setup command runs.
    Running,
    /// Set up: the harness connects once restarted.
    Done,
    /// The setup command failed, saying this.
    Failed(String),
}

impl TerminalsUi {
    /// A number for a terminal (a saved layout's, started when shown).
    pub fn fresh(&self) -> u32 {
        let id = self.numbered.get() + 1;
        self.numbered.set(id);
        id
    }
}

/// What the person asks of the program in a program's terminal
/// ([`Workspace::open_program_terminal`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgramRequest {
    /// Restart, once it ended: run the same configuration again, on the
    /// slave [`Workspace::rerun_program_terminal`] gives.
    Restart,
    /// Its tab closed while it ran (the person asked): end it.
    Terminate,
    /// Its tab closed after it ended.
    Closed,
}

/// A program's terminal as its caller holds it.
#[derive(Debug)]
pub struct ProgramTerminal {
    /// The terminal ([`TabKind::Terminal`]).
    pub id: u32,
    /// The first run's side: the slave for the program's stdin, stdout
    /// and stderr, and where its end is said.
    pub program: Program,
    /// What the person asks of the program, in turn; closed when the
    /// window goes (the program must end with it).
    pub requests: async_channel::Receiver<ProgramRequest>,
}

/// A program's terminal as the window has it: the program's name, and
/// where the person's requests go.
struct ProgramUi {
    name: String,
    requests: async_channel::Sender<ProgramRequest>,
}

/// A terminal as the window has it.
struct TerminalUi {
    /// Started when first drawn (its size known).
    terminal: Option<Terminal>,
    /// Why it did not start.
    error: Option<String>,
    focus: FocusHandle,
    /// The grid's bounds as last drawn.
    bounds: Rc<Cell<Bounds<Pixels>>>,
    /// Hidden by Ctrl+backtick: running with no tab.
    hidden: bool,
    /// The wheel's lines not sent yet (a touchpad's fractions).
    wheel: f32,
    /// The left button went down to select, not to the program.
    selecting: bool,
    /// The buttons the program was told went down.
    held: Vec<Button>,
    /// The focus and colours the program was told of.
    focused: bool,
    colors: Option<Colors>,
    /// The coding agent its program says it is, since its start.
    agent: Option<Seen>,
    /// The agent the robot started in it, and how (started again by
    /// Restart, and by Set Up and Restart).
    launched: Option<Launched>,
    /// The program its caller runs in it.
    program: Option<ProgramUi>,
}

impl TerminalUi {
    /// The name of its agent or program.
    fn name(&self) -> Option<&str> {
        match (&self.launched, &self.program) {
            (Some(launched), _) => Some(&launched.name),
            (None, Some(program)) => Some(&program.name),
            (None, None) => None,
        }
    }

    /// Whether its program runs (started, and not said to have ended).
    fn running(&self) -> bool {
        self.terminal
            .as_ref()
            .is_some_and(|t| t.frame().exited.is_none())
    }

    /// What its foot says: why its program did not start, or how it
    /// `exited` (a program's: its exit line).
    fn note(&self, exited: Option<Exit>) -> Option<String> {
        let what = self.name().unwrap_or("The shell");
        let program = self.program.is_some();
        match (&self.error, exited) {
            (Some(error), _) => Some(error.clone()),
            (None, Some(Exit::Code(code))) if program => {
                Some(format!("{what} exited with code {code}."))
            }
            (None, Some(Exit::Signal(Some(signal)))) if program => {
                Some(format!("{what} was killed by {signal}."))
            }
            (None, Some(Exit::Signal(None))) if program => Some(format!("{what} was killed.")),
            (None, Some(Exit::Code(code))) => Some(format!(
                "{what} ended with exit code {code}: a key closes the tab."
            )),
            (None, Some(Exit::Signal(_))) => {
                Some(format!("{what} was killed: a key closes the tab."))
            }
            (None, None) => None,
        }
    }
}

/// An agent the robot started in a terminal.
struct Launched {
    /// Its name ([`agents::Launchable`]).
    name: String,
    launch: Launch,
}

/// A coding agent seen starting in a terminal.
struct Seen {
    harness: &'static Harness,
    /// The terminal's probes when it started ([`Frame::probes`]): one more,
    /// it started again.
    probes: u64,
    since: Instant,
    /// The same, in Unix milliseconds (a server's announcement's clock).
    wall: u64,
}

/// How a grid is drawn.
struct Look {
    font: Font,
    size: Pixels,
    /// A cell's width and height.
    cell: (f32, f32),
    selection: Hsla,
    scrollbar: Hsla,
    focused: bool,
}

/// `0xRRGGBB` as a colour.
fn rgb(c: u32) -> Hsla {
    hsla((c << 8) | 0xff)
}

/// What runs an agent's `command`: the user's login, interactive shell
/// (`cmd` on Windows), as a terminal would.
fn agent_command(command: &str) -> Vec<String> {
    if cfg!(windows) {
        return vec!["cmd".to_owned(), "/C".to_owned(), command.to_owned()];
    }
    let shell = std::env::var("SHELL")
        .ok()
        .filter(|shell| !shell.is_empty())
        .unwrap_or_else(|| "sh".to_owned());
    vec![
        shell,
        "-l".to_owned(),
        "-i".to_owned(),
        "-c".to_owned(),
        command.to_owned(),
    ]
}

/// Now, in Unix milliseconds (the clock a server's announcement keeps).
fn unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn mods(m: Modifiers) -> Mods {
    Mods {
        shift: m.shift,
        control: m.control,
        alt: m.alt,
        platform: m.platform,
    }
}

/// The grid that fits `bounds` in cells of `cell` pixels; none if not one
/// cell does.
fn grid_size(bounds: Bounds<Pixels>, (cw, ch): (f32, f32)) -> Option<Size> {
    let (w, h) = (f32::from(bounds.size.width), f32::from(bounds.size.height));
    if w < cw || h < ch {
        return None;
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "cells in sight; a cell's pixels"
    )]
    let (cols, rows, cell_width, cell_height) = (
        (w / cw).floor().min(f32::from(u16::MAX)) as u16,
        (h / ch).floor().min(f32::from(u16::MAX)) as u16,
        cw.round().max(1.0) as u32,
        ch.round().max(1.0) as u32,
    );
    Some(Size {
        cols,
        rows,
        cell_width,
        cell_height,
    })
}

impl Workspace {
    /// Window › New Terminal: a shell opened in the bottom dock, focused.
    pub fn new_terminal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let id = self.terminals.fresh();
        let pane = self.open_below(TabKind::Terminal(id), false, cx);
        self.focus_pane(pane, window, cx);
        cx.notify();
    }

    /// What Ctrl+backtick shows and hides: the terminal used last while it
    /// runs, else the console.
    pub fn shell_kind(&self) -> TabKind {
        match self.terminals.last {
            Some(id) if self.terminals.list.contains_key(&id) => TabKind::Terminal(id),
            _ => TabKind::Console,
        }
    }

    /// Marks the terminal `kind` is (if it is one) hidden or not: hidden,
    /// it runs with no tab.
    pub fn hide_terminal(&mut self, kind: &TabKind, hidden: bool) {
        if let TabKind::Terminal(id) = kind
            && let Some(ui) = self.terminals.list.get_mut(id)
        {
            ui.hidden = hidden;
        }
    }

    /// Terminal `id` takes the focus (its keys taken from then on).
    pub fn focus_terminal(&mut self, id: u32, window: &mut Window, cx: &mut Context<Self>) {
        // Ctrl+Backtick's terminal: not one of the robot's agents, which
        // have the robot, nor a program's.
        match self.terminals.list.get(&id) {
            Some(ui) if ui.launched.is_some() => self.terminals.last_agent = Some(id),
            Some(ui) if ui.program.is_some() => {}
            _ => self.terminals.last = Some(id),
        }
        self.ensure_terminal_keys(window, cx);
        let focus = self.terminal_ui(id, cx).focus.clone();
        window.focus(&focus, cx);
    }

    /// Terminal `id`'s title: the one its program set, else its agent's or
    /// program's name, else its number's.
    pub fn terminal_title(&self, id: u32) -> String {
        let ui = self.terminals.list.get(&id);
        let title = ui
            .and_then(|ui| ui.terminal.as_ref())
            .map(|t| t.frame().title.trim().to_owned())
            .unwrap_or_default();
        let name = ui.and_then(TerminalUi::name);
        match (title.is_empty(), name, id) {
            (false, _, _) => title,
            (true, Some(name), _) => name.to_owned(),
            (true, None, 1) => "Terminal".to_owned(),
            (true, None, _) => format!("Terminal {id}"),
        }
    }

    /// Whether terminal `id` is a program's
    /// ([`Workspace::open_program_terminal`]).
    pub fn is_program_terminal(&self, id: u32) -> bool {
        self.terminals
            .list
            .get(&id)
            .is_some_and(|ui| ui.program.is_some())
    }

    fn terminal_ui(&mut self, id: u32, cx: &mut Context<Self>) -> &mut TerminalUi {
        self.terminals.list.entry(id).or_insert_with(|| TerminalUi {
            terminal: None,
            error: None,
            focus: cx.focus_handle(),
            bounds: Rc::default(),
            hidden: false,
            wheel: 0.0,
            selecting: false,
            held: Vec::new(),
            focused: false,
            colors: None,
            agent: None,
            launched: None,
            program: None,
        })
    }

    /// A cell's width and height.
    fn terminal_cell(&self) -> (f32, f32) {
        (
            self.char_width.unwrap_or(8.0),
            self.row(self.settings.c_line_height),
        )
    }

    /// What a terminal starts: the user's shell, in the binary's folder,
    /// told this window's socket and binary (`binbun mcp` started in it
    /// follows them).
    fn terminal_launch(&self) -> Launch {
        let mut env = Vec::new();
        if let Some(socket) = serving::socket() {
            env.push((
                "BINBUN_SOCKET".to_owned(),
                socket.to_string_lossy().into_owned(),
            ));
        }
        if let Some(session) = &self.session {
            env.push((
                "BINBUN_DATABASE".to_owned(),
                session.path().to_string_lossy().into_owned(),
            ));
        }
        Launch {
            cwd: self
                .session
                .as_ref()
                .and_then(|s| s.path().parent())
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf),
            env,
            ..Launch::default()
        }
    }

    /// The agent `name` started by `command` in a new terminal, where a
    /// terminal opens (beside the console and terminals, else under the
    /// code): the user's login, interactive shell runs it (their `PATH`,
    /// as typed in a terminal), in the binary's folder, tied to this
    /// window; its tab closes when it ends without an error.
    pub fn open_agent_terminal(
        &mut self,
        name: &str,
        command: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let id = self.terminals.fresh();
        self.launch_agent_in(id, name, command, cx);
        let pane = self.open_below(TabKind::Terminal(id), false, cx);
        self.focus_pane(pane, window, cx);
        cx.notify();
    }

    /// Terminal `id` made agent `name`'s, started by `command` when it is
    /// drawn (as [`Self::open_agent_terminal`] starts it).
    fn launch_agent_in(&mut self, id: u32, name: &str, command: &str, cx: &mut Context<Self>) {
        let launch = Launch {
            command: agent_command(command),
            ..self.terminal_launch()
        };
        self.terminal_ui(id, cx).launched = Some(Launched {
            name: name.to_owned(),
            launch,
        });
    }

    /// Terminal `id`, restored from a saved layout, made agent `name`'s
    /// again, by the command the settings give it now (an agent the
    /// settings no longer know leaves it a shell).
    pub(crate) fn restore_agent_terminal(&mut self, id: u32, name: &str, cx: &mut Context<Self>) {
        let agent = agents::launchables(&self.settings)
            .into_iter()
            .find(|agent| agent.name == name && !agent.command.trim().is_empty());
        if let Some(agent) = agent {
            self.launch_agent_in(id, name, &agent.command, cx);
        }
    }

    /// The agent the robot started in terminal `id`, if it is one's.
    pub(crate) fn terminal_agent(&self, id: u32) -> Option<&str> {
        self.terminals
            .list
            .get(&id)
            .and_then(|ui| ui.launched.as_ref())
            .map(|launched| launched.name.as_str())
    }

    /// A program's terminal, opened where a terminal opens (beside the
    /// console and terminals, else under the code) and focused, titled
    /// `name`: a pseudo-terminal whose program the caller starts (the
    /// debugger, its slave the program's stdin, stdout and stderr) and
    /// says the end of. The person's Restart and closing the tab come as
    /// [`ProgramRequest`]s.
    ///
    /// # Errors
    ///
    /// The pseudo-terminal cannot be made.
    pub fn open_program_terminal(
        &mut self,
        name: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Result<ProgramTerminal, String> {
        // Its size until it is drawn (it is resized then).
        let (cw, ch) = self.terminal_cell();
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a cell's pixels"
        )]
        let size = Size {
            cols: 80,
            rows: 24,
            cell_width: cw.round().max(1.0) as u32,
            cell_height: ch.round().max(1.0) as u32,
        };
        let colors = self.terminal_colors();
        let wake = self.terminal_wake(window, cx);
        let (terminal, program) = Terminal::attach(size, colors, wake)?;
        let (tell, requests) = async_channel::unbounded();
        let id = self.terminals.fresh();
        let ui = self.terminal_ui(id, cx);
        ui.terminal = Some(terminal);
        ui.colors = Some(colors);
        ui.program = Some(ProgramUi {
            name: name.to_owned(),
            requests: tell,
        });
        let pane = self.open_below(TabKind::Terminal(id), false, cx);
        self.focus_pane(pane, window, cx);
        cx.notify();
        Ok(ProgramTerminal {
            id,
            program,
            requests,
        })
    }

    /// The program of terminal `id` runs again: the terminal cleared but
    /// `line` (naming the run), on a new pseudo-terminal; the new run's
    /// side.
    ///
    /// # Errors
    ///
    /// Terminal `id` is not a program's (or has closed), or the
    /// pseudo-terminal cannot be made.
    pub fn rerun_program_terminal(&mut self, id: u32, line: &str) -> Result<Program, String> {
        let terminal = self
            .terminals
            .list
            .get_mut(&id)
            .filter(|ui| ui.program.is_some())
            .and_then(|ui| ui.terminal.as_mut())
            .ok_or_else(|| "the program's terminal has closed".to_owned())?;
        terminal.rerun(line)
    }

    /// Terminal `id`'s agent started again (its program ended with an
    /// error, or set up for binbun since); a program's caller asked to.
    fn restart_terminal(&mut self, id: u32) {
        if let Some(ui) = self.terminals.list.get_mut(&id) {
            if let Some(program) = &ui.program {
                let _ = program.requests.try_send(ProgramRequest::Restart);
                return;
            }
            ui.terminal = None;
            ui.error = None;
            ui.agent = None;
        }
    }

    /// Restart, in an ended agent's or program's note.
    fn restart_button(&self, id: u32, cx: &mut Context<Self>) -> AnyElement {
        self.ui()
            .button(("terminal-restart", id), ButtonKind::Secondary)
            .label("Restart")
            .build()
            .flex_none()
            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                this.restart_terminal(id);
                this.focus_terminal(id, window, cx);
                cx.notify();
            }))
            .into_any_element()
    }

    /// The agents the robot started that run here: each terminal and the
    /// agent's name.
    pub fn launched_agents(&self) -> Vec<(u32, String)> {
        self.terminals
            .list
            .iter()
            .filter_map(|(&id, ui)| Some((id, ui.launched.as_ref()?.name.clone())))
            .collect()
    }

    /// Whether an agent the robot started is shown (its tab the active
    /// one of a pane): the robot is lit, as the console button is for the
    /// console.
    pub fn agent_shown(&self) -> bool {
        self.terminals
            .list
            .iter()
            .filter(|(_, ui)| ui.launched.is_some())
            .any(|(&id, _)| {
                self.place_of(&TabKind::Terminal(id))
                    .is_some_and(|(_, _, shown)| shown)
            })
    }

    /// The `PATH` the user's shell gives a terminal, once read (read the
    /// first time this is asked, off the UI thread; `None` until then).
    pub fn login_path(&mut self, cx: &mut Context<Self>) -> Option<OsString> {
        if self.terminals.login_path.is_none() && self.terminals.reading_path.is_none() {
            let task = cx
                .background_executor()
                .spawn(async { agents::login_path() });
            self.terminals.reading_path = Some(cx.spawn(async move |this, cx| {
                let path = task.await;
                let _ = this.update(cx, |this, cx| {
                    this.terminals.login_path = Some(path);
                    this.terminals.reading_path = None;
                    cx.notify();
                });
            }));
        }
        self.terminals.login_path.clone()
    }

    /// What a program leaves unset shows in: the code's colours.
    fn terminal_colors(&self) -> Colors {
        Colors {
            foreground: self.theme.editor_foreground >> 8,
            background: solid(self.theme.editor) >> 8,
            cursor: self.theme.editor_foreground >> 8,
        }
    }

    /// What wakes the window when a terminal shows something new (made
    /// with the task waiting on it once).
    fn terminal_wake(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Arc<dyn Fn() + Send + Sync> {
        if let Some(wake) = &self.terminals.wake {
            return Arc::clone(wake);
        }
        let (tx, rx) = async_channel::unbounded::<()>();
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = tx.try_send(());
        });
        self.terminals.poll = Some(cx.spawn_in(window, async move |this, cx| {
            while rx.recv().await.is_ok() {
                while rx.try_recv().is_ok() {}
                if this.update_in(cx, Workspace::poll_terminals).is_err() {
                    break;
                }
            }
        }));
        self.terminals.wake = Some(Arc::clone(&wake));
        wake
    }

    /// A terminal showed something new: drawn again; one whose shell ended
    /// without an error closed.
    fn poll_terminals(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ended: Vec<u32> = self
            .terminals
            .list
            .iter()
            .filter(|(_, ui)| {
                // A program's stays, its end said.
                ui.program.is_none()
                    && ui
                        .terminal
                        .as_ref()
                        .is_some_and(|t| t.frame().exited == Some(Exit::Code(0)))
            })
            .map(|(&id, _)| id)
            .collect();
        for id in ended {
            self.end_terminal(id, window, cx);
        }
        self.watch_agents(window, cx);
        cx.notify();
    }

    /// Ends terminal `id`'s program (a program's caller told); its tabs
    /// closed.
    fn end_terminal(&mut self, id: u32, window: &mut Window, cx: &mut Context<Self>) {
        self.forget_terminal(id);
        if self.terminals.last == Some(id) {
            self.terminals.last = None;
        }
        let kind = TabKind::Terminal(id);
        self.take_parked(&kind);
        if let Some((pane, index, _)) = self.place_of(&kind) {
            self.layout.close_tab(pane, index);
            self.after_layout(window, cx);
        }
    }

    /// Terminal `id` gone: the program it started ended, a program's
    /// caller told to end its own (or that its tab closed after it ended).
    fn forget_terminal(&mut self, id: u32) {
        let Some(ui) = self.terminals.list.remove(&id) else {
            return;
        };
        if let Some(program) = &ui.program {
            let request = if ui.running() {
                ProgramRequest::Terminate
            } else {
                ProgramRequest::Closed
            };
            let _ = program.requests.try_send(request);
        }
    }

    /// Ends the terminals whose tabs closed (but those hidden); one where a
    /// program the shell started runs, or a program's that runs, is asked
    /// about first.
    pub fn forget_terminals(&mut self) {
        let gone: Vec<u32> = self
            .terminals
            .list
            .iter()
            .filter(|&(&id, ui)| !ui.hidden && !self.has_tab(&TabKind::Terminal(id)))
            .map(|(&id, _)| id)
            .collect();
        for id in gone {
            if self.terminals.question == Some(id) {
                continue;
            }
            let busy = self.terminals.list.get(&id).is_some_and(|ui| {
                ui.running()
                    && (ui.program.is_some() || ui.terminal.as_ref().is_some_and(Terminal::busy))
            });
            if !busy {
                self.forget_terminal(id);
            } else if self.terminals.question.is_none() {
                self.terminals.question = Some(id);
                self.terminals.asked_at.set(Bounds::default());
            }
        }
        if self
            .terminals
            .last
            .is_some_and(|id| !self.terminals.list.contains_key(&id))
        {
            self.terminals.last = None;
        }
    }

    /// The keys of the terminal with the focus taken before the window's
    /// (once for the window).
    fn ensure_terminal_keys(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.terminals.keys.is_some() {
            return;
        }
        let this = cx.weak_entity();
        let handle = window.window_handle();
        self.terminals.keys = Some(cx.intercept_keystrokes(move |event, window, cx| {
            if window.window_handle() != handle {
                return;
            }
            let taken = this
                .update(cx, |this, cx| {
                    this.terminal_key(&event.keystroke, window, cx)
                })
                .unwrap_or(false);
            if taken {
                cx.stop_propagation();
            }
        }));
    }

    /// `keystroke` with a terminal focused: whether it took it (binbun's
    /// chords left to the window).
    fn terminal_key(
        &mut self,
        keystroke: &Keystroke,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        // While a debugging session shows, its keys are the debugger's.
        if self
            .terminals
            .list
            .values()
            .any(|ui| ui.focus.is_focused(window))
            && self.debugger_key(keystroke, window, cx)
        {
            return true;
        }
        let Some((&id, ui)) = self
            .terminals
            .list
            .iter()
            .find(|(_, ui)| ui.focus.is_focused(window))
        else {
            return false;
        };
        let Some(terminal) = &ui.terminal else {
            return false;
        };
        let m = keystroke.modifiers;
        let key = keystroke.key.as_str();
        let chord = if cfg!(target_os = "macos") {
            m.platform && !m.control && !m.alt
        } else {
            m.control && m.shift && !m.alt && !m.platform
        };
        if chord && key == "c" {
            if let Some(text) = terminal.copy() {
                cx.write_to_clipboard(ClipboardItem::new_string(text));
            }
            return true;
        }
        let shift_insert = !cfg!(target_os = "macos") && m.shift && key == "insert";
        if (chord && key == "v") || shift_insert {
            if let Some(text) = cx.read_from_clipboard().and_then(|c| c.text()) {
                terminal.input(Input::Paste(text));
            }
            return true;
        }
        if m.platform || (m.control && m.shift) || (m.control && key == "`") {
            return false;
        }
        if terminal.frame().exited.is_some() {
            // A program's stays, for Restart.
            if ui.program.is_none() {
                self.end_terminal(id, window, cx);
            }
            return true;
        }
        terminal.input(Input::Key {
            key: key.to_owned(),
            text: keystroke.key_char.clone(),
            mods: mods(m),
            repeat: false,
        });
        true
    }

    /// Terminal `id` in pane `pane`: started at the size it is drawn at,
    /// resized with it, told its focus and colours.
    pub fn render_terminal(
        &mut self,
        pane: PaneId,
        id: u32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let cw = self.char_width(window);
        let cell = (cw, self.row(self.settings.c_line_height));
        let colors = self.terminal_colors();
        let started = self
            .terminals
            .list
            .get(&id)
            .is_some_and(|ui| ui.terminal.is_some() || ui.error.is_some());
        let launch = (!started).then(|| {
            self.terminals
                .list
                .get(&id)
                .and_then(|ui| ui.launched.as_ref())
                .map_or_else(|| self.terminal_launch(), |l| l.launch.clone())
        });
        let wake = (!started).then(|| self.terminal_wake(window, cx));
        let ui = self.terminal_ui(id, cx);
        let size = grid_size(ui.bounds.get(), cell);
        match (&ui.terminal, size, launch.zip(wake)) {
            (None, Some(size), Some((launch, wake))) => {
                match Terminal::start(&launch, size, colors, wake) {
                    Ok(t) => ui.terminal = Some(t),
                    Err(e) => {
                        let what = ui
                            .launched
                            .as_ref()
                            .map_or_else(|| "The shell".to_owned(), |l| l.name.clone());
                        ui.error = Some(format!("{what} did not start: {e}"));
                    }
                }
                ui.colors = Some(colors);
            }
            (Some(t), Some(size), _) if t.size() != size => t.resize(size),
            _ => {}
        }
        let focused = ui.focus.is_focused(window);
        if let Some(t) = &ui.terminal {
            if ui.focused != focused {
                t.input(Input::Focus(focused));
            }
            if ui.colors != Some(colors) {
                t.input(Input::Colors(colors));
            }
        }
        ui.focused = focused;
        ui.colors = Some(colors);
        self.terminal_body(pane, id, focused, cx)
    }

    /// The terminal's grid drawn, its mouse and wheel taken; the program's
    /// end or failure to start said at its foot.
    fn terminal_body(
        &mut self,
        pane: PaneId,
        id: u32,
        focused: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme;
        let look = Look {
            font: self.code_font(),
            size: px(self.code_size()),
            cell: self.terminal_cell(),
            selection: hsla(theme.selection),
            scrollbar: hsla(theme.scrollbar_thumb),
            focused,
        };
        let Some(ui) = self.terminals.list.get(&id) else {
            return div().into_any_element();
        };
        let frame = ui.terminal.as_ref().map(Terminal::frame);
        let background = frame
            .as_ref()
            .map_or_else(|| hsla(solid(theme.editor)), |f| rgb(f.background));
        let program = ui.program.is_some();
        let note = ui.note(frame.as_ref().and_then(|f| f.exited));
        // An agent or a program ended (or did not start) can be started
        // again.
        let restart = (note.is_some() && (ui.launched.is_some() || program))
            .then(|| self.restart_button(id, cx));
        let weak = cx.weak_entity();
        let grid = canvas(
            |_, _, _| {},
            move |bounds, (), window, cx| {
                if let Some(frame) = &frame {
                    paint_grid(frame, &look, bounds, window, cx);
                }
                // A drag selects, and a button comes up, beyond the grid.
                let moved = weak.clone();
                window.on_mouse_event(move |e: &MouseMoveEvent, phase, _, cx| {
                    if phase == DispatchPhase::Bubble {
                        let _ = moved.update(cx, |this, _| this.terminal_moved(id, e, bounds));
                    }
                });
                window.on_mouse_event(move |e: &MouseUpEvent, phase, _, cx| {
                    if phase == DispatchPhase::Bubble {
                        let _ = weak.update(cx, |this, _| this.terminal_released(id, e));
                    }
                });
            },
        );
        let pressed = || {
            cx.listener(move |this: &mut Self, e: &MouseDownEvent, window, cx| {
                this.terminal_pressed(pane, id, e, window, cx);
            })
        };
        div()
            .id(("terminal", id))
            .track_focus(&ui.focus)
            .size_full()
            .relative()
            .overflow_hidden()
            .bg(background)
            .p(self.z(4.0))
            .on_mouse_down(MouseButton::Left, pressed())
            .on_mouse_down(MouseButton::Middle, pressed())
            .on_mouse_down(MouseButton::Right, pressed())
            .on_scroll(cx.listener(move |this, e: &ScrollEvent, _, cx| {
                this.terminal_wheel(id, e);
                cx.stop_propagation();
            }))
            .child(
                div()
                    .size_full()
                    .relative()
                    .child(measured(Rc::clone(&ui.bounds)).absolute().size_full())
                    .child(grid.absolute().size_full()),
            )
            .children(note.map(|note| {
                div()
                    .absolute()
                    .left_0()
                    .right_0()
                    .bottom_0()
                    .flex()
                    .items_center()
                    .justify_between()
                    // A bar for its button: 6 around it, past its top line.
                    .min_h(self.z(ICON_BUTTON + 2.0 * CONTROL_INSET) + px(1.0))
                    .pl(self.z(space::S8))
                    .pr(self.z(CONTROL_INSET))
                    .bg(hsla(solid(theme.panel)))
                    .border_t_1()
                    .border_color(hsla(theme.border_variant))
                    .text_color(hsla(theme.text_muted))
                    .child(note)
                    .children(restart)
            }))
            .into_any_element()
    }

    /// `at` in the grid of terminal `id`, in its pixels (whole ones a
    /// cell).
    fn grid_point(&self, id: u32, at: Point<Pixels>) -> Option<(f32, f32)> {
        let ui = self.terminals.list.get(&id)?;
        let size = ui.terminal.as_ref()?.size();
        let origin = ui.bounds.get().origin;
        let (cw, ch) = self.terminal_cell();
        #[expect(clippy::cast_precision_loss, reason = "a cell's pixels")]
        let (width, height) = (size.cell_width as f32, size.cell_height as f32);
        Some((
            f32::from(at.x - origin.x) / cw * width,
            f32::from(at.y - origin.y) / ch * height,
        ))
    }

    /// A button down on terminal `id`: to the program where it takes the
    /// pointer (Shift not held), else the left one selects, the right one
    /// opens the menu.
    fn terminal_pressed(
        &mut self,
        pane: PaneId,
        id: u32,
        e: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.focus_pane(pane, window, cx);
        cx.stop_propagation();
        let Some((x, y)) = self.grid_point(id, e.position) else {
            return;
        };
        let button = match e.button {
            MouseButton::Left => Button::Left,
            MouseButton::Middle => Button::Middle,
            MouseButton::Right => Button::Right,
            MouseButton::Navigate(_) => return,
        };
        let Some(ui) = self.terminals.list.get_mut(&id) else {
            return;
        };
        let Some(terminal) = &ui.terminal else {
            return;
        };
        if terminal.frame().pointer && !e.modifiers.shift {
            ui.held.push(button);
            terminal.input(Input::Pointer {
                what: Pointer::Press(button),
                x,
                y,
                mods: mods(e.modifiers),
            });
        } else if button == Button::Left {
            ui.selecting = true;
            terminal.input(Input::SelectFrom {
                x,
                y,
                clicks: e.click_count,
            });
        } else if button == Button::Right {
            let copy = terminal.copy().is_some();
            self.terminal_menu(id, copy, e.position, window, cx);
        }
    }

    /// The pointer moved, anywhere: a drag from terminal `id` selects; over
    /// its grid `bounds`, a program taking the pointer is told.
    fn terminal_moved(&self, id: u32, e: &MouseMoveEvent, bounds: Bounds<Pixels>) {
        let Some(ui) = self.terminals.list.get(&id) else {
            return;
        };
        let (Some(terminal), Some((x, y))) = (&ui.terminal, self.grid_point(id, e.position)) else {
            return;
        };
        if ui.selecting && e.pressed_button == Some(MouseButton::Left) {
            terminal.input(Input::SelectTo { x, y });
        } else if (!ui.held.is_empty() || bounds.contains(&e.position)) && terminal.frame().pointer
        {
            terminal.input(Input::Pointer {
                what: Pointer::Move,
                x,
                y,
                mods: mods(e.modifiers),
            });
        }
    }

    /// A button came up, anywhere: the selection from terminal `id` ends,
    /// or the program that had it go down is told.
    fn terminal_released(&mut self, id: u32, e: &MouseUpEvent) {
        let point = self.grid_point(id, e.position);
        let Some(ui) = self.terminals.list.get_mut(&id) else {
            return;
        };
        let button = match e.button {
            MouseButton::Left => {
                ui.selecting = false;
                Button::Left
            }
            MouseButton::Middle => Button::Middle,
            MouseButton::Right => Button::Right,
            MouseButton::Navigate(_) => return,
        };
        let Some(at) = ui.held.iter().position(|&b| b == button) else {
            return;
        };
        ui.held.remove(at);
        if let (Some(terminal), Some((x, y))) = (&ui.terminal, point) {
            terminal.input(Input::Pointer {
                what: Pointer::Release(button),
                x,
                y,
                mods: mods(e.modifiers),
            });
        }
    }

    /// The wheel over terminal `id`: three lines a notch.
    fn terminal_wheel(&mut self, id: u32, e: &ScrollEvent) {
        let (_, ch) = self.terminal_cell();
        let back = match wheel(e) {
            Wheel::Lines(y) => y * 3.0,
            Wheel::Pixels(y) => y / ch,
        };
        let point = self.grid_point(id, e.position);
        let Some(ui) = self.terminals.list.get_mut(&id) else {
            return;
        };
        let (Some(terminal), Some((x, y))) = (&ui.terminal, point) else {
            return;
        };
        ui.wheel -= back;
        let lines = ui.wheel.trunc();
        ui.wheel -= lines;
        #[expect(clippy::cast_possible_truncation, reason = "a few lines")]
        let lines = lines as isize;
        if lines != 0 {
            terminal.input(Input::Wheel {
                lines,
                x,
                y,
                mods: mods(e.modifiers),
            });
        }
    }

    /// Terminal `id`'s menu: Copy (if something is selected) and Paste.
    fn terminal_menu(
        &mut self,
        id: u32,
        copy: bool,
        at: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let chord = |key: &str| {
            if cfg!(target_os = "macos") {
                format!("⌘{key}")
            } else {
                format!("Ctrl+Shift+{key}")
            }
        };
        let items = vec![
            OwnItem {
                enabled: copy,
                key: Some(chord("C")),
                ..OwnItem::new("Copy", move |this, _, cx| {
                    let text = this
                        .terminals
                        .list
                        .get(&id)
                        .and_then(|ui| ui.terminal.as_ref()?.copy());
                    if let Some(text) = text {
                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                    }
                })
            },
            OwnItem {
                key: Some(chord("V")),
                ..OwnItem::new("Paste", move |this, window, cx| {
                    let text = cx.read_from_clipboard().and_then(|c| c.text());
                    if let (Some(text), Some(terminal)) = (
                        text,
                        this.terminals
                            .list
                            .get(&id)
                            .and_then(|ui| ui.terminal.as_ref()),
                    ) {
                        terminal.input(Input::Paste(text));
                    }
                    this.focus_terminal(id, window, cx);
                })
            },
        ];
        self.toggle_own_menu(format!("terminal-{id}"), at, items, window, cx);
    }

    /// The status bar's console button's menu (a click or a right-click):
    /// the console, each terminal, a new one, the log, and the bottom dock
    /// shown or hidden as it is.
    pub fn shell_menu(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let shown = |kind: &TabKind| self.place_of(kind).is_some_and(|(_, _, shown)| shown);
        let mut items = vec![OwnItem {
            checked: shown(&TabKind::Console),
            icon: Some(IconName::SquareTerminal.path()),
            ..OwnItem::new("Console", |this, window, cx| {
                this.show_shell(TabKind::Console, false, window, cx);
            })
        }];
        // The robot's agents are in the robot's menu.
        let plain: Vec<u32> = self
            .terminals
            .list
            .iter()
            .filter(|(_, ui)| ui.launched.is_none())
            .map(|(&id, _)| id)
            .collect();
        for id in plain {
            items.push(OwnItem {
                checked: shown(&TabKind::Terminal(id)),
                icon: Some(IconName::Terminal.path()),
                ..OwnItem::new(self.terminal_title(id), move |this, window, cx| {
                    this.show_shell(TabKind::Terminal(id), false, window, cx);
                })
            });
        }
        items.push(OwnItem {
            key: commands::key_label(&self.keymap, Command::NewTerminal),
            icon: Some(IconName::Plus.path()),
            ..OwnItem::new("New Terminal", Workspace::new_terminal)
        });
        items.push(OwnItem {
            checked: shown(&TabKind::Log),
            icon: Some(IconName::ScrollText.path()),
            ..OwnItem::new("Log", |this, window, cx| {
                this.show_log(false, window, cx);
            })
        });
        // The bottom dock as it is (a click on the button no longer
        // toggles it; Ctrl+Backtick does).
        if self.layout.dock().is_some() {
            let label = if self.layout.dock_shown() {
                "Hide Bottom Dock"
            } else {
                "Show Bottom Dock"
            };
            items.push(OwnItem::new(label, Workspace::toggle_bottom_dock));
        }
        self.toggle_menu_beside("console-toggle", Beside::OverStatusBar, items, window, cx);
    }

    /// The asked terminal's tab, brought back while the question is open
    /// (the question hangs from it), whatever closed it.
    pub fn show_asked_terminal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.terminals.question else {
            return;
        };
        let kind = TabKind::Terminal(id);
        if !self.place_of(&kind).is_some_and(|(_, _, shown)| shown) {
            self.show_shell(kind, false, window, cx);
        }
    }

    /// The question asked when a terminal's tab closed while a program
    /// runs in it, a popover from the tab's close button: end it (a
    /// program's: its caller told to terminate it), or keep it running
    /// (a press elsewhere, Escape). None until the tab is drawn.
    pub fn render_terminal_question(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let id = self.terminals.question?;
        let at = self.terminals.asked_at.get();
        if at.size.width <= px(0.0) {
            return None;
        }
        let ui = self.ui();
        let program = self
            .terminals
            .list
            .get(&id)
            .and_then(|ui| ui.program.as_ref())
            .map(|program| program.name.clone());
        let (question, end) = match program {
            Some(name) => (format!("Terminate {name}?"), "Terminate"),
            None => (
                format!("End the program running in {}?", self.terminal_title(id)),
                "End It",
            ),
        };
        let button = |id: &'static str, label: &'static str, kind: ButtonKind| {
            ui.button(id, kind).label(label).keeps_focus().build()
        };
        // Under the close button, its left edge a popover's inset left of
        // the button's, kept in the window.
        let width = self.z(QUESTION_WIDTH);
        let inset = self.z(space::S10);
        let right = window.viewport_size().width - self.z(space::S8);
        let left = (at.origin.x - inset)
            .min(right - width)
            .max(self.z(space::S8));
        let top = at.origin.y + at.size.height + self.z(space::S4);
        Some(
            ui.popover()
                .id("end-terminal")
                .track_focus(&self.overlay_focus)
                .absolute()
                .left(left)
                .top(top)
                .w(width)
                .p(inset)
                .gap(inset)
                .on_any_mouse_down(|_, _, cx| cx.stop_propagation())
                .on_mouse_down_out(cx.listener(|this, _: &MouseDownEvent, window, cx| {
                    this.dismiss_overlays(window, cx);
                }))
                .child(div().font_weight(FontWeight::SEMIBOLD).child(question))
                .child(
                    div()
                        .flex()
                        .justify_end()
                        .gap(self.z(space::S6))
                        .child(
                            button("terminal-keep", "Keep Running", ButtonKind::Secondary)
                                .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                                    this.close_overlays(window, cx);
                                    cx.notify();
                                })),
                        )
                        .child(button("terminal-end", end, ButtonKind::Primary).on_click(
                            cx.listener(move |this, _: &ClickEvent, window, cx| {
                                this.terminals.question = None;
                                this.end_terminal(id, window, cx);
                                this.forget_terminals();
                                this.close_overlays(window, cx);
                                cx.notify();
                            }),
                        )),
                )
                .into_any_element(),
        )
    }
}

impl Workspace {
    /// Whether an agent of `harness` is connected to this window.
    fn harness_connected(&self, harness: &Harness) -> bool {
        self.served.as_ref().is_some_and(|(_, ui, _)| {
            ui.agents()
                .iter()
                .any(|agent| agents::harness(&agent.name).is_some_and(|h| h.name == harness.name))
        })
    }

    /// The offers whose harness has an agent connected now, done with: one
    /// that leaves later is not offered binbun again (a later start that
    /// does not connect makes a new offer). One setting up is kept.
    pub fn retire_agent_offers(&mut self) {
        let connected: Vec<&'static str> = self
            .terminals
            .offers
            .iter()
            .filter(|(_, offer)| offer.progress != Progress::Running)
            .filter_map(|(&name, _)| {
                agents::harness(name)
                    .filter(|harness| self.harness_connected(harness))
                    .map(|_| name)
            })
            .collect();
        for name in connected {
            self.terminals.offers.remove(name);
        }
    }

    /// The coding agents the terminals' programs say they are, each
    /// noted when it starts (its harness known, with a setup; or started
    /// again, the terminal probed again): an offer made for its harness if
    /// there is none, the window drawn again when it is due.
    fn watch_agents(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let now = Instant::now();
        let wall = unix_millis();
        let mut started = Vec::new();
        for ui in self.terminals.list.values_mut() {
            let Some(frame) = ui.terminal.as_ref().map(Terminal::frame) else {
                continue;
            };
            let harness = frame
                .status
                .as_ref()
                .and_then(|status| agents::harness(&status.app))
                .filter(|harness| harness.setup.is_some());
            let same = match (&ui.agent, harness) {
                (Some(seen), Some(harness)) => {
                    seen.harness.name == harness.name && seen.probes == frame.probes
                }
                (None, None) => true,
                (Some(_), None) | (None, Some(_)) => false,
            };
            if same {
                continue;
            }
            ui.agent = harness.map(|harness| Seen {
                harness,
                probes: frame.probes,
                since: now,
                wall,
            });
            started.extend(harness.map(|harness| harness.name));
        }
        if started.is_empty() {
            return;
        }
        // What was read for an earlier start is not this one's.
        self.terminals.announced.clear();
        // Its binbun mcp runs the Python the settings name.
        self.check_python(cx);
        if self.terminals.quiet.is_none() {
            self.terminals.quiet = Some(
                agents::quiet_path()
                    .map(|path| agents::read_quiet(&path))
                    .unwrap_or_default(),
            );
        }
        for name in started {
            self.terminals.offers.entry(name).or_insert(Offer {
                progress: Progress::Offered,
                since: now,
            });
        }
        cx.spawn_in(window, async move |this, cx| {
            cx.background_executor().timer(SERVER_AFTER).await;
            let _ = this.update(cx, |_, cx| cx.notify());
        })
        .detach();
        self.terminals.watching = Some(cx.spawn_in(window, async move |this, cx| {
            while now.elapsed() < WATCH {
                let read = cx
                    .background_executor()
                    .spawn(async {
                        Place::Servers
                            .path()
                            .map(|dir| agents::announced(&dir))
                            .unwrap_or_default()
                    })
                    .await;
                let changed = this.update(cx, |this, cx| {
                    if this.terminals.announced != read {
                        this.terminals.announced = read;
                        cx.notify();
                    }
                });
                if changed.is_err() {
                    break;
                }
                cx.background_executor().timer(WATCH_EVERY).await;
            }
        }));
    }

    /// The banners offering binbun's setup to the coding agents in
    /// terminals that have not connected, or saying how their setup went
    /// (the stack shows the first not put away).
    pub fn agent_banners(&self) -> Vec<Banner> {
        self.terminals
            .offers
            .iter()
            .filter_map(|(&name, offer)| self.agent_banner(name, offer))
            .collect()
    }

    /// The latest start of the harness `name`'s agent in a terminal still
    /// running it: the terminal, when, and the binbun server it started
    /// (announced from shortly before on), if one.
    fn agent_start(&self, name: &str) -> Option<(u32, Instant, Option<&Announced>)> {
        let (id, seen) = self
            .terminals
            .list
            .iter()
            .filter_map(|(&id, ui)| {
                Some((
                    id,
                    ui.agent.as_ref().filter(|seen| seen.harness.name == name)?,
                ))
            })
            .max_by_key(|(_, seen)| seen.since)?;
        let server = self
            .terminals
            .announced
            .iter()
            .filter(|server| {
                server.started + SERVER_BEFORE >= seen.wall
                    && agents::harness(&server.agent).is_some_and(|h| h.name == name)
            })
            .max_by_key(|server| server.started);
        Some((id, seen.since, server))
    }

    /// Offer `offer`'s banner for the harness `name`, if it has one now:
    /// none once an agent of it is connected, or while the server its
    /// agent started starts. Its server failed, why; none [`SERVER_AFTER`]
    /// after it started: offered, or (set up) a restart said, or (set up
    /// and restarted) that it still does not run binbun.
    fn agent_banner(&self, name: &'static str, offer: &Offer) -> Option<Banner> {
        let harness = agents::harness(name)?;
        if offer.progress != Progress::Running && self.harness_connected(harness) {
            return None;
        }
        let start = self.agent_start(name);
        let (terminal, since) = (start.map(|s| s.0), start.map(|s| s.1));
        let server = start.and_then(|s| s.2).map(|server| &server.start);
        let due = since.is_some_and(|since| since.elapsed() >= SERVER_AFTER);
        // Started again since Set Up: its server may be on its way.
        let restarted = since.is_some_and(|since| since > offer.since);
        // An offer put away is put away for its terminal; how a setup went,
        // whichever terminal runs the agent.
        let place = match offer.progress {
            Progress::Offered => terminal,
            Progress::Running | Progress::Done | Progress::Failed(_) => None,
        };
        let banner = |tone, text: String, buttons, closable| Banner {
            kind: Kind::Agent,
            priority: Priority::Question,
            about: format!("{name}\n{place:?}\n{text}"),
            text,
            tone,
            buttons,
            closable,
        };
        let button = |label: &str, action| BannerButton {
            label: label.to_owned(),
            action,
        };
        let connect = || {
            vec![button(
                "Connect an Agent…",
                Action::Command(Command::ConnectAgent),
            )]
        };
        match (&offer.progress, server) {
            (Progress::Running, _) => Some(banner(
                Tone::Busy,
                format!("Adding binbun to {name}…"),
                Vec::new(),
                false,
            )),
            // Its Python set up since: it takes it at its next call.
            (_, Some(Start::Failed(_))) if self.python_set_up() => None,
            (_, Some(Start::Failed(error))) => Some(banner(
                Tone::Error,
                format!("{name}'s binbun server could not start: {error}"),
                if self.python_broken() {
                    vec![button("Set Up Python", Action::SetUpPython)]
                } else {
                    connect()
                },
                true,
            )),
            (_, Some(Start::Starting | Start::Ready)) => None,
            (Progress::Offered, None) => {
                let quiet = self
                    .terminals
                    .quiet
                    .as_ref()
                    .is_some_and(|q| q.contains(name));
                if quiet || !due {
                    return None;
                }
                // The robot's terminals running it start again once it is
                // set up.
                let restarts = !self.launched_running(name).is_empty();
                let set_up = match (harness.setup, restarts) {
                    (Some(Setup::Shell(_)), true) => "Set Up and Restart",
                    (Some(Setup::Shell(_)), false) => "Set Up",
                    (Some(Setup::Json { .. }) | None, _) => "Set Up…",
                };
                Some(banner(
                    Tone::Info,
                    format!("{name} is running in a terminal but isn't connected to binbun."),
                    vec![
                        button(set_up, Action::SetUpAgent(name.to_owned())),
                        button("Don't Ask Again", Action::QuietAgent(name.to_owned())),
                    ],
                    true,
                ))
            }
            (Progress::Done, None) if restarted && due => Some(banner(
                Tone::Error,
                format!(
                    "{name} restarted without starting binbun's server: its setup isn't \
                         where this {name} reads it."
                ),
                connect(),
                true,
            )),
            (Progress::Done, None) if restarted => None,
            (Progress::Done, None) => Some(banner(
                Tone::Info,
                format!("binbun is added to {name}: restart it to connect."),
                Vec::new(),
                true,
            )),
            (Progress::Failed(error), None) => Some(banner(
                Tone::Error,
                format!("Adding binbun to {name} failed: {error}"),
                connect(),
                true,
            )),
        }
    }

    /// Terminal `id`'s tab icon and its colour: what its program says it
    /// is doing (OSC 7501: a program that knows the terminal takes the
    /// reports leaves its title's own mark out), else a terminal's.
    pub fn terminal_icon(&self, id: u32) -> (IconName, u32) {
        let theme = self.theme;
        let ui = self.terminals.list.get(&id);
        let state = ui
            .and_then(|ui| ui.terminal.as_ref())
            .and_then(|t| t.frame().status.as_ref().map(|status| status.state));
        let idle = if ui.is_some_and(|ui| ui.launched.is_some()) {
            IconName::Bot
        } else {
            IconName::Terminal
        };
        match state {
            Some(State::Working) => (IconName::LoaderCircle, theme.accent),
            Some(State::Blocked) => (IconName::CircleAlert, theme.accent),
            Some(State::Done) => (IconName::CircleCheck, theme.success),
            Some(State::Error) => (IconName::CircleX, theme.error),
            Some(State::Idle) | None => (idle, theme.text_muted),
        }
    }

    /// The robot's terminals in which agent `name` runs.
    fn launched_running(&self, name: &str) -> Vec<u32> {
        self.terminals
            .list
            .iter()
            .filter(|(_, ui)| {
                ui.launched.is_some() && ui.agent.as_ref().is_some_and(|s| s.harness.name == name)
            })
            .map(|(&id, _)| id)
            .collect()
    }

    /// The banner's Set Up: the harness's own command run for this
    /// binbun, off the UI thread; Connect an Agent where a config file
    /// takes it.
    pub fn set_up_agent(&mut self, name: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(harness) = agents::harness(name) else {
            return;
        };
        let row = match harness.setup {
            Some(Setup::Shell(_)) => setup_rows(&agents::this_binbun())
                .into_iter()
                .find(|row| row.name == harness.name),
            Some(Setup::Json { .. }) | None => None,
        };
        let (Some(row), Some(offer)) = (row, self.terminals.offers.get_mut(harness.name)) else {
            self.run(Command::ConnectAgent, window, cx);
            return;
        };
        offer.progress = Progress::Running;
        let ran = cx
            .background_executor()
            .spawn(async move { agents::run_setup(&row.text) });
        let name = harness.name;
        cx.spawn(async move |this, cx| {
            let result = ran.await;
            let _ = this.update(cx, |this, cx| {
                if let Some(offer) = this.terminals.offers.get_mut(name) {
                    offer.progress = match result {
                        Ok(()) => Progress::Done,
                        Err(error) => Progress::Failed(error),
                    };
                    // An agent starting from now has the setup.
                    offer.since = Instant::now();
                }
                // Set Up and Restart: the robot's terminals running it
                // start it again, now with binbun's server.
                if this
                    .terminals
                    .offers
                    .get(name)
                    .is_some_and(|offer| matches!(offer.progress, Progress::Done))
                {
                    for id in this.launched_running(name) {
                        this.restart_terminal(id);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// The banner's Don't Ask Again: the harness named never offered
    /// binbun's setup again (kept with the other harnesses so named).
    pub fn quiet_agent(&mut self, name: &str) {
        let quiet = self.terminals.quiet.get_or_insert_with(BTreeSet::new);
        quiet.insert(name.to_owned());
        if let Some(path) = agents::quiet_path()
            && let Err(error) = agents::write_quiet(&path, quiet)
        {
            self.fail(error);
        }
    }
}

#[cfg(all(debug_assertions, unix))]
impl Workspace {
    /// Debug builds: once the binary is analysed, a program's terminal
    /// running `BINBUN_RIG_PROGRAM` (a shell command), spawned here on its
    /// slave, standing in for the debugger in the UI rig: Restart runs it
    /// again, closing it while it runs ends it.
    pub fn rig_program_terminal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        static OPENED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if self.stage < binbun_gui_view::Stage::Warmed {
            return;
        }
        let Ok(command) = std::env::var("BINBUN_RIG_PROGRAM") else {
            return;
        };
        if OPENED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let name = command
            .split_whitespace()
            .next()
            .and_then(|program| Path::new(program).file_name())
            .map_or_else(|| command.clone(), |n| n.to_string_lossy().into_owned());
        let tab = match self.open_program_terminal(&name, window, cx) {
            Ok(tab) => tab,
            Err(error) => {
                self.fail(error);
                return;
            }
        };
        let mut pid = rig_spawn(&command, &tab.program);
        let (id, requests) = (tab.id, tab.requests);
        cx.spawn_in(window, async move |this, cx| {
            let mut runs = 1;
            while let Ok(request) = requests.recv().await {
                match request {
                    ProgramRequest::Restart => {
                        runs += 1;
                        let line = format!("Run {runs} of {name}");
                        let rerun = this.update(cx, |this, cx| {
                            cx.notify();
                            this.rerun_program_terminal(id, &line)
                        });
                        if let Ok(Ok(program)) = rerun {
                            pid = rig_spawn(&command, &program);
                        }
                    }
                    ProgramRequest::Terminate => {
                        if let Some(pid) = pid.and_then(rustix::process::Pid::from_raw) {
                            let _ =
                                rustix::process::kill_process(pid, rustix::process::Signal::TERM);
                        }
                        break;
                    }
                    ProgramRequest::Closed => break,
                }
            }
        })
        .detach();
    }
}

/// `command` run by `sh` on `program`'s slave (opened by the child, which
/// leads no session: never anyone's controlling terminal), its end said
/// to the terminal: the rig's stand-in for the debugger. Its pid.
#[cfg(all(debug_assertions, unix))]
fn rig_spawn(command: &str, program: &Program) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{Command, Stdio};

    use rustix::process::Signal;

    let mut child = Command::new("sh")
        .arg("-c")
        .arg(format!("exec <>\"$0\" >&0 2>&0; {command}"))
        .arg(program.slave())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let pid = i32::try_from(child.id()).ok();
    let program = program.clone();
    std::thread::spawn(move || {
        let Ok(status) = child.wait() else {
            return;
        };
        let names = [
            (Signal::SEGV, "SIGSEGV"),
            (Signal::ABORT, "SIGABRT"),
            (Signal::KILL, "SIGKILL"),
            (Signal::TERM, "SIGTERM"),
            (Signal::INT, "SIGINT"),
        ];
        program.ended(match (status.code(), status.signal()) {
            (Some(code), _) => Exit::Code(u32::try_from(code).unwrap_or_default()),
            (None, signal) => Exit::Signal(
                names
                    .iter()
                    .find(|(s, _)| Some(s.as_raw()) == signal)
                    .map(|&(_, name)| name),
            ),
        });
    });
    pid
}

/// `frame` painted in `bounds`: each run's background, selection and
/// text (a row's backgrounds before its text, which may run into the next
/// run's blank cells), the cursor, where the grid is in the scrollback.
fn paint_grid(
    frame: &Frame,
    look: &Look,
    bounds: Bounds<Pixels>,
    window: &mut Window,
    cx: &mut App,
) {
    let (cw, ch) = look.cell;
    for (y, runs) in frame.rows.iter().enumerate() {
        #[expect(clippy::cast_precision_loss, reason = "a row in sight")]
        let top = bounds.origin.y + px(y as f32 * ch);
        let left = |run: &Run| bounds.origin.x + px(f32::from(run.column) * cw);
        for run in runs {
            let cell = Bounds::new(
                point(left(run), top),
                size(px(f32::from(run.columns) * cw), px(ch)),
            );
            if let Some(bg) = run.bg {
                window.paint_quad(fill(cell, rgb(bg)));
            }
            if run.selected {
                window.paint_quad(fill(cell, look.selection));
            }
        }
        for (at, run) in runs.iter().enumerate() {
            if run.text.trim().is_empty() && !run.underline && !run.strikethrough {
                continue;
            }
            let color = if run.faint {
                rgb(run.fg).opacity(0.6)
            } else {
                rgb(run.fg)
            };
            let after = blank_cells(runs.get(at + 1..).unwrap_or_default());
            let origin = point(left(run), top);
            paint_text(&run.text, run, color, origin, after, look, window, cx);
        }
    }
    paint_cursor(frame, look, bounds, window, cx);
    paint_scroll(frame, look, bounds, window);
}

/// How many blank cells start `runs` (those after a run, up to four):
/// the room a glyph wider than its cell may take there.
fn blank_cells(runs: &[Run]) -> u16 {
    let mut blank: u16 = 0;
    for run in runs {
        let spaces = run.text.chars().take_while(|&c| c == ' ').count();
        if run.wide || spaces < run.text.chars().count() {
            return blank.saturating_add(u16::try_from(spaces).unwrap_or(u16::MAX));
        }
        blank = blank.saturating_add(run.columns);
        if blank >= 4 {
            break;
        }
    }
    blank
}

/// `text` in `run`'s style and `color` at `origin`, a glyph a column (a
/// character the font lacks takes another's advance, which would push what
/// follows it off its columns; a wide character is a run of its own). A
/// glyph wider than its cell (Iosevka draws `…`, `→` and `⏺` two columns
/// wide where the terminal gives them one) runs on into the blank cells
/// after it (`after` of them follow the run), as the font means it to;
/// without the room it is drawn apart, shrunk to its cell on the line's
/// baseline, a blank in its place: it covered the character after it. A
/// character shrunk once is shrunk everywhere in the run, so a repeated
/// one (`⏵⏵`) is drawn alike. The block elements are drawn as
/// rectangles ([`block`]).
#[expect(
    clippy::too_many_arguments,
    reason = "the text, its run and colour, where, the room after, the look and the window"
)]
fn paint_text(
    text: &str,
    run: &Run,
    color: Hsla,
    origin: Point<Pixels>,
    after: u16,
    look: &Look,
    window: &mut Window,
    cx: &mut App,
) {
    let font = Font {
        weight: if run.bold {
            FontWeight::BOLD
        } else {
            look.font.weight
        },
        style: if run.italic {
            FontStyle::Italic
        } else {
            look.font.style
        },
        ..look.font.clone()
    };
    let style = TextRun {
        len: text.len(),
        font,
        color,
        background_color: None,
        underline: run.underline.then_some(UnderlineStyle {
            thickness: px(1.0),
            color: Some(color),
            wavy: false,
        }),
        strikethrough: run.strikethrough.then_some(StrikethroughStyle {
            thickness: px(1.0),
            color: Some(color),
        }),
    };
    let cw = px(look.cell.0);
    let span = if run.wide { cw * 2.0 } else { cw };
    let alone = |c: char| {
        [TextRun {
            len: c.len_utf8(),
            underline: None,
            strikethrough: None,
            ..style.clone()
        }]
    };
    let apart = Apart::of(text, span, cw, after, |c| {
        window
            .text_system()
            .shape_line(c.to_string().into(), look.size, &alone(c), None)
            .width
    });
    let shown: SharedString = if apart.glyphs.is_empty() && apart.blocks.is_empty() {
        text.to_owned().into()
    } else {
        text.char_indices()
            .map(|(at, c)| if apart.has(at) { ' ' } else { c })
            .collect::<String>()
            .into()
    };
    let len = shown.len();
    let line = window.text_system().shape_line(
        shown,
        look.size,
        &[TextRun {
            len,
            ..style.clone()
        }],
        Some(cw),
    );
    let _ = line.paint(origin, px(look.cell.1), TextAlign::Left, None, window, cx);
    for (_, c, column, width) in apart.glyphs {
        let glyph = window.text_system().shape_line(
            c.to_string().into(),
            look.size * (span / width),
            &alone(c),
            None,
        );
        // On the line's baseline.
        let lower = ((line.ascent - line.descent) - (glyph.ascent - glyph.descent)) / 2.0;
        let at = point(origin.x + cw * f32::from(column), origin.y + lower);
        let _ = glyph.paint(at, px(look.cell.1), TextAlign::Left, None, window, cx);
    }
    for (_, column, parts, shade) in apart.blocks {
        let at = point(origin.x + cw * f32::from(column), origin.y);
        paint_block(parts, color.opacity(shade), at, look.cell, window);
    }
}

/// What [`paint_text`] draws apart from its line, a blank in each one's
/// place there.
struct Apart {
    /// The glyphs shrunk to their cells: each one's byte, character,
    /// column and width.
    glyphs: Vec<(usize, char, u16, Pixels)>,
    /// The block elements: each one's byte, column, parts and shade
    /// ([`block`]).
    blocks: Vec<(usize, u16, &'static [[u8; 4]], f32)>,
}

impl Apart {
    /// What of `text` is drawn apart: its block elements, and each
    /// character `width` (its width alone in the font) draws wider than
    /// its cell (`span`, a column `cw`) that lacks the room after it (the
    /// blanks after it, and `after` after the run) somewhere in `text`,
    /// everywhere in it. ASCII fits; a mark (no width) takes no column.
    fn of(
        text: &str,
        span: Pixels,
        cw: Pixels,
        after: u16,
        mut width: impl FnMut(char) -> Pixels,
    ) -> Self {
        // Each character measured: its width, and whether it lacks the
        // room somewhere.
        let mut measured: Vec<(char, Pixels, bool)> = Vec::new();
        // The characters wider than their cells: byte, character, column.
        let mut wider: Vec<(usize, char, u16)> = Vec::new();
        let mut blocks = Vec::new();
        let mut column: u16 = 0;
        for (at, c) in text.char_indices() {
            if let Some((parts, shade)) = block(c) {
                blocks.push((at, column, parts, shade));
            } else if !c.is_ascii() {
                let i = measured
                    .iter()
                    .position(|&(m, ..)| m == c)
                    .unwrap_or_else(|| {
                        measured.push((c, width(c), false));
                        measured.len() - 1
                    });
                let Some((_, w, lacks)) = measured.get_mut(i) else {
                    continue;
                };
                if *w <= px(0.0) {
                    continue;
                }
                if *w > span + px(1.0) {
                    let rest = text.get(at + c.len_utf8()..).unwrap_or_default();
                    let blanks = rest.chars().take_while(|&c| c == ' ').count();
                    let mut room = u16::try_from(blanks).unwrap_or(u16::MAX);
                    if blanks == rest.chars().count() {
                        room = room.saturating_add(after);
                    }
                    *lacks |= *w > span + cw * f32::from(room) + px(1.0);
                    wider.push((at, c, column));
                }
            }
            column = column.saturating_add(1);
        }
        let glyphs = wider
            .into_iter()
            .filter_map(|(at, c, column)| {
                let &(_, w, lacks) = measured.iter().find(|&&(m, ..)| m == c)?;
                lacks.then_some((at, c, column, w))
            })
            .collect();
        Self { glyphs, blocks }
    }

    /// Whether the character at byte `at` is drawn apart.
    fn has(&self, at: usize) -> bool {
        self.glyphs.iter().any(|&(a, ..)| a == at) || self.blocks.iter().any(|&(a, ..)| a == at)
    }
}

/// A block element's `parts` ([`block`]) in `color`, its cell (width,
/// height) at `at`: its edges on whole pixels, so neighbouring blocks meet
/// without seams.
fn paint_block(
    parts: &[[u8; 4]],
    color: Hsla,
    at: Point<Pixels>,
    (width, height): (f32, f32),
    window: &mut Window,
) {
    let (left, top) = (f32::from(at.x), f32::from(at.y));
    let x = |eighths: u8| px((left + f32::from(eighths) / 8.0 * width).round());
    let y = |eighths: u8| px((top + f32::from(eighths) / 8.0 * height).round());
    for &[x0, y0, x1, y1] in parts {
        window.paint_quad(fill(
            Bounds::from_corners(point(x(x0), y(y0)), point(x(x1), y(y1))),
            color,
        ));
    }
}

/// A block element's (U+2580–U+259F) rectangles in eighths of its cell
/// (left, top, right, bottom), and its shade's opacity: drawn to fill the
/// cell, as terminals draw them, where the font's glyphs leave gaps
/// between rows taller than the font and seams between columns.
fn block(c: char) -> Option<(&'static [[u8; 4]], f32)> {
    const UPPER_LEFT: [u8; 4] = [0, 0, 4, 4];
    const UPPER_RIGHT: [u8; 4] = [4, 0, 8, 4];
    const LOWER_LEFT: [u8; 4] = [0, 4, 4, 8];
    const LOWER_RIGHT: [u8; 4] = [4, 4, 8, 8];
    const FULL: [u8; 4] = [0, 0, 8, 8];
    let parts: &'static [[u8; 4]] = match c {
        '▀' => &[[0, 0, 8, 4]],
        '▁' => &[[0, 7, 8, 8]],
        '▂' => &[[0, 6, 8, 8]],
        '▃' => &[[0, 5, 8, 8]],
        '▄' => &[[0, 4, 8, 8]],
        '▅' => &[[0, 3, 8, 8]],
        '▆' => &[[0, 2, 8, 8]],
        '▇' => &[[0, 1, 8, 8]],
        '█' => &[FULL],
        '▉' => &[[0, 0, 7, 8]],
        '▊' => &[[0, 0, 6, 8]],
        '▋' => &[[0, 0, 5, 8]],
        '▌' => &[[0, 0, 4, 8]],
        '▍' => &[[0, 0, 3, 8]],
        '▎' => &[[0, 0, 2, 8]],
        '▏' => &[[0, 0, 1, 8]],
        '▐' => &[[4, 0, 8, 8]],
        '░' => return Some((&[FULL], 0.25)),
        '▒' => return Some((&[FULL], 0.5)),
        '▓' => return Some((&[FULL], 0.75)),
        '▔' => &[[0, 0, 8, 1]],
        '▕' => &[[7, 0, 8, 8]],
        '▖' => &[LOWER_LEFT],
        '▗' => &[LOWER_RIGHT],
        '▘' => &[UPPER_LEFT],
        '▙' => &[UPPER_LEFT, LOWER_LEFT, LOWER_RIGHT],
        '▚' => &[UPPER_LEFT, LOWER_RIGHT],
        '▛' => &[UPPER_LEFT, UPPER_RIGHT, LOWER_LEFT],
        '▜' => &[UPPER_LEFT, UPPER_RIGHT, LOWER_RIGHT],
        '▝' => &[UPPER_RIGHT],
        '▞' => &[UPPER_RIGHT, LOWER_LEFT],
        '▟' => &[UPPER_RIGHT, LOWER_LEFT, LOWER_RIGHT],
        _ => return None,
    };
    Some((parts, 1.0))
}

/// The cursor in its shape (its cell's outline where the terminal has not
/// the focus); a block's character drawn over it in the background's
/// colour.
fn paint_cursor(
    frame: &Frame,
    look: &Look,
    bounds: Bounds<Pixels>,
    window: &mut Window,
    cx: &mut App,
) {
    let Some(cursor) = frame.cursor else {
        return;
    };
    let (cw, ch) = look.cell;
    let origin = point(
        bounds.origin.x + px(f32::from(cursor.column) * cw),
        bounds.origin.y + px(f32::from(cursor.row) * ch),
    );
    let color = rgb(cursor.color);
    let thin = px((cw / 8.0).round().max(1.0));
    let cell = Bounds::new(origin, size(px(cw), px(ch)));
    let shape = if look.focused {
        cursor.shape
    } else {
        Shape::Hollow
    };
    match shape {
        Shape::Block => {
            window.paint_quad(fill(cell, color));
            let under = frame
                .rows
                .get(usize::from(cursor.row))
                .and_then(|runs| {
                    runs.iter()
                        .find(|r| (r.column..r.column + r.columns).contains(&cursor.column))
                })
                .and_then(|run| {
                    let c = run
                        .text
                        .chars()
                        .nth(usize::from(cursor.column - run.column))?;
                    Some((c, run))
                });
            if let Some((c, run)) = under.filter(|(c, _)| !c.is_whitespace()) {
                let text = c.to_string();
                paint_text(
                    &text,
                    run,
                    rgb(frame.background),
                    origin,
                    0,
                    look,
                    window,
                    cx,
                );
            }
        }
        Shape::Bar => window.paint_quad(fill(Bounds::new(origin, size(thin, px(ch))), color)),
        Shape::Underline => window.paint_quad(fill(
            Bounds::new(
                point(origin.x, origin.y + px(ch) - thin),
                size(px(cw), thin),
            ),
            color,
        )),
        Shape::Hollow => window.paint_quad(outline(cell, color, BorderStyle::Solid)),
    }
}

/// Where the grid is in the scrollback, at the right edge, while it is
/// scrolled back.
fn paint_scroll(frame: &Frame, look: &Look, bounds: Bounds<Pixels>, window: &mut Window) {
    let s = frame.scroll;
    if s.total <= s.len || s.offset + s.len >= s.total {
        return;
    }
    let h = f32::from(bounds.size.height);
    #[expect(clippy::cast_precision_loss, reason = "a proportion")]
    let (top, len) = (
        s.offset as f32 / s.total as f32 * h,
        (s.len as f32 / s.total as f32 * h).max(16.0),
    );
    window.paint_quad(fill(
        Bounds::new(
            point(bounds.right() - px(4.0), bounds.origin.y + px(top)),
            size(px(3.0), px(len)),
        ),
        look.scrollbar,
    ));
}

#[cfg(test)]
mod tests {
    use gpui_kit::px;

    use super::Apart;

    /// A font that draws every non-ASCII character two columns of 8 wide.
    fn of(text: &str, after: u16) -> Apart {
        Apart::of(text, px(8.0), px(8.0), after, |_| px(16.0))
    }

    /// The columns of the glyphs of `text` shrunk to their cells.
    fn shrunk(text: &str, after: u16) -> Vec<u16> {
        of(text, after)
            .glyphs
            .iter()
            .map(|&(_, _, column, _)| column)
            .collect()
    }

    #[test]
    fn a_repeated_glyph_is_shrunk_alike() {
        // The first `⏵` has no room after it, the second has a blank:
        // both are shrunk, as Claude Code's `⏵⏵ auto mode on`.
        assert_eq!(shrunk("⏵⏵ auto", 0), [0, 1]);
        // Alone with room after it, it runs on as the font draws it.
        assert_eq!(shrunk("⏵ auto", 0), Vec::<u16>::new());
        assert_eq!(shrunk("x ⏵", 1), Vec::<u16>::new());
    }

    #[test]
    fn block_elements_are_drawn_apart_in_their_columns() {
        assert_eq!(shrunk("▐▛█x▜▌", 0), Vec::<u16>::new());
        let apart = of("▐▛█x▜▌", 0);
        let columns: Vec<u16> = apart.blocks.iter().map(|&(_, column, ..)| column).collect();
        assert_eq!(columns, [0, 1, 2, 4, 5]);
        assert!(!apart.has("▐▛█".len()));
    }
}
