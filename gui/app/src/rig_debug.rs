//! Debug builds: the UI rig's way to a debugger stop without clicking
//! through Run…. `BINBUN_RIG_DEBUG` holds a plan in TOML; once the binary
//! is analysed the window sets its breakpoints, launches its run and
//! drives the program (continuing past other stops, stepping) until the
//! plan's stop, then says so on stderr: `rig-debug: stopped: CHIP` (the
//! state chip's text), or `rig-debug: failed: WHY`.
//!
//! ```toml
//! program = "/path/to/debuggee"   # default: the binary open
//! args = ["values"]
//! input = "input.txt"             # a file; default "terminal"
//! aslr = false
//!
//! [[breakpoint]]                  # numbered from 1, in order
//! function = "count_request"
//! line = "total += weigh"         # the first C line holding it, or its number (from 1)
//!
//! [[breakpoint]]
//! address = 0x14ed                # static; or `function` alone: its entry
//!
//! [stop]
//! breakpoint = 1                  # hit `hit` of breakpoint 1 (the defaults)
//! hit = 3
//! # crash = true                  # instead: the first fault
//! # pause = 1500                  # instead: Pause after 1.5 s of running
//! steps = 2                       # then F8 twice (`step`: "over", "into", "out")
//! focus = "c"                     # in the first C pane ("listing": the listing)
//! ```
//!
//! Relative paths are the app's working directory's.

use std::cell::RefCell;
use std::path::PathBuf;
use std::time::Duration;

use binbun_gui_view::commands::Command;
use binbun_gui_view::debug::DebugState;
use binbun_gui_view::settings::CView;
use binbun_gui_view::{FunctionId, Stage, View};
use binbun_session::debugger::{Input, Reason, Request, RunConfig};
use gpui_kit::{Context, Window};
use toml_edit::{DocumentMut, Item, TableLike};

use crate::workspace::{TabKind, Workspace};

/// The environment variable holding the plan.
const VARIABLE: &str = "BINBUN_RIG_DEBUG";

thread_local! {
    /// The plan's progress (the window's thread's).
    static RIG: RefCell<Phase> = const { RefCell::new(Phase::Unread) };
}

/// Where the plan is.
#[derive(Debug)]
enum Phase {
    /// Not looked at yet.
    Unread,
    /// Its breakpoints' places being found (functions, C documents).
    Placing(Plan),
    /// Launched: going to the stop.
    Going(Going),
    /// Stopped where it said, failed, or no plan.
    Over,
}

/// A plan, as read.
#[derive(Debug)]
struct Plan {
    program: Option<PathBuf>,
    args: Vec<String>,
    input: Input,
    aslr: bool,
    breakpoints: Vec<Spot>,
    goal: Goal,
    steps: u32,
    step: Command,
    focus: Option<Focus>,
}

/// Where a breakpoint goes.
#[derive(Debug)]
enum Spot {
    /// A static address.
    Address(u64),
    /// A function's entry.
    Entry(String),
    /// A C line of a function: holding the text, or its number (from 1).
    Line(String, Line),
}

/// A C line, as the plan names it.
#[derive(Debug)]
enum Line {
    Text(String),
    Number(usize),
}

/// A breakpoint's place, found: the request setting it and how its
/// breakpoint is recognised.
#[derive(Clone, Copy, Debug)]
enum Placed {
    Address(u64),
    Line {
        function: FunctionId,
        entry: u64,
        view: View,
        line: usize,
    },
}

/// The stop the plan goes to (before its steps).
#[derive(Debug)]
enum Goal {
    /// Hit `hit` (from 1) of breakpoint `breakpoint` (an index).
    Hit { breakpoint: usize, hit: u64 },
    /// The first fault.
    Crash,
    /// Paused after running this long.
    Pause(Duration),
}

/// Which pane the steps are taken in.
#[derive(Clone, Copy, Debug)]
enum Focus {
    C,
    Listing,
}

/// A launched plan's progress.
#[derive(Debug)]
struct Going {
    goal: Goal,
    placed: Vec<Placed>,
    /// Steps left once at the goal.
    steps: u32,
    step: Command,
    focus: Option<Focus>,
    /// At the goal: stepping.
    stepping: bool,
    /// The last stop acted on.
    seen: Option<u64>,
}

impl Workspace {
    /// Runs `BINBUN_RIG_DEBUG`'s plan, a step per frame drawn (each event
    /// of the debugger's draws one).
    pub fn rig_debug(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.stage < Stage::Warmed {
            return;
        }
        RIG.with(|rig| {
            let phase = std::mem::replace(&mut *rig.borrow_mut(), Phase::Over);
            let next = match phase {
                Phase::Unread => match std::env::var(VARIABLE) {
                    Ok(text) => match read_plan(&text) {
                        Ok(plan) => self.rig_place(plan, window, cx),
                        Err(why) => self.rig_failed(&format!("{VARIABLE}: {why}")),
                    },
                    Err(_) => Phase::Over,
                },
                Phase::Placing(plan) => self.rig_place(plan, window, cx),
                Phase::Going(going) => self.rig_go(going, window, cx),
                Phase::Over => Phase::Over,
            };
            *rig.borrow_mut() = next;
        });
    }

    /// Finds the plan's breakpoints' places; once all are found, sets them
    /// and launches.
    fn rig_place(&mut self, plan: Plan, window: &mut Window, cx: &mut Context<Self>) -> Phase {
        let mut placed = Vec::new();
        for spot in &plan.breakpoints {
            match self.rig_spot(spot) {
                Ok(Some(found)) => placed.push(found),
                Ok(None) => return Phase::Placing(plan),
                Err(why) => return self.rig_failed(&why),
            }
        }
        let Some(binary) = self.session.as_ref().map(|s| s.path().to_path_buf()) else {
            return Phase::Placing(plan);
        };
        for place in &placed {
            let request = match *place {
                Placed::Address(address) => Request::AddBreakpoint(address),
                Placed::Line {
                    function,
                    view,
                    line,
                    ..
                } => Request::AddLineBreakpoint {
                    function,
                    view,
                    line,
                },
            };
            self.send_debug(request, cx);
        }
        let program = plan.program.unwrap_or(binary);
        let name = program.file_name().map_or_else(
            || "program".to_owned(),
            |name| name.to_string_lossy().into_owned(),
        );
        let mut config = RunConfig::new(name, program);
        config.args = plan.args;
        config.input = plan.input;
        config.aslr = plan.aslr;
        self.launch(config, window, cx);
        eprintln!("rig-debug: launched");
        if let Goal::Pause(after) = plan.goal {
            rig_pause(after, window, cx);
        }
        Phase::Going(Going {
            goal: plan.goal,
            placed,
            steps: plan.steps,
            step: plan.step,
            focus: plan.focus,
            stepping: false,
            seen: None,
        })
    }

    /// `spot`'s place, `None` while what it needs is not here yet (the
    /// listing, the function's C), else why it has none.
    fn rig_spot(&mut self, spot: &Spot) -> Result<Option<Placed>, String> {
        let function = match spot {
            Spot::Address(address) => return Ok(Some(Placed::Address(*address))),
            Spot::Entry(name) | Spot::Line(name, _) => name,
        };
        let (Some(listing), Some(session)) = (self.listing.as_deref(), self.session.as_mut())
        else {
            return Ok(None);
        };
        let Some(&(entry, id)) = self
            .functions
            .iter()
            .find(|&&(entry, _)| listing.shown_name(entry, session.overlay()) == Some(function))
        else {
            return Err(format!("no function {function}"));
        };
        let Spot::Line(_, line) = spot else {
            return Ok(Some(Placed::Address(entry)));
        };
        let view = match self.settings.c_view {
            CView::Reading => View::Reading,
            CView::Exact => View::Exact,
        };
        session.ensure(id, view);
        let Some(document) = session.document(id, view) else {
            return Ok(None);
        };
        let text = |n: usize| {
            document
                .lines
                .get(n)
                .and_then(|l| document.text.get(l.range.clone()))
                .unwrap_or_default()
        };
        let found = match line {
            Line::Number(number) => number.checked_sub(1),
            Line::Text(wanted) => (0..document.lines.len()).find(|&n| {
                text(n).contains(wanted.as_str())
                    && document
                        .lines
                        .get(n)
                        .is_some_and(|l| !l.addresses.is_empty())
            }),
        };
        let Some(n) = found.filter(|&n| n < document.lines.len()) else {
            return Err(format!("no C line {line:?} in {function}"));
        };
        Ok(Some(Placed::Line {
            function: id,
            entry,
            view,
            line: n,
        }))
    }

    /// At each new stop: continues until the goal, then steps; says the
    /// stop reached.
    fn rig_go(&mut self, mut going: Going, window: &mut Window, cx: &mut Context<Self>) -> Phase {
        if self.debug.state.has_ended() {
            let why = format!("the program ended before the stop ({:?})", self.debug.state);
            return self.rig_failed(&why);
        }
        let Some(stop) = self.debug.stop.as_ref() else {
            return Phase::Going(going);
        };
        if self.debug.state != DebugState::Stopped || going.seen == Some(stop.generation) {
            return Phase::Going(going);
        }
        going.seen = Some(stop.generation);
        let at_goal = going.stepping
            || match (&going.goal, &stop.reason) {
                (Goal::Hit { breakpoint, hit }, Reason::Breakpoint { id }) => going
                    .placed
                    .get(*breakpoint)
                    .and_then(|place| match *place {
                        Placed::Address(address) => self.debug.breakpoint_at(address),
                        Placed::Line {
                            entry, view, line, ..
                        } => self.debug.breakpoint_on_line(entry, view, line),
                    })
                    .is_some_and(|b| b.id == *id && b.hits >= *hit),
                (Goal::Crash, Reason::Signal { signal, fault }) => {
                    fault.is_some() || matches!(signal.name.as_deref(), Some("SIGSEGV" | "SIGBUS"))
                }
                (Goal::Pause(_), Reason::Pause) => true,
                (Goal::Hit { .. } | Goal::Crash | Goal::Pause(_), _) => false,
            };
        if !at_goal {
            self.send_debug(Request::Continue, cx);
            return Phase::Going(going);
        }
        if going.steps > 0 {
            going.steps -= 1;
            if !going.stepping {
                going.stepping = true;
                self.rig_focus(going.focus, window, cx);
            }
            self.debug_command(going.step, window, cx);
            return Phase::Going(going);
        }
        let chip = self.debug.chip().map(|chip| chip.text).unwrap_or_default();
        eprintln!("rig-debug: stopped: {chip}");
        Phase::Over
    }

    /// The keys in the first pane showing `focus`'s kind (the steps go
    /// where the focused pane says).
    fn rig_focus(&mut self, focus: Option<Focus>, window: &mut Window, cx: &mut Context<Self>) {
        let Some(focus) = focus else {
            return;
        };
        let pane = self.layout.panes().map(|pane| pane.id).find(|&id| {
            match (focus, self.layout.active(id)) {
                (Focus::C, Some(TabKind::C { .. })) => true,
                (Focus::Listing, Some(TabKind::Listing)) => {
                    !self.shows_graph(id) && !self.shows_unified(id)
                }
                _ => false,
            }
        });
        if let Some(id) = pane {
            self.focus_pane(id, window, cx);
        }
    }

    /// The plan failed: said on stderr and in the window.
    fn rig_failed(&mut self, why: &str) -> Phase {
        eprintln!("rig-debug: failed: {why}");
        self.error = Some(format!("rig-debug: {why}"));
        Phase::Over
    }
}

/// Pauses the program once it has run for `after` (the frames drawn
/// meanwhile are not enough: a program blocked in `read` draws none).
fn rig_pause(after: Duration, window: &mut Window, cx: &mut Context<Workspace>) {
    const TICK: Duration = Duration::from_millis(50);
    cx.spawn_in(window, async move |this, cx| {
        let mut ran = Duration::ZERO;
        while ran < after {
            cx.background_executor().timer(TICK).await;
            let Ok(state) = this.update(cx, |this, _| this.debug.state.clone()) else {
                return;
            };
            match state {
                DebugState::Running => ran += TICK,
                DebugState::Idle | DebugState::Starting => {}
                DebugState::Pausing
                | DebugState::Stopped
                | DebugState::Exited(_)
                | DebugState::Killed(_)
                | DebugState::Terminated
                | DebugState::Detached
                | DebugState::Lost(_)
                | DebugState::Failed(_) => return,
            }
        }
        let _ = this.update(cx, |this, cx| this.send_debug(Request::Pause, cx));
    })
    .detach();
}

/// The plan in `text`, else what is wrong with it.
fn read_plan(text: &str) -> Result<Plan, String> {
    let document: DocumentMut = text.parse().map_err(|e| format!("{e}"))?;
    let top = document.as_table();
    known(
        top,
        "the plan",
        &["program", "args", "input", "aslr", "breakpoint", "stop"],
    )?;
    let program = string(top.get("program"), "program")?
        .map(absolute)
        .transpose()?;
    let args = strings(top.get("args"), "args")?;
    let input = match string(top.get("input"), "input")? {
        None | Some("terminal") => Input::Terminal,
        Some(path) => Input::File(absolute(path)?),
    };
    let aslr = boolean(top.get("aslr"), "aslr")?.unwrap_or(false);
    let breakpoints = tables(top.get("breakpoint"))?
        .into_iter()
        .enumerate()
        .map(|(i, table)| spot(table).map_err(|why| format!("breakpoint {}: {why}", i + 1)))
        .collect::<Result<Vec<_>, _>>()?;
    let empty = toml_edit::Table::new();
    let stop: &dyn TableLike = match top.get("stop") {
        None => &empty,
        Some(item) => item.as_table_like().ok_or("stop: a table")?,
    };
    known(
        stop,
        "stop",
        &[
            "breakpoint",
            "hit",
            "crash",
            "pause",
            "steps",
            "step",
            "focus",
        ],
    )?;
    let goal = read_goal(stop, breakpoints.len())?;
    let (steps, command, focus) = read_steps(stop)?;
    Ok(Plan {
        program,
        args,
        input,
        aslr,
        breakpoints,
        goal,
        steps,
        step: command,
        focus,
    })
}

/// The stop `stop` goes to, the plan having `breakpoints`.
fn read_goal(stop: &dyn TableLike, breakpoints: usize) -> Result<Goal, String> {
    let crash = boolean(stop.get("crash"), "stop.crash")?.unwrap_or(false);
    let pause = integer(stop.get("pause"), "stop.pause")?;
    let breakpoint = integer(stop.get("breakpoint"), "stop.breakpoint")?;
    let hit = integer(stop.get("hit"), "stop.hit")?;
    let goal = match (crash, pause) {
        (true, Some(_)) => return Err("stop: crash or pause, not both".into()),
        (true, None) => Goal::Crash,
        (false, Some(ms)) => Goal::Pause(Duration::from_millis(ms)),
        (false, None) => {
            let number = breakpoint.unwrap_or(1);
            let index = usize::try_from(number)
                .ok()
                .and_then(|n| n.checked_sub(1))
                .filter(|&i| i < breakpoints)
                .ok_or_else(|| {
                    format!("stop: no breakpoint {number} (the plan has {breakpoints})")
                })?;
            Goal::Hit {
                breakpoint: index,
                hit: hit.unwrap_or(1).max(1),
            }
        }
    };
    if !matches!(goal, Goal::Hit { .. }) && (breakpoint.is_some() || hit.is_some()) {
        return Err("stop: breakpoint and hit go with neither crash nor pause".into());
    }
    Ok(goal)
}

/// `stop`'s steps after the goal: how many, which, in which pane.
fn read_steps(stop: &dyn TableLike) -> Result<(u32, Command, Option<Focus>), String> {
    let steps = integer(stop.get("steps"), "stop.steps")?.unwrap_or(0);
    let command = match string(stop.get("step"), "stop.step")? {
        None | Some("over") => Command::StepOver,
        Some("into") => Command::StepInto,
        Some("out") => Command::StepOut,
        Some(other) => return Err(format!("stop.step: over, into or out, not {other}")),
    };
    let focus = match string(stop.get("focus"), "stop.focus")? {
        None => None,
        Some("c") => Some(Focus::C),
        Some("listing") => Some(Focus::Listing),
        Some(other) => return Err(format!("stop.focus: c or listing, not {other}")),
    };
    let steps = u32::try_from(steps).map_err(|_| "stop.steps: too many")?;
    Ok((steps, command, focus))
}

/// A breakpoint's table as a spot.
fn spot(table: &dyn TableLike) -> Result<Spot, String> {
    known(table, "it", &["function", "line", "address"])?;
    let function = string(table.get("function"), "function")?;
    let address = integer(table.get("address"), "address")?;
    let line = match table.get("line") {
        None => None,
        Some(item) => Some(match (item.as_str(), item.as_integer()) {
            (Some(text), _) => Line::Text(text.to_owned()),
            (None, Some(n)) => Line::Number(
                usize::try_from(n)
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or("line: a number from 1")?,
            ),
            (None, None) => return Err("line: a C line's text or number".into()),
        }),
    };
    match (function, address, line) {
        (None, Some(address), None) => Ok(Spot::Address(address)),
        (Some(function), None, None) => Ok(Spot::Entry(function.to_owned())),
        (Some(function), None, Some(line)) => Ok(Spot::Line(function.to_owned(), line)),
        _ => Err("an address, a function, or a function and a line".into()),
    }
}

/// Refuses a key of `table` not in `keys` (a typo).
fn known(table: &dyn TableLike, what: &str, keys: &[&str]) -> Result<(), String> {
    match table.iter().find(|(key, _)| !keys.contains(key)) {
        Some((key, _)) => Err(format!("{what}: unknown key {key}")),
        None => Ok(()),
    }
}

/// `path` from the app's working directory.
fn absolute(path: &str) -> Result<PathBuf, String> {
    std::path::absolute(path).map_err(|e| format!("{path}: {e}"))
}

/// `item`'s tables: an array of tables, or an array of inline ones.
fn tables(item: Option<&Item>) -> Result<Vec<&dyn TableLike>, String> {
    let Some(item) = item else {
        return Ok(Vec::new());
    };
    if let Some(array) = item.as_array_of_tables() {
        return Ok(array.iter().map(|t| t as &dyn TableLike).collect());
    }
    item.as_array()
        .ok_or("breakpoint: tables")?
        .iter()
        .map(|v| {
            v.as_inline_table()
                .map(|t| t as &dyn TableLike)
                .ok_or_else(|| "breakpoint: tables".to_owned())
        })
        .collect()
}

fn string<'a>(item: Option<&'a Item>, what: &str) -> Result<Option<&'a str>, String> {
    item.map(|i| i.as_str().ok_or(format!("{what}: a string")))
        .transpose()
}

/// An array of strings, none if absent.
fn strings(item: Option<&Item>, what: &str) -> Result<Vec<String>, String> {
    let Some(item) = item else {
        return Ok(Vec::new());
    };
    let wrong = || format!("{what}: an array of strings");
    item.as_array()
        .ok_or_else(wrong)?
        .iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or_else(wrong))
        .collect()
}

fn boolean(item: Option<&Item>, what: &str) -> Result<Option<bool>, String> {
    item.map(|i| i.as_bool().ok_or(format!("{what}: true or false")))
        .transpose()
}

fn integer(item: Option<&Item>, what: &str) -> Result<Option<u64>, String> {
    item.map(|i| {
        i.as_integer()
            .and_then(|n| u64::try_from(n).ok())
            .ok_or(format!("{what}: a number"))
    })
    .transpose()
}
