#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::print_stderr,
    reason = "test helpers fail loudly"
)]
//! The Variables, Registers and Stack panels' view model (`DebugView`'s
//! values) on the session `Debugger` under gdbserver for real (skipped
//! where gdbserver is not installed), at the fixture's stop: the third
//! hit of `count_request`'s `total += weigh(…)` line in the `-O0` build,
//! run with `values` and a request whose first line is 24 bytes.
//!
//! - Variables equal Python's `Frame.variables()` there (`req`, `scale`,
//!   `total = 98`, `i = 2`), `req->codes` opening to `{24, 25, 26, 27}`.
//! - Stack's notes: `total = 98` at its slot, `→ describe_request+7Ah` at
//!   the return address.
//! - An instruction step marks `rax` changed; a statement step then marks
//!   `total` changed, `req` opened still.
//! - The caller frame greys the registers the unwinder did not recover.
//!
//! The test binary is its own exec helper (run as `exec-helper <mode>
//! ...`), so it has no test harness: `main` runs each test.

use std::ffi::OsString;
use std::process::ExitCode;

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::mpsc::Receiver;
    use std::time::{Duration, Instant};

    use binbun::decompile::Assumptions;
    use binbun_gui_view::debug::{DebugState, DebugView, Fold};
    use binbun_gui_view::debug_values::{
        Note, RegistersBody, Shown, StackBody, ValueState, VariableRow, VariablesBody,
    };
    use binbun_session::debugger::{Helper, Input, Options as DebugOptions, Request, RunConfig};
    use binbun_session::{Debugger, Event, Options, Session, Stage};

    /// The argument the binary is run with as the exec helper.
    pub(super) const EXEC_HELPER: &str = "exec-helper";

    const LONG: Duration = Duration::from_secs(30);

    /// A request whose first line is 24 bytes: its codes 24 to 27, weighed
    /// at scale 2 (`total` 2 * (24 + 25) = 98 before the third call).
    const INPUT: &[u8] = b"GET /index.html HTTP/1.1\nHost: binbun\n\n";

    /// Every panel shown.
    const ALL: Shown = Shown {
        variables: true,
        registers: true,
        stack: true,
    };

    /// The window's side of a debugging session: the view model fed by
    /// the debugger's events, its reads sent as the window sends them.
    struct Window {
        debugger: Debugger,
        events: Receiver<Event>,
        view: DebugView,
    }

    impl Window {
        /// Sends `request` as the window does.
        fn send(&mut self, request: Request) {
            let debugger = &self.debugger;
            self.view.send(request, |request| debugger.request(request));
        }

        /// Takes events until `done` holds of the view, reading at each
        /// stop as the window does (its frames; what the panels show).
        fn until(&mut self, what: &str, done: impl Fn(&DebugView) -> bool) {
            let deadline = Instant::now() + LONG;
            loop {
                {
                    let debugger = &self.debugger;
                    self.view
                        .ask_values(ALL, |request| debugger.request(request));
                }
                if done(&self.view) {
                    return;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                assert!(!left.is_zero(), "waited for {what}");
                let Ok(Event::Debug(debug)) = self.events.recv_timeout(left) else {
                    continue;
                };
                if let Fold::Stopped = self.view.apply(&debug)
                    && let Some(read) = self.view.frames_request()
                {
                    self.send(read);
                }
                assert!(
                    !matches!(self.view.state, DebugState::Failed(_)),
                    "{:?}",
                    self.view.state
                );
            }
        }

        /// Continues to the next stop, its frames read.
        fn stop_after(&mut self, request: Request) {
            let before = self.view.stop.as_ref().map(|stop| stop.generation);
            self.send(request);
            self.until("the next stop", |view| {
                view.frames_live() && view.stop.as_ref().map(|stop| stop.generation) != before
            });
        }
    }

    /// A session on `binary`, its functions recovered, saving nothing.
    fn open(binary: &Path) -> Arc<Session> {
        let session = Session::open(
            binary,
            Options {
                ephemeral: true,
                warm: false,
                ..Options::default()
            },
        )
        .unwrap();
        session.wait(Stage::Analysed, None);
        Arc::new(session)
    }

    /// The first line of function `name`'s C under no assumption holding
    /// `text`.
    fn line(session: &Session, name: &str, text: &str) -> (binbun::cfg::FunctionId, usize) {
        let database = session.database().unwrap();
        let id = database.find_function(name).unwrap();
        let document = session.document_under(id, Assumptions::NONE).unwrap();
        let number = (0..document.lines().len())
            .find(|&n| document.line_text(n).contains(text))
            .unwrap();
        (id, number)
    }

    /// The fixture's input, in a file of its own.
    fn input() -> PathBuf {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("debug-values.input");
        std::fs::write(&path, INPUT).unwrap();
        path
    }

    /// Variables' rows, parameters then locals, if it shows rows read at
    /// this stop.
    fn variables(view: &DebugView) -> Option<Vec<VariableRow>> {
        match view.variables_body() {
            VariablesBody::Sections { parameters, locals } => {
                let rows: Vec<VariableRow> = parameters.into_iter().chain(locals).collect();
                (!rows.is_empty() && rows.iter().all(|row| !is_stale(row.state))).then_some(rows)
            }
            VariablesBody::Refused(_) | VariablesBody::Empty(_) => None,
        }
    }

    const fn is_stale(state: ValueState) -> bool {
        matches!(state, ValueState::Stale { .. })
    }

    /// Row `path` of Variables.
    fn row<'r>(rows: &'r [VariableRow], path: &str) -> &'r VariableRow {
        rows.iter()
            .find(|row| row.path == path)
            .unwrap_or_else(|| panic!("no {path} in {rows:#?}"))
    }

    /// Register `name`'s row, read at this stop.
    fn register(view: &DebugView, name: &str) -> Option<(String, ValueState)> {
        let RegistersBody::Rows { used, groups } = view.registers_body() else {
            return None;
        };
        let row = used
            .iter()
            .chain(groups.iter().flat_map(|group| &group.rows))
            .find(|row| row.name == name)?;
        (!is_stale(row.state)).then(|| (row.value.clone(), row.state))
    }

    /// Stack's notes on the rows on screen, once read.
    fn notes(view: &DebugView) -> Vec<Note> {
        let StackBody::Rows { rows, .. } = view.stack_body(0..64) else {
            return Vec::new();
        };
        rows.into_iter().filter_map(|row| row.note).collect()
    }

    pub(super) fn values_at_the_fixtures_stop() {
        let binary = fixture("debuggee-O0-x86_64.elf");
        let session = open(&binary);
        let mut window = third_hit(&session, &binary);
        variables_and_stack(&mut window);
        steps(&mut window);
        caller_and_running(&mut window);
    }

    /// A window stopped at the fixture's stop, its stack's first rows on
    /// screen.
    fn third_hit(session: &Arc<Session>, binary: &Path) -> Window {
        let mut options = DebugOptions::new(Helper {
            program: std::env::current_exe().unwrap(),
            args: vec![OsString::from(EXEC_HELPER)],
        });
        options.timeout = LONG;
        options.file = None;
        let debugger = Debugger::new(Arc::clone(session), options).unwrap();
        let events = debugger.subscribe(None);
        let mut window = Window {
            debugger,
            events,
            view: DebugView::default(),
        };
        let (function, number) = line(session, "count_request", "+= weigh(");
        window.send(Request::AddLineBreakpoint {
            function,
            assume: Assumptions::NONE,
            line: number,
        });
        let mut config = RunConfig::new("values", binary);
        config.args = vec!["values".to_owned()];
        config.input = Input::File(input());
        window.view.set_stack_window(0..64);
        window.stop_after(Request::Launch {
            config,
            terminal: None,
        });
        // The third hit: i = 2.
        window.stop_after(Request::Continue);
        window.stop_after(Request::Continue);
        window
    }

    /// Variables as Python's `Frame.variables()` has them, one opened; the
    /// stack's notes.
    fn variables_and_stack(window: &mut Window) {
        window.until("the variables and rbp", |view| {
            variables(view).is_some() && register(view, "rbp").is_some()
        });
        let rows = variables(&window.view).unwrap();
        let names: Vec<&str> = rows.iter().map(|row| row.name.as_str()).collect();
        // Python's, at this stop: req, scale, v4, v10, v12 (not live), i, total.
        assert_eq!(
            names,
            ["req", "scale", "v4", "v10", "v12", "i", "total"],
            "{rows:#?}"
        );
        for unplaced in ["v4", "v10", "v12"] {
            let row = row(&rows, unplaced);
            assert_eq!(
                (row.value.as_str(), row.state),
                ("not live here", ValueState::Absent)
            );
        }
        assert_eq!(row(&rows, "total").value, "98");
        assert_eq!(row(&rows, "i").value, "2");
        assert_eq!(row(&rows, "scale").value, "2");
        assert_eq!(row(&rows, "req").open, Some(false));
        let VariablesBody::Sections { parameters, .. } = window.view.variables_body() else {
            panic!("no sections");
        };
        let names: Vec<&str> = parameters.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(names, ["req", "scale"]);
        // Python's places, `[entry_sp-0x10]` and `[entry_sp-0x20]`, from
        // the frame's rbp (entry_sp - 8).
        let total = row(&rows, "total");
        assert_eq!(
            (total.type_name.as_str(), total.place.as_deref()),
            ("int64_t", Some("rbp-8h"))
        );
        let req = row(&rows, "req");
        assert_eq!(
            (req.type_name.as_str(), req.place.as_deref()),
            ("struct request *", Some("rbp-18h"))
        );
        // Closed, the request summarized from its members.
        window.until("req's summary", |view| {
            variables(view).is_some_and(|rows| row(&rows, "req").value.starts_with("→ {"))
        });
        assert_eq!(
            row(&variables(&window.view).unwrap(), "req").value,
            "→ {buf, len 24, codes[4]}"
        );
        // Opened one level: the request's members, `codes` among them.
        window.view.toggle_value("req");
        window.until("req's members", |view| {
            variables(view).is_some_and(|rows| rows.iter().any(|row| row.path == "req->codes"))
        });
        let rows = variables(&window.view).unwrap();
        let codes = row(&rows, "req->codes");
        assert_eq!((codes.depth, codes.name.as_str()), (1, "codes"));
        assert_eq!(codes.value, "{24, 25, 26, 27}");
        assert_eq!(row(&rows, "req->len").value, "24");

        // Stack's notes: total's slot, the return address into its caller.
        window.until("the stack's notes", |view| {
            let notes = notes(view);
            notes.contains(&Note::Variable("total = 98".to_owned()))
                && notes.contains(&Note::Return("→ describe_request+7Ah".to_owned()))
        });
        let StackBody::Rows { rows, .. } = window.view.stack_body(0..1) else {
            panic!("no stack");
        };
        assert!(rows[0].at_sp && rows[0].registers.contains(&"rsp".to_owned()));
    }

    /// An instruction step marks `rax`, a statement step `total`.
    fn steps(window: &mut Window) {
        // Registers: rax as read here, then changed by the instruction
        // (`mov rax, [rbp-18h]`, req into rax).
        window.until("rax", |view| register(view, "rax").is_some());
        let (rax, state) = register(&window.view, "rax").unwrap();
        assert_eq!(state, ValueState::Plain);
        window.stop_after(Request::StepInto { thread: None });
        window.until("rax again", |view| register(view, "rax").is_some());
        let (stepped, state) = register(&window.view, "rax").unwrap();
        assert_ne!(stepped, rax);
        assert_eq!(state, ValueState::Changed);
        window.until("the variables again", |view| variables(view).is_some());
        assert_eq!(
            row(&variables(&window.view).unwrap(), "total").state,
            ValueState::Plain
        );

        // A statement step: total takes weigh(26, 2) and is marked; the
        // request is still open.
        window.stop_after(Request::StepStatement {
            over: true,
            assume: Assumptions::NONE,
            thread: None,
        });
        window.until("the variables after the statement", |view| {
            variables(view).is_some_and(|rows| rows.iter().any(|row| row.path == "req->codes"))
        });
        let rows = variables(&window.view).unwrap();
        let total = row(&rows, "total");
        assert_eq!(
            (total.value.as_str(), total.state),
            ("150", ValueState::Changed)
        );
        assert_eq!(row(&rows, "req->codes").state, ValueState::Plain);
    }

    /// A caller frame's registers, the unknown ones greyed; running, the
    /// last stop's values greyed.
    fn caller_and_running(window: &mut Window) {
        window.view.select_frame(1);
        window.until("the caller's registers", |view| {
            register(view, "rbp").is_some()
        });
        let RegistersBody::Rows { used, groups } = window.view.registers_body() else {
            panic!("no registers");
        };
        let all: Vec<_> = used
            .iter()
            .chain(groups.iter().flat_map(|group| &group.rows))
            .collect();
        let rax = all.iter().find(|row| row.name == "rax").unwrap();
        assert_eq!(
            (rax.value.as_str(), rax.state),
            ("not known in this frame", ValueState::Absent)
        );
        let rbp = all.iter().find(|row| row.name == "rbp").unwrap();
        assert_ne!(rbp.state, ValueState::Absent);

        window.send(Request::Continue);
        window.until("running", |view| view.state != DebugState::Stopped);
        if let RegistersBody::Rows { used, .. } = window.view.registers_body()
            && window.view.state == DebugState::Running
        {
            let rbp = used.iter().find(|row| row.name == "rbp").unwrap();
            assert!(is_stale(rbp.state), "{rbp:?}");
        }
    }

    fn fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
            .canonicalize()
            .unwrap()
    }
}

/// Whether gdbserver is installed; says so when it is not.
fn have_gdbserver() -> bool {
    let found = std::env::var_os("PATH")
        .iter()
        .flat_map(std::env::split_paths)
        .any(|dir| dir.join("gdbserver").is_file());
    if !found {
        eprintln!("gdbserver not installed: skipped");
    }
    found
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    #[cfg(target_os = "linux")]
    if args
        .first()
        .is_some_and(|first| first == linux::EXEC_HELPER)
    {
        let error = binbun_debugger::helper::run(&args[1..]);
        eprintln!("exec helper: {error}");
        return ExitCode::from(127);
    }
    #[cfg(target_os = "linux")]
    let tests: &[(&str, fn())] = &[(
        "values_at_the_fixtures_stop",
        linux::values_at_the_fixtures_stop,
    )];
    #[cfg(not(target_os = "linux"))]
    let tests: &[(&str, fn())] = &[];
    let filters: Vec<String> = args
        .iter()
        .filter_map(|arg| arg.to_str())
        .filter(|arg| !arg.starts_with('-'))
        .map(str::to_owned)
        .collect();
    if !have_gdbserver() {
        return ExitCode::SUCCESS;
    }
    let mut failed = Vec::new();
    for &(name, test) in tests {
        if !filters.is_empty() && !filters.iter().any(|filter| name.contains(filter.as_str())) {
            continue;
        }
        eprintln!("test {name} ...");
        if std::panic::catch_unwind(test).is_err() {
            failed.push(name);
        }
    }
    if failed.is_empty() {
        eprintln!("ok");
        ExitCode::SUCCESS
    } else {
        eprintln!("failed: {failed:?}");
        ExitCode::FAILURE
    }
}
