#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::print_stderr,
    reason = "test helpers fail loudly"
)]
//! The person's debugging session (`binbun_session::Debugger`) under
//! gdbserver for real (skipped where gdbserver is not installed), on
//! `tests/fixtures/debuggee.c`: a C line's breakpoint stops the `-O0`
//! build, hit three times; each step kind; breakpoints set and removed
//! while the program blocks in `read`, never told as a stop; a resume
//! goes ahead of the reads queued before it, which come back stale; the
//! `-O2` build run under the `-O0` project leaves its breakpoints unbound;
//! the program exited, killed by its fault, the stub lost; dropping the
//! debugger leaves no process; `debugger.toml` reads back as written.
//!
//! The test binary is its own exec helper (run as `exec-helper <mode>
//! ...`), so it has no test harness: `main` runs each test.

use std::ffi::OsString;
use std::process::ExitCode;

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::OsString;
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::OsStringExt;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc::{self, Receiver};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use binbun::decompile::Assumptions;
    use binbun_session::debugger::{
        Binding, ChainContent, Debug, DebuggerFile, EnvChange, Helper, Input, LineRef, Matched,
        Options as DebugOptions, Read, Reason, RegionKind, Reply, Request, RunConfig, State,
        Stopped, ThreadState, identity,
    };
    use binbun_session::{Debugger, Event, Options, Session, Stage, debug};
    use rustix::pty::OpenptFlags;

    /// The argument the binary is run with as the exec helper.
    pub(super) const EXEC_HELPER: &str = "exec-helper";

    const LONG: Duration = Duration::from_secs(20);
    /// A request whose first line is 24 bytes: its codes 24 to 27, weighed
    /// at scale 2 (`total` 2 * (24 + 25) = 98 before the third call).
    const INPUT: &[u8] = b"GET /index.html HTTP/1.1\nHost: binbun\n\n";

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

    /// The debugger's options: this binary its exec helper, `file` its
    /// `debugger.toml`.
    fn options(file: Option<PathBuf>) -> DebugOptions {
        let mut options = DebugOptions::new(Helper {
            program: std::env::current_exe().unwrap(),
            args: vec![OsString::from(EXEC_HELPER)],
        });
        options.timeout = LONG;
        options.file = file;
        options
    }

    /// A debugger of `session` and what it tells.
    fn debugger(session: &Arc<Session>) -> (Debugger, Told) {
        let debugger = Debugger::new(Arc::clone(session), options(None)).unwrap();
        let told = Told(debugger.subscribe(None));
        (debugger, told)
    }

    /// What a debugger tells, read in order.
    struct Told(Receiver<Event>);

    impl Told {
        /// The next thing told.
        fn next(&self) -> Arc<Debug> {
            loop {
                if let Event::Debug(debug) =
                    self.0.recv_timeout(LONG).expect("nothing told in time")
                {
                    return debug;
                }
            }
        }

        /// The first state `wanted` takes, skipping what comes before.
        fn state(&self, wanted: impl Fn(&State) -> bool) -> State {
            loop {
                if let Debug::State(state) = &*self.next() {
                    if wanted(state) {
                        return state.clone();
                    }
                    assert!(!matches!(state, State::Failed(_)), "{state:?}");
                }
            }
        }

        /// The next stop.
        fn stop(&self) -> Arc<Stopped> {
            let state = self
                .state(|state| !matches!(state, State::Running | State::Starting | State::Idle));
            let State::Stopped(stopped) = state else {
                panic!("not a stop: {state:?}");
            };
            stopped
        }

        /// Request `request`'s answer, skipping what comes before.
        fn reply(&self, request: u64) -> Result<Reply, String> {
            loop {
                if let Debug::Reply {
                    request: answered,
                    result,
                } = &*self.next()
                    && *answered == request
                {
                    return result.clone();
                }
            }
        }

        /// The breakpoints told next.
        fn breakpoints(&self) -> Arc<[binbun_session::debugger::Breakpoint]> {
            loop {
                if let Debug::Breakpoints(breakpoints) = &*self.next() {
                    return Arc::clone(breakpoints);
                }
            }
        }
    }

    /// `request` sent, its answer waited for.
    fn ask(debugger: &Debugger, told: &Told, request: Request) -> Reply {
        let number = debugger.request(request);
        told.reply(number).unwrap()
    }

    /// A read at `stopped`.
    fn read(debugger: &Debugger, told: &Told, stopped: &Stopped, read: Read) -> Reply {
        ask(
            debugger,
            told,
            Request::Read {
                generation: stopped.generation,
                read,
            },
        )
    }

    /// The fixture's input, in a file of its own.
    fn input(name: &str) -> PathBuf {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("debugger-{name}.input"));
        std::fs::write(&path, INPUT).unwrap();
        path
    }

    /// `binary` run with `argument`, its input the fixture's from a file.
    fn config(binary: &Path, argument: &str, name: &str, stop_at_entry: bool) -> RunConfig {
        let mut config = RunConfig::new(name, binary);
        config.args = vec![argument.to_owned()];
        config.input = Input::File(input(name));
        config.stop_at_entry = stop_at_entry;
        config
    }

    /// Function `name`'s id and entry.
    fn function(session: &Session, name: &str) -> (binbun::cfg::FunctionId, u64) {
        let database = session.database().unwrap();
        let id = database.find_function(name).unwrap();
        (id, database.function(id).unwrap().entry)
    }

    /// The first line of function `name`'s C under no assumption holding
    /// `text`, with its instructions.
    fn line(session: &Session, name: &str, text: &str) -> (usize, Vec<u64>) {
        line_in(session, name, text, Assumptions::NONE)
    }

    /// The first line of function `name`'s C under `assume` holding `text`,
    /// with its instructions.
    fn line_in(
        session: &Session,
        name: &str,
        text: &str,
        assume: Assumptions,
    ) -> (usize, Vec<u64>) {
        let (id, _) = function(session, name);
        let document = session.document_under(id, assume).unwrap();
        let number = (0..document.lines().len())
            .find(|&n| document.line_text(n).contains(text))
            .unwrap_or_else(|| panic!("no line with {text:?} in:\n{}", document.text));
        (number, document.provenance.addresses_of(number).to_vec())
    }

    /// A pty's master and its slave's path.
    fn pty() -> (OwnedFd, PathBuf) {
        let master =
            rustix::pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
                .unwrap();
        rustix::pty::grantpt(&master).unwrap();
        rustix::pty::unlockpt(&master).unwrap();
        let path = PathBuf::from(OsString::from_vec(
            rustix::pty::ptsname(&master, Vec::new())
                .unwrap()
                .into_bytes(),
        ));
        (master, path)
    }

    /// The fixture's input typed into the terminal, then its end (Ctrl-D).
    fn type_input(master: &OwnedFd) {
        rustix::io::write(master, INPUT).unwrap();
        rustix::io::write(master, b"\x04").unwrap();
    }

    /// The gdbservers this process started.
    fn gdbservers() -> Vec<u64> {
        let me = std::process::id().to_string();
        std::fs::read_dir("/proc")
            .unwrap()
            .filter_map(|entry| {
                let pid: u64 = entry.ok()?.file_name().to_str()?.parse().ok()?;
                let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
                let (name, rest) = stat.split_once(") ")?;
                let parent = rest.split(' ').nth(1)?;
                (name.ends_with("(gdbserver") && parent == me && !gone(pid)).then_some(pid)
            })
            .collect()
    }

    /// Whether process `pid` is gone (or a zombie nobody waits for any more).
    fn gone(pid: u64) -> bool {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            Ok(stat) => stat
                .rsplit(')')
                .next()
                .is_some_and(|rest| rest.trim_start().starts_with('Z')),
        }
    }

    /// Waits until every process of `pids` is gone.
    fn all_gone(pids: &[u64]) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !pids.iter().all(|&pid| gone(pid)) {
            assert!(Instant::now() < deadline, "left behind: {pids:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The process id of the program started.
    fn started(told: &Told) -> u64 {
        loop {
            if let Debug::Started(started) = &*told.next() {
                return started.pid.unwrap();
            }
        }
    }

    pub(super) fn stops_at_a_c_lines_breakpoint() {
        let binary = fixture("debuggee-O0-x86_64.elf");
        let session = open(&binary);
        let (debugger, told) = debugger(&session);
        let (id, entry) = function(&session, "count_request");
        let (number, _) = line(&session, "count_request", "+= weigh(");
        let Reply::Breakpoint(breakpoint) = ask(
            &debugger,
            &told,
            Request::AddLineBreakpoint {
                function: id,
                assume: Assumptions::NONE,
                line: number,
            },
        ) else {
            panic!("no breakpoint");
        };
        let set = breakpoints_now(&debugger);
        assert_eq!(
            set[0].line,
            Some(LineRef {
                function: entry,
                assume: Assumptions::NONE,
                line: number
            })
        );
        assert_eq!(set[0].binding, Binding::Idle);
        debugger.request(Request::Launch {
            config: config(&binary, "values", "line", false),
            terminal: None,
        });
        // Bound once the program starts, then the third hit's values.
        let mut stopped = told.stop();
        for hit in 1..=3 {
            assert_eq!(
                stopped.reason,
                Reason::Breakpoint { id: breakpoint },
                "hit {hit}"
            );
            assert!(set[0].addresses.contains(&stopped.address.unwrap()));
            if hit < 3 {
                debugger.request(Request::Continue);
                stopped = told.stop();
            }
        }
        let bound = breakpoints_now(&debugger);
        assert_eq!(
            (bound[0].binding.clone(), bound[0].hits),
            (Binding::Bound, 3)
        );
        let frames = frames_at(&debugger, &told, &stopped, None, 8);
        let names: Vec<_> = frames
            .iter()
            .map(|frame| frame.name.clone().unwrap_or_default())
            .collect();
        assert_eq!(names[..3], ["count_request", "describe_request", "main"]);
        assert_eq!(frames[0].function, Some(entry));
        // In the binary, no file symbol; main's caller is libc's.
        assert!(frames[..3].iter().all(|frame| frame.symbol.is_none()));
        libc_caller(&frames[3]);
        assert_eq!(variable(&debugger, &told, &stopped, None, "total"), "98");
        // The frame's stack words, `rsp` pointing at the first.
        let Reply::Stack(words) = read(
            &debugger,
            &told,
            &stopped,
            Read::Stack {
                thread: None,
                frame: 0,
                words: 4,
            },
        ) else {
            panic!("no stack");
        };
        assert_eq!(words.len(), 4);
        assert!(words[0].registers.iter().any(|name| name == "rsp"));
        assert_eq!(words[1].address, words[0].address + 8);
        // The registers at a caller: rip its return address.
        let Reply::Registers(registers) = read(
            &debugger,
            &told,
            &stopped,
            Read::Registers {
                thread: None,
                frame: 1,
            },
        ) else {
            panic!("no registers");
        };
        let rip = registers
            .iter()
            .find(|register| register.name == "rip")
            .unwrap();
        assert_eq!(rip.to_u64(), Some(frames[1].pc));
        debugger.request(Request::RemoveBreakpoint(breakpoint));
        debugger.request(Request::Continue);
        assert_eq!(
            told.state(|state| matches!(state, State::Exited { .. })),
            State::Exited { code: 3 }
        );
    }

    /// The breakpoints now, as a new subscriber hears them.
    fn breakpoints_now(debugger: &Debugger) -> Arc<[binbun_session::debugger::Breakpoint]> {
        Told(debugger.subscribe(None)).breakpoints()
    }

    /// Checks `caller` is main's caller in libc, outside the binary: named
    /// by the symbol holding its call (`__libc_start_call_main` where libc
    /// keeps its local symbols, the nearest exported one where not), the
    /// offset from its return address.
    fn libc_caller(caller: &binbun_session::debugger::Frame) {
        assert_eq!(caller.address, None);
        assert!(
            caller
                .module
                .as_deref()
                .is_some_and(|module| module.ends_with("/libc.so.6")),
            "{caller:?}"
        );
        let symbol = caller.symbol.as_deref().unwrap_or_default();
        let (name, offset) = symbol
            .split_once("+0x")
            .unwrap_or_else(|| panic!("{caller:?}"));
        assert!(name.starts_with("__libc_"), "{caller:?}");
        assert!(
            u64::from_str_radix(offset, 16).is_ok_and(|offset| offset > 0),
            "{caller:?}"
        );
    }

    pub(super) fn each_step_kind() {
        let binary = fixture("debuggee-O0-x86_64.elf");
        let session = open(&binary);
        let (debugger, told) = debugger(&session);
        let (_, weigh) = function(&session, "weigh");
        // The weighing line's first instruction: once per pass.
        let (_, body) = line(&session, "count_request", "+= weigh(");
        let Reply::Breakpoint(breakpoint) = ask(&debugger, &told, Request::AddBreakpoint(body[0]))
        else {
            panic!("no breakpoint");
        };
        debugger.request(Request::Launch {
            config: config(&binary, "values", "steps", false),
            terminal: None,
        });
        let at = told.stop();
        let line_entry = at.address.unwrap();
        let innermost = |stopped: &Stopped| -> Option<String> {
            let Reply::Frames(frames) = read(
                &debugger,
                &told,
                stopped,
                Read::Frames {
                    thread: None,
                    limit: 1,
                },
            ) else {
                panic!("no frames");
            };
            frames[0].name.clone()
        };
        // Into: one instruction at a time, into weigh by its call.
        let mut stopped = Arc::clone(&at);
        let mut steps = 0;
        while stopped.address != Some(weigh) {
            debugger.request(Request::StepInto { thread: None });
            let next = told.stop();
            assert_eq!(next.reason, Reason::Step);
            assert!(next.generation > stopped.generation);
            stopped = next;
            steps += 1;
            assert!(steps < 64, "never entered weigh");
        }
        // Out: back in count_request, just after the call.
        debugger.request(Request::StepOut { thread: None });
        let out = told.stop();
        assert_eq!(out.reason, Reason::Step);
        assert_eq!(innermost(&out).as_deref(), Some("count_request"));
        // Over: the next pass's call run whole, back to the line's entry.
        debugger.request(Request::RemoveBreakpoint(breakpoint));
        let mut stopped = out;
        let mut steps = 0;
        while stopped.address != Some(line_entry) {
            debugger.request(Request::StepOver { thread: None });
            stopped = told.stop();
            assert_eq!(stopped.reason, Reason::Step);
            assert_eq!(innermost(&stopped).as_deref(), Some("count_request"));
            steps += 1;
            assert!(steps < 128, "never back at the line");
        }
        // To the cursor: the line after the loop.
        let (_, after) = line(&session, "count_request", "return total");
        let after = after[0];
        debugger.request(Request::RunToCursor {
            address: after,
            thread: None,
        });
        let cursor = told.stop();
        assert_eq!(
            (cursor.reason.clone(), cursor.address),
            (Reason::Cursor, Some(after))
        );
        let pid = started_pid(&debugger);
        let servers = gdbservers();
        debugger.request(Request::Terminate);
        told.state(|state| *state == State::Terminated);
        all_gone(&[&[pid][..], &servers].concat());
    }

    /// The process id of the program the debugger runs.
    fn started_pid(debugger: &Debugger) -> u64 {
        started(&Told(debugger.subscribe(None)))
    }

    pub(super) fn breakpoints_change_while_running() {
        let binary = fixture("debuggee-O0-x86_64.elf");
        let session = open(&binary);
        let (debugger, told) = debugger(&session);
        let (_, parse_header) = function(&session, "parse_header");
        let (_, weigh) = function(&session, "weigh");
        let (master, slave) = pty();
        let mut config = RunConfig::new("terminal", &binary);
        config.args = vec!["values".to_owned()];
        debugger.request(Request::Launch {
            config,
            terminal: Some(slave),
        });
        told.state(|state| *state == State::Running);
        // Paused in read: the stop and its frames in libc named by its
        // symbols, main's in the binary by the analysis.
        std::thread::sleep(Duration::from_millis(200));
        ask(&debugger, &told, Request::Pause);
        let paused = told.stop();
        assert_eq!(
            (paused.reason.clone(), paused.address),
            (Reason::Pause, None)
        );
        let place = paused.place.clone().unwrap_or_default();
        assert!(place.ends_with(" in libc.so.6"), "{paused:?}");
        let Reply::Frames(frames) = read(
            &debugger,
            &told,
            &paused,
            Read::Frames {
                thread: None,
                limit: 16,
            },
        ) else {
            panic!("no frames");
        };
        assert_eq!(
            frames[0]
                .symbol
                .as_deref()
                .map(|symbol| format!("{symbol} in libc.so.6")),
            Some(place)
        );
        let main = frames
            .iter()
            .position(|frame| frame.name.as_deref() == Some("main"))
            .unwrap_or_else(|| panic!("no main in {frames:#?}"));
        assert!(
            frames[..main]
                .iter()
                .all(|frame| frame.address.is_none() && frame.symbol.is_some())
        );
        assert_eq!(frames[main].symbol, None);
        debugger.request(Request::Continue);
        told.state(|state| *state == State::Running);
        // Blocked in read: set two, remove one, none of it a stop.
        let Reply::Breakpoint(first) = ask(&debugger, &told, Request::AddBreakpoint(parse_header))
        else {
            panic!("no breakpoint");
        };
        let Reply::Breakpoint(second) = ask(&debugger, &told, Request::AddBreakpoint(weigh)) else {
            panic!("no breakpoint");
        };
        ask(&debugger, &told, Request::RemoveBreakpoint(first));
        assert_eq!(debugger.state(), State::Running);
        let now = breakpoints_now(&debugger);
        assert_eq!(now.len(), 1);
        assert_eq!(
            (now[0].id, now[0].binding.clone()),
            (second, Binding::Bound)
        );
        type_input(&master);
        // The first stop is weigh's: parse_header's breakpoint, though
        // called first, was taken out.
        let stopped = told.stop();
        assert_eq!(stopped.reason, Reason::Breakpoint { id: second });
        assert_eq!(stopped.address, Some(weigh));
        debugger.request(Request::Terminate);
        told.state(|state| *state == State::Terminated);
    }

    pub(super) fn a_resume_overtakes_queued_reads() {
        let binary = fixture("debuggee-O0-x86_64.elf");
        let session = open(&binary);
        let (debugger, told) = debugger(&session);
        let launched = debugger.request(Request::Launch {
            config: config(&binary, "values", "overtake", true),
            terminal: None,
        });
        let stopped = told.stop();
        told.reply(launched).unwrap();
        // Holds the debugger's thread at the next answer, the first read's,
        // until the rest are queued.
        let (holding, held) = mpsc::channel::<()>();
        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(Some(released));
        debugger.on_event(move |event| {
            if let Event::Debug(debug) = event
                && let Debug::Reply { .. } = &**debug
                && let Some(released) = released.lock().unwrap().take()
            {
                holding.send(()).unwrap();
                released.recv().unwrap();
            }
        });
        let reading = Request::Read {
            generation: stopped.generation,
            read: Read::Frames {
                thread: None,
                limit: 4,
            },
        };
        let first = debugger.request(reading.clone());
        held.recv_timeout(LONG).unwrap();
        let queued: Vec<u64> = (0..3).map(|_| debugger.request(reading.clone())).collect();
        let resume = debugger.request(Request::Continue);
        let after = debugger.request(reading);
        release.send(()).unwrap();
        // In order: the first read, the resume (running), then the reads
        // queued before it, stale, as the one after it.
        let mut order = Vec::new();
        while order.len() < 7 {
            match &*told.next() {
                Debug::Reply { request, result } => order.push((*request, result.clone())),
                Debug::State(State::Running) => order.push((u64::MAX, Ok(Reply::Done))),
                Debug::State(_) | Debug::Started(_) | Debug::Breakpoints(_) => {}
            }
        }
        assert_eq!(order[0].0, first);
        assert!(matches!(order[0].1, Ok(Reply::Frames(_))));
        assert_eq!(order[1].0, u64::MAX, "{order:?}");
        assert_eq!(order[2].0, resume);
        for ((request, result), expected) in order[3..].iter().zip(queued.iter().chain([&after])) {
            assert_eq!(request, expected);
            assert!(matches!(result, Ok(Reply::Stale)), "{result:?}");
        }
        told.state(|state| matches!(state, State::Exited { .. }));
    }

    pub(super) fn another_build_is_refused() {
        let project = fixture("debuggee-O0-x86_64.elf");
        let other = fixture("debuggee-x86_64.elf");
        let session = open(&project);
        let (debugger, told) = debugger(&session);
        let (_, weigh) = function(&session, "weigh");
        ask(&debugger, &told, Request::AddBreakpoint(weigh));
        debugger.request(Request::Launch {
            config: config(&other, "values", "other", true),
            terminal: None,
        });
        let stopped = told.stop();
        assert_eq!(stopped.reason, Reason::Entry);
        let breakpoints = breakpoints_now(&debugger);
        let Binding::Unbound(why) = &breakpoints[0].binding else {
            panic!("bound in another build: {breakpoints:?}");
        };
        assert!(
            why.starts_with("this process runs another build of debuggee-O0-x86_64.elf"),
            "{why}"
        );
        // Nothing was written into it: it runs to its end.
        debugger.request(Request::Continue);
        assert_eq!(
            told.state(|state| matches!(state, State::Exited { .. } | State::Stopped(_))),
            State::Exited { code: 3 }
        );
    }

    pub(super) fn exit_kill_and_lost() {
        let binary = fixture("debuggee-O0-x86_64.elf");
        let session = open(&binary);
        let (debugger, told) = debugger(&session);
        // Exited: its status.
        debugger.request(Request::Launch {
            config: config(&binary, "values", "exit", false),
            terminal: None,
        });
        assert_eq!(
            told.state(|state| matches!(state, State::Exited { .. })),
            State::Exited { code: 3 }
        );
        // Killed: the fault, then the signal delivered ends it.
        debugger.request(Request::Launch {
            config: config(&binary, "crash", "kill", false),
            terminal: None,
        });
        let fault = told.stop();
        let Reason::Signal {
            signal,
            fault: Some(at),
        } = &fault.reason
        else {
            panic!("{fault:?}");
        };
        assert_eq!(
            (signal.name.as_deref(), at.address),
            (Some("SIGSEGV"), 0x10)
        );
        debugger.request(Request::Continue);
        let State::Killed { signal } = told.state(|state| matches!(state, State::Killed { .. }))
        else {
            unreachable!();
        };
        assert_eq!(signal.name.as_deref(), Some("SIGSEGV"));
        // Lost: gdbserver killed under it.
        debugger.request(Request::Launch {
            config: config(&binary, "values", "lost", true),
            terminal: None,
        });
        let pid = started(&told);
        told.stop();
        let servers = gdbservers();
        assert_eq!(servers.len(), 1, "{servers:?}");
        let server = rustix::process::Pid::from_raw(i32::try_from(servers[0]).unwrap()).unwrap();
        rustix::process::kill_process(server, rustix::process::Signal::KILL).unwrap();
        // Told as the continue finds it, or as the wait for its stop does.
        debugger.request(Request::Continue);
        told.state(|state| matches!(state, State::Lost(_)));
        all_gone(&[pid, servers[0]]);
    }

    pub(super) fn dropping_leaves_no_process() {
        let binary = fixture("debuggee-O0-x86_64.elf");
        let session = open(&binary);
        let (debugger, told) = debugger(&session);
        let (_master, slave) = pty();
        let mut config = RunConfig::new("terminal", &binary);
        config.args = vec!["values".to_owned()];
        debugger.request(Request::Launch {
            config,
            terminal: Some(slave),
        });
        let pid = started(&told);
        told.state(|state| *state == State::Running);
        let servers = gdbservers();
        assert_eq!(servers.len(), 1, "{servers:?}");
        // Dropped while it blocks in read.
        drop(debugger);
        all_gone(&[pid, servers[0]]);
    }

    pub(super) fn restart_takes_a_new_terminal() {
        let binary = fixture("debuggee-O0-x86_64.elf");
        let session = open(&binary);
        let (debugger, told) = debugger(&session);
        let (_first, slave) = pty();
        let mut config = RunConfig::new("terminal", &binary);
        config.args = vec!["values".to_owned()];
        debugger.request(Request::Launch {
            config,
            terminal: Some(slave),
        });
        let before = started(&told);
        told.state(|state| *state == State::Running);
        // Restarted on a new terminal while it blocks in read on the first:
        // that run ends, and the new one reads the new terminal.
        let (second, slave) = pty();
        debugger.request(Request::Restart {
            terminal: Some(slave),
        });
        let after = started(&told);
        assert_ne!(after, before);
        all_gone(&[before]);
        told.state(|state| *state == State::Running);
        type_input(&second);
        assert_eq!(
            told.state(|state| matches!(state, State::Exited { .. })),
            State::Exited { code: 3 }
        );
        // Restarted without one: on the last launch's, the new terminal.
        debugger.request(Request::Restart { terminal: None });
        started(&told);
        told.state(|state| *state == State::Running);
        type_input(&second);
        assert_eq!(
            told.state(|state| matches!(state, State::Exited { .. })),
            State::Exited { code: 3 }
        );
    }

    pub(super) fn debugger_toml_round_trips() {
        let binary = fixture("debuggee-O0-x86_64.elf");
        let session = open(&binary);
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("debugger-round-trip.toml");
        let _ = std::fs::remove_file(&path);
        let (id, entry) = function(&session, "count_request");
        let (number, _) = line(&session, "count_request", "+= weigh(");
        let (_, weigh) = function(&session, "weigh");
        let mut config = RunConfig::new("values", &binary);
        config.args = vec!["values".to_owned(), "two words".to_owned()];
        config.input = Input::File(PathBuf::from("/tmp/request"));
        config.env = vec![
            EnvChange {
                name: "LANG".to_owned(),
                value: Some("C".to_owned()),
            },
            EnvChange {
                name: "HOME".to_owned(),
                value: None,
            },
        ];
        config.cwd = Some(PathBuf::from("/tmp"));
        config.aslr = true;
        config.stop_at_entry = true;
        let written = {
            let debugger =
                Debugger::new(Arc::clone(&session), options(Some(path.clone()))).unwrap();
            let told = Told(debugger.subscribe(None));
            ask(&debugger, &told, Request::Configure(config.clone()));
            let Reply::Breakpoint(single) = ask(&debugger, &told, Request::AddBreakpoint(weigh))
            else {
                panic!("no breakpoint");
            };
            ask(
                &debugger,
                &told,
                Request::AddLineBreakpoint {
                    function: id,
                    assume: Assumptions::NONE,
                    line: number,
                },
            );
            ask(
                &debugger,
                &told,
                Request::EnableBreakpoint {
                    id: single,
                    enabled: false,
                },
            );
            ask(
                &debugger,
                &told,
                Request::SetWatches(vec!["req->len".to_owned()]),
            );
            debugger.file()
        };
        let read = DebuggerFile::load(&path).unwrap();
        assert_eq!(read, written);
        assert_eq!(read.configs, [config]);
        assert_eq!(read.watches, ["req->len"]);
        assert_eq!(read.breakpoints.len(), 2);
        assert_eq!(
            (
                read.breakpoints[0].addresses.clone(),
                read.breakpoints[0].enabled
            ),
            (vec![weigh], false)
        );
        assert_eq!(
            read.breakpoints[1].line,
            Some(LineRef {
                function: entry,
                assume: Assumptions::NONE,
                line: number
            })
        );
        // A new debugger takes them up.
        let debugger = Debugger::new(Arc::clone(&session), options(Some(path))).unwrap();
        let breakpoints = Told(debugger.subscribe(None)).breakpoints();
        let kept: Vec<_> = breakpoints
            .iter()
            .map(|breakpoint| {
                (
                    breakpoint.addresses.clone(),
                    breakpoint.enabled,
                    breakpoint.line,
                )
            })
            .collect();
        assert_eq!(
            kept,
            read.breakpoints
                .iter()
                .map(|saved| (saved.addresses.clone(), saved.enabled, saved.line))
                .collect::<Vec<_>>()
        );
        assert_eq!(debugger.file(), read);
    }

    /// Frame 0's function at `stopped`.
    fn innermost(debugger: &Debugger, told: &Told, stopped: &Stopped) -> String {
        frames_at(debugger, told, stopped, None, 1)[0]
            .name
            .clone()
            .unwrap_or_default()
    }

    /// `thread`'s frames at `stopped` (none: the one that stopped's), at
    /// most `limit`.
    fn frames_at(
        debugger: &Debugger,
        told: &Told,
        stopped: &Stopped,
        thread: Option<u64>,
        limit: usize,
    ) -> Arc<[binbun_session::debugger::Frame]> {
        let Reply::Frames(frames) = read(debugger, told, stopped, Read::Frames { thread, limit })
        else {
            panic!("no frames");
        };
        frames
    }

    /// A statement step in the C under assumptions, calls run whole if `over`:
    /// its stop.
    fn statement(debugger: &Debugger, told: &Told, over: bool) -> Arc<Stopped> {
        ask(
            debugger,
            told,
            Request::StepStatement {
                over,
                assume: Assumptions::ALL,
                thread: None,
            },
        );
        let stopped = told.stop();
        assert_eq!(stopped.reason, Reason::Step, "{stopped:?}");
        stopped
    }

    /// A breakpoint on the first line of `function`'s C under `assume` holding
    /// `text`.
    fn line_breakpoint(
        debugger: &Debugger,
        told: &Told,
        session: &Session,
        (function, text): (&str, &str),
        assume: Assumptions,
    ) -> u64 {
        let (id, _) = self::function(session, function);
        let (number, _) = line_in(session, function, text, assume);
        let Reply::Breakpoint(breakpoint) = ask(
            debugger,
            told,
            Request::AddLineBreakpoint {
                function: id,
                assume,
                line: number,
            },
        ) else {
            panic!("no breakpoint");
        };
        breakpoint
    }

    pub(super) fn statement_steps() {
        let binary = fixture("debuggee-O0-x86_64.elf");
        let session = open(&binary);
        let (debugger, told) = debugger(&session);
        // In the C under assumptions, where the loop's body is one line.
        let entries = |function: &str, text: &str| {
            let (id, _) = self::function(&session, function);
            let (number, addresses) = line_in(&session, function, text, Assumptions::ALL);
            (
                debug::line_entries(&session, id, Assumptions::ALL, number),
                addresses,
            )
        };
        let (loop_entries, _) = entries("count_request", "for (");
        let (body_entries, body) = entries("count_request", "+= weigh(");
        let (weigh_body, _) = entries("weigh", "return");
        let (after_memchr, _) = entries("parse_header", "if (");
        let (_, weigh) = function(&session, "weigh");
        let at_memchr = line_breakpoint(
            &debugger,
            &told,
            &session,
            ("parse_header", "= memchr("),
            Assumptions::ALL,
        );
        let at_loop = line_breakpoint(
            &debugger,
            &told,
            &session,
            ("count_request", "for ("),
            Assumptions::ALL,
        );
        debugger.request(Request::Launch {
            config: config(&binary, "values", "statement", false),
            terminal: None,
        });
        // Into a call to code without C (memchr, through the PLT): run
        // whole, to the next line.
        let stopped = told.stop();
        assert_eq!(stopped.reason, Reason::Breakpoint { id: at_memchr });
        ask(&debugger, &told, Request::RemoveBreakpoint(at_memchr));
        let stopped = statement(&debugger, &told, false);
        assert_eq!(innermost(&debugger, &told, &stopped), "parse_header");
        assert_eq!(stopped.address, Some(after_memchr[0]));
        // Over: the loop's top to its body, the body (its call run whole)
        // to the loop's bottom, and back to the body.
        debugger.request(Request::Continue);
        let top = told.stop();
        assert_eq!(
            (top.reason.clone(), top.address),
            (Reason::Breakpoint { id: at_loop }, Some(loop_entries[0]))
        );
        ask(&debugger, &told, Request::RemoveBreakpoint(at_loop));
        for expected in [body_entries[0], loop_entries[1], body_entries[0]] {
            let stopped = statement(&debugger, &told, true);
            assert_eq!(stopped.address, Some(expected));
            assert_eq!(innermost(&debugger, &told, &stopped), "count_request");
        }
        // Into: weigh's first line past its signature.
        let stopped = statement(&debugger, &told, false);
        assert_eq!(innermost(&debugger, &told, &stopped), "weigh");
        let address = stopped.address.unwrap();
        assert!(
            weigh_body.contains(&address) && address != weigh,
            "{address:#x} not in {weigh_body:#x?}"
        );
        let Reply::Frames(frames) = read(
            &debugger,
            &told,
            &stopped,
            Read::Frames {
                thread: None,
                limit: 2,
            },
        ) else {
            panic!("no frames");
        };
        let returns_to = frames[1].address.unwrap();
        // Over to its closing brace, then out to its caller's line, after
        // the call (the `return` line's `ret` passed: the frame's end is
        // its caller).
        let mut steps = 0;
        let back = loop {
            let stopped = statement(&debugger, &told, true);
            if innermost(&debugger, &told, &stopped) == "count_request" {
                break stopped;
            }
            steps += 1;
            assert!(steps < 4, "never out of weigh");
        };
        assert_eq!(steps, 1, "one line, its closing brace, between");
        assert_eq!(back.address, Some(returns_to));
        assert!(body[0] < returns_to && returns_to < body[body.len() - 1]);
        // On from there: the loop's bottom.
        let stopped = statement(&debugger, &told, true);
        assert_eq!(stopped.address, Some(loop_entries[1]));
        debugger.request(Request::Terminate);
        told.state(|state| *state == State::Terminated);
    }

    pub(super) fn reads_for_the_panels() {
        let binary = fixture("debuggee-O0-x86_64.elf");
        let session = open(&binary);
        let (debugger, told) = debugger(&session);
        line_breakpoint(
            &debugger,
            &told,
            &session,
            ("count_request", "+= weigh("),
            Assumptions::NONE,
        );
        debugger.request(Request::Launch {
            config: config(&binary, "values", "panels", false),
            terminal: None,
        });
        let stopped = told.stop();
        let at = |read: Read| self::read(&debugger, &told, &stopped, read);
        // One thread: the one that stopped; its frames by its id are the
        // stop's.
        let Reply::Threads(threads) = at(Read::Threads) else {
            panic!("no threads");
        };
        assert_eq!(
            threads
                .iter()
                .map(|thread| (Some(thread.id), thread.state))
                .collect::<Vec<_>>(),
            [(stopped.thread, ThreadState::Stopped)]
        );
        let frames = |thread| {
            let Reply::Frames(frames) = at(Read::Frames { thread, limit: 8 }) else {
                panic!("no frames");
            };
            frames
        };
        assert_eq!(frames(Some(threads[0].id)), frames(None));
        let number = debugger.request(Request::Read {
            generation: stopped.generation,
            read: Read::Frames {
                thread: Some(threads[0].id + 1),
                limit: 8,
            },
        });
        assert!(told.reply(number).is_err());
        // The variables' bytes: total, 0 at the first pass; req, the
        // request's address in its caller's frame.
        let Reply::Variables(variables) = at(Read::Variables {
            thread: None,
            frame: 0,
        }) else {
            panic!("no variables");
        };
        let bytes = |name: &str| {
            variables
                .iter()
                .find(|shown| shown.variable.value.name() == name)
                .and_then(|shown| shown.bytes.clone())
                .unwrap_or_else(|| panic!("no bytes of {name}"))
        };
        assert_eq!(bytes("total"), 0i64.to_le_bytes());
        let req = u64::from_le_bytes(bytes("req").try_into().unwrap());
        chains(&at, req, stopped.pc);
        // The registers count_request uses; none in libc's frame.
        let used = |frame| {
            let Reply::Registers(registers) = at(Read::Registers {
                thread: None,
                frame,
            }) else {
                panic!("no registers");
            };
            registers
                .iter()
                .filter(|register| register.used)
                .map(|register| register.name.clone())
                .collect::<Vec<_>>()
        };
        let own = used(0);
        for name in ["rax", "rdi", "rsi", "rbp", "rsp", "eflags"] {
            assert!(own.iter().any(|used| used == name), "{name} not in {own:?}");
        }
        for name in ["r15", "xmm0", "fs_base"] {
            assert!(!own.iter().any(|used| used == name), "{name} in {own:?}");
        }
        let libc = frames(None)
            .iter()
            .position(|frame| frame.address.is_none())
            .unwrap();
        assert_eq!(used(libc), Vec::<String>::new());
        modules_and_memory(&at, &session, req);
        debugger.request(Request::Terminate);
        told.state(|state| *state == State::Terminated);
    }

    /// The chains at the weighing line's stop, read by `at`: from `req`
    /// (the request's address) and from the pc.
    fn chains(at: &dyn Fn(Read) -> Reply, req: u64, pc: u64) {
        // The request in describe_request's frame, its first word the
        // buffer holding the input's text.
        let Reply::Chain(chain) = at(Read::Chain {
            thread: None,
            value: req,
            assume: Assumptions::NONE,
        }) else {
            panic!("no chain");
        };
        assert_eq!(chain.links[0].address, req);
        assert!(
            chain.links[0].place.contains("describe_request"),
            "{chain:?}"
        );
        assert_eq!(
            chain.links[1].content,
            ChainContent::String {
                text: std::str::from_utf8(INPUT).unwrap().to_owned(),
                more: false
            }
        );
        // The pc's: code, its instruction's text.
        let Reply::Chain(chain) = at(Read::Chain {
            thread: None,
            value: pc,
            assume: Assumptions::NONE,
        }) else {
            panic!("no chain");
        };
        assert!(chain.links[0].place.starts_with("count_request+"));
        let ChainContent::Code(Some(instruction)) = &chain.links[0].content else {
            panic!("{chain:?}");
        };
        assert!(instruction.starts_with("mov "), "{instruction}");
    }

    /// The modules and memory at the weighing line's stop, read by `at`;
    /// `req` the request's address, on the stack.
    fn modules_and_memory(at: &dyn Fn(Read) -> Reply, session: &Session, req: u64) {
        // The binary first, this build, its regions under it; libc's; the
        // stack under none.
        let Reply::Modules(map) = at(Read::Modules) else {
            panic!("no modules");
        };
        assert_eq!(map.unlisted, None);
        let main = &map.modules[0];
        assert_eq!(
            (main.name.as_str(), main.matched, main.build_id.clone()),
            (
                "debuggee-O0-x86_64.elf",
                Matched::Project,
                identity(session).build_id
            )
        );
        let regions = map.regions.as_ref().unwrap();
        let of = |index: usize| {
            regions
                .iter()
                .filter(move |region| region.module == Some(index))
        };
        assert!(of(0).all(|region| region.kind == RegionKind::Image));
        assert_eq!(main.base, of(0).map(|region| region.start).min().unwrap());
        assert_eq!(
            main.base + main.size.unwrap(),
            of(0).map(|region| region.end).max().unwrap()
        );
        let libc = map
            .modules
            .iter()
            .position(|module| module.name == "libc.so.6")
            .unwrap();
        assert_eq!(map.modules[libc].matched, Matched::Other);
        assert!(of(libc).count() > 1);
        assert!(of(libc).all(|region| region.kind == RegionKind::Library));
        assert!(of(libc).any(|region| region.permissions == "r-x"));
        let stack = regions
            .iter()
            .find(|region| region.kind == RegionKind::Stack)
            .unwrap();
        assert_eq!(stack.module, None);
        assert!(stack.start <= req && req < stack.end, "{stack:?}");
        // Memory: the binary's ELF header; across a mapping's end, the
        // bytes past it unreadable.
        let Reply::Memory(bytes) = at(Read::Memory {
            address: main.base,
            size: 4,
        }) else {
            panic!("no memory");
        };
        assert_eq!(*bytes, [Some(0x7f), Some(b'E'), Some(b'L'), Some(b'F')]);
        let end = regions
            .iter()
            .map(|region| region.end)
            .find(|&end| !regions.iter().any(|region| region.start == end))
            .unwrap();
        let Reply::Memory(bytes) = at(Read::Memory {
            address: end - 4,
            size: 8,
        }) else {
            panic!("no memory");
        };
        assert!(bytes[..4].iter().all(Option::is_some), "{bytes:?}");
        assert!(bytes[4..].iter().all(Option::is_none), "{bytes:?}");
    }

    pub(super) fn modules_name_another_build() {
        let project = fixture("debuggee-O0-x86_64.elf");
        // The -O2 build under the project's file name.
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("another-build");
        std::fs::create_dir_all(&dir).unwrap();
        let other = dir.join("debuggee-O0-x86_64.elf");
        std::fs::copy(fixture("debuggee-x86_64.elf"), &other).unwrap();
        let session = open(&project);
        let (debugger, told) = debugger(&session);
        debugger.request(Request::Launch {
            config: config(&other, "values", "another", true),
            terminal: None,
        });
        let stopped = told.stop();
        let Reply::Modules(map) = read(&debugger, &told, &stopped, Read::Modules) else {
            panic!("no modules");
        };
        let main = &map.modules[0];
        assert_eq!(main.matched, Matched::AnotherBuild);
        assert!(main.build_id.is_some() && main.build_id != identity(&session).build_id);
        // At the entry, before the dynamic linker ran: no libraries yet.
        assert_eq!(
            map.unlisted.as_deref(),
            Some("the dynamic linker has not listed the libraries yet")
        );
        debugger.request(Request::Terminate);
        told.state(|state| *state == State::Terminated);
    }

    /// `thread`'s frames' functions at `stopped` (none: the one that
    /// stopped's).
    fn names(
        debugger: &Debugger,
        told: &Told,
        stopped: &Stopped,
        thread: Option<u64>,
    ) -> Vec<String> {
        frames_at(debugger, told, stopped, thread, 4)
            .iter()
            .map(|frame| frame.name.clone().unwrap_or_default())
            .collect()
    }

    /// `thread`'s variable `name` in its frame 0 at `stopped`, as text.
    fn variable(
        debugger: &Debugger,
        told: &Told,
        stopped: &Stopped,
        thread: Option<u64>,
        name: &str,
    ) -> String {
        let Reply::Variables(variables) = read(
            debugger,
            told,
            stopped,
            Read::Variables { thread, frame: 0 },
        ) else {
            panic!("no variables");
        };
        variables
            .iter()
            .find(|shown| shown.variable.value.name() == name)
            .and_then(|shown| shown.text.clone().ok())
            .unwrap_or_else(|| panic!("no {name} in {variables:?}"))
    }

    pub(super) fn each_thread_reads_and_steps_its_own() {
        let binary = fixture("threads-O0-x86_64.elf");
        let session = open(&binary);
        let (debugger, told) = debugger(&session);
        let (_, main_stop) = function(&session, "main_stop");
        ask(&debugger, &told, Request::AddBreakpoint(main_stop));
        debugger.request(Request::Launch {
            config: RunConfig::new("threads", &binary),
            terminal: None,
        });
        // Main at its breakpoint, the worker spinning.
        let stopped = told.stop();
        assert_eq!(stopped.address, Some(main_stop));
        let Reply::Threads(threads) = read(&debugger, &told, &stopped, Read::Threads) else {
            panic!("no threads");
        };
        assert_eq!(threads.len(), 2, "{threads:?}");
        let main = threads
            .iter()
            .find(|thread| thread.state == ThreadState::Stopped)
            .unwrap()
            .id;
        assert_eq!(Some(main), stopped.thread);
        let worker = threads.iter().find(|thread| thread.id != main).unwrap();
        assert_eq!(worker.state, ThreadState::Held);
        let worker = Some(worker.id);
        // Each thread's frames, variables, registers and stack its own.
        assert_eq!(
            names(&debugger, &told, &stopped, None)[..2],
            ["main_stop", "main"]
        );
        assert_eq!(
            names(&debugger, &told, &stopped, worker)[..2],
            ["worker_spin", "worker_main"]
        );
        assert_eq!(variable(&debugger, &told, &stopped, None, "seen"), "7");
        assert_eq!(variable(&debugger, &told, &stopped, worker, "rounds"), "3");
        let spinning = frames_at(&debugger, &told, &stopped, worker, 1);
        let register = |thread, name: &str| {
            let Reply::Registers(registers) = read(
                &debugger,
                &told,
                &stopped,
                Read::Registers { thread, frame: 0 },
            ) else {
                panic!("no registers");
            };
            registers
                .iter()
                .find(|register| register.name == name)
                .and_then(binbun_session::debugger::Register::to_u64)
                .unwrap()
        };
        assert_eq!(register(worker, "rip"), spinning[0].pc);
        assert_eq!(register(None, "rip"), stopped.pc);
        let Reply::Stack(words) = read(
            &debugger,
            &told,
            &stopped,
            Read::Stack {
                thread: worker,
                frame: 0,
                words: 1,
            },
        ) else {
            panic!("no stack");
        };
        assert_eq!(words[0].address, register(worker, "rsp"));
        assert_ne!(words[0].address, register(None, "rsp"));
        // A step of the worker steps it, main staying at its breakpoint.
        ask(&debugger, &told, Request::StepInto { thread: worker });
        let moved = told.stop();
        assert_eq!((moved.reason.clone(), moved.thread), (Reason::Step, worker));
        assert_ne!(moved.pc, spinning[0].pc);
        assert_eq!(names(&debugger, &told, &moved, None)[0], "worker_spin");
        let held = frames_at(&debugger, &told, &moved, Some(main), 1);
        assert_eq!(held[0].pc, stopped.pc);
        // A statement step of the worker (every thread running): its next
        // line, in worker_spin, by it.
        ask(
            &debugger,
            &told,
            Request::StepStatement {
                over: true,
                assume: Assumptions::ALL,
                thread: worker,
            },
        );
        let line = told.stop();
        assert_eq!((line.reason.clone(), line.thread), (Reason::Step, worker));
        assert_eq!(names(&debugger, &told, &line, None)[0], "worker_spin");
        debugger.request(Request::Terminate);
        told.state(|state| *state == State::Terminated);
    }

    pub(super) fn a_thread_parked_on_a_breakpoint_runs_on() {
        let binary = fixture("threads-O0-x86_64.elf");
        let session = open(&binary);
        let (debugger, told) = debugger(&session);
        let (_, main_stop) = function(&session, "main_stop");
        let Reply::Breakpoint(breakpoint) =
            ask(&debugger, &told, Request::AddBreakpoint(main_stop))
        else {
            panic!("no breakpoint");
        };
        debugger.request(Request::Launch {
            config: RunConfig::new("parked", &binary),
            terminal: None,
        });
        let stopped = told.stop();
        assert_eq!(stopped.reason, Reason::Breakpoint { id: breakpoint });
        let Reply::Threads(threads) = read(&debugger, &told, &stopped, Read::Threads) else {
            panic!("no threads");
        };
        let worker = threads
            .iter()
            .find(|thread| Some(thread.id) != stopped.thread)
            .map(|thread| thread.id);
        // The worker steps: it is the stop's thread now, main still at its
        // breakpoint, never past it.
        ask(&debugger, &told, Request::StepInto { thread: worker });
        let moved = told.stop();
        assert_eq!((moved.reason.clone(), moved.thread), (Reason::Step, worker));
        // Every thread on: main steps off its breakpoint first, so it runs on
        // (main_stop returns, the worker ends) instead of trapping there
        // again at once.
        debugger.request(Request::Continue);
        assert_eq!(
            told.state(|state| matches!(state, State::Stopped(_) | State::Exited { .. })),
            State::Exited { code: 0 }
        );
        assert_eq!(breakpoints_now(&debugger)[0].hits, 1);
    }

    pub(super) fn a_passed_signal_does_not_end_a_step() {
        let binary = fixture("debuggee-O0-x86_64.elf");
        let session = open(&binary);
        let (debugger, told) = debugger(&session);
        debugger.request(Request::Launch {
            config: config(&binary, "values", "winch", true),
            terminal: None,
        });
        let pid = started(&told);
        let entry = told.stop();
        // The terminal resized while it is stopped: the step that follows
        // takes the signal (passed, as GDB passes it), and is told as the
        // step it is.
        let process = rustix::process::Pid::from_raw(i32::try_from(pid).unwrap()).unwrap();
        rustix::process::kill_process(process, rustix::process::Signal::WINCH).unwrap();
        ask(&debugger, &told, Request::StepInto { thread: None });
        let stepped = told.stop();
        assert_eq!(stepped.reason, Reason::Step, "{stepped:?}");
        assert_ne!(stepped.pc, entry.pc);
        debugger.request(Request::Terminate);
        told.state(|state| *state == State::Terminated);
    }

    pub(super) fn a_stub_without_a_memory_map_gives_modules_only() {
        let binary = fixture("debuggee-O0-x86_64.elf");
        let session = open(&binary);
        let (debugger, told) = debugger(&session);
        // gdbserver, its host I/O (`vFile`) taken away by a proxy.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut gdbserver = std::process::Command::new("gdbserver")
            .arg("--once")
            .arg(format!("127.0.0.1:{port}"))
            .arg(&binary)
            .arg("values")
            .stdin(std::fs::File::open(input("no-vfile")).unwrap())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = proxy.local_addr().unwrap().to_string();
        without_host_io(proxy, format!("127.0.0.1:{port}"));
        debugger.request(Request::Connect {
            address,
            program: Some(binary),
            allow_remote: false,
        });
        let stopped = told.stop();
        // Stopped at the entry, before the dynamic linker ran.
        let Reply::Modules(map) = read(&debugger, &told, &stopped, Read::Modules) else {
            panic!("no modules");
        };
        assert_eq!(
            map.regions,
            Err("the stub has no host I/O (vFile): no memory map".to_owned())
        );
        let main = &map.modules[0];
        assert_eq!(
            (main.name.as_str(), main.matched, main.size),
            ("debuggee-O0-x86_64.elf", Matched::Project, None)
        );
        // Its build-id read from its headers at its slide, without the map.
        assert_eq!(main.build_id, identity(&session).build_id);
        assert_eq!(main.base, main.slide);
        drop(debugger);
        let _ = gdbserver.kill();
        let _ = gdbserver.wait();
    }

    /// Serves one connection on `listener`, forwarding it to the stub at
    /// `stub` but for its `vFile` packets, answered empty (unsupported) as
    /// a stub without host I/O does. The handshake turns acknowledgements
    /// off before any is sent.
    fn without_host_io(listener: std::net::TcpListener, stub: String) {
        use std::io::{Read as _, Write as _};
        std::thread::spawn(move || {
            let (client, _) = listener.accept().unwrap();
            let deadline = Instant::now() + LONG;
            let server = loop {
                match std::net::TcpStream::connect(&stub) {
                    Ok(server) => break server,
                    Err(error) => assert!(Instant::now() < deadline, "{error}"),
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            let (mut from_server, mut to_client) =
                (server.try_clone().unwrap(), client.try_clone().unwrap());
            std::thread::spawn(move || std::io::copy(&mut from_server, &mut to_client));
            let (mut from_client, mut to_server, mut answer) =
                (client.try_clone().unwrap(), server, client);
            let mut pending = Vec::new();
            let mut buffer = [0; 4096];
            while let Ok(read) = from_client.read(&mut buffer) {
                if read == 0 {
                    break;
                }
                pending.extend_from_slice(&buffer[..read]);
                // Whole packets (`$…#xx`) taken out; what is between them
                // (an interrupt) forwarded.
                loop {
                    let Some(start) = pending.iter().position(|&byte| byte == b'$') else {
                        let _ = to_server.write_all(&pending);
                        pending.clear();
                        break;
                    };
                    let _ = to_server.write_all(&pending[..start]);
                    pending.drain(..start);
                    let Some(end) = pending.iter().position(|&byte| byte == b'#') else {
                        break;
                    };
                    if pending.len() < end + 3 {
                        break;
                    }
                    let packet: Vec<u8> = pending.drain(..end + 3).collect();
                    let _ = if packet.starts_with(b"$vFile:") {
                        answer.write_all(b"$#00")
                    } else {
                        to_server.write_all(&packet)
                    };
                }
            }
        });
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

#[expect(clippy::too_many_lines, reason = "one row per test")]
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
    // Each test, and whether it needs gdbserver.
    #[cfg(target_os = "linux")]
    let tests: &[(&str, fn(), bool)] = &[
        (
            "stops_at_a_c_lines_breakpoint",
            linux::stops_at_a_c_lines_breakpoint,
            true,
        ),
        ("each_step_kind", linux::each_step_kind, true),
        (
            "breakpoints_change_while_running",
            linux::breakpoints_change_while_running,
            true,
        ),
        (
            "a_resume_overtakes_queued_reads",
            linux::a_resume_overtakes_queued_reads,
            true,
        ),
        (
            "another_build_is_refused",
            linux::another_build_is_refused,
            true,
        ),
        ("exit_kill_and_lost", linux::exit_kill_and_lost, true),
        (
            "dropping_leaves_no_process",
            linux::dropping_leaves_no_process,
            true,
        ),
        (
            "restart_takes_a_new_terminal",
            linux::restart_takes_a_new_terminal,
            true,
        ),
        (
            "debugger_toml_round_trips",
            linux::debugger_toml_round_trips,
            false,
        ),
        ("statement_steps", linux::statement_steps, true),
        ("reads_for_the_panels", linux::reads_for_the_panels, true),
        (
            "modules_name_another_build",
            linux::modules_name_another_build,
            true,
        ),
        (
            "a_stub_without_a_memory_map_gives_modules_only",
            linux::a_stub_without_a_memory_map_gives_modules_only,
            true,
        ),
        (
            "each_thread_reads_and_steps_its_own",
            linux::each_thread_reads_and_steps_its_own,
            true,
        ),
        (
            "a_passed_signal_does_not_end_a_step",
            linux::a_passed_signal_does_not_end_a_step,
            true,
        ),
        (
            "a_thread_parked_on_a_breakpoint_runs_on",
            linux::a_thread_parked_on_a_breakpoint_runs_on,
            true,
        ),
    ];
    #[cfg(not(target_os = "linux"))]
    let tests: &[(&str, fn(), bool)] = &[];
    // Filters as libtest takes them: a test runs if its name holds one.
    let filters: Vec<String> = args
        .iter()
        .filter_map(|arg| arg.to_str())
        .filter(|arg| !arg.starts_with('-'))
        .map(str::to_owned)
        .collect();
    let gdbserver = have_gdbserver();
    let mut failed = Vec::new();
    for &(name, test, needs) in tests {
        if (!filters.is_empty() && !filters.iter().any(|filter| name.contains(filter.as_str())))
            || (needs && !gdbserver)
        {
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
