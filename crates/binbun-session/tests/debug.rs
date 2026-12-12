#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::print_stderr,
    reason = "test helpers fail loudly"
)]
//! A stop read against the database (`binbun_session::debug`), under
//! gdbserver for real (skipped where gdbserver is not installed), on
//! `tests/fixtures/debuggee.c`: at the `-O0` build's third hit of
//! `count_request`'s `total += weigh(...)` line, `total` is 98 and `i` 2,
//! `req->codes` the parsed request's codes, a stack slot is described as
//! its frame's variable and the request's buffer as the database's name;
//! at its entry `total` is not live (no store yet); the loop's `for` line
//! binds at its top and its bottom; the `-O2` build's `crash` is a 4-byte
//! write to 0x10, unmapped.
//!
//! The test binary is its own exec helper (run as `exec-helper <mode>
//! ...`, as `binbun-debugger-exec` is), so it has no test harness: `main`
//! runs each test.

use std::ffi::OsString;
use std::process::ExitCode;

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use binbun::decompile::Assumptions;
    use binbun_debugger::breakpoints::BreakpointKind;
    use binbun_debugger::helper::Helper;
    use binbun_debugger::launch::{Launch, Stdio};
    use binbun_debugger::stop::StopKind;
    use binbun_debugger::target::{Options as TargetOptions, Target};
    use binbun_session::debug::{
        self, Access, AddressKind, Error, FaultFrom, Plain, Value, VariableKind,
    };
    use binbun_session::{Options, Session, Stage};

    /// The argument the binary is run with as the exec helper.
    pub(super) const EXEC_HELPER: &str = "exec-helper";

    const LONG: Duration = Duration::from_secs(20);
    /// A request whose first line is 24 bytes: its codes 24 to 27, weighed
    /// at scale 2 (`total` 2 * (24 + 25) = 98 before the third call).
    const INPUT: &[u8] = b"GET /index.html HTTP/1.1\nHost: binbun\n\n";

    /// A session on `binary`, its functions recovered, saving nothing.
    fn open(binary: &Path) -> Session {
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
        session
    }

    /// `binary` launched with `argument` and the input, stopped at its
    /// entry, its slide known from the session's image.
    fn launch(session: &Session, binary: &Path, argument: &str) -> Target {
        let launch = Launch {
            argv: vec![binary.as_os_str().to_owned(), OsString::from(argument)],
            cwd: None,
            env: Vec::new(),
            aslr: false,
            gdbserver: None,
            helper: Helper::new(std::env::current_exe().unwrap(), [EXEC_HELPER]),
            output_limit: 1 << 20,
            stdio: Stdio::Pipes,
        };
        let options = TargetOptions {
            static_entry: session.image().unwrap().entry,
            timeout: LONG,
        };
        let target = Target::launch(&launch, options).unwrap();
        let stdin = target.stdin().unwrap();
        stdin.write(INPUT).unwrap();
        stdin.close();
        target
    }

    /// Function `name`'s id and entry.
    fn function(session: &Session, name: &str) -> (binbun::cfg::FunctionId, u64) {
        let database = session.database().unwrap();
        let id = database.find_function(name).unwrap();
        (id, database.function(id).unwrap().entry)
    }

    /// The first line of function `name`'s definition in its C (the exact
    /// view) holding `text`, with its instructions.
    fn line(session: &Session, name: &str, text: &str) -> (usize, Vec<u64>) {
        let (id, _) = function(session, name);
        let document = session.document_under(id, Assumptions::NONE).unwrap();
        let number = (document.definition..document.lines().len())
            .find(|&n| document.line_text(n).contains(text))
            .unwrap_or_else(|| panic!("no line with {text:?} in:\n{}", document.text));
        (number, document.provenance.addresses_of(number).to_vec())
    }

    /// Breakpoints at the static `addresses`; runs to the next hit of one,
    /// `times` times, and says which address the last was at.
    fn run_to(target: &mut Target, addresses: &[u64], times: usize) -> u64 {
        let ids: Vec<_> = addresses
            .iter()
            .map(|&address| {
                let live = target.to_live(address).unwrap();
                (
                    target
                        .add_breakpoint(live, BreakpointKind::Software)
                        .unwrap(),
                    address,
                )
            })
            .collect();
        let mut at = 0;
        for _ in 0..times {
            target.cont().unwrap();
            let stop = target.wait(LONG).unwrap().unwrap();
            let StopKind::Breakpoint { id } = stop.kind else {
                panic!("{stop:?}");
            };
            at = ids.iter().find(|(each, _)| *each == id).unwrap().1;
        }
        for (id, _) in ids {
            target.remove_breakpoint(id).unwrap();
        }
        at
    }

    /// The frame-0 variable `name`.
    fn variable(session: &Session, target: &mut Target, name: &str) -> (VariableKind, Value) {
        let frames = target.frames(None, 1, None).unwrap();
        let found = debug::variables(session, target, &frames[0]).unwrap();
        let variable = found
            .into_iter()
            .find(|variable| variable.value.name() == name)
            .unwrap_or_else(|| panic!("no variable {name}"));
        (variable.kind, variable.value)
    }

    fn end(mut target: Target) {
        target.kill().unwrap();
        target.finish();
    }

    pub(super) fn values_at_the_third_weighing() {
        let binary = fixture("debuggee-O0-x86_64.elf");
        let session = open(&binary);
        let mut target = launch(&session, &binary, "values");
        let (number, addresses) = line(&session, "count_request", "weigh(");
        let entries = debug::line_entries(
            &session,
            function(&session, "count_request").0,
            Assumptions::NONE,
            number,
        );
        // Entered at its top only: the call returns into it.
        assert_eq!(entries, addresses[..1]);
        run_to(&mut target, &entries, 3);

        let (_, total) = variable(&session, &mut target, "total");
        assert_eq!(total.integer(&mut target).unwrap(), 98);
        assert_eq!(total.text(&mut target).unwrap(), "98");
        let (_, i) = variable(&session, &mut target, "i");
        assert_eq!(i.integer(&mut target).unwrap(), 2);
        let (kind, req) = variable(&session, &mut target, "req");
        assert_eq!(kind, VariableKind::Parameter(0));
        assert_eq!(req.kind(), Some(debug::Kind::Pointer));
        let codes = req.member(&mut target, "codes").unwrap();
        assert_eq!(codes.name(), "req->codes");
        assert_eq!(codes.text(&mut target).unwrap(), "{24, 25, 26, 27}");
        assert_eq!(
            codes
                .element(&mut target, 2)
                .unwrap()
                .integer(&mut target)
                .unwrap(),
            26
        );
        assert_eq!(
            req.member(&mut target, "len")
                .unwrap()
                .integer(&mut target)
                .unwrap(),
            24
        );
        // One level per expand: the pointer's struct's members.
        let children: Vec<String> = req
            .children(&mut target)
            .unwrap()
            .iter()
            .map(|child| child.name().to_owned())
            .collect();
        assert_eq!(children, ["req->buf", "req->len", "req->codes"]);
        let text = req.deref(&mut target).unwrap().text(&mut target).unwrap();
        assert!(
            text.contains("\"GET /index.html HTTP/1.1\\nHost: binbun") && text.contains("len = 24"),
            "{text}"
        );
        let Plain::List(plain) = codes.plain(&mut target).unwrap() else {
            panic!("codes are no list");
        };
        assert_eq!(plain.len(), 4);

        // A stack slot: the frame's variable there.
        let slot = total.address().unwrap();
        let info =
            debug::describe(Some(&session), &mut target, Assumptions::NONE, slot + 2).unwrap();
        assert_eq!(
            info.kind,
            AddressKind::Mapped(binbun_debugger::memory::Kind::Stack)
        );
        assert_eq!(info.frame.as_ref().map(|frame| frame.index), Some(0));
        assert_eq!(
            (info.variable.as_deref(), info.variable_offset),
            (Some("total"), Some(2))
        );
        assert_eq!(info.short(), "[stack] frame 0 (count_request) total+0x2");
        // A string: the request's buffer, the database's `buffer`.
        let buf = req.member(&mut target, "buf").unwrap();
        let address = u64::try_from(buf.integer(&mut target).unwrap()).unwrap();
        let info =
            debug::describe(Some(&session), &mut target, Assumptions::NONE, address).unwrap();
        assert_eq!(
            info.kind,
            AddressKind::Mapped(binbun_debugger::memory::Kind::Image)
        );
        assert_eq!(
            (info.name.as_deref(), info.name_offset),
            (Some("buffer"), Some(0))
        );
        assert_eq!(info.section.as_deref(), Some(".bss"));
        assert_eq!(info.short(), "buffer");

        // Resumed: what was read is stale.
        target.cont().unwrap();
        target.wait(LONG).unwrap();
        assert!(matches!(total.integer(&mut target), Err(Error::Stale)));
        end(target);
    }

    pub(super) fn total_is_not_live_before_its_store() {
        let binary = fixture("debuggee-O0-x86_64.elf");
        let session = open(&binary);
        let mut target = launch(&session, &binary, "values");
        run_to(&mut target, &[function(&session, "count_request").1], 1);
        let (_, total) = variable(&session, &mut target, "total");
        assert!(!total.is_live());
        assert!(total.why().unwrap().starts_with("total is not live at 0x"));
        assert!(matches!(total.integer(&mut target), Err(Error::NotLive(_))));
        assert_eq!(total.text(&mut target).unwrap(), "<not live>");
        let (_, req) = variable(&session, &mut target, "req");
        assert_eq!(req.place(), Some("rdi"));
        end(target);
    }

    pub(super) fn the_loop_line_binds_at_its_top_and_bottom() {
        let binary = fixture("debuggee-O0-x86_64.elf");
        let session = open(&binary);
        let (id, _) = function(&session, "count_request");
        let (number, addresses) = line(&session, "count_request", "for (");
        let entries = debug::line_entries(&session, id, Assumptions::NONE, number);
        assert_eq!(entries.len(), 2, "{entries:#x?} of {addresses:#x?}");
        // The top: the counter's first store; the bottom: its increment,
        // after the body (the call to weigh is between them).
        assert_eq!(entries[0], addresses[0]);
        let (call, _) = line(&session, "count_request", "weigh(");
        let body = session.document_under(id, Assumptions::NONE).unwrap();
        let body = body.provenance.addresses_of(call);
        assert!(entries[0] < body[0] && body[body.len() - 1] < entries[1]);
        // Run: the top once, then the bottom after each pass.
        let mut target = launch(&session, &binary, "values");
        assert_eq!(run_to(&mut target, &entries, 1), entries[0]);
        assert_eq!(run_to(&mut target, &entries, 1), entries[1]);
        end(target);
    }

    pub(super) fn crash_is_a_write_to_0x10_unmapped() {
        let binary = fixture("debuggee-x86_64.elf");
        let session = open(&binary);
        let mut target = launch(&session, &binary, "crash");
        assert!(
            debug::triage(Some(&session), &mut target, Assumptions::NONE)
                .unwrap()
                .is_none()
        );
        target.cont().unwrap();
        let stop = target.wait(LONG).unwrap().unwrap();
        assert!(matches!(stop.kind, StopKind::Signal { .. }), "{stop:?}");
        let found = debug::triage(Some(&session), &mut target, Assumptions::NONE)
            .unwrap()
            .unwrap();
        assert_eq!(found.signal, "SIGSEGV");
        assert_eq!(found.code_name, Some("SEGV_MAPERR"));
        assert_eq!(found.fault_address, Some(0x10));
        assert_eq!(found.fault_from, Some(FaultFrom::Siginfo));
        assert_eq!((found.access, found.size), (Some(Access::Write), Some(4)));
        assert_eq!(
            found.instruction.as_deref(),
            Some("mov dword ptr [0x10], 0x1")
        );
        assert_eq!(
            found.function.as_ref().map(|f| f.name.as_str()),
            Some("main")
        );
        let about = found.target.as_ref().unwrap();
        assert_eq!(about.kind, AddressKind::Unmapped);
        assert!(about.mapping.is_none());
        assert!(
            found.summary.contains("a 4-byte write of 0x10"),
            "{}",
            found.summary
        );
        assert!(
            found.summary.contains("in the null page"),
            "{}",
            found.summary
        );
        end(target);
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
    let tests: &[(&str, fn())] = &[
        (
            "values_at_the_third_weighing",
            linux::values_at_the_third_weighing,
        ),
        (
            "total_is_not_live_before_its_store",
            linux::total_is_not_live_before_its_store,
        ),
        (
            "the_loop_line_binds_at_its_top_and_bottom",
            linux::the_loop_line_binds_at_its_top_and_bottom,
        ),
        (
            "crash_is_a_write_to_0x10_unmapped",
            linux::crash_is_a_write_to_0x10_unmapped,
        ),
    ];
    #[cfg(not(target_os = "linux"))]
    let tests: &[(&str, fn())] = &[];
    // Filters as libtest takes them: a test runs if its name holds one.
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
