//! `binbun.debugger`'s engine: a program launched under gdbserver, or a
//! stub's someone else started ([`_connect`]) (`binbun-debugger`'s
//! [`Target`]) as `_native._Target`, and the exec
//! helper `python -m binbun._exec` runs (`_native._exec`). Plain data
//! crosses; `binbun/debugger.py` makes the records, the handles, the
//! breakpoint conditions and the steps built of breakpoints.
//!
//! - **Waits** ([`NativeTarget::wait`]) run in slices of at most
//!   [`SLICE`] with the GIL released, the interpreter's signal handlers
//!   between them: Ctrl-C raises `KeyboardInterrupt` with the program
//!   still running. Every other request releases the GIL too, and holds
//!   the target's lock only while it runs; [`NativeTarget::interrupt`]
//!   takes no lock, so another thread interrupts a wait.
//! - **Launching** ([`_launch`]) and **connecting** ([`_connect`]) run on
//!   a thread of their own, waited for in slices: Ctrl-C leaves it to
//!   end, and what it launched is killed (what it connected to, detached
//!   from) when it does.
//! - **A stop** is `(kind, thread, pc, generation, a, b)`: `kind` one of
//!   `entry`, `breakpoint` (`a` its id), `watch` (`a` its id, `b` the
//!   address accessed), `signal` (`a` its name, `b` the fault's `(code,
//!   address)` or `None`), `step`, `interrupt`, `exited` (`a` the code),
//!   `terminated` (`a` the signal's name); `thread` the thread's number.
//! - **Frames** come from the unwinder ([`Target::frames`]); with a
//!   database (`db=`), its stack pointer tables and save slots
//!   ([`Offsets`], the session's) unwind the main image's frames the call frame
//!   information does not. Each crosses with its recovered registers.
//! - **Files** read here for the helpers (`binbun/_helpers.py`): a
//!   module's symbols ([`_symbols`], to name a library's addresses and find
//!   the allocators traced) and a binary's hardening ([`_checksec`]).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use binbun_debugger::Error;
use binbun_debugger::breakpoints::{Access, BreakpointId, BreakpointKind};
use binbun_debugger::chain::Content;
use binbun_debugger::checksec::{Value as FactValue, checksec};
use binbun_debugger::frames::{How, StackOffsets};
use binbun_debugger::helper::{self, Helper};
use binbun_debugger::launch::{Launch, Output, Stdio};
use binbun_debugger::memory::{Kind, Mapping};
use binbun_debugger::remote::{self, Address};
use binbun_debugger::steps::RunTo;
use binbun_debugger::stop::{Stop, StopKind};
use binbun_debugger::symbols::{Symbol, SymbolKind, SymbolTable};
use binbun_debugger::target::{Interrupter, Options, Target};
use binbun_session::debug::Offsets;
use gdb_remote::signal::Signal;
use gdb_remote::thread::{Id, ThreadId};
use pyo3::IntoPyObjectExt;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::database::Database;
use crate::errors::Raise;
use crate::wait::{SLICE, deadline};

/// A stop as it crosses: kind, thread, pc, generation, and two details.
type StopData = (
    &'static str,
    Option<u64>,
    Option<u64>,
    u64,
    Py<PyAny>,
    Py<PyAny>,
);

/// A frame as it crosses: pc, CFA, return address, module, how found, its
/// registers by name (`None`: unavailable).
type FrameData = (
    u64,
    u64,
    Option<u64>,
    Option<String>,
    &'static str,
    Vec<(&'static str, Option<u64>)>,
);

/// A thread as it crosses: process, thread, name, core.
type ThreadData = (Option<u64>, Option<u64>, Option<String>, Option<u64>);

/// A module as it crosses: path, base, dynamic section.
type ModuleData = (String, u64, Option<u64>);

/// A mapping as it crosses: start, end, permissions (`r-x`), offset in
/// its file, path.
type MappingData = (u64, u64, String, u64, Option<String>);

/// A symbol as it crosses: name, address in its file, size, kind
/// (`function`, `indirect`, `object`), exported.
type SymbolData = (String, u64, u64, &'static str, bool);

/// A hardening fact as it crosses: name, value (a bool, a str, a list of
/// names, or `None`), where it was read.
type FactData = (&'static str, Py<PyAny>, String);

/// The modules as they cross: the main image, the libraries, whether they
/// were listed.
type ModulesData = (Option<ModuleData>, Vec<ModuleData>, &'static str);

/// What a program wrote: stdout, stderr, and the bytes dropped of each.
type OutputData = (Py<PyBytes>, Py<PyBytes>, u64, u64);

/// A region as it crosses: a mapping ([`MappingData`]) and its kind
/// (`image`, `library`, `heap`...).
type RegionData = (u64, u64, String, u64, Option<String>, &'static str);

/// A chain's link as it crosses: its address, its mapping's kind (`None`:
/// unknown), the symbol of the file there (name, offset, whether it holds
/// the address), and what it points to: `("code", bytes or None)`,
/// `("string", bytes, more)`, `("word", value or None)`.
type LinkData = (
    u64,
    Option<&'static str>,
    Option<(String, u64, bool)>,
    Py<PyAny>,
);

/// Runs the exec helper with `args` (after `-m binbun._exec`): it execs
/// gdbserver or the program, or returns why it could not.
#[pyfunction]
#[allow(clippy::needless_pass_by_value, reason = "pyo3 extracts a list owned")]
pub(crate) fn _exec(args: Vec<OsString>) -> String {
    helper::run(&args).to_string()
}

/// Launches `argv` under gdbserver, the exec helper run as `helper`, the
/// program stopped at its first instruction. `env` sets (or removes, with
/// `None`) variables of this process's environment; `static_entry` is the
/// main image's entry in its file, for its slide; `timeout` (seconds) is
/// how long the launch and each request may take.
///
/// # Errors
///
/// binbun's `LaunchError` when gdbserver or the program does not start;
/// `KeyboardInterrupt` (what was launched is killed); the stub's errors.
#[pyfunction]
#[pyo3(signature = (argv, *, helper, env, cwd, aslr, gdbserver, static_entry, timeout, output_limit))]
#[allow(clippy::too_many_arguments, reason = "the launch's keywords, as given")]
pub(crate) fn _launch(
    py: Python<'_>,
    argv: Vec<OsString>,
    helper: Vec<OsString>,
    env: Vec<(OsString, Option<OsString>)>,
    cwd: Option<PathBuf>,
    aslr: bool,
    gdbserver: Option<PathBuf>,
    static_entry: Option<u64>,
    timeout: f64,
    output_limit: usize,
) -> PyResult<NativeTarget> {
    let timeout = Duration::try_from_secs_f64(timeout)
        .map_err(|_| PyValueError::new_err(format!("timeout must be > 0, not {timeout}")))?;
    let mut helper = helper.into_iter();
    let Some(program) = helper.next() else {
        return Err(PyValueError::new_err("the helper needs its program"));
    };
    let launch = Launch {
        argv,
        cwd,
        env,
        aslr,
        gdbserver,
        helper: Helper::new(program, helper),
        output_limit,
        stdio: Stdio::Pipes,
    };
    let options = Options {
        static_entry,
        timeout,
    };
    started(py, move || Target::launch(&launch, options), launch_error)
}

/// Connects to the stub at `address` (`host:port`, or a Unix socket's
/// path): a host not this machine's only with `allow_remote`. `program` is
/// the main image's file here, if known; `static_entry` its entry in it,
/// for its slide; `timeout` (seconds) is how long the connection and each
/// request may take.
///
/// # Errors
///
/// binbun's `ConnectError` when the address is refused or the stub does
/// not answer; `KeyboardInterrupt` (what was connected to is detached
/// from); the stub's errors.
#[pyfunction]
#[pyo3(signature = (address, *, allow_remote, program, static_entry, timeout))]
pub(crate) fn _connect(
    py: Python<'_>,
    address: &str,
    allow_remote: bool,
    program: Option<String>,
    static_entry: Option<u64>,
    timeout: f64,
) -> PyResult<NativeTarget> {
    let timeout = Duration::try_from_secs_f64(timeout)
        .map_err(|_| PyValueError::new_err(format!("timeout must be > 0, not {timeout}")))?;
    let address = Address::parse(address).map_err(|error| connect_error(py, &error))?;
    let options = Options {
        static_entry,
        timeout,
    };
    started(
        py,
        move || {
            let stream = remote::open(&address, allow_remote, timeout)?;
            Target::connect(stream, program, options)
        },
        connect_error,
    )
}

/// The target `start` makes, on a thread of its own waited for in slices
/// with the GIL released; its errors raised as `error` says.
fn started(
    py: Python<'_>,
    start: impl FnOnce() -> Result<Target, Error> + Send + 'static,
    error: fn(Python<'_>, &Error) -> PyErr,
) -> PyResult<NativeTarget> {
    let (send, outcome) = mpsc::channel();
    thread::Builder::new()
        .name("binbun-debugger-launch".to_owned())
        .spawn(move || {
            // Nobody waits any more after Ctrl-C: the target is dropped,
            // and gdbserver and the program with it (or detached from).
            let _ = send.send(start());
        })
        .map_err(|error| Raise::Launch.err(py, format!("could not start a thread: {error}")))?;
    // Waited for with the GIL released, from this thread alone.
    let outcome = Mutex::new(outcome);
    let target = loop {
        let got = py.detach(|| {
            outcome
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .recv_timeout(SLICE)
        });
        match got {
            Ok(launched) => break launched.map_err(|failed| error(py, &failed))?,
            Err(mpsc::RecvTimeoutError::Timeout) => py.check_signals()?,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(Raise::Launch.err(py, "the start ended without a target"));
            }
        }
    };
    let interrupter = target.interrupter().map_err(|error| raise(py, &error))?;
    Ok(NativeTarget {
        interrupter: Mutex::new(Some(interrupter)),
        target: Mutex::new(Some(target)),
        run_to: Mutex::new(None),
    })
}

/// `error` from a launch: anything that is not the stub's is the launch's.
fn launch_error(py: Python<'_>, error: &Error) -> PyErr {
    match error {
        Error::Launch(_) | Error::Io(_) | Error::Timeout => {
            Raise::Launch.err(py, error.to_string())
        }
        Error::Protocol(_)
        | Error::Connect(_)
        | Error::Lost
        | Error::Running
        | Error::Exited
        | Error::Misuse(_)
        | Error::Refused(_)
        | Error::Unsupported(_)
        | Error::Breakpoint(_) => raise(py, error),
    }
}

/// `error` from a connection: the stub not reached or not answering is
/// the connection's.
fn connect_error(py: Python<'_>, error: &Error) -> PyErr {
    match error {
        Error::Connect(_) | Error::Io(_) | Error::Timeout | Error::Lost => {
            Raise::Connect.err(py, error.to_string())
        }
        Error::Launch(_)
        | Error::Protocol(_)
        | Error::Running
        | Error::Exited
        | Error::Misuse(_)
        | Error::Refused(_)
        | Error::Unsupported(_)
        | Error::Breakpoint(_) => raise(py, error),
    }
}

/// `error` as the exception binbun raises for it.
pub(crate) fn raise(py: Python<'_>, error: &Error) -> PyErr {
    let class = match error {
        Error::Launch(_) => Raise::Launch,
        Error::Connect(_) => Raise::Connect,
        Error::Lost => Raise::StubLost,
        Error::Running => Raise::TargetRunning,
        Error::Exited => Raise::TargetExited,
        Error::Unsupported(_) => Raise::Unsupported,
        Error::Io(_)
        | Error::Protocol(_)
        | Error::Timeout
        | Error::Misuse(_)
        | Error::Refused(_)
        | Error::Breakpoint(_) => Raise::Debugger,
    };
    class.err(py, error.to_string())
}

/// A program under gdbserver: `binbun.debugger.Target`'s engine. Every
/// request takes the lock for itself, the GIL released; once finished,
/// every request is `TargetExitedError`.
#[pyclass(frozen, module = "binbun._native", name = "_Target")]
#[derive(Debug)]
pub(crate) struct NativeTarget {
    // Declared first, so dropped first: it holds a handle of the pty's
    // master, and gdbserver goes only once every one is closed.
    interrupter: Mutex<Option<Interrupter>>,
    target: Mutex<Option<Target>>,
    /// The run to an address under way (a step over a call, a step out),
    /// which waits see through: its hit a step, a deeper one passed.
    run_to: Mutex<Option<RunTo>>,
}

impl NativeTarget {
    pub(crate) fn lock(&self) -> MutexGuard<'_, Option<Target>> {
        self.target.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn run_to(&self) -> MutexGuard<'_, Option<RunTo>> {
        self.run_to.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `f` on the target, the GIL released.
    fn with<T: Send>(
        &self,
        py: Python<'_>,
        f: impl FnOnce(&mut Target) -> Result<T, Error> + Send,
    ) -> PyResult<T> {
        py.detach(|| match self.lock().as_mut() {
            Some(target) => f(target),
            None => Err(Error::Exited),
        })
        .map_err(|error| raise(py, &error))
    }

    /// The thread numbered `number` (the one that stopped if `None`), its
    /// process as the stop says.
    fn thread(target: &Target, number: Option<u64>) -> Result<ThreadId, Error> {
        let stopped = target.stop().and_then(|stop| stop.thread);
        match number {
            None => stopped.ok_or(Error::Misuse(
                "the stub did not say which thread stopped: name one",
            )),
            Some(number) => {
                let thread = std::num::NonZeroU64::new(number)
                    .map(Id::Is)
                    .ok_or(Error::Misuse("a thread's number is positive"))?;
                Ok(ThreadId {
                    process: stopped.and_then(|stopped| stopped.process),
                    thread,
                })
            }
        }
    }
}

#[pymethods]
impl NativeTarget {
    /// The current stop (the last, once the program ended); `None` while
    /// it runs.
    fn stop(&self, py: Python<'_>) -> PyResult<Option<StopData>> {
        let stop = self
            .lock()
            .as_ref()
            .and_then(|target| target.stop().cloned());
        stop.map(|stop| stop_data(py, &stop)).transpose()
    }

    /// Whether the program runs.
    fn running(&self) -> bool {
        self.lock().as_ref().is_some_and(Target::is_running)
    }

    /// Whether the program has ended, or the target was finished.
    fn ended(&self) -> bool {
        self.lock().as_ref().is_none_or(|target| {
            target.stop().is_some_and(|stop| stop.kind.is_end()) && !target.is_running()
        })
    }

    /// How many times the program has been resumed.
    fn generation(&self) -> Option<u64> {
        self.lock().as_ref().map(Target::generation)
    }

    /// The program's process id, if the stub said it.
    fn pid(&self) -> Option<u64> {
        self.lock().as_ref().and_then(Target::pid)
    }

    /// gdbserver's process id.
    fn gdbserver_pid(&self) -> Option<u32> {
        self.lock().as_ref().and_then(Target::gdbserver_pid)
    }

    /// Resumes the program.
    fn cont(&self, py: Python<'_>) -> PyResult<()> {
        self.with(py, Target::cont)
    }

    /// Steps thread `thread` (the one that stopped if `None`) one
    /// instruction.
    #[pyo3(signature = (thread=None))]
    fn step(&self, py: Python<'_>, thread: Option<u64>) -> PyResult<()> {
        self.with(py, |target| {
            let thread = Self::thread(target, thread)?;
            target.step(thread)
        })
    }

    /// The program's stop, waited for up to `timeout` seconds (`None`:
    /// as long as it takes): `None` if it still runs then. Ctrl-C raises
    /// `KeyboardInterrupt`, the program still running. During a run to an
    /// address ([`Self::begin_run_to`]), its hit is a `step`.
    #[pyo3(signature = (timeout=None))]
    fn wait(&self, py: Python<'_>, timeout: Option<f64>) -> PyResult<Option<StopData>> {
        let deadline = deadline(timeout)?;
        let run = *self.run_to();
        loop {
            let slice = deadline.map_or(SLICE, |deadline| {
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(SLICE)
            });
            let stop = self.with(py, |target| match &run {
                Some(run) => target.wait_run_to(run, slice),
                None => target.wait(slice),
            })?;
            if let Some(stop) = stop {
                return stop_data(py, &stop).map(Some);
            }
            py.check_signals()?;
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Ok(None);
            }
        }
    }

    /// Interrupts the running program (from any thread): its stop, which
    /// a wait returns, is an interrupt.
    fn interrupt(&self, py: Python<'_>) -> PyResult<()> {
        let interrupter = self
            .interrupter
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(interrupter) = interrupter.as_ref() else {
            return Err(raise(py, &Error::Exited));
        };
        interrupter
            .interrupt()
            .map_err(|error| Raise::Debugger.err(py, format!("could not interrupt: {error}")))
    }

    /// The registers' names, in the target description's order.
    fn register_names(&self, py: Python<'_>) -> PyResult<Vec<String>> {
        self.with(py, |target| {
            Ok(target
                .register_infos()
                .iter()
                .map(|info| info.name.clone())
                .collect())
        })
    }

    /// Register `name`'s bytes (little-endian) at the current stop;
    /// `None` if the stub has it unavailable.
    fn register(&self, py: Python<'_>, name: &str) -> PyResult<Option<Py<PyBytes>>> {
        let value = self.with(py, |target| target.register(name))?;
        Ok(value.map(|value| PyBytes::new(py, &value.bytes).unbind()))
    }

    /// Writes register `name`'s bytes (its size, little-endian).
    fn set_register(&self, py: Python<'_>, name: &str, value: &[u8]) -> PyResult<()> {
        self.with(py, |target| target.set_register(name, value))
    }

    /// Up to `size` bytes from the live `address`: those before the first
    /// that does not read.
    fn read(&self, py: Python<'_>, address: u64, size: usize) -> PyResult<Py<PyBytes>> {
        let bytes = self.with(py, |target| {
            let mut buffer = vec![0; size];
            let read = target.read_memory(address, &mut buffer)?;
            buffer.truncate(read);
            Ok(buffer)
        })?;
        Ok(PyBytes::new(py, &bytes).unbind())
    }

    /// Writes `data` at the live `address`.
    fn write(&self, py: Python<'_>, address: u64, data: &[u8]) -> PyResult<()> {
        py.detach(|| match self.lock().as_mut() {
            Some(target) => target.write_memory(address, data),
            None => Err(Error::Exited),
        })
        .map_err(|error| {
            if let Error::Refused(why) = &error {
                Raise::MemoryAccess.err(
                    py,
                    format!(
                        "{} bytes at {address:#x} cannot be written: {why}",
                        data.len()
                    ),
                )
            } else {
                raise(py, &error)
            }
        })
    }

    /// A breakpoint at the live `address` (a debug register's if
    /// `hardware`): its id.
    fn add_breakpoint(&self, py: Python<'_>, address: u64, hardware: bool) -> PyResult<u32> {
        let kind = if hardware {
            BreakpointKind::Hardware
        } else {
            BreakpointKind::Software
        };
        self.with(py, |target| target.add_breakpoint(address, kind))
            .map(|id| id.0)
    }

    /// A write watchpoint on the `length` bytes at the live `address` (a
    /// debug register): its id. What x86-64's debug registers cannot hold
    /// is refused with the reason, before the stub is asked.
    fn add_watchpoint(&self, py: Python<'_>, address: u64, length: u64) -> PyResult<u32> {
        let kind = BreakpointKind::Watch {
            access: Access::Write,
            length,
        };
        self.with(py, |target| target.add_breakpoint(address, kind))
            .map(|id| id.0)
    }

    /// Removes breakpoint `id`.
    fn remove_breakpoint(&self, py: Python<'_>, id: u32) -> PyResult<()> {
        self.with(py, |target| target.remove_breakpoint(BreakpointId(id)))
    }

    /// The ids of our instruction breakpoints at the live `address`, in
    /// the order added (a stop there is said to be the first's).
    fn breakpoints_at(&self, address: u64) -> Vec<u32> {
        self.lock().as_ref().map_or_else(Vec::new, |target| {
            target
                .breakpoints()
                .iter()
                .filter(|breakpoint| {
                    breakpoint.address == address
                        && match breakpoint.kind {
                            BreakpointKind::Software | BreakpointKind::Hardware => true,
                            BreakpointKind::Watch { .. } => false,
                        }
                })
                .map(|breakpoint| breakpoint.id.0)
                .collect()
        })
    }

    /// The program's mappings at the current stop (`/proc/<pid>/maps`
    /// through the stub's host I/O); `None` if the stub cannot say.
    fn mappings(&self, py: Python<'_>) -> PyResult<Option<Vec<MappingData>>> {
        self.with(py, |target| {
            Ok(target
                .mappings()?
                .map(|mappings| mappings.into_iter().map(mapping_data).collect()))
        })
    }

    /// The file at `path` on the stub's machine, up to `limit` bytes, read
    /// through its host I/O; `None` if the stub has none.
    fn read_target_file(
        &self,
        py: Python<'_>,
        path: &str,
        limit: usize,
    ) -> PyResult<Option<Py<PyBytes>>> {
        let data = self.with(py, |target| target.read_target_file(path, limit))?;
        Ok(data.map(|data| PyBytes::new(py, &data).unbind()))
    }

    /// The live address of the main image's entry (`AT_ENTRY`), if the
    /// stub gives the auxiliary vector.
    fn entry(&self, py: Python<'_>) -> PyResult<Option<u64>> {
        self.with(py, Target::entry)
    }

    /// Up to `limit` frames of thread `thread` (the one that stopped if
    /// `None`), the innermost first; the main image's unwound by `db`'s
    /// stack pointer tables where its call frame information does not.
    #[pyo3(signature = (limit, thread=None, db=None))]
    fn frames(
        &self,
        py: Python<'_>,
        limit: usize,
        thread: Option<u64>,
        db: Option<PyRef<'_, Database>>,
    ) -> PyResult<Vec<FrameData>> {
        let db = db.map(|database| Arc::clone(&database.db));
        let session = match &db {
            Some(db) => Some(db.analysed(py)?),
            None => None,
        };
        self.with(py, |target| {
            let thread = match thread {
                Some(_) => Some(Self::thread(target, thread)?),
                None => None,
            };
            let offsets = session.as_deref().map(Offsets::new);
            let frames = target.frames(
                thread,
                limit,
                offsets.as_ref().map(|offsets| offsets as &dyn StackOffsets),
            )?;
            Ok(frames
                .into_iter()
                .map(|frame| {
                    let how = match frame.how {
                        How::Registers => "registers",
                        How::Cfi => "cfi",
                        How::Analysis => "analysis",
                        How::FramePointer => "frame_pointer",
                    };
                    let registers = frame.registers.iter().collect();
                    (
                        frame.pc,
                        frame.cfa,
                        frame.return_address,
                        frame.module,
                        how,
                        registers,
                    )
                })
                .collect())
        })
    }

    /// If the instruction at the stop's pc is a call, the live address of
    /// the one after it (where the call returns to).
    fn call_return(&self, py: Python<'_>) -> PyResult<Option<u64>> {
        self.with(py, Target::call_return)
    }

    /// Resumes the program to run to the live address `live`, a hit there
    /// a `step` only with the stack pointer at `sp` or above (deeper ones
    /// passed); waits see through it until [`Self::end_run_to`].
    fn begin_run_to(&self, py: Python<'_>, live: u64, sp: u64) -> PyResult<()> {
        let run = self.with(py, |target| target.begin_run_to(live, Some(sp)))?;
        *self.run_to() = Some(run);
        Ok(())
    }

    /// Resumes the program for one instruction of the thread that stopped,
    /// a call run whole (a run to where it returns, which waits see
    /// through until [`Self::end_run_to`]).
    fn step_over(&self, py: Python<'_>) -> PyResult<()> {
        let run = self.with(py, Target::begin_step_over)?;
        *self.run_to() = run;
        Ok(())
    }

    /// Resumes the program to run until the current function returns to
    /// its caller, the frames unwound with `db`'s stack pointer tables
    /// where the call frame information does not (a run to the caller,
    /// which waits see through until [`Self::end_run_to`]).
    #[pyo3(signature = (db=None))]
    fn step_out(&self, py: Python<'_>, db: Option<PyRef<'_, Database>>) -> PyResult<()> {
        let db = db.map(|database| Arc::clone(&database.db));
        let session = match &db {
            Some(db) => Some(db.analysed(py)?),
            None => None,
        };
        let run = self.with(py, |target| {
            let offsets = session.as_deref().map(Offsets::new);
            target.begin_step_out(offsets.as_ref().map(|offsets| offsets as &dyn StackOffsets))
        })?;
        *self.run_to() = Some(run);
        Ok(())
    }

    /// Ends the run to an address under way, if one is: its breakpoint
    /// taken out of the stopped program (left in one still running).
    fn end_run_to(&self, py: Python<'_>) -> PyResult<()> {
        let Some(run) = self.run_to().take() else {
            return Ok(());
        };
        self.with(py, |target| match target.end_run_to(&run) {
            Ok(()) | Err(Error::Running | Error::Exited) => Ok(()),
            Err(error) => Err(error),
        })
    }

    /// The program's mappings at the current stop, each with its kind;
    /// `None` if the stub cannot say them.
    fn regions(&self, py: Python<'_>) -> PyResult<Option<Vec<RegionData>>> {
        self.with(py, |target| {
            Ok(target.regions()?.map(|regions| {
                regions
                    .into_iter()
                    .map(|(mapping, kind)| {
                        let (start, end, permissions, offset, path) = mapping_data(mapping);
                        (start, end, permissions, offset, path, kind.as_str())
                    })
                    .collect()
            }))
        })
    }

    /// The chain of dereferences from `value`, at most `depth` links: the
    /// links ([`LinkData`]), and whether a cycle ended it.
    fn chain(&self, py: Python<'_>, value: u64, depth: usize) -> PyResult<(Vec<LinkData>, bool)> {
        let chain = self.with(py, |target| target.chain(value, depth))?;
        let links = chain
            .links
            .into_iter()
            .map(|link| {
                let content = match link.content {
                    Content::Code(bytes) => {
                        ("code", bytes.map(|bytes| PyBytes::new(py, &bytes))).into_py_any(py)?
                    }
                    Content::String { text, more } => {
                        ("string", PyBytes::new(py, &text), more).into_py_any(py)?
                    }
                    Content::Word(word) => ("word", word).into_py_any(py)?,
                };
                Ok((
                    link.address,
                    link.kind.map(Kind::as_str),
                    link.symbol
                        .map(|symbol| (symbol.name, symbol.offset, symbol.holds)),
                    content,
                ))
            })
            .collect::<PyResult<_>>()?;
        Ok((links, chain.cycle))
    }

    /// The program's threads: `(process, thread, name, core)`.
    fn threads(&self, py: Python<'_>) -> PyResult<Vec<ThreadData>> {
        self.with(py, |target| {
            Ok(target
                .threads()?
                .into_iter()
                .map(|thread| {
                    (
                        thread.id.process.and_then(Id::number),
                        thread.id.thread.number(),
                        thread.name,
                        thread.core,
                    )
                })
                .collect())
        })
    }

    /// The modules: the main image's `(path, base, dynamic)` if its slide
    /// is known, the libraries', and whether they could be listed
    /// (`listed`, `not_yet`, `unknown`).
    fn modules(&self, py: Python<'_>) -> PyResult<ModulesData> {
        use binbun_debugger::modules::Linked;
        self.with(py, |target| {
            let modules = target.modules()?;
            let data = |module: binbun_debugger::modules::Module| {
                (module.name, module.base, module.dynamic)
            };
            let linked = match modules.linked {
                Linked::Listed => "listed",
                Linked::NotYet => "not_yet",
                Linked::Unknown => "unknown",
            };
            Ok((
                modules.main.map(data),
                modules.libraries.into_iter().map(data).collect(),
                linked,
            ))
        })
    }

    /// Makes signal `name` pass to the program without a stop, or stop it.
    fn set_pass(&self, py: Python<'_>, name: &str, passes: bool) -> PyResult<()> {
        let signal = signal_named(name)?;
        self.with(py, |target| target.set_pass(signal, passes))
    }

    /// The signals that pass without a stop, by name.
    fn passed(&self, py: Python<'_>) -> PyResult<Vec<String>> {
        self.with(py, |target| {
            Ok(target.signal_policy().passed().map(signal_name).collect())
        })
    }

    /// The signal the program stopped on, delivered when it resumes.
    fn pending_signal(&self, py: Python<'_>) -> PyResult<Option<String>> {
        self.with(py, |target| Ok(target.pending_signal().map(signal_name)))
    }

    /// Drops the pending signal.
    fn discard_signal(&self, py: Python<'_>) -> PyResult<()> {
        self.with(py, |target| {
            target.discard_signal();
            Ok(())
        })
    }

    /// What the program has written so far.
    fn output(&self, py: Python<'_>) -> PyResult<OutputData> {
        let output = self.with(py, |target| Ok(target.output()))?;
        Ok(output_data(py, &output))
    }

    /// Queues `data` for the program's stdin (launched here).
    fn stdin_write(&self, py: Python<'_>, data: &[u8]) -> PyResult<()> {
        self.with(py, |target| {
            stdin_of(target)?.write(data).map_err(Error::Io)
        })
    }

    /// Closes the program's stdin once what was queued is written.
    fn stdin_close(&self, py: Python<'_>) -> PyResult<()> {
        self.with(py, |target| {
            stdin_of(target)?.close();
            Ok(())
        })
    }

    /// Whether the program was launched here (else connected to).
    fn launched(&self) -> bool {
        self.lock().as_ref().is_some_and(Target::is_launched)
    }

    /// The main image's slide, if known.
    fn slide(&self) -> Option<u64> {
        self.lock().as_ref().and_then(Target::slide)
    }

    /// Kills the program (interrupting it first if it runs).
    fn kill(&self, py: Python<'_>) -> PyResult<()> {
        self.with(py, Target::kill)
    }

    /// Ends it all: the connection closed, gdbserver and the program
    /// ended and reaped. The program's output; `None` if already
    /// finished.
    fn finish(&self, py: Python<'_>) -> Option<OutputData> {
        // The interrupter's handle of the pty's master closed first.
        drop(
            self.interrupter
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        let output = py.detach(|| self.lock().take().map(Target::finish))?;
        Some(output_data(py, &output))
    }
}

/// The stdin of a program launched here.
fn stdin_of(target: &Target) -> Result<&binbun_debugger::launch::Stdin, Error> {
    target.stdin().ok_or(Error::Unsupported(
        "stdin of a program connected to: it is the stub's",
    ))
}

/// `mapping` as it crosses, its permissions as `r-x`.
pub(crate) fn mapping_data(mapping: Mapping) -> MappingData {
    let flag = |on: bool, letter: char| if on { letter } else { '-' };
    let permissions = [
        flag(mapping.permissions.read, 'r'),
        flag(mapping.permissions.write, 'w'),
        flag(mapping.permissions.execute, 'x'),
    ]
    .iter()
    .collect();
    (
        mapping.start,
        mapping.end,
        permissions,
        mapping.offset,
        mapping.path,
    )
}

/// `signal`'s name (`SIGSEGV`), or `signal N` for one GDB names none.
fn signal_name(signal: Signal) -> String {
    signal
        .name()
        .map_or_else(|| format!("signal {}", signal.0), str::to_owned)
}

/// The signal named `name`.
fn signal_named(name: &str) -> PyResult<Signal> {
    Signal::named(name).ok_or_else(|| {
        PyValueError::new_err(format!(
            "no signal named {name:?} (names are as SIGSEGV, SIGUSR1)"
        ))
    })
}

fn stop_data(py: Python<'_>, stop: &Stop) -> PyResult<StopData> {
    let none = || py.None();
    let (kind, a, b) = match &stop.kind {
        StopKind::Entry => ("entry", none(), none()),
        StopKind::Breakpoint { id } => ("breakpoint", id.0.into_py_any(py)?, none()),
        StopKind::Watch { id, address } => {
            ("watch", id.0.into_py_any(py)?, address.into_py_any(py)?)
        }
        StopKind::Signal { signal, fault } => (
            "signal",
            signal_name(*signal).into_py_any(py)?,
            fault
                .map(|fault| (fault.code, fault.address))
                .into_py_any(py)?,
        ),
        StopKind::Step => ("step", none(), none()),
        StopKind::Interrupt => ("interrupt", none(), none()),
        StopKind::Exited { code } => ("exited", code.into_py_any(py)?, none()),
        StopKind::Terminated { signal } => {
            ("terminated", signal_name(*signal).into_py_any(py)?, none())
        }
    };
    let thread = stop.thread.and_then(|thread| thread.thread.number());
    Ok((kind, thread, stop.pc, stop.generation, a, b))
}

fn output_data(py: Python<'_>, output: &Output) -> OutputData {
    (
        PyBytes::new(py, &output.stdout).unbind(),
        PyBytes::new(py, &output.stderr).unbind(),
        output.stdout_dropped,
        output.stderr_dropped,
    )
}

/// The symbols of a module's file, read with [`_symbols`]: its exported
/// ones and its `.symtab`'s, at the file's addresses.
#[pyclass(frozen, module = "binbun._native", name = "_Symbols")]
#[derive(Debug)]
pub(crate) struct Symbols {
    table: SymbolTable,
}

#[pymethods]
impl Symbols {
    /// The symbol at the greatest address at or below `address` (the file's).
    fn nearest(&self, address: u64) -> Option<SymbolData> {
        self.table.nearest(address).map(symbol_data)
    }

    /// The exported symbol `name` a lookup binds to (its default version).
    fn named(&self, name: &str) -> Option<SymbolData> {
        self.table.named(name).map(symbol_data)
    }

    /// The symbol `name` the file defines, exported or in its `.symtab`.
    fn defined(&self, name: &str) -> Option<SymbolData> {
        self.table.defined(name).map(symbol_data)
    }

    fn __len__(&self) -> usize {
        self.table.len()
    }
}

fn symbol_data(symbol: &Symbol) -> SymbolData {
    let kind = match symbol.kind {
        SymbolKind::Function => "function",
        SymbolKind::Indirect => "indirect",
        SymbolKind::Object => "object",
    };
    (
        symbol.name.clone(),
        symbol.address,
        symbol.size,
        kind,
        symbol.exported,
    )
}

/// The symbols of the ELF file at `path`.
///
/// # Errors
///
/// `ValueError` saying why the file does not read or is no ELF file.
#[pyfunction]
pub(crate) fn _symbols(py: Python<'_>, path: &str) -> PyResult<Symbols> {
    py.detach(|| SymbolTable::read(Path::new(path)))
        .map(|table| Symbols { table })
        .map_err(PyValueError::new_err)
}

/// The hardening facts of the binary at `path`, each with where it was
/// read.
///
/// # Errors
///
/// `OSError` if the file does not read; binbun's `UnsupportedError`
/// naming what is not read yet, or why the file does not parse.
#[pyfunction]
pub(crate) fn _checksec(py: Python<'_>, path: &str) -> PyResult<Vec<FactData>> {
    let data = py.detach(|| std::fs::read(path))?;
    let facts =
        checksec(&data).map_err(|why| Raise::Unsupported.err(py, format!("{path}: {why}")))?;
    facts
        .into_iter()
        .map(|fact| {
            let value = match fact.value {
                FactValue::Flag(flag) => flag.into_py_any(py)?,
                FactValue::Text(text) => text.into_py_any(py)?,
                FactValue::Names(names) => names.into_py_any(py)?,
                FactValue::Absent => py.None(),
            };
            Ok((fact.name, value, fact.source))
        })
        .collect()
}
