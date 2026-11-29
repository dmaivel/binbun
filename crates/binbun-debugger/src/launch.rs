//! Launching a program under gdbserver (`research/debug-agents-design.md`
//! §1): one gdbserver per run, started by the helper's session mode so it
//! leads a session of its own; RSP on a pseudo-terminal this process
//! holds the master of; the program started by the helper's program mode
//! as gdbserver's `--wrapper`, its arguments, working directory and
//! environment from a spec file in a directory private to this user, its
//! stdin and stdout gdbserver's (this process's pipes), its stderr a FIFO
//! there; or, with [`Stdio::Terminal`], all three a terminal the caller
//! owns (a pty slave), the session's controlling terminal (the helper's
//! session mode takes it), the program's process group its foreground
//! one. Everything the program and gdbserver write is drained from the
//! start, so a stopped program never fills a pipe; at the end the master
//! closes, gdbserver gets a deadline, then `SIGKILL`, and is reaped.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{self, Child};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::fs::{CWD, Mode, OFlags};

use crate::Error;
use crate::helper::{Helper, SessionTerminal, Spec, SpecStdio};
use crate::pty::Pty;

/// How long teardown waits for gdbserver to go after its terminal hangs
/// up, and for the program's outputs to end, before it kills and leaves.
const TEARDOWN: Duration = Duration::from_secs(2);

/// How often an output's pump looks whether it should stop or drain.
const PUMP_TICK: Duration = Duration::from_millis(50);

/// How long [`Launched::settle`] waits for the pumps to read what the
/// outputs hold.
const SETTLE: Duration = Duration::from_secs(1);

/// What to run, and how.
#[derive(Clone, Debug)]
pub struct Launch {
    /// The program and its arguments (`argv[0]` first), as given: they
    /// never pass through a shell.
    pub argv: Vec<OsString>,
    /// Its working directory, if not this process's.
    pub cwd: Option<PathBuf>,
    /// Changes to its environment (this process's, inherited): a variable
    /// set to a value, or removed (`None`).
    pub env: Vec<(OsString, Option<OsString>)>,
    /// Whether it runs with address space randomization (gdbserver turns
    /// it off unless asked).
    pub aslr: bool,
    /// gdbserver, if not the one on `PATH`.
    pub gdbserver: Option<PathBuf>,
    /// How this host runs the exec helper.
    pub helper: Helper,
    /// The most bytes kept of each output (the last ones; what came
    /// before is counted).
    pub output_limit: usize,
    /// Its stdin, stdout and stderr.
    pub stdio: Stdio,
}

/// Where a launched program's stdin, stdout and stderr go.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Stdio {
    /// Pipes of this process: its input written with [`Launched::stdin`],
    /// its outputs read into [`Launched::output`].
    #[default]
    Pipes,
    /// A terminal the caller owns: its stdout and stderr the pty `slave`
    /// (`/dev/pts/N`), its stdin that terminal too or the file `input`;
    /// the terminal is the program's controlling terminal (its `/dev/tty`;
    /// Ctrl-C written to the master is a `SIGINT` to it, which stops it
    /// under the debugger). [`Launched::stdin`] refuses writes, and
    /// [`Launched::output`] is empty: both are the terminal's.
    Terminal {
        /// The pty slave's path.
        slave: PathBuf,
        /// A file to read stdin from, if not the terminal.
        input: Option<PathBuf>,
    },
}

/// A program launched under gdbserver: the RSP stream's master, its
/// input, its outputs as far as read, and what ends it.
#[derive(Debug)]
pub struct Launched {
    gdbserver: Option<Child>,
    pty: Option<Pty>,
    stdin: Stdin,
    stdout: Arc<Mutex<Tail>>,
    stderr: Arc<Mutex<Tail>>,
    /// gdbserver's own lines.
    server: Arc<Mutex<Tail>>,
    /// Each pump says here when it ends.
    pumps: Receiver<()>,
    /// How many pumps run.
    pumping: usize,
    /// The program's outputs' pumps, asked to drain by [`Launched::settle`].
    drains: Vec<Arc<Drain>>,
    /// Asks the FIFO's pump to stop.
    stop: Arc<AtomicBool>,
    _dir: PrivateDir,
}

/// What a program wrote, as far as read: the last bytes of each output
/// within the limit, and how many came before them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    /// Its stdout.
    pub stdout: Vec<u8>,
    /// Its stderr.
    pub stderr: Vec<u8>,
    /// How many bytes of stdout were dropped from the start.
    pub stdout_dropped: u64,
    /// How many bytes of stderr were dropped from the start.
    pub stderr_dropped: u64,
}

/// Starts `launch`'s program under gdbserver, stopped before its first
/// instruction; the RSP stream is [`Launched::stream`].
///
/// # Errors
///
/// gdbserver is not found; the helper's path cannot pass through
/// gdbserver's wrapper; the private directory, the FIFO, the pty or the
/// processes cannot be made.
pub fn launch(launch: &Launch) -> Result<Launched, Error> {
    if launch.argv.is_empty() {
        return Err(Error::Launch("no program to run".to_owned()));
    }
    let gdbserver = find_gdbserver(launch.gdbserver.as_deref())?;
    let dir = PrivateDir::new()?;
    let foreground = dir.path.join("foreground");
    let (streams, stderr_fifo) = program_stdio(&launch.stdio, &dir.path, &foreground)?;
    let terminal = match &launch.stdio {
        Stdio::Terminal { slave, .. } => Some(SessionTerminal {
            slave,
            foreground: &foreground,
        }),
        Stdio::Pipes => None,
    };
    let spec_path = dir.path.join("spec.json");
    spec(launch, streams).write(&spec_path)?;
    let wrapper = launch.helper.program(&spec_path).map_err(Error::Launch)?;
    let pty = Pty::open()?;
    let mut args: Vec<OsString> = vec!["--once".into()];
    if launch.aslr {
        args.push("--no-disable-randomization".into());
    }
    args.push("--wrapper".into());
    args.extend(wrapper);
    args.push("--".into());
    args.push(pty.path.clone().into_os_string());
    // gdbserver's own program argument, through its startup shell: the
    // helper ignores it and runs the spec's.
    args.push(launch.helper.program.clone().into_os_string());
    let mut child = launch
        .helper
        .session(&gdbserver, terminal, &args)
        // gdbserver's startup shell reads the wrapper: a POSIX one,
        // whatever the user's is (the spec gives the program theirs back).
        .env("SHELL", "/bin/sh")
        // gdbserver's lines untranslated, so [`Launched::ready`] reads them
        // (the spec gives the program the user's `LC_ALL` back).
        .env("LC_ALL", "C")
        .stdin(piped_unless(terminal.is_some()))
        .stdout(piped_unless(terminal.is_some()))
        .stderr(process::Stdio::piped())
        .spawn()
        .map_err(|error| Error::Launch(format!("{}: {error}", gdbserver.display())))?;
    let limit = launch.output_limit;
    let (done, pumps) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let stdout = Arc::new(Mutex::new(Tail::new(limit)));
    let stderr = Arc::new(Mutex::new(Tail::new(limit)));
    let server = Arc::new(Mutex::new(Tail::new(limit)));
    let mut pumping = 0;
    let mut drains = Vec::new();
    if let Some(out) = child.stdout.take() {
        let out = OwnedFd::from(out);
        let flags = rustix::fs::fcntl_getfl(&out)
            .and_then(|flags| rustix::fs::fcntl_setfl(&out, flags | OFlags::NONBLOCK))
            .map_err(|error| Error::Launch(format!("gdbserver's stdout: {error}")));
        if let Err(error) = flags {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        let drain = Arc::new(Drain::default());
        pump_fd(
            out,
            Arc::clone(&stdout),
            None,
            Arc::clone(&drain),
            done.clone(),
        );
        drains.push(drain);
        pumping += 1;
    }
    if let Some(err) = child.stderr.take() {
        pump(err, Arc::clone(&server), done.clone());
        pumping += 1;
    }
    if let Some(fifo) = stderr_fifo {
        let drain = Arc::new(Drain::default());
        pump_fd(
            fifo,
            Arc::clone(&stderr),
            Some(Arc::clone(&stop)),
            Arc::clone(&drain),
            done,
        );
        drains.push(drain);
        pumping += 1;
    }
    let stdin = Stdin::new(child.stdin.take(), terminal.is_some());
    Ok(Launched {
        gdbserver: Some(child),
        pty: Some(pty),
        stdin,
        stdout,
        stderr,
        server,
        pumps,
        pumping,
        drains,
        stop,
        _dir: dir,
    })
}

/// gdbserver's stdin or stdout: a pipe of this process's, or nothing when
/// the program's are a terminal (gdbserver's are then nobody's).
fn piped_unless(terminal: bool) -> process::Stdio {
    if terminal {
        process::Stdio::null()
    } else {
        process::Stdio::piped()
    }
}

/// The program's stdio as the spec says it, made in the private directory
/// `dir`: with pipes, its stderr FIFO, the reader returned; with a
/// terminal, the foreground mode's FIFO at `foreground`.
fn program_stdio(
    stdio: &Stdio,
    dir: &Path,
    foreground: &Path,
) -> Result<(SpecStdio, Option<OwnedFd>), Error> {
    match stdio {
        Stdio::Pipes => {
            let fifo = dir.join("stderr");
            rustix::fs::mkfifoat(CWD, &fifo, Mode::RUSR | Mode::WUSR).map_err(io::Error::from)?;
            // The reader first, so the helper's open for writing does not
            // wait; without a writer yet, Linux reports no hang-up on it.
            let reader = rustix::fs::open(
                &fifo,
                OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(io::Error::from)?;
            let stderr = bytes(fifo.as_os_str());
            Ok((SpecStdio::Pipes { stderr }, Some(reader)))
        }
        Stdio::Terminal { slave, input } => {
            // The foreground mode's: the program says its process group.
            rustix::fs::mkfifoat(CWD, foreground, Mode::RUSR | Mode::WUSR)
                .map_err(io::Error::from)?;
            let streams = SpecStdio::Terminal {
                slave: bytes(slave.as_os_str()),
                input: input.as_ref().map(|input| bytes(input.as_os_str())),
                foreground: bytes(foreground.as_os_str()),
            };
            Ok((streams, None))
        }
    }
}

fn bytes(text: &OsStr) -> Vec<u8> {
    text.as_bytes().to_vec()
}

/// The spec of `launch`'s program with `stdio`, the user's `SHELL` and
/// `LC_ALL` given back first (gdbserver's are `/bin/sh` and `C`).
fn spec(launch: &Launch, stdio: SpecStdio) -> Spec {
    let users = |name: &str| {
        (
            name.as_bytes().to_vec(),
            std::env::var_os(name).map(|value| bytes(&value)),
        )
    };
    Spec {
        argv: launch.argv.iter().map(|arg| bytes(arg)).collect(),
        cwd: launch.cwd.as_ref().map(|cwd| bytes(cwd.as_os_str())),
        env: [users("SHELL"), users("LC_ALL")]
            .into_iter()
            .chain(
                launch
                    .env
                    .iter()
                    .map(|(name, value)| (bytes(name), value.as_deref().map(bytes))),
            )
            .collect(),
        stdio,
    }
}

/// gdbserver: `explicit`, else the first on `PATH`.
fn find_gdbserver(explicit: Option<&Path>) -> Result<PathBuf, Error> {
    if let Some(path) = explicit {
        return Ok(path.to_owned());
    }
    std::env::var_os("PATH")
        .iter()
        .flat_map(std::env::split_paths)
        .map(|dir| dir.join("gdbserver"))
        .find(|path| path.is_file())
        .ok_or_else(|| {
            Error::Launch(
                "gdbserver was not found on PATH: install it (Debian and Ubuntu: `gdbserver`; \
                 Fedora: `gdb-gdbserver`; Arch: `gdb`)"
                    .to_owned(),
            )
        })
}

impl Launched {
    /// The RSP stream: a handle of the pty's master.
    ///
    /// # Errors
    ///
    /// It has been closed ([`Launched::finish`]), or cannot be duplicated.
    pub fn stream(&self) -> io::Result<File> {
        let pty = self
            .pty
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "the stub is gone"))?;
        Ok(File::from(pty.master.try_clone()?))
    }

    /// Lets go of the pty's slave once gdbserver has answered (it holds the
    /// slave then): from now on, closing the master hangs it up.
    pub fn connected(&mut self) {
        if let Some(pty) = &mut self.pty {
            pty.release_slave();
        }
    }

    /// Waits until gdbserver has opened its end of the pty (it says
    /// "Remote debugging using"), so that a gdbserver that cannot start
    /// the program, or cannot run at all, is told at once rather than by a
    /// handshake that times out (this process holds the slave until then,
    /// so the master does not hang up).
    ///
    /// # Errors
    ///
    /// [`Error::Launch`] with what gdbserver said if it ended first;
    /// [`Error::Timeout`] if `timeout` passed.
    pub fn ready(&mut self, timeout: Duration) -> Result<(), Error> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.server_log().contains("Remote debugging using") {
                return Ok(());
            }
            let ended = self
                .gdbserver
                .as_mut()
                .and_then(|child| child.try_wait().ok().flatten());
            if let Some(status) = ended {
                // Its last lines may still be in the pipe.
                thread::sleep(Duration::from_millis(50));
                return Err(Error::Launch(format!(
                    "gdbserver ended ({status}): {}",
                    self.server_log().trim()
                )));
            }
            if Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// The program's input.
    pub fn stdin(&self) -> &Stdin {
        &self.stdin
    }

    /// What the program has written so far.
    pub fn output(&self) -> Output {
        let (stdout, stdout_dropped) = lock(&self.stdout).snapshot();
        let (stderr, stderr_dropped) = lock(&self.stderr).snapshot();
        Output {
            stdout,
            stderr,
            stdout_dropped,
            stderr_dropped,
        }
    }

    /// What gdbserver itself has written (its lines, not the program's).
    pub fn server_log(&self) -> String {
        String::from_utf8_lossy(&lock(&self.server).snapshot().0).into_owned()
    }

    /// Waits until the pumps have read what the program's outputs held
    /// when asked, at most [`SETTLE`]. Once the program has ended, all it
    /// wrote is in them (it wrote, then exited, then gdbserver said so),
    /// so [`Self::output`] after this is all of it; an output a child of
    /// the program still writes to is read as far as it got.
    pub fn settle(&self) {
        let deadline = Instant::now() + SETTLE;
        let asked: Vec<u64> = self.drains.iter().map(|drain| drain.ask()).collect();
        for (drain, want) in self.drains.iter().zip(asked) {
            drain.wait(want, deadline);
        }
    }

    /// gdbserver's process id.
    pub fn gdbserver_pid(&self) -> Option<u32> {
        self.gdbserver.as_ref().map(Child::id)
    }

    /// Ends it all, the RSP stream's other handles dropped first: closes
    /// the master (gdbserver's terminal hangs up, and it and the program
    /// go), waits for gdbserver, kills it if it stays, and reaps it; the
    /// outputs as read by then.
    pub fn finish(mut self) -> Output {
        self.teardown();
        self.output()
    }

    fn teardown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.pty = None;
        self.stdin.close();
        let deadline = Instant::now() + TEARDOWN;
        if let Some(mut child) = self.gdbserver.take() {
            while Instant::now() < deadline {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) => thread::sleep(Duration::from_millis(10)),
                }
            }
            if !matches!(child.try_wait(), Ok(Some(_))) {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
        // The outputs end when every writer is gone; a child of the
        // program may hold one: drain until the deadline, then leave the
        // pump to end on its own.
        while self.pumping > 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            if self.pumps.recv_timeout(left).is_err() {
                break;
            }
            self.pumping -= 1;
        }
    }
}

impl Drop for Launched {
    fn drop(&mut self) {
        if self.gdbserver.is_some() || self.pty.is_some() {
            self.teardown();
        }
    }
}

/// The program's stdin: what is written goes to it from a thread of its
/// own (a stopped program reads nothing, and a pipe holds only so much).
/// A program on a terminal ([`Stdio::Terminal`]) has none here.
#[derive(Debug)]
pub struct Stdin {
    to: Mutex<Option<Sender<Vec<u8>>>>,
    /// Whether the program's stdin is a terminal's (or its file).
    terminal: bool,
}

impl Stdin {
    fn new(pipe: Option<process::ChildStdin>, terminal: bool) -> Self {
        let Some(mut pipe) = pipe else {
            return Self {
                to: Mutex::new(None),
                terminal,
            };
        };
        let (to, from) = mpsc::channel::<Vec<u8>>();
        thread::spawn(move || {
            for bytes in from {
                if pipe.write_all(&bytes).is_err() {
                    break;
                }
            }
        });
        Self {
            to: Mutex::new(Some(to)),
            terminal,
        }
    }

    /// Queues `bytes` for the program's stdin.
    ///
    /// # Errors
    ///
    /// It was closed, the program is gone, or its stdin is a terminal's.
    pub fn write(&self, bytes: &[u8]) -> io::Result<()> {
        if self.terminal {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the program's stdin is its terminal's: write to the terminal",
            ));
        }
        lock(&self.to)
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "stdin is closed"))?
            .send(bytes.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "the program is gone"))
    }

    /// Closes it once what was queued is written: the program reads the
    /// end of its input.
    pub fn close(&self) {
        *lock(&self.to) = None;
    }
}

/// The last bytes of an output within a limit, and how many came before.
#[derive(Debug)]
struct Tail {
    bytes: VecDeque<u8>,
    dropped: u64,
    limit: usize,
}

impl Tail {
    fn new(limit: usize) -> Self {
        Self {
            bytes: VecDeque::new(),
            dropped: 0,
            limit,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.bytes.extend(bytes);
        let over = self.bytes.len().saturating_sub(self.limit);
        self.bytes.drain(..over);
        self.dropped += over as u64;
    }

    fn snapshot(&self) -> (Vec<u8>, u64) {
        (self.bytes.iter().copied().collect(), self.dropped)
    }
}

/// `mutex`, whoever panicked holding it.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Reads `from` into `into` until its end, then says so on `done`.
fn pump(mut from: impl Read + Send + 'static, into: Arc<Mutex<Tail>>, done: Sender<()>) {
    thread::spawn(move || {
        let mut buffer = [0; 8192];
        loop {
            match from.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => lock(&into).push(buffer.get(..read).unwrap_or_default()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = done.send(());
    });
}

/// One output's drains: [`Launched::settle`] asks, the pump serves once it
/// has read what the output held when asked.
#[derive(Debug, Default)]
struct Drain {
    asked: AtomicU64,
    served: Mutex<u64>,
    changed: Condvar,
}

impl Drain {
    /// A new drain asked for; the number [`Self::wait`] waits for.
    fn ask(&self) -> u64 {
        self.asked.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// The drains asked for so far.
    fn asked(&self) -> u64 {
        self.asked.load(Ordering::SeqCst)
    }

    /// Every drain up to `asked` served.
    fn serve(&self, asked: u64) {
        let mut served = lock(&self.served);
        if *served < asked {
            *served = asked;
            self.changed.notify_all();
        }
    }

    /// The pump ended: every drain, now and later, is served.
    fn close(&self) {
        *lock(&self.served) = u64::MAX;
        self.changed.notify_all();
    }

    /// Waits until drain `want` is served or `deadline` passes.
    fn wait(&self, want: u64, deadline: Instant) {
        let mut served = lock(&self.served);
        while *served < want {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            served = self
                .changed
                .wait_timeout(served, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// Reads `fd` (non-blocking: the program's stdout pipe, or its stderr
/// FIFO) into `into` until its writers have come and gone, or `stop`;
/// then says so on `done`. Each poll serves the drains asked for before
/// it: what the output held then has been read when it ends.
fn pump_fd(
    fd: OwnedFd,
    into: Arc<Mutex<Tail>>,
    stop: Option<Arc<AtomicBool>>,
    drain: Arc<Drain>,
    done: Sender<()>,
) {
    thread::spawn(move || {
        let tick = Timespec::try_from(PUMP_TICK).unwrap_or_default();
        let mut file = File::from(fd);
        let mut buffer = [0; 8192];
        'pump: while !stop
            .as_ref()
            .is_some_and(|stop| stop.load(Ordering::Relaxed))
        {
            let asked = drain.asked();
            let fd = file.as_fd();
            let mut fds = [PollFd::new(&fd, PollFlags::IN)];
            match rustix::event::poll(&mut fds, Some(&tick)) {
                // Nothing came within the tick: the output held nothing
                // when the drains were asked for.
                Ok(0) => {
                    drain.serve(asked);
                    continue;
                }
                Err(rustix::io::Errno::INTR) => continue,
                Ok(_) => {}
                Err(_) => break,
            }
            loop {
                match file.read(&mut buffer) {
                    // Readable or hung up with nothing left: every writer
                    // has come and gone.
                    Ok(0) => break 'pump,
                    Ok(read) => lock(&into).push(buffer.get(..read).unwrap_or_default()),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break 'pump,
                }
            }
            drain.serve(asked);
        }
        drain.close();
        let _ = done.send(());
    });
}

/// A directory only this user may enter, removed with everything in it at
/// the end.
#[derive(Debug)]
struct PrivateDir {
    path: PathBuf,
}

impl PrivateDir {
    fn new() -> Result<Self, Error> {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|error| Error::Launch(error.to_string()))?;
        let name = u64::from_le_bytes(random);
        let path = std::env::temp_dir().join(format!("binbun-debugger-{name:016x}"));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self { path })
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
