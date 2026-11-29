//! The exec helper: what starts gdbserver as a session leader, and what
//! gdbserver runs as its `--wrapper` to start the program. One process
//! image with three modes, the first two ending in an exec; a host runs it
//! as a program of its own (`python -m binbun._exec`, a hidden subcommand
//! of the GUI or `binbun`, this crate's `binbun-debugger-exec` in tests)
//! and passes it the arguments [`Helper::session`] and [`Helper::program`]
//! build.
//!
//! - **`session`** `[--terminal <slave> <fifo> <n> <helper>...]
//!   <gdbserver> <args>...`: `setsid`, then exec gdbserver, which becomes
//!   the leader of a session with no terminal, so the pty it opens becomes
//!   its controlling terminal and nothing reaches the user's
//!   (`std::os::unix::process::CommandExt::setsid` is unstable, and
//!   `pre_exec` is unsafe). With `--terminal`, the session takes the
//!   program's terminal (a pty slave the caller owns) as its controlling
//!   terminal first, so the program's `/dev/tty` is that terminal and its
//!   Ctrl-C a `SIGINT`; gdbserver's pty is then a plain stream. It starts
//!   the `foreground` mode (by the `n` words that run the helper) in the
//!   session's foreground process group, before it execs gdbserver.
//! - **`program`** `<spec> <placeholder>...`: read the [`Spec`], make the
//!   program's stdio the spec's ([`SpecStdio`]), set its working directory
//!   and environment, and exec it with its arguments exactly as given,
//!   bytes and all. What gdbserver passes after the spec (its own program
//!   argument, through its startup shell) is ignored: the program's
//!   arguments never pass through a shell. On a terminal that is the
//!   session's, it writes the program's process group to the `foreground`
//!   mode's FIFO, and waits, a while at most, to be in front.
//! - **`foreground`** `<slave> <fifo>`: reads a process group from the
//!   FIFO and makes it the terminal's foreground one, then ends (or ends
//!   once gdbserver does). gdbserver puts the program in a group of its
//!   own, in the background, where reading its terminal stops it; a
//!   background group cannot bring itself forward without a `SIGTTOU`
//!   (ignoring or blocking it first would take `unsafe`), so a process of
//!   the foreground group does.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::fs::{Mode, OFlags};
use rustix::process::Pid;
use serde::{Deserialize, Serialize};

/// The first argument of the session mode.
const SESSION: &str = "session";

/// The first argument of the program mode.
const PROGRAM: &str = "program";

/// The first argument of the foreground mode.
const FOREGROUND_MODE: &str = "foreground";

/// The session mode's option naming the program's terminal.
const TERMINAL: &str = "--terminal";

/// How long the program mode waits for its process group to be the
/// terminal's foreground one.
const FOREGROUND: Duration = Duration::from_secs(5);

/// How often the foreground mode looks whether gdbserver is still there.
const FOREGROUND_TICK: Duration = Duration::from_millis(100);

/// The most bytes of a process group's number the foreground mode reads.
const GROUP_LIMIT: usize = 32;

/// How a program is started: what the program mode reads.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spec {
    /// The program and its arguments, as bytes (`argv[0]` first).
    pub argv: Vec<Vec<u8>>,
    /// Its working directory, if not the helper's.
    pub cwd: Option<Vec<u8>>,
    /// Its environment's changes, in order: a variable set to a value, or
    /// removed (`None`).
    pub env: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    /// Its stdin, stdout and stderr.
    pub stdio: SpecStdio,
}

/// A program's stdin, stdout and stderr, as the program mode makes them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpecStdio {
    /// stdin and stdout gdbserver's (the debugger's pipes), stderr the
    /// FIFO at this path.
    Pipes {
        /// The FIFO's path.
        stderr: Vec<u8>,
    },
    /// stdout and stderr the terminal whose slave is at `slave`; stdin
    /// that terminal too, or the file at `input`; the program's process
    /// group written to the foreground mode's FIFO at `foreground`.
    Terminal {
        /// The pty slave's path (`/dev/pts/N`).
        slave: Vec<u8>,
        /// A file to read stdin from, if not the terminal.
        input: Option<Vec<u8>>,
        /// The foreground mode's FIFO.
        foreground: Vec<u8>,
    },
}

impl Default for SpecStdio {
    fn default() -> Self {
        Self::Pipes { stderr: Vec::new() }
    }
}

/// The program's terminal, as the session mode takes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionTerminal<'a> {
    /// The pty slave's path.
    pub slave: &'a Path,
    /// The FIFO the program mode writes the program's process group to.
    pub foreground: &'a Path,
}

/// How a host runs the helper: a program and the arguments that come
/// before the mode (`python`, `-m`, `binbun._exec`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Helper {
    /// The executable.
    pub program: PathBuf,
    /// Its arguments before the mode's.
    pub args: Vec<OsString>,
}

impl Helper {
    /// The helper as `program args...`.
    pub fn new(
        program: impl Into<PathBuf>,
        args: impl IntoIterator<Item = impl Into<OsString>>,
    ) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
        }
    }

    /// The command line that starts `gdbserver` with `args` as a session
    /// leader, its controlling terminal the program's `terminal` if given.
    pub fn session(
        &self,
        gdbserver: &Path,
        terminal: Option<SessionTerminal<'_>>,
        args: &[OsString],
    ) -> Command {
        let mut command = Command::new(&self.program);
        command.args(&self.args).arg(SESSION);
        if let Some(terminal) = terminal {
            command
                .arg(TERMINAL)
                .arg(terminal.slave)
                .arg(terminal.foreground)
                .arg((1 + self.args.len()).to_string())
                .arg(&self.program)
                .args(&self.args);
        }
        command.arg(gdbserver).args(args);
        command
    }

    /// The words of gdbserver's `--wrapper` that run the program mode with
    /// the spec at `spec`.
    ///
    /// # Errors
    ///
    /// A word holds whitespace or a character gdbserver's startup shell
    /// reads (`'`, `"`, `$`, `\`, ...): gdbserver splits the wrapper at
    /// spaces and runs it through a shell, so such a word would not reach
    /// the helper whole.
    pub fn program(&self, spec: &Path) -> Result<Vec<OsString>, String> {
        let words: Vec<OsString> = [self.program.as_os_str().to_owned()]
            .into_iter()
            .chain(self.args.iter().cloned())
            .chain([OsString::from(PROGRAM), spec.as_os_str().to_owned()])
            .collect();
        match words.iter().find(|word| !plain(word)) {
            Some(word) => Err(format!(
                "the debugger's helper path {:?} holds a space or a shell character, \
                 which gdbserver's wrapper cannot pass",
                word.to_string_lossy()
            )),
            None => Ok(words),
        }
    }
}

/// Whether `word` passes through gdbserver's wrapper whole: no whitespace,
/// nothing a POSIX shell reads specially.
fn plain(word: &OsStr) -> bool {
    !word.is_empty()
        && word
            .as_bytes()
            .iter()
            .all(|&byte| byte.is_ascii_graphic() && !b"'\"$`\\!*?[]{}()<>|&;#~=".contains(&byte))
}

impl Spec {
    /// Writes the spec to `path` (its directory private to this user).
    ///
    /// # Errors
    ///
    /// It cannot be written.
    pub fn write(&self, path: &Path) -> io::Result<()> {
        let json = serde_json::to_vec(self).map_err(io::Error::other)?;
        fs::write(path, json)
    }

    /// The spec at `path`.
    ///
    /// # Errors
    ///
    /// It cannot be read, or is not a spec.
    pub fn read(path: &Path) -> io::Result<Self> {
        let json = fs::read(path)?;
        serde_json::from_slice(&json)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    /// The command that runs the program as the spec says (its stdio not
    /// yet the spec's: [`run`] makes them).
    ///
    /// # Errors
    ///
    /// The spec names no program.
    fn command(&self) -> io::Result<Command> {
        let (program, args) = self
            .argv
            .split_first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no program to run"))?;
        let program = OsString::from_vec(program.clone());
        let mut command = Command::new(&program);
        command
            .arg0(&program)
            .args(args.iter().map(|arg| OsString::from_vec(arg.clone())));
        if let Some(cwd) = &self.cwd {
            command.current_dir(OsStr::from_bytes(cwd));
        }
        for (name, value) in &self.env {
            let name = OsStr::from_bytes(name);
            match value {
                Some(value) => command.env(name, OsStr::from_bytes(value)),
                None => command.env_remove(name),
            };
        }
        Ok(command)
    }
}

/// Runs the helper with `args` (its arguments after the host's own): the
/// mode, then the mode's. Returns only when it could not exec, with why
/// (the foreground mode exits when done).
pub fn run(args: &[OsString]) -> io::Error {
    match args.split_first() {
        Some((mode, rest)) if mode == SESSION => session(rest),
        Some((mode, rest)) if mode == PROGRAM => program(rest),
        Some((mode, rest)) if mode == FOREGROUND_MODE => foreground_mode(rest),
        _ => io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: session [--terminal <slave> <fifo> <n> <helper>...] <gdbserver> <args>... \
             | program <spec> [<ignored>...] | foreground <slave> <fifo>",
        ),
    }
}

/// The session mode: `setsid`, the terminal `--terminal` names taken as
/// the session's controlling terminal and the foreground mode started,
/// then exec `args`.
fn session(args: &[OsString]) -> io::Error {
    let (terminal, args) = match args {
        [option, slave, fifo, count, rest @ ..] if option == TERMINAL => {
            let Some(count) = count.to_str().and_then(|count| count.parse::<usize>().ok()) else {
                return io::Error::new(io::ErrorKind::InvalidInput, "--terminal: no word count");
            };
            let Some((helper, rest)) = rest.split_at_checked(count) else {
                return io::Error::new(io::ErrorKind::InvalidInput, "--terminal: too few words");
            };
            (Some((slave, fifo, helper)), rest)
        }
        _ => (None, args),
    };
    let Some((gdbserver, rest)) = args.split_first() else {
        return io::Error::new(io::ErrorKind::InvalidInput, "no gdbserver to run");
    };
    if let Err(error) = rustix::process::setsid() {
        return error.into();
    }
    if let Some((slave, fifo, helper)) = terminal
        && let Err(error) = take_terminal(slave, fifo, helper)
    {
        return error;
    }
    Command::new(gdbserver).args(rest).exec()
}

/// Takes the terminal at `slave` as the session's controlling terminal,
/// and starts the foreground mode (by the words `helper`) with `fifo` in
/// the session's foreground group. It is gdbserver's child once this
/// process execs it: gdbserver ignores the end of a child it does not
/// trace.
fn take_terminal(slave: &OsStr, fifo: &OsStr, helper: &[OsString]) -> io::Result<()> {
    let named = |error: rustix::io::Errno| {
        let error = io::Error::from(error);
        io::Error::new(
            error.kind(),
            format!(
                "the program's terminal {}: {error}",
                Path::new(slave).display()
            ),
        )
    };
    // Closed at the exec: the session keeps its controlling terminal.
    let terminal = rustix::fs::open(
        Path::new(slave),
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(named)?;
    rustix::process::ioctl_tiocsctty(&terminal).map_err(named)?;
    let (program, args) = helper
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no helper to run"))?;
    Command::new(program)
        .args(args)
        .arg(FOREGROUND_MODE)
        .arg(slave)
        .arg(fifo)
        .stdin(process::Stdio::null())
        .stdout(process::Stdio::null())
        .stderr(process::Stdio::null())
        .spawn()
        .map(drop)
}

/// The foreground mode: the process group read from the FIFO made the
/// foreground one of the terminal at the slave; exits then, or once its
/// parent (gdbserver) is gone. Returns only with why it failed.
fn foreground_mode(args: &[OsString]) -> io::Error {
    let [slave, fifo] = args else {
        return io::Error::new(io::ErrorKind::InvalidInput, "foreground <slave> <fifo>");
    };
    match bring_forward(Path::new(slave), Path::new(fifo)) {
        Ok(()) => process::exit(0),
        Err(error) => error,
    }
}

/// Waits for a process group on `fifo`, and makes it the foreground one of
/// the terminal at `slave`; done too once the parent is gone.
fn bring_forward(slave: &Path, fifo: &Path) -> io::Result<()> {
    let parent = rustix::process::getppid();
    let terminal = rustix::fs::open(
        slave,
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut reader = File::from(rustix::fs::open(
        fifo,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let tick = Timespec::try_from(FOREGROUND_TICK).map_err(io::Error::other)?;
    let mut text = Vec::new();
    loop {
        if rustix::process::getppid() != parent {
            return Ok(());
        }
        let mut fds = [PollFd::new(&reader, PollFlags::IN)];
        rustix::event::poll(&mut fds, Some(&tick))?;
        let mut buffer = [0; GROUP_LIMIT];
        match reader.read(&mut buffer) {
            Ok(read) => text.extend_from_slice(buffer.get(..read).unwrap_or_default()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
        if let Some(end) = text.iter().position(|&byte| byte == b'\n') {
            let group = std::str::from_utf8(text.get(..end).unwrap_or_default())
                .ok()
                .and_then(|group| group.parse::<i32>().ok())
                .and_then(Pid::from_raw)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "not a process group"))?;
            return rustix::termios::tcsetpgrp(&terminal, group).map_err(Into::into);
        }
        if text.len() > GROUP_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not a process group",
            ));
        }
    }
}

/// The program mode: the spec's stdio, then exec its program.
fn program(args: &[OsString]) -> io::Error {
    let Some(spec) = args.first() else {
        return io::Error::new(io::ErrorKind::InvalidInput, "no spec to read");
    };
    let spec = match Spec::read(Path::new(spec)) {
        Ok(spec) => spec,
        Err(error) => return error,
    };
    let mut command = match spec.command() {
        Ok(command) => command,
        Err(error) => return error,
    };
    if let Err(error) = stdio(&spec.stdio) {
        return error;
    }
    command.exec()
}

/// Makes this process's stdio as `stdio` says.
fn stdio(stdio: &SpecStdio) -> io::Result<()> {
    match stdio {
        SpecStdio::Pipes { stderr } => {
            // Opening a FIFO to write waits for its reader: the debugger
            // opens it before it lets the program start.
            let stderr = OpenOptions::new()
                .write(true)
                .open(OsStr::from_bytes(stderr))?;
            rustix::stdio::dup2_stderr(&stderr)?;
        }
        SpecStdio::Terminal {
            slave,
            input,
            foreground: fifo,
        } => {
            let terminal = rustix::fs::open(
                OsStr::from_bytes(slave),
                OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            match input {
                Some(input) => {
                    let input = OpenOptions::new()
                        .read(true)
                        .open(OsStr::from_bytes(input))?;
                    rustix::stdio::dup2_stdin(&input)?;
                }
                None => rustix::stdio::dup2_stdin(&terminal)?,
            }
            rustix::stdio::dup2_stdout(&terminal)?;
            rustix::stdio::dup2_stderr(&terminal)?;
            foreground(&terminal, Path::new(OsStr::from_bytes(fifo)));
        }
    }
    Ok(())
}

/// When `terminal` is the session's controlling terminal (the session
/// mode took it), asks the foreground mode through `fifo` to bring this
/// process's group forward, and waits for it a while at most. Without it,
/// the program runs in the background still: reading its terminal stops
/// it with `SIGTTIN`, and Ctrl-C does not reach it.
fn foreground(terminal: &OwnedFd, fifo: &Path) {
    let session = rustix::process::getsid(None).ok();
    if session.is_none() || rustix::termios::tcgetsid(terminal).ok() != session {
        return;
    }
    let group = rustix::process::getpgrp();
    let deadline = Instant::now() + FOREGROUND;
    // A FIFO without a reader yet refuses a writer that will not wait.
    let mut writer = loop {
        match OpenOptions::new()
            .write(true)
            .custom_flags(OFlags::NONBLOCK.bits().cast_signed())
            .open(fifo)
        {
            Ok(writer) => break writer,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(1)),
            Err(_) => return,
        }
    };
    if writeln!(writer, "{}", group.as_raw_nonzero()).is_err() {
        return;
    }
    drop(writer);
    while rustix::termios::tcgetpgrp(terminal).ok() != Some(group) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_spec_keeps_bytes_that_are_not_text() {
        let spec = Spec {
            argv: vec![b"/bin/prog".to_vec(), vec![0xff, b' ', b'$'], Vec::new()],
            cwd: Some(b"/tmp".to_vec()),
            env: vec![(b"A".to_vec(), Some(b"1".to_vec())), (b"B".to_vec(), None)],
            stdio: SpecStdio::Pipes {
                stderr: b"/tmp/x/stderr".to_vec(),
            },
        };
        let json = serde_json::to_vec(&spec).unwrap_or_default();
        assert_eq!(serde_json::from_slice::<Spec>(&json).ok(), Some(spec));
        let terminal = Spec {
            stdio: SpecStdio::Terminal {
                slave: b"/dev/pts/7".to_vec(),
                input: Some(vec![0xfe, b'x']),
                foreground: b"/tmp/x/foreground".to_vec(),
            },
            ..Spec::default()
        };
        let json = serde_json::to_vec(&terminal).unwrap_or_default();
        assert_eq!(serde_json::from_slice::<Spec>(&json).ok(), Some(terminal));
    }

    #[test]
    fn the_wrapper_refuses_a_word_gdbserver_would_split_or_its_shell_read() {
        let helper = Helper::new("/usr/bin/python3", ["-m", "binbun._exec"]);
        let words = helper.program(Path::new("/tmp/binbun-debugger-1/spec.json"));
        assert_eq!(
            words.map(|words| words.len()),
            Ok(5),
            "python -m binbun._exec program spec"
        );
        let spaced = Helper::new("/home/a b/venv/bin/python", ["-m", "binbun._exec"]);
        assert!(spaced.program(Path::new("/tmp/s")).is_err());
        let quoted = Helper::new("/opt/py$/python", Vec::<OsString>::new());
        assert!(quoted.program(Path::new("/tmp/s")).is_err());
    }
}
