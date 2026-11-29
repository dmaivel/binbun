//! The exec helper: what starts gdbserver as a session leader, and what
//! gdbserver runs as its `--wrapper` to start the program. One process
//! image with two modes, each ending in an exec; a host runs it as a
//! program of its own (`python -m binbun._exec`, a hidden subcommand of
//! the GUI or `binbun`, this crate's `binbun-debugger-exec` in tests) and
//! passes it the arguments [`Helper::session`] and [`Helper::program`]
//! build.
//!
//! - **`session`** `<gdbserver> <args>...`: `setsid`, then exec gdbserver,
//!   which becomes the leader of a session with no terminal, so the pty it
//!   opens becomes its controlling terminal and nothing reaches the user's
//!   (`std::os::unix::process::CommandExt::setsid` is unstable, and
//!   `pre_exec` is unsafe).
//! - **`program`** `<spec> <placeholder>...`: read the [`Spec`], make the
//!   program's stderr the spec's FIFO, set its working directory and
//!   environment, and exec it with its arguments exactly as given, bytes
//!   and all. What gdbserver passes after the spec (its own program
//!   argument, through its startup shell) is ignored: the program's
//!   arguments never pass through a shell.

use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

/// The first argument of the session mode.
const SESSION: &str = "session";

/// The first argument of the program mode.
const PROGRAM: &str = "program";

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
    /// The FIFO its stderr writes to.
    pub stderr: Vec<u8>,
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
    /// leader.
    pub fn session(&self, gdbserver: &Path, args: &[OsString]) -> Command {
        let mut command = Command::new(&self.program);
        command
            .args(&self.args)
            .arg(SESSION)
            .arg(gdbserver)
            .args(args);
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

    /// The command that runs the program as the spec says (its stderr not
    /// yet the FIFO: [`run`] does that).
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
/// mode, then the mode's. Returns only when it could not exec, with why.
pub fn run(args: &[OsString]) -> io::Error {
    match args.split_first() {
        Some((mode, rest)) if mode == SESSION => session(rest),
        Some((mode, rest)) if mode == PROGRAM => program(rest),
        _ => io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: session <gdbserver> <args>... | program <spec> [<ignored>...]",
        ),
    }
}

/// The session mode: `setsid`, then exec `args`.
fn session(args: &[OsString]) -> io::Error {
    let Some((gdbserver, rest)) = args.split_first() else {
        return io::Error::new(io::ErrorKind::InvalidInput, "no gdbserver to run");
    };
    if let Err(error) = rustix::process::setsid() {
        return error.into();
    }
    Command::new(gdbserver).args(rest).exec()
}

/// The program mode: the spec's stderr, then exec its program.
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
    // Opening a FIFO to write waits for its reader: the debugger opens it
    // before it lets the program start.
    let stderr = match OpenOptions::new()
        .write(true)
        .open(OsStr::from_bytes(&spec.stderr))
    {
        Ok(stderr) => stderr,
        Err(error) => return error,
    };
    if let Err(error) = rustix::stdio::dup2_stderr(&stderr) {
        return error.into();
    }
    drop(stderr);
    command.exec()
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
            stderr: b"/tmp/x/stderr".to_vec(),
        };
        let json = serde_json::to_vec(&spec).unwrap_or_default();
        assert_eq!(serde_json::from_slice::<Spec>(&json).ok(), Some(spec));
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
