//! binbun's Python: whether an interpreter (binbun's app's
//! `python.interpreter` setting, the console's and the agents' `binbun
//! mcp`'s, or another tool's on this crate) runs binbun's Python side of
//! the build its caller expects, and an environment made when it cannot
//! (binbun's app's at [`binbun_paths::Place::PythonEnv`]): a venv of the
//! user's Python 3.11 or newer, the `binbun` package pip is told installed
//! in it (the app's version from the Python Package Index, or a wheel). A
//! system Python usually refuses packages installed into it (PEP 668), so
//! a venv is the way.
//!
//! Everything here blocks: a GUI runs it off its UI thread.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// The oldest Python binbun's package takes.
const OLDEST: (u32, u32) = (3, 11);

/// What [`check`] runs: the version, then the package, its engine's build
/// written (none from a binbun older than the builds it tells).
const CHECK: &str = "import sys\n\
if sys.version_info < (3, 11): sys.exit('Python 3.11 or newer is needed, not ' + sys.version.split()[0])\n\
import binbun\n\
from binbun import _native\n\
sys.stdout.write(getattr(_native, '_build', ''))\n";

/// Whether `interpreter` (a path, `~/` the home, or a name on `PATH`) runs
/// binbun's Python side, of engine build `build` (binbun's app's own,
/// `binbun_session::journal::EngineVersion::this().build`): another build
/// analyses a binary otherwise, so an agent's `binbun mcp` could not
/// follow the window (`binbun.connect(mode="local")`).
///
/// # Errors
///
/// Why not, said for a banner: no Python there, too old, no `binbun`
/// package in it, or one of another build.
pub fn check(interpreter: &str, build: &str) -> Result<(), String> {
    let out = command(&program(interpreter))
        .args(["-c", CHECK])
        .output()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                format!("there is no Python at {interpreter}")
            } else {
                format!("{interpreter} could not be started: {e}")
            }
        })?;
    if out.status.success() {
        let theirs = String::from_utf8_lossy(&out.stdout);
        return match theirs.trim() {
            theirs if theirs == build => Ok(()),
            "" => Err(format!(
                "{interpreter} has a binbun older than the app's (build {build}): an agent's \
                 binbun mcp cannot follow this window"
            )),
            theirs => Err(format!(
                "{interpreter} has binbun build {theirs}, not the app's ({build}): an \
                 agent's binbun mcp cannot follow this window"
            )),
        };
    }
    let said = last_said(&out);
    if said.contains("No module named") && said.contains("binbun") {
        Err(format!("{interpreter} has no binbun package"))
    } else {
        Err(format!("{interpreter}: {said}"))
    }
}

/// The interpreter `interpreter` names: `~/` expanded, else as it is.
pub fn program(interpreter: &str) -> PathBuf {
    let interpreter = interpreter.trim();
    match (interpreter.strip_prefix("~/"), binbun_paths::home()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(interpreter),
    }
}

/// The Python of the environment at `dir`.
pub fn env_python(dir: &Path) -> PathBuf {
    if cfg!(windows) {
        dir.join("Scripts").join("python.exe")
    } else {
        dir.join("bin").join("python")
    }
}

/// binbun's environment made (or brought up to date) at `dir` from the
/// first Python 3.11 or newer on `PATH` with `venv`, `requirements`
/// installed in it (`pip install`'s arguments: `binbun==<version>` from
/// the Python Package Index, or a wheel's path) and [`check`]ed against
/// `build`. Its Python.
///
/// # Errors
///
/// Which step failed and the last line it wrote: no Python, no `venv`
/// (Debian's `python3-venv`), `pip` (no network, no such version), or the
/// package installed not of `build`.
pub fn make_env(dir: &Path, requirements: &[&str], build: &str) -> Result<PathBuf, String> {
    let base = base_python().ok_or_else(|| {
        format!(
            "no Python {}.{} or newer with venv on PATH (python3, python): install one, \
             or choose a Python with binbun in the Python setting",
            OLDEST.0, OLDEST.1
        )
    })?;
    let mut venv = command(&base.0);
    venv.args(&base.1).arg("-m").arg("venv").arg(dir);
    run(&mut venv).map_err(|said| format!("making the environment: {said}"))?;
    let python = env_python(dir);
    let mut pip = command(&python);
    pip.args([
        "-m",
        "pip",
        "install",
        "--disable-pip-version-check",
        "--upgrade",
    ])
    .args(requirements);
    run(&mut pip).map_err(|said| format!("installing {}: {said}", requirements.join(" ")))?;
    check(&python.to_string_lossy(), build)?;
    Ok(python)
}

/// The first Python 3.11 or newer on `PATH` that has `venv`: its program
/// and the arguments that pick it (Windows' `py -3`).
fn base_python() -> Option<(PathBuf, Vec<&'static str>)> {
    let probe = format!("import sys, venv\nsys.exit(0 if sys.version_info >= {OLDEST:?} else 1)");
    let mut candidates: Vec<(PathBuf, Vec<&'static str>)> = vec![
        (PathBuf::from("python3"), Vec::new()),
        (PathBuf::from("python"), Vec::new()),
    ];
    if cfg!(windows) {
        candidates.push((PathBuf::from("py"), vec!["-3"]));
    }
    candidates.into_iter().find(|(program, args)| {
        command(program)
            .args(args)
            .args(["-c", &probe])
            .output()
            .is_ok_and(|out| out.status.success())
    })
}

/// `program` run with nothing on its standard input (and on Windows no
/// console window flashing up).
fn command(program: &Path) -> Command {
    let mut command = Command::new(program);
    command.stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        /// No console window for it.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

/// `command` run to its end: the last line it wrote if it failed.
fn run(command: &mut Command) -> Result<(), String> {
    let out = command.output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(last_said(&out))
    }
}

/// The last line a failed program wrote (its error's, else its
/// output's), else how it ended.
pub fn last_said(out: &Output) -> String {
    [&out.stderr, &out.stdout]
        .into_iter()
        .find_map(|bytes| {
            String::from_utf8_lossy(bytes)
                .lines()
                .rev()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| out.status.to_string())
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    /// A Python without binbun is said to lack it, one with another
    /// build's or none to have that, one of the build expected passes; a
    /// program that is not there is said to be missing. Stand-in
    /// interpreters (scripts answering as `CHECK` would) are written and
    /// run in this one test, so that no other test's child holds one open
    /// for writing as it starts (`ETXTBSY`).
    #[test]
    fn an_interpreter_is_checked_for_binbun_of_the_build_expected() {
        let python = base_python().map(|(program, _)| program);
        if let Some(python) = python {
            let python = python.to_string_lossy().into_owned();
            let said = check(&python, "no such build").unwrap_err();
            assert!(
                said.contains("has no binbun package")
                    || said.contains("cannot follow this window"),
                "{said}"
            );
        }
        assert_eq!(
            check("/nonexistent/python", "0123abcd"),
            Err("there is no Python at /nonexistent/python".to_owned())
        );

        let dir = std::env::temp_dir().join(format!("binbun-mcp-python-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let stand_in = |name: &str, body: &str| {
            let path = dir.join(name);
            fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            path.to_string_lossy().into_owned()
        };
        let ours = stand_in("ours", "printf 0123abcd");
        let other = stand_in("other", "printf 4567ef01");
        let older = stand_in("older", "true");
        let without = stand_in(
            "without",
            "echo \"ModuleNotFoundError: No module named 'binbun'\" >&2; exit 1",
        );
        let failing = stand_in("failing", "echo first >&2; echo 'last words' >&2; exit 1");
        let results = [
            check(&ours, "0123abcd"),
            check(&other, "0123abcd"),
            check(&older, "0123abcd"),
            check(&without, "0123abcd"),
            check(&failing, "0123abcd"),
        ];
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            results,
            [
                Ok(()),
                Err(format!(
                    "{other} has binbun build 4567ef01, not the app's (0123abcd): an agent's \
                     binbun mcp cannot follow this window"
                )),
                Err(format!(
                    "{older} has a binbun older than the app's (build 0123abcd): an agent's \
                     binbun mcp cannot follow this window"
                )),
                Err(format!("{without} has no binbun package")),
                Err(format!("{failing}: last words")),
            ]
        );
    }
}
