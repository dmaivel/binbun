//! One interpreter process: started from a [`Launch`], its requests
//! written and its events read, as lines of JSON.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinHandle;

use crate::{Agent, CodeMode, Failure, Launch};

/// How long an interrupted cell, or an interpreter whose input closed,
/// has to end before it is killed.
pub(crate) const GRACE: Duration = Duration::from_secs(3);

/// The most lines of the interpreter's standard error kept, to say why it
/// stopped.
const STDERR_LINES: usize = 20;

/// Whether the interpreter is ready.
#[derive(Clone, Debug)]
pub(crate) enum State {
    /// Starting: opening its binary, or connecting.
    Starting,
    /// It said `ready`.
    Ready,
    /// It said `failed`, or stopped before `ready`: why.
    Failed(String),
}

/// One interpreter process.
#[derive(Debug)]
pub(crate) struct Interpreter {
    /// Its standard input: requests.
    stdin: Mutex<Option<ChildStdin>>,
    /// Where its events with an `id` go.
    routes: Routes,
    /// Its state.
    pub(crate) state: watch::Receiver<State>,
    /// The process, to wait for or kill.
    child: StdMutex<Option<Child>>,
    /// Its process group (its own: started with `process_group(0)`).
    #[cfg_attr(not(unix), allow(dead_code))]
    pid: Option<u32>,
    /// The last lines of its standard error.
    stderr: Said,
    /// Whether a cell has run in it.
    pub(crate) used: AtomicBool,
}

/// A mutex's value, poisoned or not.
pub(crate) fn locked<T>(mutex: &StdMutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Where an interpreter's events with an `id` go, by id; `None` once its
/// output ended (each waiting call's receiver then ends too).
type Routes = Arc<StdMutex<Option<HashMap<u64, mpsc::UnboundedSender<Value>>>>>;

/// The last lines of an interpreter's standard error.
type Said = Arc<StdMutex<Vec<String>>>;

impl Interpreter {
    /// Starts `code_mode`'s interpreter for `agent`, if the client has
    /// said who it is.
    pub(crate) fn start(code_mode: &Arc<CodeMode>, agent: Option<&Agent>) -> Result<Self, String> {
        let Launch { program, args } = (code_mode.launch)(agent);
        let mut command = Command::new(&program);
        command
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        command.process_group(0);
        let mut child = command.spawn().map_err(|error| {
            (code_mode.explain)(if error.kind() == std::io::ErrorKind::NotFound {
                Failure::NotFound { program: &program }
            } else {
                Failure::Spawn {
                    program: &program,
                    error: &error,
                }
            })
        })?;
        let pid = child.id();
        let stdin = child.stdin.take();
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            return Err("the interpreter's pipes could not be made".to_owned());
        };
        let routes: Routes = Arc::new(StdMutex::new(Some(HashMap::new())));
        let (state_tx, state) = watch::channel(State::Starting);
        let kept: Said = Arc::new(StdMutex::new(Vec::new()));
        let stderr_done = tokio::spawn({
            let kept = Arc::clone(&kept);
            let name = code_mode.name.clone();
            async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    // The MCP host logs a server's standard error.
                    eprintln!("{name} mcp: python: {line}");
                    let mut kept = locked(&kept);
                    if kept.len() == STDERR_LINES {
                        kept.remove(0);
                    }
                    kept.push(line);
                }
            }
        });
        tokio::spawn(read_events(Events {
            stdout,
            routes: Arc::clone(&routes),
            state: state_tx,
            kept: Arc::clone(&kept),
            stderr_done,
            program,
            code_mode: Arc::clone(code_mode),
        }));
        Ok(Self {
            stdin: Mutex::new(stdin),
            routes,
            state,
            child: StdMutex::new(Some(child)),
            pid,
            stderr: kept,
            used: AtomicBool::new(false),
        })
    }

    /// Whether its output goes on.
    pub(crate) fn alive(&self) -> bool {
        locked(&self.routes).is_some()
    }

    /// The events with `id` from now on (none if it stopped).
    pub(crate) fn route(&self, id: u64) -> mpsc::UnboundedReceiver<Value> {
        let (tx, rx) = mpsc::unbounded_channel();
        if let Some(routes) = locked(&self.routes).as_mut() {
            routes.insert(id, tx);
        }
        rx
    }

    /// Forgets `id`'s route.
    pub(crate) fn unroute(&self, id: u64) {
        if let Some(routes) = locked(&self.routes).as_mut() {
            routes.remove(&id);
        }
    }

    /// Sends `request`.
    pub(crate) async fn send(&self, request: &Value) -> Result<(), String> {
        let mut line = request.to_string();
        line.push('\n');
        let mut stdin = self.stdin.lock().await;
        let Some(pipe) = stdin.as_mut() else {
            return Err("the interpreter's input is closed".to_owned());
        };
        pipe.write_all(line.as_bytes())
            .await
            .map_err(|e| format!("the interpreter stopped: {e}"))?;
        pipe.flush()
            .await
            .map_err(|e| format!("the interpreter stopped: {e}"))
    }

    /// Kills it, and what it started (its process group).
    pub(crate) fn kill(&self) {
        #[cfg(unix)]
        if let Some(pid) = self
            .pid
            .and_then(|pid| i32::try_from(pid).ok())
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        if let Some(child) = locked(&self.child).as_mut() {
            let _ = child.start_kill();
        }
    }

    /// Its standard error's last lines.
    pub(crate) fn stderr(&self) -> String {
        locked(&self.stderr).join("\n")
    }

    /// Closes its input (it ends on its own, its writes committed),
    /// killed if it has not ended within [`GRACE`].
    pub(crate) async fn close(&self) {
        self.stdin.lock().await.take();
        let child = locked(&self.child).take();
        if let Some(mut child) = child
            && tokio::time::timeout(GRACE, child.wait()).await.is_err()
        {
            self.kill();
            let _ = child.kill().await;
        }
    }
}

/// What [`read_events`] reads, and where it tells it.
struct Events {
    /// The interpreter's standard output.
    stdout: ChildStdout,
    /// Where its events with an `id` go.
    routes: Routes,
    /// Its state, set from `ready` and `failed`.
    state: watch::Sender<State>,
    /// The last lines of its standard error.
    kept: Said,
    /// The task reading its standard error.
    stderr_done: JoinHandle<()>,
    /// Its program.
    program: PathBuf,
    /// Its server's, to explain a failure.
    code_mode: Arc<CodeMode>,
}

/// Reads an interpreter's events: its state set from `ready` and
/// `failed`, the others sent where its routes say; at their end (its
/// standard error read too), why it stopped if it was not ready yet.
async fn read_events(events: Events) {
    let Events {
        stdout,
        routes,
        state,
        kept,
        stderr_done,
        program,
        code_mode,
    } = events;
    let mut lines = BufReader::new(stdout).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let Ok(event) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        match event.get("event").and_then(Value::as_str) {
            Some("ready") => {
                let _ = state.send(State::Ready);
            }
            Some("failed") => {
                let message = event.get("message").and_then(Value::as_str);
                let _ = state.send(State::Failed((code_mode.explain)(Failure::Failed {
                    message,
                })));
            }
            _ => {
                if let Some(id) = event.get("id").and_then(Value::as_u64)
                    && let Some(route) = locked(&routes).as_ref().and_then(|routes| routes.get(&id))
                {
                    let _ = route.send(event);
                }
            }
        }
    }
    let _ = stderr_done.await;
    locked(&routes).take();
    if matches!(*state.borrow(), State::Starting) {
        let said = locked(&kept).join("\n");
        let message = (code_mode.explain)(Failure::Stopped {
            program: &program,
            stderr: &said,
        });
        let _ = state.send(State::Failed(message));
    }
}
