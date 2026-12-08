//! The interpreter supervised: started, restarted, its cells one at a
//! time; the `python` and `api` tools' calls and results.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rmcp::model::{CallToolResult, ContentBlock, ProgressNotificationParam, ProgressToken};
use rmcp::service::RequestContext;
use rmcp::{ErrorData, RoleServer};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{Mutex, Semaphore, mpsc};

use crate::interpreter::{GRACE, Interpreter, State};
use crate::{Agent, CodeMode};

/// Calls that may wait while a cell runs; one more is refused as busy.
const QUEUED: usize = 4;

/// How often a running cell's call is told it goes on.
const PROGRESS: Duration = Duration::from_secs(5);

/// How long an `api` answer may take.
const DOC_TIMEOUT: Duration = Duration::from_secs(60);

/// The interpreter supervised: started, restarted, its cells one at a
/// time.
#[derive(Debug)]
pub(crate) struct Runner {
    /// What it serves, and how its interpreter starts.
    code_mode: Arc<CodeMode>,
    /// The interpreter, once started.
    current: Mutex<Option<Arc<Interpreter>>>,
    /// One cell at a time.
    cells: Semaphore,
    /// Calls running or waiting for a cell.
    calls: AtomicUsize,
    /// Request ids.
    next_id: AtomicU64,
    /// Whether a cell has run in an interpreter since stopped: the next
    /// one's variables are gone.
    lost: AtomicBool,
    /// Who the client said it is at `initialize`.
    agent: OnceLock<Agent>,
}

/// Why a cell ended without its `done`.
enum Stopped {
    /// Cancelled: no answer is sent.
    Cancelled,
    /// Past its timeout.
    TimedOut,
}

impl Runner {
    pub(crate) fn new(code_mode: CodeMode) -> Self {
        Self {
            code_mode: Arc::new(code_mode),
            current: Mutex::new(None),
            cells: Semaphore::new(1),
            calls: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
            lost: AtomicBool::new(false),
            agent: OnceLock::new(),
        }
    }

    /// What it serves.
    pub(crate) fn code_mode(&self) -> &CodeMode {
        &self.code_mode
    }

    /// The client said it is `agent` (the first time it says counts).
    pub(crate) fn named(&self, agent: Agent) {
        let _ = self.agent.set(agent);
        if let (Some(hooks), Some(agent)) = (&self.code_mode.hooks, self.agent.get()) {
            hooks.agent(agent);
        }
    }

    /// The interpreter running, started if none is; once it is ready. How
    /// that went is told to the hooks (an interpreter that failed, started
    /// again on a Python set up since, is told ready).
    pub(crate) async fn ready(&self) -> Result<Arc<Interpreter>, String> {
        let ready = self.started().await;
        if let Some(hooks) = &self.code_mode.hooks {
            hooks.started(ready.as_ref().map(|_| ()).map_err(String::as_str));
        }
        ready
    }

    /// [`Runner::ready`]'s interpreter.
    async fn started(&self) -> Result<Arc<Interpreter>, String> {
        let interpreter = {
            let mut current = self.current.lock().await;
            match current.as_ref() {
                Some(interpreter)
                    if interpreter.alive()
                        || matches!(*interpreter.state.borrow(), State::Starting) =>
                {
                    Arc::clone(interpreter)
                }
                _ => {
                    if let Some(old) = current.take()
                        && old.used.load(Ordering::Relaxed)
                    {
                        self.lost.store(true, Ordering::Relaxed);
                    }
                    let started = Arc::new(Interpreter::start(&self.code_mode, self.agent.get())?);
                    *current = Some(Arc::clone(&started));
                    started
                }
            }
        };
        let mut state = interpreter.state.clone();
        loop {
            let now = state.borrow_and_update().clone();
            match now {
                State::Ready if interpreter.alive() => return Ok(interpreter),
                State::Ready => return Err(self.gone(&interpreter).await),
                State::Failed(message) => {
                    self.forget(&interpreter).await;
                    return Err(message);
                }
                State::Starting => {
                    if state.changed().await.is_err() {
                        return Err(self.gone(&interpreter).await);
                    }
                }
            }
        }
    }

    /// `interpreter` dropped as the current one (if it is), so that the
    /// next call starts another.
    async fn forget(&self, interpreter: &Arc<Interpreter>) {
        let mut current = self.current.lock().await;
        if current
            .as_ref()
            .is_some_and(|c| Arc::ptr_eq(c, interpreter))
        {
            current.take();
            if interpreter.used.load(Ordering::Relaxed) {
                self.lost.store(true, Ordering::Relaxed);
            }
        }
    }

    /// `interpreter` stopped on its own: forgotten; why.
    async fn gone(&self, interpreter: &Arc<Interpreter>) -> String {
        self.forget(interpreter).await;
        let said = interpreter.stderr();
        if said.is_empty() {
            "the interpreter stopped; the next call starts a new one".to_owned()
        } else {
            format!("the interpreter stopped; the next call starts a new one. It said:\n{said}")
        }
    }

    /// `interpreter` killed and forgotten, a new one started in the
    /// background.
    async fn restart(self: &Arc<Self>, interpreter: &Arc<Interpreter>) {
        interpreter.kill();
        self.forget(interpreter).await;
        let runner = Arc::clone(self);
        tokio::spawn(async move {
            let _ = runner.ready().await;
        });
    }

    /// The `python` tool.
    pub(crate) async fn python(
        self: &Arc<Self>,
        call: PythonCall,
        context: &RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let calls = Calls::enter(&self.calls);
        if calls.waiting > QUEUED {
            return Ok(refused(&format!(
                "busy: a cell is running and {QUEUED} more wait; call again once they end"
            )));
        }
        let started = Instant::now();
        let _cell = tokio::select! {
            permit = self.cells.acquire() => permit.map_err(|e| ErrorData::internal_error(e.to_string(), None))?,
            () = context.ct.cancelled() => return Err(cancelled()),
        };
        let interpreter = tokio::select! {
            ready = self.ready() => match ready {
                Ok(interpreter) => interpreter,
                Err(message) => return Ok(refused(&message)),
            },
            () = context.ct.cancelled() => return Err(cancelled()),
        };
        let first = !interpreter.used.swap(true, Ordering::Relaxed);
        let state = if !first {
            "kept"
        } else if self.lost.swap(false, Ordering::Relaxed) {
            "restarted"
        } else {
            "fresh"
        };
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut events = interpreter.route(id);
        let request = json!({
            "op": "run", "id": id, "code": call.code, "intent": call.intent, "max_chars": call.max_chars,
        });
        if let Err(message) = interpreter.send(&request).await {
            interpreter.unroute(id);
            return Ok(refused(&message));
        }
        let progress = context.meta.get_progress_token();
        let deadline = tokio::time::sleep(Duration::from_secs_f64(call.timeout));
        tokio::pin!(deadline);
        let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + PROGRESS, PROGRESS);
        let mut last_line = String::new();
        let outcome = loop {
            tokio::select! {
                event = events.recv() => match event {
                    None => {
                        let message = self.gone(&interpreter).await;
                        return Ok(refused(&format!("the cell did not end: {message}")));
                    }
                    Some(event) => match event.get("event").and_then(Value::as_str) {
                        Some("done") => break Ok(event),
                        Some("progress") => {
                            if let Some(line) = event.get("line").and_then(Value::as_str) {
                                line.clone_into(&mut last_line);
                            }
                        }
                        _ => {}
                    },
                },
                () = &mut deadline => break Err(Stopped::TimedOut),
                () = context.ct.cancelled() => break Err(Stopped::Cancelled),
                _ = ticks.tick() => {
                    if let Some(token) = progress.clone() {
                        tell(context, token, started, &last_line).await;
                    }
                }
            }
        };
        let (done, timed_out) = match outcome {
            Ok(done) => (Some(done), None),
            Err(Stopped::Cancelled) => {
                self.stop(&interpreter, &mut events).await;
                interpreter.unroute(id);
                return Err(cancelled());
            }
            Err(Stopped::TimedOut) => (
                self.stop(&interpreter, &mut events).await,
                Some(call.timeout),
            ),
        };
        interpreter.unroute(id);
        let elapsed = started.elapsed();
        Ok(match done {
            Some(done) => cell_result(&done, state, elapsed, timed_out),
            None => killed(call.timeout, elapsed),
        })
    }

    /// Interrupts the cell running in `interpreter`: its `done`, or
    /// `None` if it did not end within [`GRACE`] (the interpreter then
    /// killed and another started).
    async fn stop(
        self: &Arc<Self>,
        interpreter: &Arc<Interpreter>,
        events: &mut mpsc::UnboundedReceiver<Value>,
    ) -> Option<Value> {
        if interpreter.send(&json!({"op": "interrupt"})).await.is_ok() {
            let ended = tokio::time::timeout(GRACE, async {
                while let Some(event) = events.recv().await {
                    if event.get("event").and_then(Value::as_str) == Some("done") {
                        return Some(event);
                    }
                }
                None
            })
            .await;
            if let Ok(Some(done)) = ended {
                return Some(done);
            }
        }
        self.restart(interpreter).await;
        None
    }

    /// The `api` tool.
    pub(crate) async fn api(
        &self,
        call: ApiCall,
        context: &RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let interpreter = tokio::select! {
            ready = self.ready() => match ready {
                Ok(interpreter) => interpreter,
                Err(message) => return Ok(refused(&message)),
            },
            () = context.ct.cancelled() => return Err(cancelled()),
        };
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut events = interpreter.route(id);
        let request = json!({"op": "doc", "id": id, "query": call.query, "detail": call.detail});
        if let Err(message) = interpreter.send(&request).await {
            interpreter.unroute(id);
            return Ok(refused(&message));
        }
        let answer = tokio::select! {
            answer = tokio::time::timeout(DOC_TIMEOUT, events.recv()) => answer,
            () = context.ct.cancelled() => {
                interpreter.unroute(id);
                return Err(cancelled());
            }
        };
        interpreter.unroute(id);
        Ok(match answer {
            Ok(Some(event)) => {
                let text = event
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                CallToolResult::success(vec![ContentBlock::text(text)])
            }
            Ok(None) => refused(&self.gone(&interpreter).await),
            Err(_) => refused("the interpreter did not answer within a minute"),
        })
    }

    /// The interpreter closed: its writes committed, it ends; then the
    /// hooks are told.
    pub(crate) async fn shut_down(&self) {
        let current = self.current.lock().await.take();
        if let Some(interpreter) = current {
            interpreter.close().await;
        }
        if let Some(hooks) = &self.code_mode.hooks {
            hooks.shut_down();
        }
    }
}

/// A call counted while it runs or waits.
struct Calls<'a> {
    count: &'a AtomicUsize,
    /// The calls before this one, running or waiting.
    waiting: usize,
}

impl<'a> Calls<'a> {
    fn enter(count: &'a AtomicUsize) -> Self {
        let waiting = count.fetch_add(1, Ordering::AcqRel);
        Self { count, waiting }
    }
}

impl Drop for Calls<'_> {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Tells the client the call goes on: how long, and the last line.
async fn tell(
    context: &RequestContext<RoleServer>,
    token: ProgressToken,
    started: Instant,
    line: &str,
) {
    let seconds = started.elapsed().as_secs_f64();
    let mut message = format!("running for {seconds:.0} s");
    if !line.is_empty() {
        let _ = write!(message, ": {line}");
    }
    let _ = context
        .peer
        .notify_progress(
            ProgressNotificationParam::new(token, seconds.floor()).with_message(message),
        )
        .await;
}

/// The error of a cancelled call (never sent: the client gave up on it).
fn cancelled() -> ErrorData {
    ErrorData::internal_error("cancelled", None)
}

/// A `python` or `api` result saying `message`, as an error the model
/// reads.
fn refused(message: &str) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(message)])
}

/// The `python` result of a cell killed after `timeout` seconds.
fn killed(timeout: f64, elapsed: Duration) -> CallToolResult {
    let error = format!(
        "interrupted after {timeout} s; the interpreter did not stop within {} s and was killed. \
         A new one is starting: earlier variables are gone.",
        GRACE.as_secs()
    );
    let structured = json!({
        "ok": false, "cell": 0, "output": "", "result": null, "error": error, "truncated": false,
        "interpreter": "restarted",
        "writes": {"mode": "none", "edits": 0, "suggestion": null, "step": null},
        "elapsed_ms": millis(elapsed),
    });
    let mut result = CallToolResult::error(vec![ContentBlock::text(format!(
        "{error}\n[killed · {}]",
        seconds(elapsed)
    ))]);
    result.structured_content = Some(structured);
    result
}

fn millis(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

fn seconds(elapsed: Duration) -> String {
    format!("{:.1} s", elapsed.as_secs_f64())
}

/// The `python` result of a cell's `done`; `timed_out`: the timeout it
/// was interrupted at, if it was.
fn cell_result(
    done: &Value,
    interpreter: &str,
    elapsed: Duration,
    timed_out: Option<f64>,
) -> CallToolResult {
    let text = |key: &str| done.get(key).and_then(Value::as_str).map(str::to_owned);
    let cell = done.get("cell").and_then(Value::as_u64).unwrap_or(0);
    let output = text("output").unwrap_or_default();
    let truncated = done
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let result = text("result");
    let mut error = text("error");
    let ok = done.get("ok").and_then(Value::as_bool).unwrap_or(false) && timed_out.is_none();
    if let Some(timeout) = timed_out {
        error = Some(match error {
            Some(traceback) => format!("interrupted after {timeout} s\n{traceback}"),
            None => format!("interrupted after {timeout} s"),
        });
    }
    let step = text("step");
    let edits = done.get("edits").and_then(Value::as_u64).unwrap_or(0);
    let note = text("note");
    let mode = if edits > 0 { "edit" } else { "none" };
    let structured = json!({
        "ok": ok,
        "cell": cell,
        "output": output,
        "result": result,
        "error": error,
        "truncated": truncated,
        "interpreter": interpreter,
        "writes": {"mode": mode, "edits": edits, "suggestion": null, "step": step},
        "elapsed_ms": millis(elapsed),
    });
    let mut shown = output;
    if let Some(result) = &result {
        if !shown.is_empty() && !shown.ends_with('\n') {
            shown.push('\n');
        }
        let _ = writeln!(shown, "\u{2192} {result}");
    }
    if let Some(error) = &error {
        if !shown.is_empty() && !shown.ends_with('\n') {
            shown.push('\n');
        }
        shown.push_str(error);
    }
    if !shown.is_empty() && !shown.ends_with('\n') {
        shown.push('\n');
    }
    let mut status = format!("[cell {cell} \u{b7} {}", seconds(elapsed));
    if let Some(database) = text("database").filter(|name| !name.is_empty()) {
        let _ = write!(status, " \u{b7} {database}");
    }
    match (edits, &step) {
        (0, _) => {}
        (1, Some(step)) => {
            let _ = write!(status, " \u{b7} 1 edit made: undo step \"{step}\"");
        }
        (n, Some(step)) => {
            let _ = write!(status, " \u{b7} {n} edits made: undo step \"{step}\"");
        }
        (1, None) => status.push_str(" \u{b7} 1 edit made"),
        (n, None) => {
            let _ = write!(status, " \u{b7} {n} edits made");
        }
    }
    if truncated {
        let _ = write!(status, " \u{b7} output cut: Out[{cell}] has it whole");
    }
    match interpreter {
        "fresh" => status.push_str(" \u{b7} new interpreter"),
        "restarted" => status.push_str(" \u{b7} interpreter restarted: earlier variables are gone"),
        _ => {}
    }
    if let Some(note) = note {
        let _ = write!(status, " \u{b7} {note}");
    }
    status.push(']');
    shown.push_str(&status);
    let mut answer = if ok {
        CallToolResult::success(vec![ContentBlock::text(shown)])
    } else {
        CallToolResult::error(vec![ContentBlock::text(shown)])
    };
    answer.structured_content = Some(structured);
    answer
}

/// The `python` tool's arguments.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PythonCall {
    code: String,
    #[serde(default)]
    intent: Option<String>,
    #[serde(default = "default_timeout")]
    timeout: f64,
    #[serde(default = "default_max_chars")]
    max_chars: u64,
}

fn default_timeout() -> f64 {
    120.0
}

fn default_max_chars() -> u64 {
    20_000
}

impl PythonCall {
    /// Checked against the schema's bounds.
    pub(crate) fn checked(self) -> Result<Self, String> {
        if !(1.0..=1800.0).contains(&self.timeout) {
            return Err("timeout: from 1 to 1800 seconds".to_owned());
        }
        if !(1000..=100_000).contains(&self.max_chars) {
            return Err("max_chars: from 1000 to 100000".to_owned());
        }
        if self
            .intent
            .as_ref()
            .is_some_and(|i| i.chars().count() > 120)
        {
            return Err("intent: at most 120 characters".to_owned());
        }
        Ok(self)
    }
}

/// The `api` tool's arguments.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApiCall {
    #[serde(default)]
    query: String,
    #[serde(default = "default_detail")]
    detail: Detail,
}

fn default_detail() -> Detail {
    Detail::Signatures
}

/// How much `api` says.
#[derive(Debug, Deserialize, serde::Serialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Detail {
    Names,
    Signatures,
    Full,
}
