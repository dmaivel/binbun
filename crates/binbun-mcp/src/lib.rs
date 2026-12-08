//! A code-mode MCP server for an agent, on standard input and output
//! (`rmcp`): two tools, `python` (code run in a persistent interpreter)
//! and `api` (an API described from what is installed in it). `binbun mcp`
//! is one (`binbun-cli`); another tool serves its own Python API the same
//! way, saying in a [`CodeMode`] what the server tells the agent and how
//! its interpreter starts.
//!
//! The interpreter speaks binbun's console protocol (lines of JSON, as
//! `binbun.console`'s docstring says): `python -m binbun.console --agent`,
//! or a program of the caller's around `binbun.console.serve_agent`. It is
//! started once the client has said who it is ([`Agent`], from the MCP
//! handshake's `clientInfo`), at once, so that its first call finds it
//! warm.
//!
//! One cell runs at a time; up to four more wait. A cell past its
//! `timeout`, or whose call is cancelled (`notifications/cancelled`), is
//! interrupted (`KeyboardInterrupt`); an interpreter still busy three
//! seconds later is killed with its process group and a fresh one
//! started, which the next result says (`interpreter: "restarted"`).
//! While a cell runs, a call that asked for progress gets
//! `notifications/progress` every five seconds with the cell's last line.
//!
//! The server listens on nothing: its client spawns it.
//!
//! Which interpreter runs binbun's Python side, and an environment made
//! for one that does, are [`python`]'s.

mod agent;
mod interpreter;
pub mod python;
mod runner;

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, ClientJsonRpcMessage, ClientRequest, ErrorCode,
    Implementation, InitializeRequestParams, InitializeResult, JsonRpcRequest, ListToolsResult,
    PaginatedRequestParams, ServerCapabilities, ServerConfig, ServerJsonRpcMessage, Tool,
};
use rmcp::service::RequestContext;
use rmcp::transport::Transport;
use rmcp::transport::async_rw::AsyncRwTransport;
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt as _};
use serde::Deserialize;
use serde_json::{Value, json};

pub use self::agent::Agent;
use self::runner::{ApiCall, PythonCall, Runner};

/// The interpreter's command line: a program and its arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launch {
    /// The program (a Python).
    pub program: PathBuf,
    /// Its arguments (`-m binbun.console --agent ...`).
    pub args: Vec<OsString>,
}

/// Why the interpreter could not start, for [`CodeMode::explain`] to say
/// to the agent.
#[derive(Clone, Copy, Debug)]
pub enum Failure<'a> {
    /// No program is at the path, or by the name, launched.
    NotFound {
        /// The program.
        program: &'a Path,
    },
    /// The program could not be started.
    Spawn {
        /// The program.
        program: &'a Path,
        /// Why.
        error: &'a io::Error,
    },
    /// It said `failed`, with its message if it gave one.
    Failed {
        /// What it said.
        message: Option<&'a str>,
    },
    /// It stopped before it was ready.
    Stopped {
        /// The program.
        program: &'a Path,
        /// The last lines of its standard error.
        stderr: &'a str,
    },
}

/// What a server is told as it goes, for a caller with more to do than
/// serve: binbun announces its agent to its windows.
pub trait Hooks: Send + Sync {
    /// The client said who it is, at `initialize`.
    fn agent(&self, agent: &Agent) {
        let _ = agent;
    }

    /// The interpreter started (`Ok`), or could not (`Err`: why, as
    /// [`CodeMode::explain`] said it). Told at each start, and again at
    /// each call that waited for one.
    fn started(&self, outcome: Result<(), &str>) {
        let _ = outcome;
    }

    /// The client closed the server's input: the server ends.
    fn shut_down(&self) {}
}

/// The interpreter's command line at each start, for the agent the client
/// said it is, once it has ([`CodeMode::launch`]).
pub type Launcher = dyn Fn(Option<&Agent>) -> Launch + Send + Sync;

/// What to tell the agent when the interpreter could not start
/// ([`CodeMode::explain`]).
pub type Explainer = dyn Fn(Failure<'_>) -> String + Send + Sync;

/// A code-mode server: what it says to the agent, and how its interpreter
/// starts.
pub struct CodeMode {
    /// Its name (`serverInfo.name`), also in what it logs (`binbun mcp:
    /// ...`).
    pub name: String,
    /// Its version.
    pub version: String,
    /// Its title.
    pub title: String,
    /// Its website.
    pub website: Option<String>,
    /// What it tells the client at `initialize`, which hosts add to the
    /// model's prompt.
    pub instructions: String,
    /// The `python` tool's title.
    pub python_title: String,
    /// The `python` tool's description.
    pub python_description: String,
    /// The `api` tool's title.
    pub api_title: String,
    /// The `api` tool's description.
    pub api_description: String,
    /// The interpreter's command line, at each start: for the agent the
    /// client said it is, once it has.
    pub launch: Box<Launcher>,
    /// What to tell the agent when the interpreter could not start.
    pub explain: Box<Explainer>,
    /// What it is told as it goes.
    pub hooks: Option<Box<dyn Hooks>>,
}

impl fmt::Debug for CodeMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CodeMode")
            .field("name", &self.name)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// Serves `code_mode` on standard input and output until the client
/// closes standard input; then its interpreter's input is closed (its
/// writes committed) and it ends.
///
/// # Errors
///
/// The MCP session could not start.
pub async fn serve(code_mode: CodeMode) -> Result<(), String> {
    let name = code_mode.name.clone();
    let runner = Arc::new(Runner::new(code_mode));
    let server = Server {
        runner: Arc::clone(&runner),
    };
    let (stdin, stdout) = rmcp::transport::stdio();
    let service = server
        .serve(Lifecycle {
            inner: AsyncRwTransport::new_server(stdin, stdout),
            initialized: false,
            name: name.clone(),
        })
        .await
        .map_err(|e| format!("{name} mcp: {e}"))?;
    let _ = service.waiting().await;
    runner.shut_down().await;
    Ok(())
}

/// A transport that speaks the `initialize` lifecycle only, the one where
/// the client says who it is (which names the agent). Before
/// `initialize`, a request of another kind (`server/discover`, which
/// 2026 clients such as fx and Antigravity send first) is answered
/// "method not found", so that the client falls back to `initialize`; a
/// notification is dropped; `ping` goes through.
struct Lifecycle<T> {
    /// The transport underneath.
    inner: T,
    /// Whether `initialize` has gone through.
    initialized: bool,
    /// The server's name, said in the refusal.
    name: String,
}

impl<T: Transport<RoleServer>> Transport<RoleServer> for Lifecycle<T> {
    type Error = T::Error;

    fn send(
        &mut self,
        item: ServerJsonRpcMessage,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        self.inner.send(item)
    }

    async fn receive(&mut self) -> Option<ClientJsonRpcMessage> {
        loop {
            let message = self.inner.receive().await?;
            if self.initialized {
                return Some(message);
            }
            match message {
                ClientJsonRpcMessage::Request(request) => {
                    let initialize = matches!(request.request, ClientRequest::InitializeRequest(_));
                    if initialize || matches!(request.request, ClientRequest::PingRequest(_)) {
                        self.initialized = initialize;
                        return Some(ClientJsonRpcMessage::Request(request));
                    }
                    let JsonRpcRequest { id, request, .. } = request;
                    let error = ErrorData::new(
                        ErrorCode::METHOD_NOT_FOUND,
                        format!(
                            "{}: {} mcp starts with initialize",
                            request.method(),
                            self.name
                        ),
                        None,
                    );
                    self.inner
                        .send(ServerJsonRpcMessage::error(error, Some(id)))
                        .await
                        .ok()?;
                }
                ClientJsonRpcMessage::Notification(_) => {}
                message @ (ClientJsonRpcMessage::Response(_) | ClientJsonRpcMessage::Error(_)) => {
                    return Some(message);
                }
            }
        }
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.close()
    }
}

/// The two tools, as `code_mode` describes them.
fn tools(code_mode: &CodeMode) -> Vec<Tool> {
    let python = json!({
        "name": "python",
        "title": code_mode.python_title,
        "description": code_mode.python_description,
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "Python source, run as one cell."},
                "intent": {"type": "string", "maxLength": 120, "description": "What the code does, in a few words: the undo step's label."},
                "timeout": {"type": "number", "minimum": 1, "maximum": 1800, "default": 120, "description": "Seconds before the cell is interrupted."},
                "max_chars": {"type": "integer", "minimum": 1000, "maximum": 100_000, "default": 20000, "description": "Most characters of output returned; the rest stays in Out[cell]."}
            },
            "required": ["code"],
            "additionalProperties": false
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "cell": {"type": "integer"},
                "output": {"type": "string"},
                "result": {"type": ["string", "null"]},
                "error": {"type": ["string", "null"]},
                "truncated": {"type": "boolean"},
                "interpreter": {"enum": ["kept", "fresh", "restarted"]},
                "writes": {"type": "object", "properties": {
                    "mode": {"enum": ["none", "suggest", "edit"]},
                    "edits": {"type": "integer"},
                    "suggestion": {"type": ["string", "null"]},
                    "step": {"type": ["string", "null"]}
                }},
                "elapsed_ms": {"type": "integer"}
            },
            "required": ["ok", "cell", "output", "truncated", "interpreter"]
        },
        "annotations": {"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": true},
        "_meta": {"anthropic/maxResultSizeChars": 100_000}
    });
    let api = json!({
        "name": "api",
        "title": code_mode.api_title,
        "description": code_mode.api_description,
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "default": ""},
                "detail": {"enum": ["names", "signatures", "full"], "default": "signatures"}
            },
            "additionalProperties": false
        },
        "annotations": {"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}
    });
    [python, api]
        .into_iter()
        .filter_map(|tool| serde_json::from_value(tool).ok())
        .collect()
}

/// `arguments` read as `T`, else the protocol's invalid-params error.
fn arguments<T: for<'de> Deserialize<'de>>(
    arguments: Option<rmcp::model::JsonObject>,
) -> Result<T, ErrorData> {
    serde_json::from_value(Value::Object(arguments.unwrap_or_default()))
        .map_err(|e| ErrorData::invalid_params(e.to_string(), None))
}

/// The MCP server.
#[derive(Debug)]
struct Server {
    runner: Arc<Runner>,
}

impl ServerHandler for Server {
    fn get_info(&self) -> ServerConfig {
        let code_mode = self.runner.code_mode();
        let mut config = ServerConfig::new(ServerCapabilities::builder().enable_tools().build());
        let mut info =
            Implementation::new(&code_mode.name, &code_mode.version).with_title(&code_mode.title);
        if let Some(website) = &code_mode.website {
            info = info.with_website_url(website);
        }
        config.server_info = info;
        config.instructions = Some(code_mode.instructions.clone());
        config
    }

    fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<InitializeResult, ErrorData>> + Send + '_ {
        context.peer.set_peer_info(request.clone());
        self.runner.named(Agent::of(&request.client_info));
        // Warm: the interpreter started (its binary opened and analysed)
        // before the first call.
        let runner = Arc::clone(&self.runner);
        tokio::spawn(async move {
            let _ = runner.ready().await;
        });
        std::future::ready(self.negotiate_initialize(&request))
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, ErrorData>> + Send + '_ {
        std::future::ready(Ok(ListToolsResult::with_all_items(tools(
            self.runner.code_mode(),
        ))))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        tools(self.runner.code_mode())
            .into_iter()
            .find(|tool| tool.name == name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let result = match request.name.as_ref() {
            "python" => {
                let call = arguments::<PythonCall>(request.arguments)?
                    .checked()
                    .map_err(|e| ErrorData::invalid_params(e, None))?;
                self.runner.python(call, &context).await?
            }
            "api" => {
                let call = arguments::<ApiCall>(request.arguments)?;
                self.runner.api(call, &context).await?
            }
            other => {
                return Err(ErrorData::invalid_params(
                    format!("no tool named {other}: python, api"),
                    None,
                ));
            }
        };
        Ok(result.into())
    }
}
