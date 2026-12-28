//! `vpnt mcp`: a Model Context Protocol server over stdio.
//!
//! One JSON-RPC message per line each way. Every tool builds the [`Action`]
//! of the `vpnt ctl` command it stands for and runs it through
//! [`ctl::execute`]; this module only adds the protocol, the simultaneous
//! calls and their cancellation.
//!
//! Three kinds of thread: the reader answers what needs no app and starts the
//! calls, one thread runs each call, and a single writer owns stdout, so two
//! lines never mix. Nothing blocks on the writer: a client that sends without
//! reading must not keep the reader from the end of stdin. [`serve`] waits for
//! the end of stdin or of stdout.

mod tools;

use crate::ctl::{self, Action, Failure, client};
use serde_json::{Map, Value, json};
use std::{
    collections::HashMap,
    io::{self, BufRead, Read, Write},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, RecvTimeoutError, Sender},
    },
    thread,
    time::Duration,
};
use tools::Tool;

/// The version that carries its metadata in every request.
const MODERN: &str = "2026-07-28";
/// The versions that open with `initialize`, the newest first.
const LEGACY: [&str; 2] = ["2025-11-25", "2025-06-18"];
const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
const SERVER_INFO_KEY: &str = "io.modelcontextprotocol/serverInfo";

const PARSE_ERROR: i32 = -32700;
const INVALID_REQUEST: i32 = -32600;
const METHOD_NOT_FOUND: i32 = -32601;
const INVALID_PARAMS: i32 = -32602;
const INTERNAL_ERROR: i32 = -32603;
const UNSUPPORTED_PROTOCOL_VERSION: i32 = -32022;

/// Largest message, newline not included.
const MAX_MESSAGE: usize = 1024 * 1024;
/// Calls that may run, or have an answer waiting for the writer, at the same
/// time.
const MAX_CALLS: usize = 8;
/// Bytes that may wait to be written. Past it the client is not reading.
const MAX_UNREAD: usize = 64 * 1024 * 1024;
/// After the end of stdin, how long the calls still running may take to
/// answer. A call that waits for a tunnel is abandoned.
const LAST_ANSWERS: Duration = Duration::from_millis(500);
/// How long a client may keep `tools/list` and `server/discover`: both are
/// fixed for the life of the process.
const CACHE_MS: u64 = 3_600_000;

const INSTRUCTIONS: &str = "Controls the VPN connections of the VPN Tray app running on this \
computer. Call vpn_status first: it lists the profiles and what each one needs. \
Do not connect or reconnect a profile that asks for approval on a phone, which is every profile \
of kind ovpn, unless the person said that they are there to approve it. After credentials_rejected, stop and tell the person: repeating the attempt \
can lock the account. Do not disconnect or reconnect a VPN, or quit the app, when another session \
may be using it. Passwords, profiles and settings cannot be changed here. \
If a tool is not enough, the vpnt ctl command is the alternative.";

/// Serves the real stdin and stdout until one of them ends; returns the exit
/// code.
pub fn run() -> i32 {
    serve(|| io::stdin().lock(), io::stdout())
}

/// Why the server stops.
enum End {
    Input,
    /// Every answer was written after the end of the input.
    Written,
    Output(io::Error),
    /// More than [`MAX_UNREAD`] bytes wait for a client that does not read.
    Unread,
}

/// One line for the writer.
struct Answer {
    line: String,
    /// The call it answers: its slot is free when the line leaves the queue.
    call: Option<Call>,
}

/// The way to the writer. Sending never blocks.
#[derive(Clone)]
struct Answers {
    queue: Sender<Answer>,
    /// Bytes queued or being written.
    unread: Arc<AtomicUsize>,
    ended: Sender<End>,
}

impl Answers {
    fn send(&self, line: String, call: Option<Call>) {
        let size = line.len();
        if self.unread.fetch_add(size, Ordering::Relaxed) + size > MAX_UNREAD {
            let _ = self.ended.send(End::Unread);
            return;
        }
        // The writer is gone only after stdout failed, and `serve` knows.
        let _ = self.queue.send(Answer { line, call });
    }
}

/// The input is built inside the reader thread because a stdin lock cannot
/// move between threads.
fn serve<R: BufRead>(
    input: impl FnOnce() -> R + Send + 'static,
    mut output: impl Write + Send + 'static,
) -> i32 {
    let (queue, queued) = mpsc::channel::<Answer>();
    let (ended, end) = mpsc::channel();
    let written = ended.clone();
    let unread = Arc::new(AtomicUsize::new(0));
    let answers = Answers {
        queue,
        unread: Arc::clone(&unread),
        ended: ended.clone(),
    };
    // The threads are never joined: a call may be waiting for a tunnel and
    // the reader for a client that keeps stdin open.
    let writer = thread::Builder::new().spawn(move || {
        for Answer { line, call } in queued {
            // The slot is free before the client can see the answer.
            drop(call);
            if let Err(error) = output
                .write_all(line.as_bytes())
                .and_then(|()| output.flush())
            {
                let _ = written.send(End::Output(error));
                return;
            }
            unread.fetch_sub(line.len(), Ordering::Relaxed);
        }
        let _ = written.send(End::Written);
    });
    let reader = thread::Builder::new().spawn(move || {
        read_messages(&mut input(), Server::new(answers));
        let _ = ended.send(End::Input);
    });
    if writer.is_err() || reader.is_err() {
        let _ = writeln!(io::stderr(), "error: could not start the MCP server");
        return 1;
    }
    let mut last = end.recv();
    if matches!(last, Ok(End::Input)) {
        last = match end.recv_timeout(LAST_ANSWERS) {
            Err(RecvTimeoutError::Timeout) => return 0,
            received => received.map_err(|_| mpsc::RecvError),
        };
    }
    match last {
        // A client that closed its side is the other normal end.
        Ok(End::Output(error)) if error.kind() != io::ErrorKind::BrokenPipe => {
            let _ = writeln!(io::stderr(), "error: could not write to stdout");
            1
        }
        Ok(End::Unread) => {
            let _ = writeln!(io::stderr(), "error: the client is not reading stdout");
            1
        }
        _ => 0,
    }
}

/// Hands each line to `server` until the input ends or fails.
fn read_messages(input: &mut impl BufRead, mut server: Server) {
    let mut line = Vec::new();
    loop {
        match read_line(input, &mut line) {
            Ok(Line::Message) => server.message(&line),
            Ok(Line::TooLong) => server.refuse(
                None,
                Refusal::new(PARSE_ERROR, "The message is larger than 1 MiB."),
            ),
            Ok(Line::End) | Err(_) => return,
        }
    }
}

enum Line {
    Message,
    TooLong,
    End,
}

/// Reads one line into `line`, without its newline. A line over the limit is
/// skipped to its end and never held whole.
fn read_line(input: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<Line> {
    line.clear();
    let read = input
        .by_ref()
        .take(MAX_MESSAGE as u64 + 1)
        .read_until(b'\n', line)?;
    if read == 0 {
        return Ok(Line::End);
    }
    if line.last() == Some(&b'\n') {
        line.pop();
    } else if line.len() > MAX_MESSAGE {
        input.skip_until(b'\n')?;
        return Ok(Line::TooLong);
    }
    Ok(Line::Message)
}

/// A JSON-RPC error. The text is always fixed: it never repeats what the
/// client sent.
struct Refusal {
    code: i32,
    message: &'static str,
    data: Option<Value>,
}

impl Refusal {
    fn new(code: i32, message: &'static str) -> Self {
        Self {
            code,
            message,
            data: None,
        }
    }
}

/// Which protocol a request speaks.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Era {
    Modern,
    Legacy,
}

struct Server {
    answers: Answers,
    calls: Arc<Calls>,
    /// `initialize` was answered, so requests without metadata are served.
    initialized: bool,
}

impl Server {
    fn new(answers: Answers) -> Self {
        Self {
            answers,
            calls: Arc::default(),
            initialized: false,
        }
    }

    fn message(&mut self, line: &[u8]) {
        // A blank line carries no message.
        if line.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        let message = match serde_json::from_slice(line) {
            Ok(Value::Object(message)) => message,
            Ok(_) => {
                return self.refuse(
                    None,
                    Refusal::new(
                        INVALID_REQUEST,
                        "Each line must be one JSON-RPC message object; batches are not supported.",
                    ),
                );
            }
            Err(_) => return self.refuse(None, Refusal::new(PARSE_ERROR, "Invalid JSON.")),
        };
        let method = message.get("method").and_then(Value::as_str);
        let params = message.get("params");
        // This server sends no request, so a response answers nothing.
        if !message.contains_key("method")
            && (message.contains_key("result") || message.contains_key("error"))
        {
            return;
        }
        let id = match (message.get("id"), method) {
            (None, Some(method)) => return self.notification(method, params),
            (None, None) => None,
            (Some(id), _) if id.is_string() || id.is_i64() || id.is_u64() => Some(id),
            (Some(_), _) => {
                return self.refuse(
                    None,
                    Refusal::new(INVALID_REQUEST, "The id must be a string or an integer."),
                );
            }
        };
        let (Some(id), Some(method)) = (id, method) else {
            return self.refuse(
                id,
                Refusal::new(INVALID_REQUEST, "The message has no valid method."),
            );
        };
        if message.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return self.refuse(
                Some(id),
                Refusal::new(INVALID_REQUEST, "The jsonrpc field must be \"2.0\"."),
            );
        }
        if self.calls.has(id) {
            return self.refuse(
                Some(id),
                Refusal::new(INVALID_REQUEST, "A call with this id is still in progress."),
            );
        }
        let answer = match params {
            None => self.request(id, method, &Map::new()),
            Some(Value::Object(params)) => self.request(id, method, params),
            Some(_) => Err(Refusal::new(INVALID_PARAMS, "params must be an object.")),
        };
        match answer {
            Ok(Some(result)) => self.answers.send(answer_line(id, &result), None),
            // The thread of the call answers.
            Ok(None) => {}
            Err(refusal) => self.refuse(Some(id), refusal),
        }
    }

    /// Never answered, whatever it carries.
    fn notification(&self, method: &str, params: Option<&Value>) {
        if method == "notifications/cancelled"
            && let Some(id) = params.and_then(|params| params.get("requestId"))
        {
            self.calls.cancel(id);
        }
    }

    /// The result to send now, or `None` when a call will send it.
    fn request(
        &mut self,
        id: &Value,
        method: &str,
        params: &Map<String, Value>,
    ) -> Result<Option<Value>, Refusal> {
        if method == "initialize" {
            return self.initialize(params).map(Some);
        }
        let era = self.era(method, params)?;
        let body = match method {
            "ping" => json!({}),
            "server/discover" if era == Era::Modern => json!({
                "supportedVersions": supported_versions(),
                "capabilities": capabilities(),
                "instructions": INSTRUCTIONS,
                "ttlMs": CACHE_MS,
                "cacheScope": "public",
            }),
            "tools/list" => {
                let mut body = json!({"tools": Tool::ALL.map(Tool::definition)});
                if era == Era::Modern {
                    body["ttlMs"] = CACHE_MS.into();
                    body["cacheScope"] = "public".into();
                }
                body
            }
            "tools/call" => match self.call(id, era, params)? {
                Some(body) => body,
                None => return Ok(None),
            },
            _ => {
                return Err(Refusal::new(
                    METHOD_NOT_FOUND,
                    "This server does not have this method.",
                ));
            }
        };
        Ok(Some(complete(era, body)))
    }

    fn initialize(&mut self, params: &Map<String, Value>) -> Result<Value, Refusal> {
        let Some(requested) = params.get("protocolVersion").and_then(Value::as_str) else {
            return Err(Refusal::new(
                INVALID_PARAMS,
                "protocolVersion must be a string.",
            ));
        };
        let version = LEGACY
            .into_iter()
            .find(|version| *version == requested)
            .unwrap_or(LEGACY[0]);
        self.initialized = true;
        Ok(json!({
            "protocolVersion": version,
            "capabilities": capabilities(),
            "serverInfo": server_info(),
            "instructions": INSTRUCTIONS,
        }))
    }

    /// Judged for each request alone, except that `initialize` opens the
    /// process to requests without metadata.
    fn era(&self, method: &str, params: &Map<String, Value>) -> Result<Era, Refusal> {
        let meta = params.get("_meta");
        match meta.and_then(|meta| meta.get(VERSION_KEY)) {
            // A legacy client may ping before `initialize` is answered.
            None if self.initialized || method == "ping" => Ok(Era::Legacy),
            None => Err(Refusal::new(
                INVALID_PARAMS,
                "The request has no protocol version in _meta, and initialize was not called.",
            )),
            Some(Value::String(version)) if version == MODERN => {
                if meta
                    .and_then(|meta| meta.get(CAPABILITIES_KEY))
                    .is_some_and(Value::is_object)
                {
                    Ok(Era::Modern)
                } else {
                    Err(Refusal::new(
                        INVALID_PARAMS,
                        "The request has no client capabilities in _meta.",
                    ))
                }
            }
            Some(Value::String(version)) if LEGACY.contains(&version.as_str()) => Ok(Era::Legacy),
            Some(Value::String(version)) => Err(Refusal {
                code: UNSUPPORTED_PROTOCOL_VERSION,
                message: "Unsupported protocol version",
                data: Some(json!({
                    "supported": supported_versions(),
                    "requested": version,
                })),
            }),
            Some(_) => Err(Refusal::new(
                INVALID_PARAMS,
                "The protocol version in _meta must be a string.",
            )),
        }
    }

    /// Starts one tool call, or answers at once when its arguments are wrong.
    fn call(
        &self,
        id: &Value,
        era: Era,
        params: &Map<String, Value>,
    ) -> Result<Option<Value>, Refusal> {
        let tool = params
            .get("name")
            .and_then(Value::as_str)
            .and_then(Tool::named)
            .ok_or_else(|| Refusal::new(INVALID_PARAMS, "Unknown tool"))?;
        let action = match params.get("arguments") {
            None => tool.action(&Map::new()),
            Some(Value::Object(arguments)) => tool.action(arguments),
            Some(_) => return Err(Refusal::new(INVALID_PARAMS, "arguments must be an object.")),
        };
        let action = match action {
            Ok(action) => action,
            Err(usage) => return Ok(Some(tool.result(Err(Failure::Usage(usage))))),
        };
        let Some(call) = Calls::start(&self.calls, id) else {
            return Err(Refusal::new(
                INTERNAL_ERROR,
                "Too many calls in progress (the limit is 8); try again when one ends.",
            ));
        };
        let answers = self.answers.clone();
        let id = id.clone();
        thread::Builder::new()
            .spawn(move || {
                let outcome = run_action(action, &call.cancelled);
                if call.claim() {
                    let result = complete(era, tool.result(outcome));
                    answers.send(answer_line(&id, &result), Some(call));
                }
            })
            // The closure was dropped, and the call with it.
            .map_err(|_| Refusal::new(INTERNAL_ERROR, "Could not start the call."))?;
        Ok(None)
    }

    fn refuse(&self, id: Option<&Value>, refusal: Refusal) {
        let mut error = json!({"code": refusal.code, "message": refusal.message});
        if let Some(data) = refusal.data {
            error["data"] = data;
        }
        let mut message = json!({"jsonrpc": "2.0", "error": error});
        // An id that could not be read is left out: MCP has no null id.
        if let Some(id) = id {
            message["id"] = id.clone();
        }
        self.answers.send(format!("{message}\n"), None);
    }
}

fn answer_line(id: &Value, result: &Value) -> String {
    format!(
        "{}\n",
        json!({"jsonrpc": "2.0", "id": id, "result": result})
    )
}

/// Adds what the modern version wants in every result.
fn complete(era: Era, mut body: Value) -> Value {
    if era == Era::Modern {
        body["resultType"] = "complete".into();
        body["_meta"] = json!({SERVER_INFO_KEY: server_info()});
    }
    body
}

fn supported_versions() -> Vec<&'static str> {
    std::iter::once(MODERN).chain(LEGACY).collect()
}

fn capabilities() -> Value {
    json!({"tools": {}})
}

fn server_info() -> Value {
    json!({"name": "vpnt", "title": "VPN Tray", "version": env!("CARGO_PKG_VERSION")})
}

/// Runs the action as `vpnt ctl` does. A cancelled call sends the app nothing
/// more: a wait reads the snapshot every half second, so it ends there. A
/// request already sent is not taken back.
fn run_action(action: Action, cancelled: &AtomicBool) -> Result<String, Failure> {
    let path = ctl::socket_path().map_err(|code| Failure::Code(code.to_owned()))?;
    ctl::execute(action, &|line, timeout| {
        if cancelled.load(Ordering::Acquire) {
            return Err(client::ClientError::Io(io::Error::from(
                io::ErrorKind::ConnectionAborted,
            )));
        }
        client::exchange(&path, line, timeout)
    })
}

/// The calls in progress.
#[derive(Default)]
struct Calls {
    /// The calls still to be answered, by the JSON text of their id, which
    /// keeps `1` and `"1"` apart.
    unanswered: Mutex<HashMap<String, Arc<AtomicBool>>>,
    /// The slots taken: by the threads, those of cancelled calls included,
    /// and by the answers in the queue.
    taken: AtomicUsize,
}

impl Calls {
    fn unanswered(&self) -> MutexGuard<'_, HashMap<String, Arc<AtomicBool>>> {
        self.unanswered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn has(&self, id: &Value) -> bool {
        self.unanswered().contains_key(&id.to_string())
    }

    /// `None` when every slot is taken. Only the reader starts calls.
    fn start(calls: &Arc<Self>, id: &Value) -> Option<Call> {
        if calls.taken.load(Ordering::Acquire) >= MAX_CALLS {
            return None;
        }
        calls.taken.fetch_add(1, Ordering::AcqRel);
        let call = Call {
            calls: Arc::clone(calls),
            id: id.to_string(),
            cancelled: Arc::default(),
        };
        calls
            .unanswered()
            .insert(call.id.clone(), Arc::clone(&call.cancelled));
        Some(call)
    }

    /// An id that is unknown or already answered changes nothing.
    fn cancel(&self, id: &Value) {
        if let Some(cancelled) = self.unanswered().remove(&id.to_string()) {
            cancelled.store(true, Ordering::Release);
        }
    }
}

/// One call, from its start until its answer leaves the queue; dropping it
/// frees its slot and its id.
struct Call {
    calls: Arc<Calls>,
    id: String,
    cancelled: Arc<AtomicBool>,
}

impl Call {
    /// Takes the id out of the list if it still belongs to this call: once it
    /// is answered or cancelled the client may use it again. False when the
    /// call was cancelled and must not be answered.
    fn claim(&self) -> bool {
        let mut unanswered = self.calls.unanswered();
        let own = unanswered
            .get(&self.id)
            .is_some_and(|cancelled| Arc::ptr_eq(cancelled, &self.cancelled));
        if own {
            unanswered.remove(&self.id);
        }
        own
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        self.claim();
        self.calls.taken.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests;
