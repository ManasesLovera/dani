use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, LazyLock, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::blocking::{Client, Response};
use serde_json::{Value, json};

use crate::auth;
use crate::catalog::{self, ProviderId};
use crate::images::ImageAttachment;
use crate::process;
use crate::tools;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnRole {
    User,
    Assistant,
}

/// A tool call the assistant made, for providers with native function calling.
#[derive(Debug, Clone)]
pub struct NativeCall {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

/// An assistant reply that ended in tool calls.
#[derive(Debug, Clone)]
pub struct NativeReply {
    /// Assistant prose with the call blocks removed.
    pub prose: String,
    pub calls: Vec<NativeCall>,
}

#[derive(Debug, Clone)]
pub struct ChatTurn {
    pub role: TurnRole,
    pub text: String,
    /// Images attached to this user turn.
    pub images: Vec<ImageAttachment>,
    /// Reasoning the model streamed before an assistant turn.
    pub reasoning: String,
    /// Set on assistant turns that ended in tool calls.
    pub native: Option<NativeReply>,
    /// Set on tool-result turns: the id of the call being answered.
    pub tool_call_id: Option<String>,
    /// Internal-only: when the human typed this message, or when an assistant
    /// reply finished generating. Never rendered in the transcript.
    pub at: Option<String>,
    /// Internal-only: the provider/model that authored this turn. Never
    /// rendered in the transcript.
    pub by: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ChatRequest {
    pub provider: ProviderId,
    pub model: String,
    pub effort: String,
    pub system: String,
    pub messages: Vec<ChatTurn>,
    /// The tools an agent is limited to; None offers all of them.
    pub tools: Option<Vec<&'static str>>,
    /// Where the CLI providers run.
    pub cwd: PathBuf,
    /// Stable for the whole chat so OpenCode Go can reuse its prompt cache.
    pub session: String,
    /// Claude Code session to reuse so Anthropic's prompt cache keeps working.
    pub claude: Option<ClaudeResume>,
    /// Persistent Antigravity CLI process for this chat.
    pub antigravity: Option<AgyResume>,
}

/// A persistent `agy` process shared by the turns of one chat.
#[derive(Clone)]
pub struct AgyHandle {
    process: Arc<Mutex<Option<Arc<AgyProcess>>>>,
}

impl std::fmt::Debug for AgyHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AgyHandle")
    }
}

impl AgyHandle {
    pub fn new() -> Self {
        Self { process: Arc::new(Mutex::new(None)) }
    }

    /// Stops the process, if one is alive.
    pub fn kill(&self) {
        let process = self.process.lock().ok().and_then(|mut slot| slot.take());
        if let Some(process) = process {
            process.kill();
        }
    }

    fn current(&self) -> Option<Arc<AgyProcess>> {
        self.process.lock().ok().and_then(|slot| slot.clone())
    }

    fn replace(&self, process: Option<Arc<AgyProcess>>) {
        if let Ok(mut slot) = self.process.lock() {
            let old = std::mem::replace(&mut *slot, process);
            drop(slot);
            if let Some(old) = old {
                old.kill();
            }
        }
    }
}

/// How a request maps onto a persistent `agy` process.
#[derive(Debug, Clone)]
pub struct AgyResume {
    pub handle: AgyHandle,
    /// False for the first call (full prompt); true afterwards.
    pub resume: bool,
    /// Number of leading turns the process already holds.
    pub skip: usize,
}

/// The Antigravity session backing a chat, kept until reset or a model switch.
pub struct AgySession {
    pub handle: AgyHandle,
    pub model: String,
    pub effort: String,
    pub system: String,
    pub started: bool,
    pub synced: usize,
}

impl std::fmt::Debug for AgySession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgySession")
            .field("model", &self.model)
            .field("effort", &self.effort)
            .field("started", &self.started)
            .field("synced", &self.synced)
            .finish()
    }
}

impl AgySession {
    pub fn new(model: &str, effort: &str, system: String) -> Self {
        Self {
            handle: AgyHandle::new(),
            model: model.to_string(),
            effort: effort.to_string(),
            system,
            started: false,
            synced: 0,
        }
    }
}

struct AgyProcess {
    child: Mutex<Option<process::Group>>,
    stdin: Mutex<Option<ChildStdin>>,
    stdout: Mutex<BufReader<ChildStdout>>,
    stderr: Mutex<Option<thread::JoinHandle<String>>>,
    dirs: BTreeSet<PathBuf>,
}

impl AgyProcess {
    fn spawn(
        request: &ChatRequest,
        extra_dirs: &BTreeSet<PathBuf>,
    ) -> Result<Self, LlmError> {
        Self::spawn_program("agy", request, extra_dirs)
    }

    fn spawn_program(
        program: &str,
        request: &ChatRequest,
        extra_dirs: &BTreeSet<PathBuf>,
    ) -> Result<Self, LlmError> {
        let mut command = Command::new(program);
        command.current_dir(&request.cwd);
        crate::herdr::detach(&mut command);
        for dir in extra_dirs {
            command.arg("--add-dir").arg(dir);
        }
        command
            .arg("--input-format")
            .arg("stream-json")
            .arg("--output-format")
            .arg("stream-json")
            .arg("--model")
            .arg(&request.model)
            .arg("--disable-slash-commands");
        if let Some(effort) =
            catalog::supported_effort(request.provider, &request.model, &request.effort)
        {
            command.arg("--effort").arg(effort);
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = process::spawn(&mut command).map_err(|err| {
            LlmError::new(ErrorKind::Spawn, format!("could not start {program}: {err}"))
        })?;
        let stdin = child.stdin.take();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| format!("could not read {program} stdout"))?;
        let stderr = child.stderr.take().map(|stderr: ChildStderr| {
            thread::spawn(move || {
                let mut buffer = String::new();
                let _ = BufReader::new(stderr).read_to_string(&mut buffer);
                buffer
            })
        });

        Ok(Self {
            child: Mutex::new(Some(child)),
            stdin: Mutex::new(stdin),
            stdout: Mutex::new(BufReader::new(stdout)),
            stderr: Mutex::new(stderr),
            dirs: extra_dirs.clone(),
        })
    }

    fn alive(&self) -> bool {
        let Ok(mut slot) = self.child.lock() else {
            return false;
        };
        let alive = match slot.as_mut() {
            Some(group) => matches!(group.try_wait(), Ok(None)),
            None => false,
        };
        if !alive {
            slot.take();
        }
        alive
    }

    fn kill(&self) {
        let group = self.child.lock().ok().and_then(|mut slot| slot.take());
        if let Some(mut group) = group {
            group.kill();
            let _ = group.wait();
        }
        if let Ok(mut stdin) = self.stdin.lock() {
            stdin.take();
        }
    }

    fn send_turn(&self, content: &str) -> Result<(), String> {
        let message = json!({
            "event": "user",
            "message": {"content": content},
        });
        let line = format!("{message}\n");
        let mut slot = self.stdin.lock().map_err(|_| "Antigravity stdin is unavailable".to_string())?;
        let stdin = slot.as_mut().ok_or_else(|| "Antigravity stdin is closed".to_string())?;
        stdin
            .write_all(line.as_bytes())
            .and_then(|_| stdin.flush())
            .map_err(|err| format!("could not write to agy: {err}"))
    }

    fn read_turn(
        &self,
        parser: &mut AgyParser,
        tx: &Sender<LlmEvent>,
        cancel: &AtomicBool,
    ) -> Result<(), TurnError> {
        let mut reader = self
            .stdout
            .lock()
            .map_err(|_| TurnError::fatal("Antigravity stdout is unavailable"))?;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Ok(());
            }
            let mut line = String::new();
            let read = reader
                .read_line(&mut line)
                .map_err(|err| TurnError::retry(format!("agy stream read failed: {err}")))?;
            if read == 0 {
                return Err(TurnError::retry("agy exited before finishing the turn"));
            }
            if line.trim().is_empty() {
                continue;
            }
            let value: Value = serde_json::from_str(&line)
                .map_err(|err| TurnError::fatal(format!("invalid agy event: {err}")))?;
            if parser
                .handle(&value, tx)
                .map_err(TurnError::from_llm)?
                == AgyTurn::Finished
            {
                return Ok(());
            }
        }
    }

    fn stderr_text(&self) -> String {
        let handle = self.stderr.lock().ok().and_then(|mut slot| slot.take());
        handle.and_then(|handle| handle.join().ok()).unwrap_or_default()
    }
}

impl Drop for AgyProcess {
    fn drop(&mut self) {
        self.kill();
        let _ = self.stderr_text();
    }
}

struct TurnError {
    kind: ErrorKind,
    message: String,
    retryable: bool,
}

impl TurnError {
    fn retry(message: impl Into<String>) -> Self {
        Self { kind: ErrorKind::Endpoint, message: message.into(), retryable: true }
    }

    fn fatal(message: impl Into<String>) -> Self {
        let message = message.into();
        let kind = classify_error(&message);
        Self { kind, message, retryable: false }
    }

    fn from_llm(err: LlmError) -> Self {
        Self { kind: err.kind, message: err.message, retryable: false }
    }
}

/// How a request maps onto a Claude Code session.
#[derive(Debug, Clone)]
pub struct ClaudeResume {
    pub id: String,
    /// False for the first call (`--session-id`), true afterwards (`--resume`).
    pub resume: bool,
    /// Number of leading turns the session already holds.
    pub skip: usize,
}

/// A random v4 UUID, as `claude --session-id` requires.
pub fn new_session_id() -> String {
    let mut bytes = [0u8; 16];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .is_ok();
    if !filled {
        let seed = now_ms() ^ ((std::process::id() as u64) << 32);
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = (seed.rotate_left(i as u32 * 7) >> (i % 8 * 8)) as u8 ^ (i as u8).wrapping_mul(131);
        }
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        hex[0..4].concat(),
        hex[4..6].concat(),
        hex[6..8].concat(),
        hex[8..10].concat(),
        hex[10..16].concat()
    )
}

#[derive(Debug, Clone, Default)]
pub struct UsageUpdate {
    pub context_used_pct: Option<f32>,
    /// Tokens the last reply occupied in the context window.
    pub context_tokens: Option<u64>,
    /// Prompt/input tokens the provider billed for this call, when reported.
    pub prompt_tokens: Option<u64>,
    /// Cached input tokens, when the provider reports them.
    pub cached_tokens: Option<u64>,
    /// Tokens one finished model message generated.
    pub output_tokens: Option<u64>,
    /// USD spent on the turn (and by extension the session).
    pub cost_usd: Option<f64>,
    /// USD spent by the Claude Code session so far, all its calls included.
    pub claude_total_usd: Option<f64>,
    pub five_hour_used_pct: Option<f32>,
    pub five_hour_resets_at: Option<u64>,
    pub seven_day_used_pct: Option<f32>,
    pub seven_day_resets_at: Option<u64>,
}

/// What kind of failure ended a request, so a sub-task knows whether another
/// provider can solve it or the request itself is at fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Out of credits, insufficient balance, quota exceeded.
    Credits,
    /// Subscription usage limit reached.
    SubscriptionLimit,
    /// 429 or another rate limit.
    RateLimit,
    /// 401/403 or invalid/expired auth.
    Auth,
    /// Missing or broken credentials.
    Credentials,
    /// Network or endpoint failure.
    Network,
    /// Request timed out.
    Timeout,
    /// Provider 5xx error.
    Server,
    /// Provider endpoint/binary unavailable.
    Endpoint,
    /// The provider process could not be started at all.
    Spawn,
    /// Context length exceeded (request problem, never fall back).
    ContextLength,
    /// Invalid request body or rejected tool call (never fall back).
    InvalidRequest,
    /// User cancellation (never fall back).
    Cancelled,
    /// Anything else (never fall back).
    Unknown,
}

impl ErrorKind {
    /// Whether another provider might be able to run the same request.
    pub fn can_fallback(self) -> bool {
        matches!(
            self,
            ErrorKind::Credits
                | ErrorKind::SubscriptionLimit
                | ErrorKind::RateLimit
                | ErrorKind::Auth
                | ErrorKind::Credentials
                | ErrorKind::Network
                | ErrorKind::Timeout
                | ErrorKind::Server
                | ErrorKind::Endpoint
                | ErrorKind::Spawn
        )
    }

    /// Whether retrying the same provider briefly makes sense before switching.
    pub fn retryable(self) -> bool {
        matches!(
            self,
            ErrorKind::RateLimit
                | ErrorKind::Network
                | ErrorKind::Timeout
                | ErrorKind::Server
                | ErrorKind::Endpoint
                | ErrorKind::Spawn
        )
    }

    /// Short reason shown in task notices.
    pub fn reason(self) -> &'static str {
        match self {
            ErrorKind::Credits => "out of credits",
            ErrorKind::SubscriptionLimit => "subscription usage limit reached",
            ErrorKind::RateLimit => "rate limit reached",
            ErrorKind::Auth => "invalid or expired auth",
            ErrorKind::Credentials => "missing credentials",
            ErrorKind::Network => "network error",
            ErrorKind::Timeout => "timed out",
            ErrorKind::Server => "provider server error",
            ErrorKind::Endpoint => "provider unavailable",
            ErrorKind::Spawn => "provider could not start",
            ErrorKind::ContextLength => "context length exceeded",
            ErrorKind::InvalidRequest => "invalid request",
            ErrorKind::Cancelled => "cancelled",
            ErrorKind::Unknown => "error",
        }
    }
}

#[derive(Debug, Clone)]
struct LlmError {
    kind: ErrorKind,
    message: String,
}

impl LlmError {
    fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }

    fn from_message(message: impl Into<String>) -> Self {
        let message = message.into();
        let kind = classify_error(&message);
        Self { kind, message }
    }
}

impl From<String> for LlmError {
    fn from(message: String) -> Self {
        Self::from_message(message)
    }
}

impl From<&str> for LlmError {
    fn from(message: &str) -> Self {
        Self::from_message(message)
    }
}

#[derive(Debug, Clone)]
pub enum LlmEvent {
    Delta(String),
    Reasoning(String),
    FinishReason(String),
    Usage(UsageUpdate),
    ToolCall { name: String, arguments: String },
    Error(String),
    /// A provider failure with its parsed kind.
    Failure { kind: ErrorKind, message: String },
    Done,
}

static WAKER: Mutex<Option<Sender<()>>> = Mutex::new(None);
static WAKE_PENDING: AtomicBool = AtomicBool::new(false);

/// Installs the channel the event loop waits on so LLM and task activity can
/// wake it immediately instead of waiting for its polling timeout.
pub fn set_waker(tx: Sender<()>) {
    if let Ok(mut waker) = WAKER.lock() {
        *waker = Some(tx);
    }
}

/// Wakes the event loop, if it installed a waker. Bursts of events coalesce
/// into one pending wake, so streaming does not queue a frame per chunk.
pub fn wake() {
    if WAKE_PENDING.swap(true, Ordering::AcqRel) {
        return;
    }
    let sent = WAKER
        .lock()
        .ok()
        .and_then(|waker| waker.as_ref().map(|tx| tx.send(()).is_ok()))
        .unwrap_or(false);
    if !sent {
        WAKE_PENDING.store(false, Ordering::Release);
    }
}

/// Lets the next event wake the event loop again.
pub fn clear_wake() {
    WAKE_PENDING.store(false, Ordering::Release);
}

pub fn run(request: ChatRequest, tx: Sender<LlmEvent>, cancel: Arc<AtomicBool>) {
    let result = match request.provider {
        ProviderId::OpencodeGo => opencode_go(&request, &tx, &cancel),
        ProviderId::Claude => claude(&request, &tx, &cancel),
        ProviderId::Antigravity => antigravity(&request, &tx, &cancel),
    };

    if let Err(err) = result {
        if err.kind == ErrorKind::Unknown {
            let _ = tx.send(LlmEvent::Error(err.message));
        } else {
            let _ = tx.send(LlmEvent::Failure { kind: err.kind, message: err.message });
        }
    }
    let _ = tx.send(LlmEvent::Done);
}

/// Classifies a provider error message into one a fallback can act on.
pub fn classify_error(message: &str) -> ErrorKind {
    let text = message.to_ascii_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|needle| text.contains(needle));

    // Problems with the request itself or with the user cancelling must stay
    // on the current model instead of switching.
    if has(&[
        "context length",
        "context_length",
        "context window",
        "maximum context",
        "prompt is too long",
        "input is too long",
        "reduce the length",
        "too many tokens",
        "token limit",
        "max_tokens",
        "context_length_exceeded",
    ]) {
        return ErrorKind::ContextLength;
    }
    if has(&[
        "cancel", "interrupt", "aborted", "stopped by user", "user stopped", "operation was canceled",
    ]) {
        return ErrorKind::Cancelled;
    }
    if has(&[
        "out of credit",
        "no credit",
        "insufficient balance",
        "insufficient_quota",
        "quota exceeded",
        "quota",
        "credit balance",
        "billing",
        "payment required",
        "insufficient funds",
        "spend limit",
        "exceeded your current quota",
        "returned http 402",
        "status 402",
        "http 402",
    ]) {
        return ErrorKind::Credits;
    }
    if has(&[
        "rate limit",
        "rate_limit",
        "rate-limit",
        "too many requests",
        "resource exhausted",
        "resource_exhausted",
        "returned http 429",
        "status 429",
        "http 429",
    ]) {
        return ErrorKind::RateLimit;
    }
    if has(&[
        "usage limit",
        "subscription",
        "hit your limit",
        "plan limit",
        "weekly limit",
        "5-hour limit",
        "five hour limit",
        "seven day limit",
        "limit reached",
        "limit exceeded",
        "maximum usage",
    ]) {
        return ErrorKind::SubscriptionLimit;
    }
    if has(&[
        "invalid api key",
        "incorrect api key",
        "invalid_api_key",
        "authentication",
        "unauthorized",
        "forbidden",
        "expired token",
        "token expired",
        "invalid token",
        "access denied",
        "returned http 401",
        "returned http 403",
        "status 401",
        "status 403",
        "http 401",
        "http 403",
    ]) {
        return ErrorKind::Auth;
    }
    if has(&[
        "credential",
        "not signed in",
        "missing api key",
        "api key not found",
        "no api key",
        "missing auth",
        "oauth token",
        "could not find api key",
        "login",
    ]) {
        return ErrorKind::Credentials;
    }
    if has(&[
        "invalid request",
        "invalid_request",
        "bad request",
        "malformed",
        "invalid json",
        "invalid parameter",
        "unsupported",
        "missing required",
        "rejected tool",
        "tool call was rejected",
        "tool call rejected",
        "rejected the tool",
        "tool_call_rejected",
        "returned http 400",
        "returned http 413",
        "returned http 422",
        "status 400",
        "status 413",
        "status 422",
        "http 400",
        "http 413",
        "http 422",
    ]) {
        return ErrorKind::InvalidRequest;
    }
    if has(&[
        "timed out",
        "timeout",
        "deadline exceeded",
        "returned http 408",
        "returned http 504",
        "status 408",
        "status 504",
        "http 408",
        "http 504",
    ]) {
        return ErrorKind::Timeout;
    }
    if has(&[
        "internal server error",
        "bad gateway",
        "service unavailable",
        "overloaded",
        "server error",
        "returned http 5",
        "status 500",
        "status 502",
        "status 503",
        "status 529",
        "http 500",
        "http 502",
        "http 503",
        "http 529",
    ]) {
        return ErrorKind::Server;
    }
    if has(&[
        "request failed",
        "connection",
        "network",
        "dns",
        "error sending request",
        "stream read failed",
        "broken pipe",
        "connection reset",
        "failed to connect",
        "unreachable",
    ]) {
        return ErrorKind::Network;
    }
    if has(&[
        "could not start",
        "could not read",
        "not found",
        "no such file",
        "endpoint",
        "unavailable",
        "returned http 404",
        "returned http 405",
        "status 404",
        "status 405",
        "http 404",
        "http 405",
    ]) {
        return ErrorKind::Endpoint;
    }
    ErrorKind::Unknown
}

fn classify_http_status(status: u16, body: &str) -> ErrorKind {
    let text = classify_error(body);
    match status {
        400 | 413 | 422 => match text {
            ErrorKind::Credits
            | ErrorKind::SubscriptionLimit
            | ErrorKind::ContextLength
            | ErrorKind::Cancelled
            | ErrorKind::RateLimit
            | ErrorKind::Auth
            | ErrorKind::Credentials => text,
            _ => ErrorKind::InvalidRequest,
        },
        401 | 403 => ErrorKind::Auth,
        402 => ErrorKind::Credits,
        408 => ErrorKind::Timeout,
        429 => match text {
            ErrorKind::Credits | ErrorKind::SubscriptionLimit | ErrorKind::Auth => text,
            _ => ErrorKind::RateLimit,
        },
        404 | 405 => match text {
            ErrorKind::Auth | ErrorKind::Credits | ErrorKind::ContextLength | ErrorKind::Cancelled => {
                text
            }
            _ => ErrorKind::Endpoint,
        },
        500..=599 => ErrorKind::Server,
        _ => text,
    }
}

fn classify_json_error(value: &Value) -> ErrorKind {
    let field = |key: &str| value.get(key).and_then(Value::as_str).unwrap_or_default();
    let code = field("code").to_ascii_lowercase();
    let kind = field("type").to_ascii_lowercase();
    match (code.as_str(), kind.as_str()) {
        (
            "insufficient_quota"
            | "insufficient_balance"
            | "billing_hard_limit_reached"
            | "payment_required"
            | "credit_balance_too_low",
            _,
        )
        | (_, "insufficient_quota" | "billing_error" | "payment_required") => {
            return ErrorKind::Credits;
        }
        (
            c,
            _,
        ) if matches!(
            c,
            "rate_limit_exceeded" | "too_many_requests" | "resource_exhausted"
        ) => return ErrorKind::RateLimit,
        (
            _,
            t,
        ) if matches!(
            t,
            "rate_limit_error" | "rate_limit_exceeded" | "too_many_requests" | "resource_exhausted"
        ) => return ErrorKind::RateLimit,
        (_, "authentication_error" | "permission_error" | "invalid_api_key" | "unauthorized")
        | ("invalid_api_key" | "unauthorized", _) => return ErrorKind::Auth,
        (_, "overloaded_error" | "api_error" | "internal_error" | "server_error") => {
            return ErrorKind::Server;
        }
        (_, "not_found_error" | "model_not_found") => return ErrorKind::Endpoint,
        _ => {}
    }

    let mut parts = Vec::new();
    collect_error_strings(value, 0, &mut parts);
    let combined = parts.join(" ");
    if combined.is_empty() {
        ErrorKind::Unknown
    } else {
        classify_error(&combined)
    }
}

fn collect_error_strings(value: &Value, depth: usize, parts: &mut Vec<String>) {
    if depth > 2 {
        return;
    }
    for key in ["type", "code", "message", "reason", "detail", "result"] {
        if let Some(text) = value.get(key).and_then(Value::as_str) {
            parts.push(text.to_string());
        }
    }
    if let Some(inner) = value.get("error").filter(|inner| inner.is_object()) {
        collect_error_strings(inner, depth + 1, parts);
    }
}

fn json_error(value: &Value) -> LlmError {
    let detail = value.get("error").unwrap_or(value);
    let kind = classify_json_error(detail);
    let message = detail
        .get("message")
        .and_then(Value::as_str)
        .or_else(|| value.get("message").and_then(Value::as_str))
        .or_else(|| value.get("result").and_then(Value::as_str))
        .map(str::to_string)
        .unwrap_or_else(|| value.to_string());
    LlmError::new(kind, message)
}

fn http_error(provider: &str, status: reqwest::StatusCode, detail: &str) -> LlmError {
    let kind = classify_http_status(status.as_u16(), detail);
    LlmError::new(kind, format!("{provider} returned HTTP {status}: {}", snippet(detail)))
}

fn request_error(prefix: &str, err: &reqwest::Error) -> LlmError {
    let kind = if err.is_timeout() { ErrorKind::Timeout } else { ErrorKind::Network };
    LlmError::new(kind, format!("{prefix}: {err}"))
}

/// Shared so connections (and their TLS handshakes) are reused between turns.
static CLIENT: LazyLock<Result<Client, String>> = LazyLock::new(|| {
    Client::builder()
        .timeout(Duration::from_secs(180))
        .connect_timeout(Duration::from_secs(30))
        .build()
        .map_err(|err| format!("could not build HTTP client: {err}"))
});

fn opencode_body(request: &ChatRequest) -> Value {
    let mut messages = vec![json!({"role": "system", "content": request.system})];
    let echo_reasoning = catalog::echoes_reasoning(&request.model);
    for turn in &request.messages {
        let mut message = openai_message(turn);
        if echo_reasoning && turn.role == TurnRole::Assistant {
            message["reasoning_content"] = json!(turn.reasoning);
        }
        messages.push(message);
    }

    let mut body = json!({
        "model": request.model,
        "messages": messages,
        "max_tokens": 32768,
        "stream": true,
        "stream_options": {"include_usage": true},
    });
    // An empty tool list is rejected, so a request without tools names none.
    let schemas = tools::schemas(request.tools.as_deref());
    if schemas.as_array().is_some_and(|list| !list.is_empty()) {
        body["tools"] = schemas;
        body["parallel_tool_calls"] = json!(true);
    }
    if let Some(effort) =
        catalog::supported_effort(request.provider, &request.model, &request.effort)
    {
        body["reasoning_effort"] = json!(effort);
    }
    body
}

fn opencode_go(
    request: &ChatRequest,
    tx: &Sender<LlmEvent>,
    cancel: &AtomicBool,
) -> Result<(), LlmError> {
    let key = auth::opencode_go_key().ok_or_else(|| {
        LlmError::new(
            ErrorKind::Credentials,
            auth::AuthError::new(ProviderId::OpencodeGo).message,
        )
    })?;
    let client = CLIENT.as_ref().map_err(Clone::clone)?;

    let body = opencode_body(request);

    let urls = [
        "https://opencode.ai/inference/go/openai/v1/chat/completions",
        "https://opencode.ai/zen/go/v1/chat/completions",
    ];
    let mut last_error: Option<LlmError> = None;

    for url in urls {
        let response = client
            .post(url)
            .bearer_auth(&key)
            .header("User-Agent", format!("dani/{}", env!("CARGO_PKG_VERSION")))
            .header("x-opencode-session", &request.session)
            .json(&body)
            .send()
            .map_err(|err| request_error("OpenCode Go request failed", &err))?;

        if response.status().is_success() {
            return read_openai_sse(response, &request.model, tx, cancel);
        }

        let status = response.status();
        let detail = response.text().unwrap_or_default();
        let error = http_error("OpenCode Go", status, &detail);

        if status.as_u16() != 404 && status.as_u16() != 405 {
            return Err(error);
        }
        last_error = Some(error);
    }

    Err(last_error.unwrap_or_else(|| LlmError::new(ErrorKind::Endpoint, "OpenCode Go unavailable")))
}

/// Maps an OpenAI `usage` object onto a context share and a dollar cost.
fn openai_usage(usage: &Value, model: &str) -> Option<UsageUpdate> {
    // Paths resolve either as plain keys or nested JSON pointers.
    let field = |path: &str| {
        usage
            .pointer(&format!("/{path}"))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    let cents = |path: &str| usage.pointer(&format!("/{path}")).and_then(Value::as_f64);

    // Servers differ: OpenAI reports `prompt_tokens`, others add cache buckets,
    // and OpenCode Go adds its own billing block.
    let input = field("opencode/tokens/input")
        .max(field("prompt_tokens"))
        .max(field("input_tokens"));
    let output = field("opencode/tokens/output")
        .max(field("completion_tokens"))
        .max(field("output_tokens"));
    let cached = field("opencode/tokens/cache_read")
        .max(field("cache_read_input_tokens"))
        .max(field("cached_tokens"))
        .max(field("prompt_tokens_details/cached_tokens"));

    let total = field("total_tokens").max(input + output);
    if total == 0 {
        return None;
    }

    let pricing = catalog::pricing(ProviderId::OpencodeGo, model);
    let context_used_pct = pricing
        .filter(|pricing| pricing.context > 0)
        .map(|pricing| (total as f64 / pricing.context as f64 * 100.0).clamp(0.0, 100.0) as f32);

    // A Go subscription bills `cost: 0` and reports the equivalent list price
    // separately; show that, so the figure still tracks usage.
    let cost_usd = cents("cost")
        .filter(|cost| *cost > 0.0)
        .or_else(|| cents("total_cost").filter(|cost| *cost > 0.0))
        .or_else(|| cents("opencode/list_cost"))
        .or_else(|| {
            let pricing = pricing?;
            // `prompt_tokens` already includes the cached span; bill it at the
            // cheaper cache rate and only the remainder at the input rate.
            let billed_input = input.saturating_sub(cached);
            Some(
                (billed_input as f64 * pricing.input
                    + cached as f64 * pricing.cache_read
                    + output as f64 * pricing.output)
                    / 1_000_000.0,
            )
        });

    Some(UsageUpdate {
        context_used_pct,
        context_tokens: Some(total),
        prompt_tokens: Some(input),
        cached_tokens: (cached > 0).then_some(cached),
        output_tokens: Some(output),
        cost_usd,
        ..Default::default()
    })
}

/// Internal provenance tag prepended to a turn when it is sent to a model.
/// It records which model authored the turn and when, so a model in this
/// multi-provider harness can reason about who said what and when. The tag is
/// never shown to the human.
fn turn_meta(turn: &ChatTurn) -> String {
    let at = turn.at.as_deref();
    match turn.role {
        TurnRole::User if turn.tool_call_id.is_some() => {
            match (turn.by.as_deref(), at) {
                (Some(by), Some(at)) => format!("[{by} tool result · {at}]"),
                (Some(by), None) => format!("[{by} tool result]"),
                (None, Some(at)) => format!("[tool result · {at}]"),
                (None, None) => String::new(),
            }
        }
        TurnRole::User => match (turn.by.as_deref(), at) {
            (Some(by), Some(at)) => format!("[user to {by} · {at}]"),
            (Some(by), None) => format!("[user to {by}]"),
            (None, Some(at)) => format!("[user · {at}]"),
            (None, None) => String::new(),
        },
        TurnRole::Assistant => {
            let mut bits = Vec::new();
            if let Some(by) = &turn.by {
                bits.push(format!("by {by}"));
            }
            if let Some(at) = at {
                bits.push(format!("at {at}"));
            }
            if bits.is_empty() {
                String::new()
            } else {
                format!("[assistant {}]", bits.join(" "))
            }
        }
    }
}

/// Prefixes `body` with the turn's provenance tag when it has any.
fn with_meta(turn: &ChatTurn, body: &str) -> String {
    let meta = turn_meta(turn);
    if meta.is_empty() {
        body.to_string()
    } else {
        format!("{meta}\n{body}")
    }
}

fn openai_message(turn: &ChatTurn) -> Value {
    if let Some(id) = &turn.tool_call_id {
        let content = turn.text.strip_prefix("Tool result:\n").unwrap_or(&turn.text);
        return json!({
            "role": "tool",
            "tool_call_id": id,
            "content": with_meta(turn, content),
        });
    }

    if let Some(reply) = &turn.native {
        let calls: Vec<Value> = reply
            .calls
            .iter()
            .map(|call| {
                json!({
                    "id": call.id,
                    "type": "function",
                    "function": {"name": call.name, "arguments": call.arguments},
                })
            })
            .collect();
        return json!({
            "role": "assistant",
            "content": with_meta(turn, &reply.prose),
            "tool_calls": calls,
        });
    }

    if !turn.images.is_empty() {
        let mut parts = Vec::with_capacity(turn.images.len() + 1);
        for img in &turn.images {
            parts.push(json!({
                "type": "image_url",
                "image_url": {"url": img.data_url()},
            }));
        }
        let body = if turn.text.is_empty() {
            "Please inspect the attached image(s)."
        } else {
            &turn.text
        };
        parts.push(json!({
            "type": "text",
            "text": with_meta(turn, body),
        }));
        return json!({
            "role": match turn.role {
                TurnRole::User => "user",
                TurnRole::Assistant => "assistant",
            },
            "content": parts,
        });
    }

    json!({
        "role": match turn.role {
            TurnRole::User => "user",
            TurnRole::Assistant => "assistant",
        },
        "content": with_meta(turn, &turn.text),
    })
}

/// Streamed `delta.tool_calls` fragments, keyed by call index.
#[derive(Default)]
struct ToolCallAcc {
    name: String,
    arguments: String,
}

fn read_openai_sse(
    response: Response,
    model: &str,
    tx: &Sender<LlmEvent>,
    cancel: &AtomicBool,
) -> Result<(), LlmError> {
    let mut reader = BufReader::new(response);
    let mut done = false;
    let mut calls: std::collections::BTreeMap<u64, ToolCallAcc> = Default::default();
    let mut usage: Option<Value> = None;
    let mut finish_reason: Option<String> = None;

    for line in (&mut reader).lines() {
        if cancel.load(Ordering::Relaxed) {
            return Ok(());
        }

        let line = line
            .map_err(|err| LlmError::new(ErrorKind::Network, format!("OpenCode Go stream read failed: {err}")))?;
        let Some(data) = line.strip_prefix("data:") else {
            continue;
        };
        let data = data.trim();
        if data.is_empty() {
            continue;
        }
        if data == "[DONE]" {
            done = true;
            break;
        }

        let value: Value = serde_json::from_str(data)
            .map_err(|err| format!("invalid OpenCode Go event: {err}"))?;

        if let Some(error) = value.get("error") {
            return Err(json_error(&json!({ "error": error })));
        }

        // OpenAI-compatible servers send the running totals under `usage`,
        // either on every chunk or on the last one before `[DONE]`.
        if let Some(reported) = value.get("usage").filter(|usage| !usage.is_null()) {
            usage = Some(reported.clone());
        }

        if let Some(fragments) = value
            .pointer("/choices/0/delta/tool_calls")
            .and_then(Value::as_array)
        {
            for fragment in fragments {
                let index = fragment.get("index").and_then(Value::as_u64).unwrap_or(0);
                let call = calls.entry(index).or_default();
                if let Some(name) = fragment.pointer("/function/name").and_then(Value::as_str) {
                    call.name.push_str(name);
                }
                if let Some(arguments) = fragment
                    .pointer("/function/arguments")
                    .and_then(Value::as_str)
                {
                    call.arguments.push_str(arguments);
                }
            }
        }

        if let Some(reason) = value
            .pointer("/choices/0/finish_reason")
            .and_then(Value::as_str)
        {
            finish_reason = Some(reason.to_string());
        }

        if let Some(text) = value
            .pointer("/choices/0/delta/reasoning_content")
            .and_then(Value::as_str)
            && !text.is_empty()
            && tx.send(LlmEvent::Reasoning(text.to_string())).is_err()
        {
            return Ok(());
        }

        if let Some(text) = value
            .pointer("/choices/0/delta/content")
            .and_then(Value::as_str)
            && !text.is_empty()
            && tx.send(LlmEvent::Delta(text.to_string())).is_err()
        {
            return Ok(());
        }
    }

    // The connection only returns to the pool once the body is fully read.
    if done {
        thread::spawn(move || std::io::copy(&mut reader, &mut std::io::sink()));
    }

    if let Some(reason) = finish_reason {
        let _ = tx.send(LlmEvent::FinishReason(reason));
    }

    if let Some(reported) = usage
        && let Some(update) = openai_usage(&reported, model)
    {
        let _ = tx.send(LlmEvent::Usage(update));
    }

    // The app runs these in order, then asks the model to continue.
    for call in calls.into_values().filter(|call| !call.name.is_empty()) {
        let _ = tx.send(LlmEvent::ToolCall {
            name: call.name,
            arguments: call.arguments,
        });
    }

    Ok(())
}

/// Fetches the Claude subscription's 5h and 7d usage windows using the OAuth
/// token Claude Code stored on disk.
pub fn fetch_claude_usage() -> Result<UsageUpdate, String> {
    let token = auth::claude_access_token()
        .ok_or_else(|| "Claude OAuth token not found in ~/.claude/.credentials.json".to_string())?;
    let client = CLIENT.as_ref().map_err(Clone::clone)?;

    let response = client
        .get("https://api.anthropic.com/api/oauth/usage")
        .bearer_auth(token)
        .header("anthropic-beta", "oauth-2025-04-20")
        .header("anthropic-version", "2023-06-01")
        .timeout(Duration::from_secs(15))
        .send()
        .map_err(|err| format!("could not fetch Claude usage: {err}"))?;

    let status = response.status();
    if !status.is_success() {
        let hint = if status.as_u16() == 401 {
            "; run `claude` to refresh the login"
        } else {
            ""
        };
        return Err(format!("Claude usage request failed with {status}{hint}"));
    }

    let value: Value = response
        .json()
        .map_err(|err| format!("invalid Claude usage response: {err}"))?;
    Ok(parse_claude_usage(&value))
}

/// Checks an OpenRouter key and its Realtime alpha access. Blocks, and returns
/// a line to show that never quotes the key.
pub fn test_openrouter_key(key: &str) -> String {
    let get = |url: &str| {
        let response = CLIENT
            .as_ref()
            .map_err(Clone::clone)?
            .get(url)
            .bearer_auth(key)
            .timeout(Duration::from_secs(10))
            .send()
            .map_err(|err| if err.is_timeout() { "timed out" } else { "request failed" })?;
        Ok::<u16, String>(response.status().as_u16())
    };
    match get("https://openrouter.ai/api/v1/key") {
        Ok(200) => {
            let realtime = get("https://openrouter.ai/api/alpha/realtime/models");
            format!("Key valid · {}", describe_realtime(realtime))
        }
        Ok(401) => "Key rejected (HTTP 401)".to_string(),
        Ok(status) => format!("Could not check the key (HTTP {status})"),
        Err(err) => format!("Could not check the key: {err}"),
    }
}

fn describe_realtime(status: Result<u16, String>) -> String {
    match status {
        Ok(200) => "Realtime alpha: available".to_string(),
        Ok(403) => "Realtime alpha: no access (HTTP 403)".to_string(),
        Ok(status) => format!("Realtime alpha: unknown (HTTP {status})"),
        Err(err) => format!("Realtime alpha: unknown ({err})"),
    }
}

pub(crate) fn parse_claude_usage(value: &Value) -> UsageUpdate {
    let utilization = |key: &str| {
        value
            .get(key)
            .and_then(|window| window.get("utilization"))
            .and_then(Value::as_f64)
            .map(|value| value as f32)
    };
    let reset = |key: &str| {
        value
            .get(key)
            .and_then(|window| window.get("resets_at"))
            .and_then(parse_reset)
    };

    UsageUpdate {
        five_hour_used_pct: utilization("five_hour"),
        five_hour_resets_at: reset("five_hour"),
        seven_day_used_pct: utilization("seven_day"),
        seven_day_resets_at: reset("seven_day"),
        ..Default::default()
    }
}

pub(crate) fn parse_reset(value: &Value) -> Option<u64> {
    if let Some(seconds) = value.as_u64() {
        return Some(seconds);
    }
    let timestamp: jiff::Timestamp = value.as_str()?.parse().ok()?;
    u64::try_from(timestamp.as_second()).ok()
}

fn claude(
    request: &ChatRequest,
    tx: &Sender<LlmEvent>,
    cancel: &Arc<AtomicBool>,
) -> Result<(), LlmError> {
    let system_prompt = SystemPromptFile::write(&request.system)?;
    let mut command = Command::new("claude");
    command.current_dir(&request.cwd);
    crate::herdr::detach(&mut command);

    let (prompt, new_turns): (String, &[ChatTurn]) = match &request.claude {
        Some(session) => {
            command
                .arg(if session.resume { "--resume" } else { "--session-id" })
                .arg(&session.id);
            let skip = if session.resume {
                session.skip.min(request.messages.len())
            } else {
                0
            };
            (
                build_claude_prompt(&request.messages, session),
                &request.messages[skip..],
            )
        }
        None => (build_prompt(request), &request.messages[..]),
    };

    let images: Vec<&ImageAttachment> = new_turns
        .iter()
        .flat_map(|turn| turn.images.iter())
        .collect();

    // Prompts can grow past Linux's 128 KiB argument limit, so they always
    // travel through stdin instead of argv. Images use the same NDJSON input.
    command
        .arg("-p")
        .arg("--input-format")
        .arg("stream-json");
    let stdin_payload = claude_stream_json_input(&prompt, &images);

    command
        .arg("--output-format")
        .arg("stream-json")
        .arg("--verbose")
        .arg("--include-partial-messages")
        .arg("--model")
        .arg(&request.model)
        .arg("--effort")
        .arg(&request.effort)
        // dani runs the tools itself, so the CLI must offer none. `--tools ""`
        // only drops the built-in ones: without the strict flag the user's MCP
        // servers still load, and the model calls those (or a made-up native
        // `bash`) inside the CLI instead of writing `<tool_call>` blocks.
        .arg("--tools")
        .arg("")
        .arg("--strict-mcp-config")
        .arg("--system-prompt-file")
        .arg(system_prompt.path());

    run_json_stream(
        &mut command,
        Some(&stdin_payload),
        tx,
        cancel,
        &mut |value, tx, saw_text| parse_claude_event(value, tx, saw_text),
    )
}

static NEXT_SYSTEM_PROMPT_FILE: AtomicU64 = AtomicU64::new(0);

/// The system prompt handed to `claude --system-prompt-file`, removed with it.
struct SystemPromptFile {
    path: PathBuf,
}

impl SystemPromptFile {
    fn write(prompt: &str) -> Result<Self, LlmError> {
        let dir = std::env::temp_dir();
        for _ in 0..100 {
            let id = NEXT_SYSTEM_PROMPT_FILE.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("dani-system-{}-{id}.md", std::process::id()));
            let mut file = match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => file,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(LlmError::new(
                        ErrorKind::Unknown,
                        format!("could not write system prompt: {err}"),
                    ));
                }
            };
            if let Err(err) = file.write_all(prompt.as_bytes()) {
                let _ = std::fs::remove_file(&path);
                return Err(LlmError::new(
                    ErrorKind::Unknown,
                    format!("could not write system prompt: {err}"),
                ));
            }
            return Ok(Self { path });
        }
        Err(LlmError::new(ErrorKind::Unknown, "could not create a system prompt file"))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SystemPromptFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Builds a single NDJSON user message for `claude -p --input-format stream-json`
/// carrying base64 image blocks before the text prompt. The prompt lives in the
/// message body so its size never reaches argv.
fn claude_stream_json_input(prompt: &str, images: &[&ImageAttachment]) -> String {
    let mut content = Vec::with_capacity(images.len() + 1);
    for img in images {
        content.push(json!({
            "type": "image",
            "source": {
                "type": "base64",
                "media_type": img.mime,
                "data": img.base64_data(),
            }
        }));
    }
    let text = if prompt.trim().is_empty() {
        "Please inspect the attached image(s)."
    } else {
        prompt
    };
    content.push(json!({
        "type": "text",
        "text": text,
    }));

    json!({
        "type": "user",
        "message": {
            "role": "user",
            "content": content,
        }
    })
    .to_string()
}

fn parse_claude_event(
    value: &Value,
    tx: &Sender<LlmEvent>,
    saw_text: &mut bool,
) -> Result<(), LlmError> {
    match value.get("type").and_then(Value::as_str) {
        Some("stream_event") => {
            let event = value.get("event").unwrap_or(value);

            if event.get("type").and_then(Value::as_str) == Some("content_block_delta")
                && let Some(text) = event.pointer("/delta/text").and_then(Value::as_str)
                && !text.is_empty()
            {
                *saw_text = true;
                let _ = tx.send(LlmEvent::Delta(text.to_string()));
            }

            if event.get("type").and_then(Value::as_str) == Some("message_delta")
                && let Some(tokens) = event.pointer("/usage/output_tokens").and_then(Value::as_u64)
            {
                let _ = tx.send(LlmEvent::Usage(UsageUpdate {
                    output_tokens: Some(tokens),
                    ..Default::default()
                }));
            }
        }
        Some("rate_limit_event") => {
            let info = value.get("rate_limit_info").unwrap_or(value);
            let windows = info.get("unifiedWindows");

            let five_hour = windows.and_then(|windows| windows.get("five_hour"));
            let seven_day = windows.and_then(|windows| windows.get("seven_day"));

            let _ = tx.send(LlmEvent::Usage(UsageUpdate {
                five_hour_used_pct: five_hour
                    .and_then(|window| window.get("utilization"))
                    .and_then(Value::as_f64)
                    .map(|value| (value * 100.0) as f32),
                five_hour_resets_at: five_hour
                    .and_then(|window| window.get("resetsAt"))
                    .and_then(Value::as_u64),
                seven_day_used_pct: seven_day
                    .and_then(|window| window.get("utilization"))
                    .and_then(Value::as_f64)
                    .map(|value| (value * 100.0) as f32),
                ..Default::default()
            }));
        }
        Some("result") => {
            if value.get("is_error").and_then(Value::as_bool) == Some(true)
                || value.get("subtype").and_then(Value::as_str) == Some("error_during_execution")
            {
                let message = value
                    .get("result")
                    .and_then(Value::as_str)
                    .unwrap_or("Claude returned an error");
                let kind = classify_json_error(value);
                let kind = if kind == ErrorKind::Unknown {
                    classify_error(message)
                } else {
                    kind
                };
                return Err(LlmError::new(kind, message));
            }

            if let Some(context_used_pct) = claude_context_used(value) {
                let (prompt, cached, output) = claude_call_usage(value);
                let _ = tx.send(LlmEvent::Usage(UsageUpdate {
                    context_used_pct: Some(context_used_pct),
                    context_tokens: claude_tokens(value).map(|(tokens, _)| tokens),
                    prompt_tokens: prompt,
                    cached_tokens: cached,
                    output_tokens: output,
                    claude_total_usd: value.get("total_cost_usd").and_then(Value::as_f64),
                    ..Default::default()
                }));
            }

            if !*saw_text
                && let Some(text) = value.get("result").and_then(Value::as_str)
                && !text.is_empty()
            {
                *saw_text = true;
                let _ = tx.send(LlmEvent::Delta(text.to_string()));
            }
        }
        Some("error") => return Err(json_error(value)),
        _ => {}
    }

    Ok(())
}

fn antigravity(
    request: &ChatRequest,
    tx: &Sender<LlmEvent>,
    cancel: &Arc<AtomicBool>,
) -> Result<(), LlmError> {
    antigravity_with(EnvAgy, request, tx, cancel)
}

/// The `agy` process launcher; tests swap it for a script.
trait AgyLauncher {
    fn spawn(
        &self,
        request: &ChatRequest,
        extra_dirs: &BTreeSet<PathBuf>,
    ) -> Result<AgyProcess, LlmError>;
}

struct EnvAgy;

impl AgyLauncher for EnvAgy {
    fn spawn(
        &self,
        request: &ChatRequest,
        extra_dirs: &BTreeSet<PathBuf>,
    ) -> Result<AgyProcess, LlmError> {
        AgyProcess::spawn(request, extra_dirs)
    }
}

fn antigravity_with(
    launcher: impl AgyLauncher,
    request: &ChatRequest,
    tx: &Sender<LlmEvent>,
    cancel: &Arc<AtomicBool>,
) -> Result<(), LlmError> {
    // Grant workspace read access to parent directories of any attached images
    // (including temporary clipboard files) so `agy`'s multimodal `read_file`
    // tool can inspect them without permission prompts.
    let mut extra_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for turn in &request.messages {
        for img in &turn.images {
            if img.path.exists()
                && let Some(parent) = img.path.parent()
            {
                extra_dirs.insert(parent.to_path_buf());
            }
        }
    }

    if let Some(resume) = &request.antigravity {
        return antigravity_persistent(&launcher, request, resume, &extra_dirs, tx, cancel);
    }

    let prompt = build_prompt_with_history(request);
    antigravity_oneshot(request, &extra_dirs, &prompt, tx, cancel)
}

fn antigravity_oneshot(
    request: &ChatRequest,
    extra_dirs: &BTreeSet<PathBuf>,
    prompt: &str,
    tx: &Sender<LlmEvent>,
    cancel: &Arc<AtomicBool>,
) -> Result<(), LlmError> {
    let mut command = Command::new("agy");
    command.current_dir(&request.cwd);
    crate::herdr::detach(&mut command);
    for dir in extra_dirs {
        command.arg("--add-dir").arg(dir);
    }
    command
        .arg("-p")
        .arg(prompt)
        .arg("--model")
        .arg(&request.model)
        .arg("--output-format")
        .arg("stream-json")
        .arg("--disable-slash-commands");
    if let Some(effort) =
        catalog::supported_effort(request.provider, &request.model, &request.effort)
    {
        command.arg("--effort").arg(effort);
    }

    let mut parser = AgyParser::default();
    let mut finished = false;
    let mut parse = |value: &Value, tx: &Sender<LlmEvent>, saw_text: &mut bool| {
        if finished {
            return Ok(());
        }
        let outcome = parser.handle(value, tx)?;
        *saw_text = parser.saw_text();
        if outcome == AgyTurn::Finished {
            finished = true;
        }
        Ok(())
    };
    run_json_stream(&mut command, None, tx, cancel, &mut parse)
}

fn antigravity_persistent(
    launcher: &impl AgyLauncher,
    request: &ChatRequest,
    resume: &AgyResume,
    extra_dirs: &BTreeSet<PathBuf>,
    tx: &Sender<LlmEvent>,
    cancel: &Arc<AtomicBool>,
) -> Result<(), LlmError> {
    let mut fresh = !resume.resume;
    if !resume.resume {
        resume.handle.replace(None);
    }
    let mut parser = AgyParser::default();
    let mut retried = false;

    loop {
        let mut process = resume.handle.current();
        if let Some(current) = &process {
            let usable = current.alive() && &current.dirs == extra_dirs;
            if !usable {
                resume.handle.replace(None);
                process = None;
            }
        }
        let process = match process {
            Some(process) => process,
            None => {
                fresh = true;
                let spawned = launcher.spawn(request, extra_dirs)?;
                let process = Arc::new(spawned);
                resume.handle.replace(Some(process.clone()));
                process
            }
        };
        let content = if fresh {
            build_prompt_with_history(request)
        } else {
            build_agy_continuation(request, resume.skip)
        };

        let stop = Arc::new(AtomicBool::new(false));
        let watcher = watch_cancel(&process, cancel, &stop);
        let result = process
            .send_turn(&content)
            .map_err(TurnError::retry)
            .and_then(|()| process.read_turn(&mut parser, tx, cancel));
        stop.store(true, Ordering::Relaxed);
        drop(watcher);

        if cancel.load(Ordering::Relaxed) {
            return Ok(());
        }

        match result {
            Ok(()) => return Ok(()),
            Err(err) => {
                if err.retryable && !parser.saw_text() && !retried {
                    resume.handle.replace(None);
                    process.kill();
                    retried = true;
                    fresh = true;
                    parser = AgyParser::default();
                    continue;
                }
                process.kill();
                let stderr = process.stderr_text();
                resume.handle.replace(None);
                let detail = if stderr.trim().is_empty() {
                    String::new()
                } else {
                    format!(": {}", snippet(&stderr))
                };
                return Err(LlmError::new(err.kind, format!("{}{detail}", err.message)));
            }
        }
    }
}

fn watch_cancel(
    process: &Arc<AgyProcess>,
    cancel: &Arc<AtomicBool>,
    stop: &Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    let process = process.clone();
    let cancel = cancel.clone();
    let stop = stop.clone();
    thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            if cancel.load(Ordering::Relaxed) {
                process.kill();
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
    })
}

#[derive(Default)]
struct AgyParser {
    /// Text streamed so far for each step, so a repeated `DONE` delta only
    /// emits the part not seen yet.
    steps: BTreeMap<u64, String>,
    saw_text: bool,
    reported_usage: bool,
}

impl AgyParser {
    fn saw_text(&self) -> bool {
        self.saw_text
    }

    fn handle(&mut self, value: &Value, tx: &Sender<LlmEvent>) -> Result<AgyTurn, LlmError> {
        match value.get("event").and_then(Value::as_str) {
            Some("step_update") => {
                let step = value.get("step_update").unwrap_or(value);
                let index = step.get("step_index").and_then(Value::as_u64).unwrap_or(0);
                let state = step.get("state").and_then(Value::as_str);
                if let Some(text) = step.get("text_delta").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    let seen = self.steps.entry(index).or_default();
                    let delta = if state == Some("DONE") && text.starts_with(seen.as_str()) {
                        text[seen.len()..].to_string()
                    } else {
                        text.to_string()
                    };
                    if !delta.is_empty() {
                        seen.push_str(&delta);
                        self.saw_text = true;
                        let _ = tx.send(LlmEvent::Delta(delta));
                    }
                }
                if state == Some("DONE")
                    && let Some(usage) = step.get("usage")
                    && let Some(update) = agy_usage(usage)
                {
                    self.reported_usage = true;
                    let _ = tx.send(LlmEvent::Usage(update));
                }
            }
            Some("result") => {
                let result = value.get("result").unwrap_or(value);
                if result.get("status").and_then(Value::as_str) != Some("SUCCESS") {
                    let detail = result
                        .get("response")
                        .and_then(Value::as_str)
                        .filter(|text| !text.trim().is_empty())
                        .or_else(|| result.get("error").and_then(Value::as_str))
                        .unwrap_or("Antigravity returned an error");
                    let kind = classify_json_error(result);
                    let kind = if kind == ErrorKind::Unknown {
                        classify_error(detail)
                    } else {
                        kind
                    };
                    return Err(LlmError::new(kind, detail));
                }
                if !self.reported_usage
                    && let Some(usage) = result.get("usage")
                    && let Some(update) = agy_usage(usage)
                {
                    self.reported_usage = true;
                    let _ = tx.send(LlmEvent::Usage(update));
                }
                if !self.saw_text
                    && let Some(text) = result.get("response").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    self.saw_text = true;
                    let _ = tx.send(LlmEvent::Delta(text.to_string()));
                }
                return Ok(AgyTurn::Finished);
            }
            Some("error") => return Err(json_error(value)),
            _ => {}
        }
        Ok(AgyTurn::Continue)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AgyTurn {
    Continue,
    Finished,
}

fn agy_usage(usage: &Value) -> Option<UsageUpdate> {
    let field = |key: &str| usage.get(key).and_then(Value::as_u64);
    let output = field("output_tokens")?;
    let input = field("input_tokens").unwrap_or(0);
    let cache = field("cache_read_tokens").unwrap_or(0);
    let total = input + cache + output;
    Some(UsageUpdate {
        context_tokens: (total > 0).then_some(total),
        prompt_tokens: (input + cache > 0).then_some(input + cache),
        cached_tokens: (cache > 0).then_some(cache),
        output_tokens: Some(output),
        ..Default::default()
    })
}

/// The new turns a persistent `agy` process has not seen yet.
fn build_agy_continuation(request: &ChatRequest, skip: usize) -> String {
    let skip = skip.min(request.messages.len());
    let new = &request.messages[skip..];
    if new.is_empty() {
        return "Respond as the assistant:".to_string();
    }
    let mut prompt = String::from("New messages since your last reply:\n");
    for turn in new {
        push_turn(&mut prompt, turn, true);
    }
    prompt.push_str("Respond as the assistant:");
    prompt
}

fn run_json_stream(
    command: &mut Command,
    stdin_payload: Option<&str>,
    tx: &Sender<LlmEvent>,
    cancel: &Arc<AtomicBool>,
    parser: &mut dyn FnMut(&Value, &Sender<LlmEvent>, &mut bool) -> Result<(), LlmError>,
) -> Result<(), LlmError> {
    let program = command.get_program().to_string_lossy().to_string();
    command
        .stdin(if stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = process::spawn(command).map_err(|err| {
        LlmError::new(ErrorKind::Spawn, format!("could not start {program}: {err}"))
    })?;

    // Write large stream-json payloads (prompts and base64 images) on a dedicated
    // thread and close stdin immediately so the child cannot deadlock on pipe
    // buffers while producing stdout.
    let stdin_writer = stdin_payload.and_then(|payload| {
        let mut stdin = child.stdin.take()?;
        let data = format!("{payload}\n");
        Some(thread::spawn(move || {
            let _ = stdin.write_all(data.as_bytes());
            let _ = stdin.flush();
        }))
    });

    let stderr = child.stderr.take().map(|stderr| {
        thread::spawn(move || {
            let mut buffer = String::new();
            let _ = BufReader::new(stderr).read_to_string(&mut buffer);
            buffer
        })
    });

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("could not read {program} stdout"))?;
    // The CLI may stay silent for a long time, so the kill cannot wait for a line.
    child.kill_on(cancel.clone());
    let reader = BufReader::new(stdout);
    let mut saw_text = false;

    for line in reader.lines() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }

        let line = line.map_err(|err| format!("{program} stream read failed: {err}"))?;
        if line.trim().is_empty() {
            continue;
        }

        let value: Value =
            serde_json::from_str(&line).map_err(|err| format!("invalid {program} event: {err}"))?;
        parser(&value, tx, &mut saw_text)?;
    }

    if cancel.load(Ordering::Relaxed) {
        child.kill();
    }

    if let Some(handle) = stdin_writer {
        let _ = handle.join();
    }

    let status = child
        .wait()
        .map_err(|err| format!("could not wait for {program}: {err}"))?;
    let stderr = stderr
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();

    if !status.success() {
        let detail = stderr.trim();
        let message = format!("{program} exited with {status}: {}", snippet(&stderr));
        let kind = if classify_error(detail) == ErrorKind::Unknown {
            ErrorKind::Endpoint
        } else {
            classify_error(detail)
        };
        return Err(LlmError::new(kind, message));
    }

    Ok(())
}


/// Appends one turn to a plain-text prompt, tagging it with its internal
/// provenance/time metadata when present.
fn push_turn(prompt: &mut String, turn: &ChatTurn, include_image_paths: bool) {
    prompt.push_str(if turn.tool_call_id.is_some() {
        "Tool"
    } else {
        match turn.role {
            TurnRole::User => "User",
            TurnRole::Assistant => "Assistant",
        }
    });
    let meta = turn_meta(turn);
    if !meta.is_empty() {
        prompt.push(' ');
        prompt.push_str(&meta);
    }
    prompt.push_str(": ");
    if !turn.images.is_empty() {
        for img in &turn.images {
            if include_image_paths {
                prompt.push_str(&format!(
                    "[Attached image #{}: {} ({}) — inspect this image file with read_file]\n",
                    img.id,
                    img.path.display(),
                    img.mime,
                ));
            } else {
                prompt.push_str(&format!("[Image #{}]\n", img.id));
            }
        }
    }
    prompt.push_str(&turn.text);
    prompt.push('\n');
}

/// The turns as one plain-text script, for a model that has to read a
/// conversation rather than continue it.
pub fn transcript(turns: &[ChatTurn]) -> String {
    let mut script = String::new();
    for turn in turns {
        push_turn(&mut script, turn, false);
    }
    script
}

/// Prompt for a Claude Code session. A resumed session already holds the
/// earlier turns (and Anthropic's cache of them), so only new turns are sent.
fn build_claude_prompt(turns: &[ChatTurn], session: &ClaudeResume) -> String {
    let skip = if session.resume { session.skip.min(turns.len()) } else { 0 };
    let new = &turns[skip..];

    if let [only] = new
        && only.role == TurnRole::User
    {
        let body = if only.text.is_empty() && !only.images.is_empty() {
            "Please inspect the attached image(s)."
        } else {
            &only.text
        };
        return with_meta(only, body);
    }

    let mut prompt = String::new();
    if session.resume {
        prompt.push_str(
            "Messages since your last reply (assistant lines may come from another model):\n",
        );
    } else {
        prompt.push_str("Conversation:\n");
    }
    for turn in new {
        push_turn(&mut prompt, turn, false);
    }
    if !session.resume {
        prompt.push_str("Assistant:");
    }
    prompt
}

fn build_prompt(request: &ChatRequest) -> String {
    let mut prompt = String::new();
    prompt.push_str(&request.system);
    prompt.push_str("\n\nConversation:\n");

    for turn in &request.messages {
        push_turn(&mut prompt, turn, false);
    }

    prompt.push_str("Assistant:");
    prompt
}

fn build_prompt_with_history(request: &ChatRequest) -> String {
    let mut prompt = String::new();
    prompt.push_str("System instructions:\n");
    prompt.push_str(&request.system);
    prompt.push_str("\n\nConversation:\n");

    for turn in &request.messages {
        push_turn(&mut prompt, turn, true);
    }

    prompt.push_str("Respond as the assistant:");
    prompt
}

fn claude_context_used(value: &Value) -> Option<f32> {
    let (tokens, window) = claude_tokens(value)?;
    if window == 0 {
        return None;
    }

    Some((tokens as f32 / window as f32 * 100.0).clamp(0.0, 100.0))
}

/// Tokens the reply occupied and the model's context window, from a
/// Claude Code `result` event. `modelUsage` adds up every call of a resumed
/// session, so it only supplies the window; the tokens come from the last call.
fn claude_tokens(value: &Value) -> Option<(u64, u64)> {
    let models = value.get("modelUsage")?.as_object()?;
    let window = models
        .values()
        .find_map(|entry| entry.get("contextWindow").and_then(Value::as_u64))?;

    let usage = value.get("usage")?;
    let last = usage
        .get("iterations")
        .and_then(Value::as_array)
        .and_then(|calls| calls.last())
        .unwrap_or(usage);
    let tokens = [
        "input_tokens",
        "cache_read_input_tokens",
        "cache_creation_input_tokens",
        "output_tokens",
    ]
    .iter()
    .filter_map(|key| last.get(*key).and_then(Value::as_u64))
    .sum::<u64>();

    Some((tokens, window))
}

/// Prompt, cached-input and output tokens of the last Claude Code call in a
/// `result` event, when reported.
fn claude_call_usage(value: &Value) -> (Option<u64>, Option<u64>, Option<u64>) {
    let usage = match value.get("usage") {
        Some(usage) => usage,
        None => return (None, None, None),
    };
    let last = usage
        .get("iterations")
        .and_then(Value::as_array)
        .and_then(|calls| calls.last())
        .unwrap_or(usage);
    let field = |key: &str| last.get(key).and_then(Value::as_u64);
    let input = field("input_tokens").unwrap_or(0)
        + field("cache_read_input_tokens").unwrap_or(0)
        + field("cache_creation_input_tokens").unwrap_or(0);
    let cached = field("cache_read_input_tokens").and_then(|n| (n > 0).then_some(n));
    let output = field("output_tokens");
    ((input > 0).then_some(input), cached, output)
}

fn snippet(text: &str) -> String {
    let cleaned = text.trim().replace('\n', " ");
    cleaned.chars().take(800).collect()
}

/// Longest error quoted in a task notice.
const BRIEF_ERROR_CHARS: usize = 160;

/// A short, one-line form of a provider error that is safe to show in a notice:
/// anything that looks like a key, token or address is left out.
pub fn brief_error(text: &str) -> String {
    safe_error(text, BRIEF_ERROR_CHARS)
}

/// `brief_error` with room for `max` characters.
pub fn safe_error(text: &str, max: usize) -> String {
    // Headers go first: their value runs to the end of the line.
    let line = text
        .lines()
        .map(redact_header)
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .map(redact_userinfo)
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>();
    let mut brief = redact_words(&redact_values(&line));
    if brief.chars().count() > max {
        brief = brief.chars().take(max.saturating_sub(1)).collect();
        brief.push('…');
    }
    brief
}

const REDACTED: &str = "[redacted]";

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || "-_.+~@".contains(c)
}

/// The words of `text`, each with the byte offset it starts at.
fn words(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.split(|c| !is_word_char(c))
        .filter(|word| !word.is_empty())
        .map(move |word| (word.as_ptr() as usize - text.as_ptr() as usize, word))
}

/// Where the value assigned by the `:` or `=` after a name starts, if any.
fn assigned_value(after_name: &str) -> Option<usize> {
    let quoting = |c: char| c.is_whitespace() || "\"'\\".contains(c);
    let rest = after_name.trim_start_matches(quoting);
    let rest = rest.strip_prefix([':', '='])?;
    Some(after_name.len() - rest.len())
}

/// Drops all that follows an `Authorization` or `Cookie` header name.
fn redact_header(line: &str) -> String {
    let start = words(line).find_map(|(at, word)| {
        let word_lower = word.to_ascii_lowercase();
        if !(word_lower.ends_with("authorization") || word_lower.ends_with("cookie")) {
            return None;
        }
        let end = at + word.len();
        assigned_value(&line[end..]).map(|value| end + value)
    });
    match start {
        Some(start) => format!("{} {REDACTED}", &line[..start]),
        None => line.to_string(),
    }
}

/// Drops the `user:password` part of a URL.
fn redact_userinfo(token: &str) -> String {
    if let Some((scheme, rest)) = token.split_once("://")
        && let Some((_, host)) = rest.rsplit_once('@')
    {
        return format!("{scheme}://{REDACTED}@{host}");
    }
    token.to_string()
}

/// Drops the whole value of `Bearer` and of anything named like a secret.
fn redact_values(line: &str) -> String {
    let mut out = String::new();
    let mut copied = 0;
    for (at, word) in words(line) {
        if at < copied {
            continue;
        }
        let end = at + word.len();
        let name = word.to_ascii_lowercase();
        let start = if name == "bearer" {
            Some(end)
        } else if ["key", "token", "secret", "password", "passwd"].iter().any(|s| name.ends_with(s)) {
            assigned_value(&line[end..]).map(|value| end + value)
        } else {
            None
        };
        let Some(start) = start else {
            continue;
        };
        let mut value = line[start..].trim_start_matches(|c: char| c.is_whitespace() || c == '\\');
        let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''));
        if quote.is_some() {
            value = &value[1..];
        }
        let from = line.len() - value.len();
        // In a URL query the next parameter is not part of the value.
        let query = line[..at].ends_with(['?', '&']);
        let ends = |c: char| match quote {
            Some(quote) => c == quote,
            None => c.is_whitespace() || (query && c == '&'),
        };
        let mut len = value.find(ends).unwrap_or(value.len());
        // `token: Bearer abc` names the scheme before the secret.
        if quote.is_none()
            && ["bearer", "basic", "token"].iter().any(|s| value[..len].eq_ignore_ascii_case(s))
        {
            let next = value[len..].trim_start();
            len = value.len() - next.len() + next.find(ends).unwrap_or(next.len());
        }
        if len == 0 {
            continue;
        }
        out.push_str(&line[copied..from]);
        out.push_str(REDACTED);
        copied = from + len;
    }
    out.push_str(&line[copied..]);
    out
}

/// Drops the words that give themselves away without a name.
fn redact_words(line: &str) -> String {
    let mut out = String::new();
    let mut copied = 0;
    for (at, word) in words(line).filter(|(_, word)| looks_secret(word)) {
        out.push_str(&line[copied..at]);
        out.push_str(REDACTED);
        copied = at + word.len();
    }
    out.push_str(&line[copied..]);
    out
}

fn looks_secret(word: &str) -> bool {
    let prefixed = ["sk-", "sk_", "ghp_", "gho_", "github_pat_", "AIza", "ya29.", "eyJ", "xox"]
        .iter()
        .any(|prefix| word.starts_with(prefix));
    // Model names are long too, but made of short or unmixed parts.
    let name_like = word.split(['-', '_', '.']).all(|part| {
        part.len() <= 8
            || (part.len() <= 16
                && (part.chars().all(char::is_alphabetic) || part.chars().all(|c| c.is_ascii_digit())))
    });
    let random = !name_like
        && (word.len() >= 40
            || (word.len() >= 24
                && word.chars().any(|c| c.is_ascii_digit())
                && word.chars().any(|c| c.is_ascii_alphabetic())));
    // An address is private even though it is no secret.
    let address = word.find('@').is_some_and(|at| at > 0);
    prefixed || random || address
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #[test]
    fn brief_errors_keep_the_cause_and_hide_secrets() {
        let cause = "could not start claude: Argument list too long (os error 7)";
        assert_eq!(brief_error(cause), cause);
        for (input, secret) in [
            ("Authorization: Bearer abc.def", "abc.def"),
            ("header Bearer hunter2", "hunter2"),
            (r#"{"access_token":"hunter2"}"#, "hunter2"),
            ("request with OPENROUTER_API_KEY=hunter2 failed", "hunter2"),
            ("bad key sk-ant-oat01-abc", "sk-ant"),
            ("got eyJhbGciOiJIUzI1NiJ9.e30.sig", "eyJ"),
            ("opaque 9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c", "9f8a"),
            ("account someone@example.com is limited", "someone"),
        ] {
            let brief = brief_error(input);
            assert!(brief.contains("[redacted]") && !brief.contains(secret), "{brief}");
        }
        for (input, expected) in [
            ("Authorization: Basic dXNlcjpwYXNz", "Authorization: [redacted]"),
            ("Authorization: token hunter2", "Authorization: [redacted]"),
            (
                "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "aws_secret_access_key=[redacted]",
            ),
            ("Bearer abc/def/ghi", "Bearer [redacted]"),
            ("password=hun!ter2", "password=[redacted]"),
            ("Cookie: session=hunter2; other=abc", "Cookie: [redacted]"),
            ("Set-Cookie: a=hunter2\nstatus 401", "Set-Cookie: [redacted] status 401"),
            (r#"{"password":"hun ter/2","code":7}"#, r#"{"password":"[redacted]","code":7}"#),
            ("GET /v1?api_key=ab/cd!e&page=2", "GET /v1?api_key=[redacted]&page=2"),
            ("token: Bearer abc/def failed", "token: [redacted] failed"),
            ("proxy http://me:p/w!d@host:8080 refused", "proxy http://[redacted]@host:8080 refused"),
        ] {
            assert_eq!(brief_error(input), expected);
        }
        for model in [
            "model claude-haiku-4-5-20251001-preview not found",
            "model deepseek-v4.1-flash-thinking-20261201 not found",
        ] {
            assert_eq!(brief_error(model), model);
        }
        let long = brief_error(&"claude exited\\nwith a long story ".repeat(50));
        assert_eq!(long.chars().count(), BRIEF_ERROR_CHARS);
        assert!(!long.contains('\n'));
    }

    #[test]
    fn realtime_access_is_described_by_status() {
        assert!(super::describe_realtime(Ok(200)).ends_with("available"));
        assert!(super::describe_realtime(Ok(403)).contains("no access"));
        assert!(super::describe_realtime(Ok(500)).contains("unknown"));
    }

    use super::*;

    #[test]
    fn provider_errors_are_classified_for_fallback() {
        for (message, kind) in [
            ("insufficient balance", ErrorKind::Credits),
            ("HTTP 429 Too Many Requests", ErrorKind::RateLimit),
            ("401 Unauthorized", ErrorKind::Auth),
            ("API key not found", ErrorKind::Credentials),
            ("connection reset by peer", ErrorKind::Network),
            ("request timed out", ErrorKind::Timeout),
            ("502 Bad Gateway", ErrorKind::Server),
            ("context length exceeded", ErrorKind::ContextLength),
            ("invalid request body", ErrorKind::InvalidRequest),
            ("user cancelled", ErrorKind::Cancelled),
        ] {
            let found = classify_error(message);
            assert_eq!(found, kind, "{message}");
            assert_eq!(
                found.can_fallback(),
                !matches!(
                    kind,
                    ErrorKind::ContextLength | ErrorKind::InvalidRequest | ErrorKind::Cancelled
                ),
                "{message}"
            );
        }
        assert_eq!(classify_http_status(429, r#"{"error":{"code":"insufficient_quota"}}"#), ErrorKind::Credits);
        assert_eq!(classify_http_status(400, "maximum context length exceeded"), ErrorKind::ContextLength);
        assert_eq!(classify_http_status(503, "overloaded"), ErrorKind::Server);
        let quota = json!({"error": {"type": "insufficient_quota", "message": "You exceeded your quota"}});
        assert_eq!(json_error(&quota).kind, ErrorKind::Credits);
        let context = json!({"error": {"code": "context_length_exceeded", "message": "too long"}});
        assert_eq!(json_error(&context).kind, ErrorKind::ContextLength);

        // Claude Code reports exhausted prepaid credit as an HTTP 400
        // invalid_request_error; the account problem must still win.
        let claude_credit = r#"API Error: 400 {"type":"error","error":{"type":"invalid_request_error","message":"Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits."}}"#;
        assert_eq!(classify_error(claude_credit), ErrorKind::Credits);
        assert!(classify_error(claude_credit).can_fallback());
        assert_eq!(classify_http_status(400, claude_credit), ErrorKind::Credits);
        let payload: Value = serde_json::from_str(
            r#"{"type":"error","error":{"type":"invalid_request_error","message":"Your credit balance is too low to access the Anthropic API."}}"#,
        )
        .unwrap();
        assert_eq!(classify_json_error(payload.get("error").unwrap()), ErrorKind::Credits);
        for body in ["insufficient balance", "quota exceeded", "usage limit reached"] {
            let kind = classify_http_status(400, body);
            assert_eq!(kind, if body == "usage limit reached" { ErrorKind::SubscriptionLimit } else { ErrorKind::Credits }, "{body}");
            assert!(kind.can_fallback(), "{body}");
        }
    }

    #[test]
    fn opencode_usage_maps_tokens_and_list_cost() {
        let usage = serde_json::json!({
            "prompt_tokens": 32,
            "completion_tokens": 16,
            "total_tokens": 48,
            "prompt_tokens_details": {"cached_tokens": 0},
            "cost": 0,
            "opencode": {"list_cost": 0.0000144}
        });

        let update = openai_usage(&usage, "deepseek-v4.1-flash").unwrap();
        assert_eq!(update.context_tokens, Some(48));
        assert_eq!(update.cost_usd, Some(0.0000144));
        // 48 of a 1M window rounds to zero percent; it is still reported.
        assert!(update.context_used_pct.is_some());

        // Without OpenCode's billing block the catalog price is used instead.
        let plain = serde_json::json!({"prompt_tokens": 1_000_000, "completion_tokens": 0});
        let update = openai_usage(&plain, "deepseek-v4.1-flash").unwrap();
        assert_eq!(update.context_used_pct, Some(100.0));
        assert!((update.cost_usd.unwrap() - 0.15).abs() < 1e-9);
    }

    #[test]
    fn provenance_and_time_tags_are_injected_for_models_only() {
        let user = ChatTurn {
            role: TurnRole::User,
            text: "hi".to_string(),
            images: Vec::new(),
            reasoning: String::new(),
            native: None,
            tool_call_id: None,
            at: Some("2026-12-10 09:35:12 -03:00".to_string()),
            by: None,
        };
        let value = openai_message(&user);
        assert_eq!(
            value["content"],
            "[user · 2026-12-10 09:35:12 -03:00]\nhi"
        );

        let assistant = ChatTurn {
            role: TurnRole::Assistant,
            text: "hello".to_string(),
            images: Vec::new(),
            reasoning: String::new(),
            native: None,
            tool_call_id: None,
            at: Some("2026-12-10 09:36:00 -03:00".to_string()),
            by: Some("Claude (claude-sonnet-5-5)".to_string()),
        };
        let value = openai_message(&assistant);
        assert_eq!(
            value["content"],
            "[assistant by Claude (claude-sonnet-5-5) at 2026-12-10 09:36:00 -03:00]\nhello"
        );

        let mut prompt = String::new();
        push_turn(&mut prompt, &assistant, false);
        assert_eq!(
            prompt,
            "Assistant [assistant by Claude (claude-sonnet-5-5) at 2026-12-10 09:36:00 -03:00]: hello\n"
        );
    }

    #[test]
    fn images_serialize_for_openai_claude_and_antigravity() {
        let img = ImageAttachment {
            id: 1,
            label: "shot.png".to_string(),
            path: PathBuf::from("/tmp/shot.png"),
            mime: "image/png".to_string(),
            bytes: b"\x89PNG\r\n\x1a\n".to_vec().into(),
            dimensions: Some((1, 1)),
            temporary: false,
        };

        let turn = ChatTurn {
            role: TurnRole::User,
            text: "describe this".to_string(),
            images: vec![img.clone()],
            reasoning: String::new(),
            native: None,
            tool_call_id: None,
            at: None,
            by: None,
        };

        // OpenCode Go / OpenAI multimodal content array.
        let openai = openai_message(&turn);
        assert_eq!(openai["content"][0]["type"], "image_url");
        assert!(
            openai["content"][0]["image_url"]["url"]
                .as_str()
                .unwrap()
                .starts_with("data:image/png;base64,")
        );
        assert_eq!(openai["content"][1]["type"], "text");
        assert_eq!(openai["content"][1]["text"], "describe this");

        // Claude stream-json NDJSON input.
        let claude_json: Value =
            serde_json::from_str(&claude_stream_json_input("describe this", &[&img])).unwrap();
        assert_eq!(claude_json["type"], "user");
        assert_eq!(claude_json["message"]["content"][0]["type"], "image");
        assert_eq!(
            claude_json["message"]["content"][0]["source"]["media_type"],
            "image/png"
        );
        assert_eq!(
            claude_json["message"]["content"][1]["text"],
            "describe this"
        );

        // Antigravity prompt carries file path instruction for read_file.
        let mut agy_prompt = String::new();
        push_turn(&mut agy_prompt, &turn, true);
        assert!(agy_prompt.contains("/tmp/shot.png"));
        assert!(agy_prompt.contains("read_file"));
    }

    #[test]
    fn claude_stream_json_carries_text_without_images() {
        let prompt = "x".repeat(200_000);
        let value: Value = serde_json::from_str(&claude_stream_json_input(&prompt, &[])).unwrap();
        assert_eq!(value["type"], "user");
        assert_eq!(value["message"]["role"], "user");
        let content = value["message"]["content"].as_array().unwrap();
        assert_eq!(content.len(), 1);
        assert_eq!(content[0]["type"], "text");
        assert_eq!(content[0]["text"], prompt);
    }

    #[test]
    fn system_prompt_file_is_private_and_removed_on_drop() {
        use std::os::unix::fs::MetadataExt;

        let prompt = "system prompt ".repeat(20_000);
        let path = {
            let file = SystemPromptFile::write(&prompt).unwrap();
            let path = file.path().to_path_buf();
            let text = std::fs::read_to_string(&path).unwrap();
            assert_eq!(text, prompt);
            assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
            path
        };
        assert!(!path.exists());
    }

    #[test]
    fn claude_context_counts_the_last_call_not_the_whole_session() {
        let result = json!({
            "usage": {
                "input_tokens": 4, "cache_read_input_tokens": 300_000,
                "cache_creation_input_tokens": 0, "output_tokens": 200,
                "iterations": [
                    {"input_tokens": 2, "cache_read_input_tokens": 100_000, "output_tokens": 100},
                    {"input_tokens": 2, "cache_read_input_tokens": 199_898, "output_tokens": 100},
                ],
            },
            "modelUsage": {"claude-sonnet-5-6": {
                "inputTokens": 20, "cacheReadInputTokens": 5_000_000, "contextWindow": 1_000_000,
            }},
        });
        assert_eq!(claude_tokens(&result), Some((200_000, 1_000_000)));
        assert_eq!(claude_context_used(&result), Some(20.0));
    }

    #[test]
    fn claude_oauth_usage_maps_windows_and_reset_times() {
        let value = serde_json::json!({
            "five_hour": {
                "utilization": 34.5,
                "resets_at": "2026-12-21T18:00:00.000000+00:00"
            },
            "seven_day": {
                "utilization": 12.0,
                "resets_at": "2026-12-28T00:00:00Z"
            }
        });

        let update = parse_claude_usage(&value);
        assert_eq!(update.five_hour_used_pct, Some(34.5));
        assert_eq!(update.five_hour_resets_at, Some(1_797_876_000));
        assert_eq!(update.seven_day_used_pct, Some(12.0));
        assert_eq!(update.seven_day_resets_at, Some(1_798_416_000));
    }

    #[test]
    fn a_request_without_tools_names_none() {
        let mut request = agy_request(std::env::temp_dir(), vec![user_turn("hi")], None);
        request.tools = Some(Vec::new());
        let body = opencode_body(&request);
        assert!(body.get("tools").is_none() && body.get("parallel_tool_calls").is_none());
        request.tools = None;
        assert!(!opencode_body(&request)["tools"].as_array().unwrap().is_empty());
    }

    #[test]
    fn native_call_and_result_map_to_openai_messages() {
        let call = ChatTurn {
            role: TurnRole::Assistant,
            text: "ignored".to_string(),
            images: Vec::new(),
            reasoning: String::new(),
            native: Some(NativeReply {
                prose: "Looking.".to_string(),
                calls: vec![NativeCall {
                    id: "call_3".to_string(),
                    name: "bash".to_string(),
                    arguments: "{\"command\":\"ls\"}".to_string(),
                }],
            }),
            tool_call_id: None,
            at: None,
            by: None,
        };
        let value = openai_message(&call);
        assert_eq!(value["tool_calls"][0]["id"], "call_3");
        assert_eq!(value["tool_calls"][0]["function"]["name"], "bash");
        assert_eq!(value["content"], "Looking.");

        let result = ChatTurn {
            role: TurnRole::User,
            text: "Tool result:\nexit 0".to_string(),
            images: Vec::new(),
            reasoning: String::new(),
            native: None,
            tool_call_id: Some("call_3".to_string()),
            at: None,
            by: None,
        };
        let value = openai_message(&result);
        assert_eq!(value["role"], "tool");
        assert_eq!(value["tool_call_id"], "call_3");
        assert_eq!(value["content"], "exit 0");
    }

    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    fn user_turn(text: &str) -> ChatTurn {
        ChatTurn {
            role: TurnRole::User,
            text: text.to_string(),
            images: Vec::new(),
            reasoning: String::new(),
            native: None,
            tool_call_id: None,
            at: None,
            by: None,
        }
    }

    fn agy_request(
        cwd: PathBuf,
        messages: Vec<ChatTurn>,
        antigravity: Option<AgyResume>,
    ) -> ChatRequest {
        ChatRequest {
            provider: ProviderId::Antigravity,
            model: "test-model".to_string(),
            effort: "medium".to_string(),
            system: "SYSTEM-MARK".to_string(),
            messages,
            tools: None,
            cwd,
            session: String::new(),
            claude: None,
            antigravity,
        }
    }

    fn agy_events(events: &[LlmEvent]) -> (String, Vec<UsageUpdate>) {
        let mut text = String::new();
        let mut usage = Vec::new();
        for event in events {
            match event {
                LlmEvent::Delta(delta) => text.push_str(delta),
                LlmEvent::Usage(update) => usage.push(update.clone()),
                _ => {}
            }
        }
        (text, usage)
    }

    fn parser_events(
        parser: &mut AgyParser,
        events: &[Value],
    ) -> Result<Vec<LlmEvent>, String> {
        let (tx, rx) = std::sync::mpsc::channel();
        for event in events {
            parser.handle(event, &tx).map_err(|err| err.message)?;
        }
        drop(tx);
        Ok(rx.try_iter().collect())
    }

    fn step(index: u64, state: &str, text: &str) -> Value {
        json!({
            "event": "step_update",
            "step_update": {
                "step_index": index,
                "state": state,
                "step_type": "agent_response",
                "text_delta": text,
            },
        })
    }

    fn result(response: &str) -> Value {
        json!({
            "event": "result",
            "result": {"status": "SUCCESS", "response": response},
        })
    }

    #[test]
    fn agy_parser_handles_deltas_cumulative_done_and_multiple_steps() {
        let mut parser = AgyParser::default();
        let events = parser_events(
            &mut parser,
            &[
                step(1, "ACTIVE", "Hel"),
                step(1, "ACTIVE", "lo"),
                step(1, "DONE", "Hello"),
                result("Hello"),
            ],
        )
        .unwrap();
        assert_eq!(agy_events(&events).0, "Hello");

        let mut parser = AgyParser::default();
        let events = parser_events(
            &mut parser,
            &[
                step(1, "ACTIVE", "hi"),
                step(1, "DONE", "hi\n"),
                result("hi\n"),
            ],
        )
        .unwrap();
        assert_eq!(agy_events(&events).0, "hi\n");

        let mut parser = AgyParser::default();
        let events = parser_events(
            &mut parser,
            &[
                step(1, "ACTIVE", "one"),
                step(2, "ACTIVE", "two"),
                step(1, "DONE", "one"),
                step(2, "DONE", "two"),
                result("onetwo"),
            ],
        )
        .unwrap();
        assert_eq!(agy_events(&events).0, "onetwo");
    }

    #[test]
    fn agy_parser_falls_back_to_result_and_reports_empty_replies() {
        let mut parser = AgyParser::default();
        let events = parser_events(&mut parser, &[result("fallback")]).unwrap();
        assert_eq!(agy_events(&events).0, "fallback");

        let mut parser = AgyParser::default();
        let events = parser_events(
            &mut parser,
            &[step(1, "DONE", ""), result("")],
        )
        .unwrap();
        assert_eq!(agy_events(&events).0, "");
        assert!(!parser.saw_text());
    }

    #[test]
    fn agy_parser_reports_usage_once_per_turn() {
        let mut parser = AgyParser::default();
        let events = parser_events(
            &mut parser,
            &[
                json!({
                    "event": "step_update",
                    "step_update": {
                        "step_index": 1,
                        "state": "DONE",
                        "text_delta": "ok",
                        "usage": {
                            "input_tokens": 10, "output_tokens": 2,
                            "thinking_tokens": 1, "cache_read_tokens": 5, "total_tokens": 12,
                        },
                    },
                }),
                json!({
                    "event": "result",
                    "result": {
                        "status": "SUCCESS", "response": "ok",
                        "usage": {
                            "input_tokens": 100, "output_tokens": 20,
                            "thinking_tokens": 0, "cache_read_tokens": 0, "total_tokens": 120,
                        },
                    },
                }),
            ],
        )
        .unwrap();
        let usage = agy_events(&events).1;
        assert_eq!(usage.len(), 1);
        assert_eq!(usage[0].output_tokens, Some(2));
        assert_eq!(usage[0].context_tokens, Some(17));

        let mut parser = AgyParser::default();
        let events = parser_events(
            &mut parser,
            &[json!({
                "event": "result",
                "result": {
                    "status": "SUCCESS", "response": "ok",
                    "usage": {
                        "input_tokens": 100, "output_tokens": 20,
                        "thinking_tokens": 0, "cache_read_tokens": 5, "total_tokens": 120,
                    },
                },
            })],
        )
        .unwrap();
        let usage = agy_events(&events).1;
        assert_eq!(usage.len(), 1);
        assert_eq!(usage[0].output_tokens, Some(20));
        assert_eq!(usage[0].context_tokens, Some(125));
    }

    #[test]
    fn agy_parser_reports_errors() {
        let mut parser = AgyParser::default();
        let err = parser_events(
            &mut parser,
            &[json!({"event": "result", "result": {
                "status": "ERROR", "response": "model unavailable",
            }})],
        )
        .unwrap_err();
        assert_eq!(err, "model unavailable");
    }

    struct ScriptAgy(PathBuf);

    impl AgyLauncher for ScriptAgy {
        fn spawn(
            &self,
            request: &ChatRequest,
            extra_dirs: &BTreeSet<PathBuf>,
        ) -> Result<AgyProcess, LlmError> {
            AgyProcess::spawn_program(self.0.to_str().unwrap(), request, extra_dirs)
        }
    }

    fn script_file(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        // Write from a child process: a writable file descriptor in the test
        // process can be inherited by a child forked in another test thread,
        // keeping the script "busy" until that child execs.
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(r#"cat > "$1""#)
            .arg("sh")
            .arg(&path)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(body.as_bytes()).unwrap();
        assert!(child.wait().unwrap().success());
        let mut mode = std::fs::metadata(&path).unwrap().permissions();
        mode.set_mode(0o755);
        std::fs::set_permissions(&path, mode).unwrap();
        path
    }

    fn fake_agy(dir: &Path, label: &str, exit_after_turn: bool) -> (PathBuf, PathBuf, PathBuf) {
        let spawns = dir.join(format!("{label}-spawns"));
        let log = dir.join(format!("{label}-log"));
        let exit = if exit_after_turn { "  exit 0\n" } else { "" };
        let body = format!(
            "#!/bin/sh\n\
             printf 'x\\n' >> '{spawns}'\n\
             while IFS= read -r line; do\n\
               printf '%s\\n' \"$line\" >> '{log}'\n\
               case \"$line\" in\n\
                 *SYSTEM-MARK*) body=full;;\n\
                 *) body=new;;\n\
               esac\n\
               printf '{{\"event\":\"step_update\",\"step_update\":{{\"step_index\":1,\"state\":\"ACTIVE\",\"step_type\":\"agent_response\",\"text_delta\":\"%s\"}}}}\\n' \"$body\"\n\
               printf '{{\"event\":\"step_update\",\"step_update\":{{\"step_index\":1,\"state\":\"DONE\",\"step_type\":\"agent_response\",\"text_delta\":\"%s\",\"usage\":{{\"input_tokens\":10,\"output_tokens\":2,\"cache_read_tokens\":5,\"total_tokens\":12}}}}}}\\n' \"$body\"\n\
               printf '{{\"event\":\"result\",\"result\":{{\"status\":\"SUCCESS\",\"response\":\"%s\",\"usage\":{{\"input_tokens\":10,\"output_tokens\":2,\"cache_read_tokens\":5,\"total_tokens\":12}}}}}}\\n' \"$body\"\n\
             {exit}\
             done\n",
            spawns = spawns.display(),
            log = log.display(),
        );
        let script = script_file(dir, &format!("{label}.sh"), &body);
        (script, spawns, log)
    }

    fn run_agy_turn(
        script: &Path,
        request: &ChatRequest,
    ) -> Result<(String, Vec<UsageUpdate>), String> {
        let (tx, rx) = std::sync::mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        antigravity_with(ScriptAgy(script.to_path_buf()), request, &tx, &cancel)
            .map_err(|err| err.message)?;
        drop(tx);
        let events: Vec<LlmEvent> = rx.try_iter().collect();
        Ok(agy_events(&events))
    }

    #[test]
    fn persistent_agy_reuses_one_process_and_sends_only_new_turns() {
        let dir = std::env::temp_dir().join(format!("dani-agy-reuse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (script, spawns, log) = fake_agy(&dir, "reuse", false);
        let handle = AgyHandle::new();

        let first = agy_request(
            dir.clone(),
            vec![user_turn("first question")],
            Some(AgyResume { handle: handle.clone(), resume: false, skip: 0 }),
        );
        let (text, usage) = run_agy_turn(&script, &first).unwrap();
        assert_eq!(text, "full");
        assert_eq!(usage[0].output_tokens, Some(2));

        let second = agy_request(
            dir.clone(),
            vec![user_turn("first question"), user_turn("second question")],
            Some(AgyResume { handle: handle.clone(), resume: true, skip: 1 }),
        );
        let (text, _) = run_agy_turn(&script, &second).unwrap();
        assert_eq!(text, "new");

        assert_eq!(std::fs::read_to_string(&spawns).unwrap().lines().count(), 1);
        let log = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("SYSTEM-MARK"), "{}", lines[0]);
        assert!(!lines[1].contains("SYSTEM-MARK"), "{}", lines[1]);
        assert!(lines[1].contains("second question"), "{}", lines[1]);

        handle.kill();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persistent_agy_restarts_and_replays_full_history_after_a_crash() {
        let dir = std::env::temp_dir().join(format!("dani-agy-restart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (script, spawns, log) = fake_agy(&dir, "restart", true);
        let handle = AgyHandle::new();

        let first = agy_request(
            dir.clone(),
            vec![user_turn("first question")],
            Some(AgyResume { handle: handle.clone(), resume: false, skip: 0 }),
        );
        assert_eq!(run_agy_turn(&script, &first).unwrap().0, "full");

        let second = agy_request(
            dir.clone(),
            vec![user_turn("first question"), user_turn("second question")],
            Some(AgyResume { handle: handle.clone(), resume: true, skip: 1 }),
        );
        assert_eq!(run_agy_turn(&script, &second).unwrap().0, "full");

        assert_eq!(std::fs::read_to_string(&spawns).unwrap().lines().count(), 2);
        let log = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[1].contains("SYSTEM-MARK"), "{}", lines[1]);

        handle.kill();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
