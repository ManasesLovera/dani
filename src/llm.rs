use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::blocking::{Client, Response};
use serde_json::{Value, json};

use crate::auth;
use crate::catalog::ProviderId;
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
    /// Assistant prose with the call block removed.
    pub prose: String,
}

#[derive(Debug, Clone)]
pub struct ChatTurn {
    pub role: TurnRole,
    pub text: String,
    /// Set on assistant turns that ended in a tool call.
    pub native: Option<NativeCall>,
    /// Set on tool-result turns: the id of the call being answered.
    pub tool_call_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ChatRequest {
    pub provider: ProviderId,
    pub model: String,
    pub effort: String,
    pub system: String,
    pub messages: Vec<ChatTurn>,
    /// Claude Code session to reuse so Anthropic's prompt cache keeps working.
    pub claude: Option<ClaudeResume>,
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

#[derive(Debug, Clone)]
pub struct UsageUpdate {
    pub context_used_pct: Option<f32>,
    pub five_hour_used_pct: Option<f32>,
    pub five_hour_resets_at: Option<u64>,
    pub seven_day_used_pct: Option<f32>,
}

#[derive(Debug, Clone)]
pub enum LlmEvent {
    Delta(String),
    Usage(UsageUpdate),
    ToolCall { name: String, arguments: String },
    Error(String),
    Done,
}

pub fn run(request: ChatRequest, tx: Sender<LlmEvent>, cancel: Arc<AtomicBool>) {
    let result = match request.provider {
        ProviderId::OpencodeGo => opencode_go(&request, &tx, &cancel),
        ProviderId::Claude => claude(&request, &tx, &cancel),
        ProviderId::Antigravity => antigravity(&request, &tx, &cancel),
    };

    if let Err(err) = result {
        let _ = tx.send(LlmEvent::Error(err));
    }
    let _ = tx.send(LlmEvent::Done);
}

fn client() -> Result<Client, String> {
    Client::builder()
        .timeout(Duration::from_secs(180))
        .connect_timeout(Duration::from_secs(30))
        .build()
        .map_err(|err| format!("could not build HTTP client: {err}"))
}

fn opencode_go(
    request: &ChatRequest,
    tx: &Sender<LlmEvent>,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let key = auth::opencode_go_key().ok_or_else(|| {
        "OpenCode Go API key not found in ~/.local/share/opencode/auth.json".to_string()
    })?;
    let client = client()?;
    let session = format!("dani-{}-{}", std::process::id(), now_ms());

    let mut messages = vec![json!({"role": "system", "content": request.system})];
    for turn in &request.messages {
        messages.push(openai_message(turn));
    }

    let body = json!({
        "model": request.model,
        "messages": messages,
        "tools": tools::schemas(),
        "parallel_tool_calls": false,
        "max_tokens": 8192,
        "stream": true,
    });

    let urls = [
        "https://opencode.ai/inference/go/openai/v1/chat/completions",
        "https://opencode.ai/zen/go/v1/chat/completions",
    ];
    let mut last_error = String::new();

    for url in urls {
        let response = client
            .post(url)
            .bearer_auth(&key)
            .header("User-Agent", format!("dani/{}", env!("CARGO_PKG_VERSION")))
            .header("x-opencode-session", &session)
            .json(&body)
            .send()
            .map_err(|err| format!("OpenCode Go request failed: {err}"))?;

        if response.status().is_success() {
            return read_openai_sse(response, tx, cancel);
        }

        let status = response.status();
        let detail = response.text().unwrap_or_default();
        last_error = format!("OpenCode Go returned HTTP {status}: {}", snippet(&detail));

        if status.as_u16() != 404 && status.as_u16() != 405 {
            return Err(last_error);
        }
    }

    Err(last_error)
}

fn openai_message(turn: &ChatTurn) -> Value {
    if let Some(id) = &turn.tool_call_id {
        let content = turn.text.strip_prefix("Tool result:\n").unwrap_or(&turn.text);
        return json!({"role": "tool", "tool_call_id": id, "content": content});
    }

    if let Some(call) = &turn.native {
        return json!({
            "role": "assistant",
            "content": call.prose,
            "tool_calls": [{
                "id": call.id,
                "type": "function",
                "function": {"name": call.name, "arguments": call.arguments},
            }],
        });
    }

    json!({
        "role": match turn.role {
            TurnRole::User => "user",
            TurnRole::Assistant => "assistant",
        },
        "content": turn.text,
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
    tx: &Sender<LlmEvent>,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let reader = BufReader::new(response);
    let mut calls: std::collections::BTreeMap<u64, ToolCallAcc> = Default::default();

    for line in reader.lines() {
        if cancel.load(Ordering::Relaxed) {
            return Ok(());
        }

        let line = line.map_err(|err| format!("OpenCode Go stream read failed: {err}"))?;
        let Some(data) = line.strip_prefix("data:") else {
            continue;
        };
        let data = data.trim();
        if data.is_empty() {
            continue;
        }
        if data == "[DONE]" {
            break;
        }

        let value: Value = serde_json::from_str(data)
            .map_err(|err| format!("invalid OpenCode Go event: {err}"))?;

        if let Some(error) = value.get("error") {
            return Err(error_message(error));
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

        if let Some(text) = value
            .pointer("/choices/0/delta/content")
            .and_then(Value::as_str)
            && !text.is_empty()
            && tx.send(LlmEvent::Delta(text.to_string())).is_err()
        {
            return Ok(());
        }
    }

    // One call per turn: the app runs it, then asks the model to continue.
    if let Some(call) = calls.into_values().find(|call| !call.name.is_empty()) {
        let _ = tx.send(LlmEvent::ToolCall {
            name: call.name,
            arguments: call.arguments,
        });
    }

    Ok(())
}

fn claude(
    request: &ChatRequest,
    tx: &Sender<LlmEvent>,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let mut command = Command::new("claude");

    let prompt = match &request.claude {
        Some(session) => {
            command
                .arg(if session.resume { "--resume" } else { "--session-id" })
                .arg(&session.id);
            build_claude_prompt(&request.messages, session)
        }
        None => build_prompt(request),
    };

    command
        .arg("-p")
        .arg(&prompt)
        .arg("--output-format")
        .arg("stream-json")
        .arg("--verbose")
        .arg("--include-partial-messages")
        .arg("--model")
        .arg(&request.model)
        .arg("--effort")
        .arg(&request.effort)
        .arg("--tools")
        .arg("")
        .arg("--system-prompt")
        .arg(&request.system);

    run_json_stream(&mut command, tx, cancel, parse_claude_event)
}

fn parse_claude_event(
    value: &Value,
    tx: &Sender<LlmEvent>,
    saw_text: &mut bool,
) -> Result<(), String> {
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
        }
        Some("rate_limit_event") => {
            let info = value.get("rate_limit_info").unwrap_or(value);
            let windows = info.get("unifiedWindows");

            let five_hour = windows.and_then(|windows| windows.get("five_hour"));
            let seven_day = windows.and_then(|windows| windows.get("seven_day"));

            let _ = tx.send(LlmEvent::Usage(UsageUpdate {
                context_used_pct: None,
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
            }));
        }
        Some("result") => {
            if value.get("is_error").and_then(Value::as_bool) == Some(true)
                || value.get("subtype").and_then(Value::as_str) == Some("error_during_execution")
            {
                return Err(value
                    .get("result")
                    .and_then(Value::as_str)
                    .unwrap_or("Claude returned an error")
                    .to_string());
            }

            if let Some(context_used_pct) = claude_context_used(value) {
                let _ = tx.send(LlmEvent::Usage(UsageUpdate {
                    context_used_pct: Some(context_used_pct),
                    five_hour_used_pct: None,
                    five_hour_resets_at: None,
                    seven_day_used_pct: None,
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
        Some("error") => return Err(error_message(value)),
        _ => {}
    }

    Ok(())
}

fn antigravity(
    request: &ChatRequest,
    tx: &Sender<LlmEvent>,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let prompt = build_prompt_with_history(request);
    let mut command = Command::new("agy");

    command
        .arg("-p")
        .arg(&prompt)
        .arg("--model")
        .arg(&request.model)
        .arg("--effort")
        .arg(&request.effort)
        .arg("--output-format")
        .arg("stream-json");

    run_json_stream(&mut command, tx, cancel, parse_agy_event)
}

fn parse_agy_event(
    value: &Value,
    tx: &Sender<LlmEvent>,
    saw_text: &mut bool,
) -> Result<(), String> {
    match value.get("event").and_then(Value::as_str) {
        Some("step_update") => {
            if let Some(text) = value
                .pointer("/step_update/text_delta")
                .and_then(Value::as_str)
                && !text.is_empty()
            {
                *saw_text = true;
                let _ = tx.send(LlmEvent::Delta(text.to_string()));
            }
        }
        Some("result") => {
            let status = value.pointer("/result/status").and_then(Value::as_str);
            if status != Some("SUCCESS") {
                return Err(value
                    .pointer("/result/response")
                    .and_then(Value::as_str)
                    .unwrap_or("Antigravity returned an error")
                    .to_string());
            }

            if !*saw_text
                && let Some(text) = value.pointer("/result/response").and_then(Value::as_str)
                && !text.is_empty()
            {
                *saw_text = true;
                let _ = tx.send(LlmEvent::Delta(text.to_string()));
            }
        }
        Some("error") => return Err(error_message(value)),
        _ => {}
    }

    Ok(())
}

fn run_json_stream(
    command: &mut Command,
    tx: &Sender<LlmEvent>,
    cancel: &AtomicBool,
    parser: fn(&Value, &Sender<LlmEvent>, &mut bool) -> Result<(), String>,
) -> Result<(), String> {
    let program = command.get_program().to_string_lossy().to_string();
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = command
        .spawn()
        .map_err(|err| format!("could not start {program}: {err}"))?;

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
    let reader = BufReader::new(stdout);
    let mut saw_text = false;

    for line in reader.lines() {
        if cancel.load(Ordering::Relaxed) {
            let _ = child.kill();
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
        let _ = child.kill();
    }

    let status = child
        .wait()
        .map_err(|err| format!("could not wait for {program}: {err}"))?;
    let stderr = stderr
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();

    if !status.success() {
        return Err(format!(
            "{program} exited with {status}: {}",
            snippet(&stderr)
        ));
    }

    Ok(())
}

/// Prompt for a Claude Code session. A resumed session already holds the
/// earlier turns (and Anthropic's cache of them), so only new turns are sent.
fn build_claude_prompt(turns: &[ChatTurn], session: &ClaudeResume) -> String {
    let skip = if session.resume { session.skip.min(turns.len()) } else { 0 };
    let new = &turns[skip..];

    if let [only] = new
        && only.role == TurnRole::User
    {
        return only.text.clone();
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
        prompt.push_str(match turn.role {
            TurnRole::User => "User: ",
            TurnRole::Assistant => "Assistant: ",
        });
        prompt.push_str(&turn.text);
        prompt.push('\n');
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
        prompt.push_str(match turn.role {
            TurnRole::User => "User: ",
            TurnRole::Assistant => "Assistant: ",
        });
        prompt.push_str(&turn.text);
        prompt.push('\n');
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
        prompt.push_str(match turn.role {
            TurnRole::User => "User: ",
            TurnRole::Assistant => "Assistant: ",
        });
        prompt.push_str(&turn.text);
        prompt.push('\n');
    }

    prompt.push_str("Respond as the assistant:");
    prompt
}

fn claude_context_used(value: &Value) -> Option<f32> {
    let usage = value.get("modelUsage")?.as_object()?;
    let entry = usage.values().next()?;

    let window = entry.get("contextWindow").and_then(Value::as_u64)? as f32;
    if window <= 0.0 {
        return None;
    }

    let tokens = [
        "inputTokens",
        "cacheReadInputTokens",
        "cacheCreationInputTokens",
        "outputTokens",
    ]
    .iter()
    .filter_map(|key| entry.get(*key).and_then(Value::as_u64))
    .sum::<u64>() as f32;

    Some((tokens / window * 100.0).clamp(0.0, 100.0))
}

fn error_message(value: &Value) -> String {
    if let Some(message) = value.get("message").and_then(Value::as_str) {
        return message.to_string();
    }

    value.to_string()
}

fn snippet(text: &str) -> String {
    let cleaned = text.trim().replace('\n', " ");
    cleaned.chars().take(800).collect()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_call_and_result_map_to_openai_messages() {
        let call = ChatTurn {
            role: TurnRole::Assistant,
            text: "ignored".to_string(),
            native: Some(NativeCall {
                id: "call_3".to_string(),
                name: "bash".to_string(),
                arguments: "{\"command\":\"ls\"}".to_string(),
                prose: "Looking.".to_string(),
            }),
            tool_call_id: None,
        };
        let value = openai_message(&call);
        assert_eq!(value["tool_calls"][0]["id"], "call_3");
        assert_eq!(value["tool_calls"][0]["function"]["name"], "bash");
        assert_eq!(value["content"], "Looking.");

        let result = ChatTurn {
            role: TurnRole::User,
            text: "Tool result:\nexit 0".to_string(),
            native: None,
            tool_call_id: Some("call_3".to_string()),
        };
        let value = openai_message(&result);
        assert_eq!(value["role"], "tool");
        assert_eq!(value["tool_call_id"], "call_3");
        assert_eq!(value["content"], "exit 0");
    }
}
