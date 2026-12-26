//! Operational guardrails for cyber engagements: per-engagement budgets,
//! a rate governor, automatic stop conditions, a kill switch and an
//! append-only audit log.
//!
//! Authoritative counters live next to the trusted engagement file in host
//! state (`$XDG_STATE_HOME/dani/cyber/engagements/<project-id>/governor.json`),
//! serialized with an exclusive lock on `governor.lock` and replaced
//! atomically, so parallel workers and processes share totals and observe
//! the kill switch. The kill switch is a `STOP` flag either globally at
//! `<state_root>/STOP` or per engagement in its trusted directory; neither
//! is writable from the sandbox.
//!
//! The audit log is append-only working data at
//! `<cwd>/.dani/cyber/<engagement-id>/runs/audit.jsonl` (or
//! `<cwd>/.dani/cyber/runs/audit.jsonl` without an engagement id). Allowed
//! tool calls write their output to `runs/outputs/<call-id>.txt` and record
//! its relative reference on the finishing audit entry.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::ratelimit::{Limits, RateLimiter, TokenBucket};
use crate::scope::{Engagement, Scope};
use crate::tools::ToolCall;

/// Consecutive failed or refused tool calls that stop the engagement.
pub const MAX_CONSECUTIVE_FAILURES: u32 = 5;
/// Scope violation attempts that stop the engagement (one is enough).
pub const MAX_SCOPE_VIOLATIONS: u32 = 1;
/// Failed validations that stop the engagement.
pub const MAX_VALIDATOR_FAILURES: u32 = 3;

const STOP_FILE: &str = "STOP";
const STATE_FILE: &str = "governor.json";
const LOCK_FILE: &str = "governor.lock";
const AUDIT_FILE: &str = "audit.jsonl";
/// How long a request concurrency lease stays valid. Leases are released as
/// soon as the request finishes; an expired lease (a crashed worker) is
/// discarded on the next admission for that host.
const REQUEST_LEASE_MS: u64 = 300_000;

/// The budgets pinned from an engagement's `[scope]` table.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Budgets {
    pub max_time: Option<Duration>,
    pub max_host_time: Option<Duration>,
    pub max_requests: Option<u64>,
    pub max_tool_calls: Option<u64>,
    pub max_tokens: Option<u64>,
    pub max_rate: Option<f64>,
    pub max_burst: Option<u32>,
    pub jitter_ms: u64,
    pub max_concurrency: Option<u32>,
}

impl Budgets {
    pub fn from_scope(scope: &Scope) -> Self {
        Self {
            max_time: scope.max_time,
            max_host_time: scope.max_host_time,
            max_requests: scope.max_requests,
            max_tool_calls: scope.max_tool_calls,
            max_tokens: scope.max_tokens,
            max_rate: scope.max_rate,
            max_burst: scope.effective_burst(),
            jitter_ms: scope.jitter_ms.unwrap_or(0),
            max_concurrency: scope.max_concurrency,
        }
    }

    /// Effective token-bucket capacity per host, when a rate is configured.
    pub fn effective_burst(&self) -> Option<u32> {
        let rate = self.max_rate?;
        Some(
            self.max_burst
                .unwrap_or_else(|| rate.ceil().clamp(1.0, f64::from(u32::MAX)) as u32),
        )
    }

    pub fn limits(&self) -> Limits {
        Limits {
            rate_per_sec: self.max_rate,
            burst: self.effective_burst(),
            jitter_ms: self.jitter_ms,
            max_concurrency: self.max_concurrency,
        }
    }
}

/// A read-only snapshot of the governor state for prompts and the TUI.
#[derive(Debug, Clone, PartialEq)]
pub struct Status {
    pub started_unix_ms: u64,
    pub requests: u64,
    pub tool_calls: u64,
    pub tokens: u64,
    pub consecutive_failures: u32,
    pub scope_violations: u32,
    pub validator_failures: u32,
    pub stop_reason: Option<String>,
    pub kill_switch: Option<String>,
    pub budgets: Budgets,
}

impl Status {
    /// One-line status injected into prompts and shown in the TUI/sidebar.
    pub fn summary(&self) -> String {
        let count = |used: u64, max: Option<u64>| match max {
            Some(max) => format!("{used}/{max}"),
            None => format!("{used}/unlimited"),
        };
        let time = match self.budgets.max_time {
            Some(max) => {
                let elapsed = now_unix_ms().saturating_sub(self.started_unix_ms);
                format!("{} / {}", format_elapsed(elapsed), format_duration(max))
            }
            None => "unlimited".to_string(),
        };
        let mut text = format!(
            "Budget: tool calls {}, requests {}, tokens {}, time {}",
            count(self.tool_calls, self.budgets.max_tool_calls),
            count(self.requests, self.budgets.max_requests),
            count(self.tokens, self.budgets.max_tokens),
            time,
        );
        if let Some(rate) = self.budgets.max_rate {
            text.push_str(&format!(
                ", rate {rate}/s (burst {}, jitter {}ms, concurrency {})",
                self.budgets.effective_burst().unwrap_or(1),
                self.budgets.jitter_ms,
                self.budgets
                    .max_concurrency
                    .map_or_else(|| "unlimited".to_string(), |value| value.to_string()),
            ));
        }
        if let Some(switch) = &self.kill_switch {
            text.push_str(&format!("; STOPPED: {switch}"));
        } else if let Some(reason) = &self.stop_reason {
            text.push_str(&format!("; STOPPED: {reason}"));
        } else {
            text.push_str("; active");
        }
        text
    }
}

/// One line of `runs/audit.jsonl`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// RFC3339 timestamp.
    pub ts: String,
    /// Governor call id (`call-000001`), or `-` for entries without one.
    pub call_id: String,
    /// `tool_allowed`, `tool_finished`, `tool_refused`, `network_allowed`,
    /// `network_refused`, `scope_violation`, `validator_failed`.
    pub event: String,
    pub tool: String,
    pub argv: Vec<String>,
    /// `allowed`, `denied` or `refused`.
    pub scope_decision: String,
    /// `mode`, `allowlist`, `user`, `scope_gate`, `governor` or `rate_limiter`.
    pub approval_source: String,
    pub duration_ms: Option<u64>,
    /// Path relative to the engagement `runs/` directory, e.g.
    /// `outputs/call-000001.txt`.
    pub output_ref: Option<String>,
    pub reason: Option<String>,
}

/// An admitted tool call; finishing it writes the output file, the finishing
/// audit entry and the success/failure counters.
pub struct ToolAdmission {
    governor: Governor,
    pub call_id: String,
    pub tool: String,
    pub argv: Vec<String>,
    pub scope_decision: String,
    pub approval_source: String,
    started: Instant,
    finished: bool,
}

impl std::fmt::Debug for ToolAdmission {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("ToolAdmission")
            .field("call_id", &self.call_id)
            .field("tool", &self.tool)
            .finish_non_exhaustive()
    }
}

impl ToolAdmission {
    /// Completes the call with its tool output.
    pub fn finish(mut self, output: &str) {
        self.finished = true;
        self.governor.clone().finish_tool(
            self.call_id.clone(),
            self.tool.clone(),
            self.argv.clone(),
            self.scope_decision.clone(),
            self.approval_source.clone(),
            self.started,
            output,
        );
    }

    /// Ends an admitted call that was interrupted or stopped before it could
    /// produce an output, writing its terminal audit entry and output file.
    pub fn abort(mut self, reason: &str) {
        self.finished = true;
        self.governor.clone().terminate_tool(
            self.call_id.clone(),
            self.tool.clone(),
            self.argv.clone(),
            self.scope_decision.clone(),
            self.approval_source.clone(),
            self.started,
            reason,
        );
    }
}

impl Drop for ToolAdmission {
    fn drop(&mut self) {
        if !self.finished {
            self.finished = true;
            // A ticket dropped without an explicit finish (a killed worker,
            // a reset chat, an abandoned tool) still gets a terminal audit
            // entry so the log never ends at `tool_allowed`.
            self.governor.clone().terminate_tool(
                self.call_id.clone(),
                self.tool.clone(),
                self.argv.clone(),
                self.scope_decision.clone(),
                self.approval_source.clone(),
                self.started,
                "tool ended before completion",
            );
        }
    }
}

/// An admitted network request. Dropping it releases the concurrency lease.
pub struct RequestAdmission {
    _permit: Option<RequestPermit>,
    jitter: Duration,
    #[allow(dead_code)]
    pub call_id: String,
    #[allow(dead_code)]
    pub host: String,
}

/// Held per-host concurrency lease; dropping it removes the lease from the
/// trusted governor state so other workers/processes can use the slot.
struct RequestPermit {
    governor: Governor,
    lease: Option<(String, u64)>,
}

impl Drop for RequestPermit {
    fn drop(&mut self) {
        let Some((host, id)) = self.lease.take() else {
            return;
        };
        let governor = self.governor.clone();
        let _ = governor.with_state(|state, now| {
            if let Some(host_state) = state.hosts.get_mut(&host) {
                host_state.leases.retain(|lease| lease.id != id);
                host_state.leases.retain(|lease| lease.expires_ms > now);
            }
            Ok(())
        });
    }
}

struct RequestDeny {
    reason: String,
    source: &'static str,
}

struct RequestGrant {
    call_id: String,
    lease: Option<u64>,
}

impl std::fmt::Debug for RequestAdmission {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("RequestAdmission")
            .field("call_id", &self.call_id)
            .field("host", &self.host)
            .field("jitter", &self.jitter)
            .finish_non_exhaustive()
    }
}

impl RequestAdmission {
    /// Jitter to sleep before sending the request.
    pub fn jitter(&self) -> Duration {
        self.jitter
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Persisted {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    started_unix_ms: u64,
    #[serde(default)]
    requests: u64,
    #[serde(default)]
    tool_calls: u64,
    #[serde(default)]
    tokens: u64,
    #[serde(default)]
    consecutive_failures: u32,
    #[serde(default)]
    scope_violations: u32,
    #[serde(default)]
    validator_failures: u32,
    #[serde(default)]
    next_call: u64,
    #[serde(default)]
    stop_reason: Option<String>,
    /// Persisted per-host token buckets and concurrency leases, shared by
    /// every worker and process of the engagement.
    #[serde(default)]
    hosts: BTreeMap<String, HostBucket>,
    #[serde(default)]
    next_lease: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct HostBucket {
    #[serde(default)]
    tokens: f64,
    #[serde(default)]
    last_ms: u64,
    #[serde(default)]
    leases: Vec<HostLease>,
    /// First request to this host, for `max_host_time`.
    #[serde(default)]
    first_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HostLease {
    id: u64,
    expires_ms: u64,
}

struct Inner {
    state_root: PathBuf,
    dir: PathBuf,
    runs_dir: PathBuf,
    audit_path: PathBuf,
    budgets: Budgets,
    rate: RateLimiter,
    audit_lock: Mutex<()>,
}

/// Per-engagement operational governor. Authoritative counters, per-host
/// token buckets and concurrency leases live in the trusted host state file,
/// shared by every clone, worker and process for the engagement.
#[derive(Clone)]
pub struct Governor {
    inner: Arc<Inner>,
}

impl Governor {
    /// Creates the governor for a trusted engagement. Initializes (or
    /// resumes) the trusted counters file and pins the engagement budgets.
    pub fn new(
        cwd: &Path,
        state_root: &Path,
        engagement: &Engagement,
    ) -> Result<Governor, String> {
        let project_id = crate::scope::project_engagement_id(cwd);
        let dir = state_root.join("engagements").join(&project_id);
        ensure_private_dir(&dir)?;
        let budgets = Budgets::from_scope(&engagement.scope);
        let rate = RateLimiter::new(budgets.limits());
        rate.validate().map_err(|err| format!("invalid rate limits: {err}"))?;
        let runs_dir = match &engagement.id {
            Some(id) => cwd
                .join(".dani")
                .join("cyber")
                .join(sanitize_component(id))
                .join("runs"),
            None => cwd.join(".dani").join("cyber").join("runs"),
        };
        let audit_path = runs_dir.join(AUDIT_FILE);
        let governor = Governor {
            inner: Arc::new(Inner {
                state_root: state_root.to_path_buf(),
                dir,
                runs_dir,
                audit_path,
                budgets,
                rate,
                audit_lock: Mutex::new(()),
            }),
        };
        governor.with_state(|state, now| {
            if state.version == 0 {
                state.version = 1;
            }
            if state.started_unix_ms == 0 {
                state.started_unix_ms = now;
            }
            Ok(())
        })?;
        Ok(governor)
    }

    #[allow(dead_code)]
    pub fn budgets(&self) -> &Budgets {
        &self.inner.budgets
    }

    /// The trusted engagement directory holding `governor.json` and `STOP`.
    #[allow(dead_code)]
    pub fn engagement_dir(&self) -> &Path {
        &self.inner.dir
    }

    #[allow(dead_code)]
    pub fn audit_path(&self) -> &Path {
        &self.inner.audit_path
    }

    #[allow(dead_code)]
    pub fn runs_dir(&self) -> &Path {
        &self.inner.runs_dir
    }

    /// Current counters and stop state, read from the trusted state file.
    pub fn status(&self) -> Status {
        let state = self.load_state_file().unwrap_or_default();
        Status {
            started_unix_ms: state.started_unix_ms,
            requests: state.requests,
            tool_calls: state.tool_calls,
            tokens: state.tokens,
            consecutive_failures: state.consecutive_failures,
            scope_violations: state.scope_violations,
            validator_failures: state.validator_failures,
            stop_reason: state.stop_reason,
            kill_switch: self.kill_switch_reason(),
            budgets: self.inner.budgets.clone(),
        }
    }

    /// One-line budget/stop status for prompts and the TUI.
    pub fn status_summary(&self) -> String {
        self.status().summary()
    }

    /// The active kill switch reason, if any.
    pub fn kill_switch_reason(&self) -> Option<String> {
        let global = global_stop_path(&self.inner.state_root);
        if global.is_file() {
            return Some(format!("kill switch flag {}", global.display()));
        }
        let local = self.inner.dir.join(STOP_FILE);
        if local.is_file() {
            return Some(format!("kill switch flag {}", local.display()));
        }
        None
    }

    /// Checks kill switch, persisted stop conditions and wall-clock/token
    /// budgets, persisting an automatic stop reason when one triggers.
    pub fn check_ready(&self) -> Result<(), String> {
        if let Some(reason) = self.kill_switch_reason() {
            return Err(stopped_error(&reason));
        }
        self.with_state(|state, now| self.check_stop(state, now))
    }

    /// True when a kill switch or automatic stop condition is active.
    #[allow(dead_code)]
    pub fn is_stopped(&self) -> bool {
        self.check_ready().is_err()
    }

    /// Stops this engagement programmatically (budgets/load tests/user).
    #[allow(dead_code)]
    pub fn request_stop(&self, reason: &str) {
        let _ = self.with_state(|state, _now| {
            if state.stop_reason.is_none() {
                state.stop_reason = Some(reason.to_string());
            }
            Ok(())
        });
    }

    /// Admits a tool call against the tool-call budget and stop conditions,
    /// writing an audit entry. Refusals write a `tool_refused` entry.
    pub fn admit_tool(
        &self,
        tool: &str,
        argv: Vec<String>,
        scope_decision: &str,
        approval_source: &str,
    ) -> Result<ToolAdmission, String> {
        if let Some(reason) = self.kill_switch_reason() {
            let message = stopped_error(&reason);
            self.append_refusal(tool, &argv, scope_decision, "governor", &message);
            return Err(message);
        }
        let mut call_id = String::new();
        let result = self.with_state(|state, now| {
            self.check_stop(state, now)?;
            if let Some(max) = self.inner.budgets.max_tool_calls {
                if max == 0 {
                    let reason = "budget exhausted: tool-call budget is zero".to_string();
                    state.stop_reason.get_or_insert_with(|| reason.clone());
                    return Err(stopped_error(&reason));
                }
                if state.tool_calls >= max {
                    let reason = format!("budget exhausted: tool-call budget ({max}) reached");
                    state.stop_reason.get_or_insert_with(|| reason.clone());
                    return Err(stopped_error(&reason));
                }
            }
            state.tool_calls += 1;
            state.next_call += 1;
            call_id = format!("call-{:06}", state.next_call);
            Ok(())
        });
        if let Err(err) = result {
            self.append_refusal(tool, &argv, scope_decision, approval_source, &err);
            return Err(err);
        }
        let entry = AuditEntry {
            ts: now_ts(),
            call_id: call_id.clone(),
            event: "tool_allowed".to_string(),
            tool: tool.to_string(),
            argv: argv.clone(),
            scope_decision: scope_decision.to_string(),
            approval_source: approval_source.to_string(),
            duration_ms: None,
            output_ref: None,
            reason: None,
        };
        if let Err(err) = self.append_audit(&entry) {
            // Fail closed: a call that cannot be traced must not run.
            return Err(format!("audit log unavailable: {err}"));
        }
        Ok(ToolAdmission {
            governor: self.clone(),
            call_id,
            tool: tool.to_string(),
            argv,
            scope_decision: scope_decision.to_string(),
            approval_source: approval_source.to_string(),
            started: Instant::now(),
            finished: false,
        })
    }

    /// Records a tool refusal that happened before admission (scope, guard,
    /// approval or sandbox policy). Refusals are audited; use
    /// [`Governor::record_failure`] for failures that should count towards
    /// the repeated-failure stop condition.
    pub fn audit_refusal(
        &self,
        tool: &str,
        argv: Vec<String>,
        scope_decision: &str,
        approval_source: &str,
        reason: &str,
    ) {
        self.append_refusal(tool, &argv, scope_decision, approval_source, reason);
    }

    /// Records one failed call/validation step; repeated failures stop the
    /// engagement. Helpers and the tool loop call this on failures.
    #[allow(dead_code)]
    pub fn record_failure(&self, reason: &str) {
        let _ = self.with_state(|state, now| {
            let _ = self.check_stop(state, now);
            if state.stop_reason.is_none() {
                state.consecutive_failures = state.consecutive_failures.saturating_add(1);
                if state.consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
                    state.stop_reason = Some(format!(
                        "repeated failures: {MAX_CONSECUTIVE_FAILURES} calls failed ({reason})"
                    ));
                }
            }
            Ok(())
        });
    }

    /// Admits one network request for `host` against the request budget,
    /// persisted per-host token bucket/burst, concurrency cap and jitter.
    /// Leases and buckets are stored in trusted host state so all workers and
    /// processes for the engagement share them; expired leases (crashed
    /// workers) are discarded on the next admission. `target` is the URL or
    /// `host:port` recorded in the audit log.
    pub fn admit_request(
        &self,
        host: &str,
        method: &str,
        target: &str,
    ) -> Result<RequestAdmission, String> {
        let argv = vec![method.to_string(), target.to_string()];
        if let Some(reason) = self.kill_switch_reason() {
            let message = stopped_error(&reason);
            self.append_refusal("network", &argv, "allowed", "governor", &message);
            return Err(message);
        }
        let outcome = self.with_state(|state, now| {
            Ok(self.try_admit_request(state, host, now))
        })?;
        let grant = match outcome {
            Ok(grant) => grant,
            Err(deny) => {
                self.append_refusal("network", &argv, "allowed", deny.source, &deny.reason);
                return Err(deny.reason);
            }
        };
        // Hold the lease guard before any fallible step so a failed audit
        // releases the concurrency slot instead of leaking it.
        let permit = grant.lease.map(|id| RequestPermit {
            governor: self.clone(),
            lease: Some((host.to_string(), id)),
        });
        let jitter = self.inner.rate.jitter();
        let entry = AuditEntry {
            ts: now_ts(),
            call_id: grant.call_id.clone(),
            event: "network_allowed".to_string(),
            tool: "network".to_string(),
            argv,
            scope_decision: "allowed".to_string(),
            approval_source: "scope_gate".to_string(),
            duration_ms: None,
            output_ref: None,
            reason: None,
        };
        if let Err(err) = self.append_audit(&entry) {
            return Err(format!("audit log unavailable: {err}"));
        }
        Ok(RequestAdmission {
            _permit: permit,
            jitter,
            call_id: grant.call_id,
            host: host.to_string(),
        })
    }

    /// Runs the request budget, concurrency and token-bucket checks inside
    /// the locked trusted state and returns a grant or a refusal. Refused
    /// requests never consume a token, lease or request count.
    fn try_admit_request(
        &self,
        state: &mut Persisted,
        host: &str,
        now_ms: u64,
    ) -> Result<RequestGrant, RequestDeny> {
        if let Err(reason) = self.check_stop(state, now_ms) {
            return Err(RequestDeny { reason, source: "governor" });
        }
        if let Some(max) = self.inner.budgets.max_requests {
            if max == 0 {
                let reason = "budget exhausted: request budget is zero".to_string();
                state.stop_reason.get_or_insert_with(|| reason.clone());
                return Err(RequestDeny { reason: stopped_error(&reason), source: "governor" });
            }
            if state.requests >= max {
                let reason = format!("budget exhausted: request budget ({max}) reached");
                state.stop_reason.get_or_insert_with(|| reason.clone());
                return Err(RequestDeny { reason: stopped_error(&reason), source: "governor" });
            }
        }
        let full_burst =
            self.inner.budgets.effective_burst().map_or(0.0, f64::from);
        if let Some(max) = self.inner.budgets.max_host_time {
            let host_state = state
                .hosts
                .entry(host.to_string())
                .or_insert_with(|| HostBucket {
                    tokens: full_burst,
                    last_ms: now_ms,
                    leases: Vec::new(),
                    ..Default::default()
                });
            let first = *host_state.first_ms.get_or_insert(now_ms);
            if u128::from(now_ms.saturating_sub(first)) >= max.as_millis() {
                // Only this host is spent; the engagement goes on.
                let reason = format!(
                    "budget exhausted: host time budget ({}) reached for host {host}",
                    format_duration(max)
                );
                return Err(RequestDeny { reason, source: "governor" });
            }
        }
        if let Some(max) = self.inner.budgets.max_concurrency {
            let host_state = state
                .hosts
                .entry(host.to_string())
                .or_insert_with(|| HostBucket { tokens: full_burst, last_ms: now_ms, leases: Vec::new(), ..Default::default() });
            host_state.leases.retain(|lease| lease.expires_ms > now_ms);
            if host_state.leases.len() as u32 >= max {
                let reason = format!(
                    "rate governor refused the request: concurrency limit reached for host {host}"
                );
                return Err(RequestDeny { reason, source: "rate_limiter" });
            }
        }
        if let Some(rate) = self.inner.budgets.max_rate {
            let burst = self.inner.budgets.effective_burst().map_or(1.0, f64::from);
            let host_state = state
                .hosts
                .entry(host.to_string())
                .or_insert_with(|| HostBucket { tokens: burst, last_ms: now_ms, leases: Vec::new(), ..Default::default() });
            let mut bucket = TokenBucket::from_persisted(
                rate,
                burst,
                host_state.tokens,
                host_state.last_ms,
                now_ms,
            )
            .map_err(|err| RequestDeny {
                reason: format!("rate governor misconfigured: {err}"),
                source: "governor",
            })?;
            let taken = bucket.try_take_at(std::time::Instant::now());
            host_state.tokens = bucket.tokens();
            host_state.last_ms = now_ms;
            if let Err(wait) = taken {
                let wait_ms = wait.as_millis().max(1) as u64;
                let reason = format!(
                    "rate governor refused the request: rate limit reached; retry after {wait_ms}ms"
                );
                return Err(RequestDeny { reason, source: "rate_limiter" });
            }
        }
        let lease = if self.inner.budgets.max_concurrency.is_some() {
            state.next_lease += 1;
            let id = state.next_lease;
            let host_state = state
                .hosts
                .entry(host.to_string())
                .or_insert_with(|| HostBucket { tokens: full_burst, last_ms: now_ms, leases: Vec::new(), ..Default::default() });
            host_state.leases.push(HostLease {
                id,
                expires_ms: now_ms.saturating_add(REQUEST_LEASE_MS),
            });
            Some(id)
        } else {
            None
        };
        state.requests += 1;
        state.next_call += 1;
        Ok(RequestGrant { call_id: format!("call-{:06}", state.next_call), lease })
    }

    /// Records a scope violation attempt; one stops the engagement.
    pub fn record_scope_violation(&self, reason: &str) {
        let _ = self.with_state(|state, now| {
            let _ = self.check_stop(state, now);
            state.scope_violations = state.scope_violations.saturating_add(1);
            if state.stop_reason.is_none() && state.scope_violations >= MAX_SCOPE_VIOLATIONS {
                state.stop_reason = Some(format!("scope violation attempt: {reason}"));
            }
            Ok(())
        });
        let entry = AuditEntry {
            ts: now_ts(),
            call_id: "-".to_string(),
            event: "scope_violation".to_string(),
            tool: "scope".to_string(),
            argv: vec![reason.to_string()],
            scope_decision: "denied".to_string(),
            approval_source: "scope_gate".to_string(),
            duration_ms: None,
            output_ref: None,
            reason: Some(reason.to_string()),
        };
        let _ = self.append_audit(&entry);
    }

    /// Adds provider-reported output tokens and stops when the budget is met.
    pub fn record_tokens(&self, output_tokens: u64) -> Result<(), String> {
        if output_tokens == 0 {
            return self.check_ready();
        }
        self.with_state(|state, now| {
            self.check_stop(state, now)?;
            state.tokens = state.tokens.saturating_add(output_tokens);
            if let Some(max) = self.inner.budgets.max_tokens
                && state.tokens >= max
            {
                let reason = format!("budget exhausted: token budget ({max}) reached");
                state.stop_reason.get_or_insert_with(|| reason.clone());
                return Err(stopped_error(&reason));
            }
            Ok(())
        })
    }

    /// Records a failed validation; repeated validator failures stop the
    /// engagement. T6 must call this when a validator run fails.
    #[allow(dead_code)]
    pub fn record_validator_failure(&self, reason: &str) {
        let _ = self.with_state(|state, now| {
            let _ = self.check_stop(state, now);
            state.validator_failures = state.validator_failures.saturating_add(1);
            if state.stop_reason.is_none()
                && state.validator_failures >= MAX_VALIDATOR_FAILURES
            {
                state.stop_reason = Some(format!(
                    "validator failures: {} failed validations ({reason})",
                    state.validator_failures
                ));
            }
            Ok(())
        });
        let entry = AuditEntry {
            ts: now_ts(),
            call_id: "-".to_string(),
            event: "validator_failed".to_string(),
            tool: "validator".to_string(),
            argv: vec![reason.to_string()],
            scope_decision: "refused".to_string(),
            approval_source: "validator".to_string(),
            duration_ms: None,
            output_ref: None,
            reason: Some(reason.to_string()),
        };
        let _ = self.append_audit(&entry);
    }

    /// Resets the consecutive validator failure counter after a pass.
    #[allow(dead_code)]
    pub fn record_validator_success(&self) {
        let _ = self.with_state(|state, _now| {
            state.validator_failures = 0;
            Ok(())
        });
    }

    fn finish_tool(
        &self,
        call_id: String,
        tool: String,
        argv: Vec<String>,
        scope_decision: String,
        approval_source: String,
        started: Instant,
        output: &str,
    ) {
        let (output_ref, write_error) = match self.write_output(&call_id, output) {
            Ok(()) => (Some(format!("outputs/{call_id}.txt")), None),
            Err(err) => (None, Some(err)),
        };
        let duration_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        let entry = AuditEntry {
            ts: now_ts(),
            call_id,
            event: "tool_finished".to_string(),
            tool,
            argv,
            scope_decision,
            approval_source,
            duration_ms: Some(duration_ms),
            output_ref,
            reason: write_error,
        };
        let _ = self.append_audit(&entry);
        let _ = self.with_state(|state, now| {
            let _ = self.check_stop(state, now);
            if state.stop_reason.is_none() {
                if looks_like_failure(output) {
                    state.consecutive_failures = state.consecutive_failures.saturating_add(1);
                    if state.consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
                        state.stop_reason = Some(format!(
                            "repeated failures: {MAX_CONSECUTIVE_FAILURES} tool calls failed in a row"
                        ));
                    }
                } else {
                    state.consecutive_failures = 0;
                }
            }
            Ok(())
        });
    }

    /// Writes the terminal audit entry for an admitted call that ended
    /// without a normal tool output (interrupted, stopped or dropped).
    fn terminate_tool(
        &self,
        call_id: String,
        tool: String,
        argv: Vec<String>,
        scope_decision: String,
        approval_source: String,
        started: Instant,
        reason: &str,
    ) {
        let text = format!("{reason}\n");
        let (output_ref, write_error) = match self.write_output(&call_id, &text) {
            Ok(()) => (Some(format!("outputs/{call_id}.txt")), None),
            Err(err) => (None, Some(err)),
        };
        let duration_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        let entry = AuditEntry {
            ts: now_ts(),
            call_id,
            event: "tool_finished".to_string(),
            tool,
            argv,
            scope_decision,
            approval_source,
            duration_ms: Some(duration_ms),
            output_ref,
            reason: Some(match write_error {
                Some(err) => format!("{reason} ({err})"),
                None => reason.to_string(),
            }),
        };
        let _ = self.append_audit(&entry);
    }

    fn write_output(&self, call_id: &str, output: &str) -> Result<(), String> {
        let dir = self.inner.runs_dir.join("outputs");
        let path = dir.join(format!("{call_id}.txt"));
        crate::scope::refuse_links(&path)?;
        ensure_private_dir(&dir)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .map_err(|err| format!("cannot write {}: {err}", path.display()))?;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        file.write_all(output.as_bytes())
            .map_err(|err| format!("cannot write {}: {err}", path.display()))?;
        Ok(())
    }

    fn check_stop(&self, state: &mut Persisted, now_ms: u64) -> Result<(), String> {
        if let Some(reason) = &state.stop_reason {
            return Err(stopped_error(reason));
        }
        if let Some(reason) = self.budget_stop_reason(state, now_ms) {
            state.stop_reason = Some(reason.clone());
            return Err(stopped_error(&reason));
        }
        Ok(())
    }

    fn budget_stop_reason(&self, state: &Persisted, now_ms: u64) -> Option<String> {
        if let Some(max) = self.inner.budgets.max_time {
            let elapsed = now_ms.saturating_sub(state.started_unix_ms);
            let limit = max.as_millis().min(u128::from(u64::MAX)) as u64;
            if elapsed >= limit {
                return Some(format!(
                    "budget exhausted: wall-clock budget ({}) reached",
                    format_duration(max)
                ));
            }
        }
        if self.inner.budgets.max_tokens == Some(0) {
            return Some("budget exhausted: token budget is zero".to_string());
        }
        if let Some(max) = self.inner.budgets.max_tokens
            && state.tokens >= max
        {
            return Some(format!("budget exhausted: token budget ({max}) reached"));
        }
        None
    }

    fn append_refusal(
        &self,
        tool: &str,
        argv: &[String],
        scope_decision: &str,
        approval_source: &str,
        reason: &str,
    ) {
        let entry = AuditEntry {
            ts: now_ts(),
            call_id: "-".to_string(),
            event: if tool == "network" { "network_refused" } else { "tool_refused" }.to_string(),
            tool: tool.to_string(),
            argv: argv.to_vec(),
            scope_decision: scope_decision.to_string(),
            approval_source: approval_source.to_string(),
            duration_ms: None,
            output_ref: None,
            reason: Some(reason.to_string()),
        };
        let _ = self.append_audit(&entry);
    }

    /// Appends one JSON line to the audit log under an exclusive lock on the
    /// file. The log is never truncated.
    fn append_audit(&self, entry: &AuditEntry) -> Result<(), String> {
        let _guard = self
            .inner
            .audit_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        crate::scope::refuse_links(&self.inner.audit_path)?;
        if let Some(parent) = self.inner.audit_path.parent() {
            ensure_private_dir(parent)?;
        }
        let line = serde_json::to_string(entry)
            .map_err(|err| format!("cannot encode audit entry: {err}"))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.inner.audit_path)
            .map_err(|err| {
                format!("cannot open {}: {err}", self.inner.audit_path.display())
            })?;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        file.lock()
            .map_err(|err| format!("cannot lock {}: {err}", self.inner.audit_path.display()))?;
        file.write_all(line.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.flush())
            .map_err(|err| format!("cannot append {}: {err}", self.inner.audit_path.display()))?;
        Ok(())
    }

    fn lock_file(&self) -> Result<File, String> {
        ensure_private_dir(&self.inner.dir)?;
        let path = self.inner.dir.join(LOCK_FILE);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .open(&path)
            .map_err(|err| format!("cannot open {}: {err}", path.display()))?;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        file.lock()
            .map_err(|err| format!("cannot lock {}: {err}", path.display()))?;
        Ok(file)
    }

    fn load_state_file(&self) -> Result<Persisted, String> {
        let path = self.inner.dir.join(STATE_FILE);
        match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|err| format!("invalid governor state {}: {err}", path.display())),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Persisted::default()),
            Err(err) => Err(format!("cannot read {}: {err}", path.display())),
        }
    }

    fn save_state_file(&self, state: &Persisted) -> Result<(), String> {
        let path = self.inner.dir.join(STATE_FILE);
        let temporary = self
            .inner
            .dir
            .join(format!(".{STATE_FILE}.tmp-{}", std::process::id()));
        let text = serde_json::to_string(state)
            .map_err(|err| format!("cannot encode governor state: {err}"))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|err| format!("cannot write {}: {err}", temporary.display()))?;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        file.write_all(text.as_bytes())
            .map_err(|err| format!("cannot write {}: {err}", temporary.display()))?;
        drop(file);
        if let Err(err) = fs::rename(&temporary, &path) {
            let _ = fs::remove_file(&temporary);
            return Err(format!("cannot install {}: {err}", path.display()));
        }
        Ok(())
    }

    fn with_state<T>(
        &self,
        update: impl FnOnce(&mut Persisted, u64) -> Result<T, String>,
    ) -> Result<T, String> {
        let _lock = self.lock_file()?;
        let mut state = self.load_state_file()?;
        if state.version == 0 {
            state.version = 1;
        }
        let now = now_unix_ms();
        if state.started_unix_ms == 0 {
            state.started_unix_ms = now;
        }
        let result = update(&mut state, now);
        self.save_state_file(&state)?;
        result
    }
}

/// `$XDG_STATE_HOME/dani/cyber/STOP`: the global kill switch flag.
pub fn global_stop_path(state_root: &Path) -> PathBuf {
    state_root.join(STOP_FILE)
}

pub fn global_stop_active(state_root: &Path) -> bool {
    global_stop_path(state_root).is_file()
}

/// Engages the global kill switch (all cyber workers).
pub fn set_global_stop(state_root: &Path) -> Result<PathBuf, String> {
    ensure_private_dir(state_root)?;
    let path = global_stop_path(state_root);
    write_stop_flag(&path)?;
    Ok(path)
}

pub fn clear_global_stop(state_root: &Path) -> Result<(), String> {
    remove_flag(&global_stop_path(state_root))
}

/// The trusted engagement directory for `cwd`.
pub fn engagement_dir(state_root: &Path, cwd: &Path) -> PathBuf {
    state_root
        .join("engagements")
        .join(crate::scope::project_engagement_id(cwd))
}

pub fn engagement_stop_path(state_root: &Path, cwd: &Path) -> PathBuf {
    engagement_dir(state_root, cwd).join(STOP_FILE)
}

pub fn engagement_stop_active(state_root: &Path, cwd: &Path) -> bool {
    engagement_stop_path(state_root, cwd).is_file()
}

/// Stops one engagement only.
pub fn set_engagement_stop(state_root: &Path, cwd: &Path) -> Result<PathBuf, String> {
    let dir = engagement_dir(state_root, cwd);
    ensure_private_dir(&dir)?;
    let path = dir.join(STOP_FILE);
    write_stop_flag(&path)?;
    Ok(path)
}

pub fn clear_engagement_stop(state_root: &Path, cwd: &Path) -> Result<(), String> {
    remove_flag(&engagement_stop_path(state_root, cwd))
}

/// The audit argv for a tool call.
pub fn audit_argv(call: &ToolCall) -> Vec<String> {
    match call {
        ToolCall::Bash { command } => {
            vec!["bash".to_string(), "-c".to_string(), command.clone()]
        }
        ToolCall::FetchWeb { url } => vec!["fetch_web".to_string(), url.clone()],
        ToolCall::SearchWeb { query, .. } => vec!["search_web".to_string(), query.clone()],
        ToolCall::ReadFile { path, .. }
        | ToolCall::WriteFile { path, .. }
        | ToolCall::EditFile { path, .. } => vec![call.name().to_string(), path.clone()],
        ToolCall::Glob { pattern, path } => {
            vec!["glob".to_string(), pattern.clone(), path.clone().unwrap_or_default()]
        }
        ToolCall::Grep { pattern, path, .. } => vec![
            "grep".to_string(),
            pattern.clone(),
            path.clone().unwrap_or_default(),
        ],
        other => vec![other.name().to_string(), other.summary()],
    }
}

/// True when a refusal reason is a scope policy denial (target, path,
/// method, port, IP class, exclusion, raw-tunnel limits or source-mode
/// network), as opposed to an approval-policy denial or a malformed URL,
/// unsupported scheme, DNS/transport error.
pub fn is_scope_reason(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    // Malformed URLs, URL parse/host/port errors, unsupported schemes,
    // embedded credentials and DNS failures are ordinary failed calls. One
    // typo or a transient DNS hiccup must not stop the engagement.
    for non_policy in [
        "invalid url",
        "url scheme",
        "embedded credentials",
        "has no host",
        "has no port",
        "could not resolve host",
        "resolved to no",
        "invalid http method",
        "unbalanced brackets",
        "not a valid bracketed ip",
        "host is empty",
        "hostname ",
        "contains ':' but is not an ip literal",
        "invalid redirect location",
        "too many redirects",
        "fetch failed",
        "could not read",
    ] {
        if lower.contains(non_policy) {
            return false;
        }
    }
    lower.contains("scope")
        || lower.contains("excluded by the engagement")
        || lower.contains("reserved address")
        || lower.contains("metadata address")
        || lower.contains("metadata ip")
        || lower.contains("not explicitly in")
}

/// True when a tool output looks like an error or a non-zero bash exit.
pub fn looks_like_failure(output: &str) -> bool {
    let text = output.trim_start();
    if text.is_empty() {
        return false;
    }
    if text.starts_with("Error")
        || text.starts_with("Failed")
        || text.starts_with("Sandbox error")
        || text.starts_with("Blocked by engagement")
        || text.starts_with("Blocked by governor")
        || text.starts_with("engagement stopped")
    {
        return true;
    }
    if let Some(rest) = text.strip_prefix("exit ") {
        let code = rest.split_whitespace().next().unwrap_or("");
        return code != "0";
    }
    false
}

fn stopped_error(reason: &str) -> String {
    format!("engagement stopped by governor: {reason}")
}

fn write_stop_flag(path: &Path) -> Result<(), String> {
    let text = format!("stopped at {}\n", now_ts());
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|err| format!("cannot write {}: {err}", path.display()))?;
    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    file.write_all(text.as_bytes())
        .map_err(|err| format!("cannot write {}: {err}", path.display()))?;
    Ok(())
}

fn remove_flag(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("cannot remove {}: {err}", path.display())),
    }
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.is_dir() {
            return Err(format!("{} is not a directory", path.display()));
        }
    } else {
        fs::create_dir_all(path)
            .map_err(|err| format!("cannot create {}: {err}", path.display()))?;
    }
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    Ok(())
}

fn sanitize_component(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() { "engagement".to_string() } else { trimmed.to_string() }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

fn now_ts() -> String {
    jiff::Timestamp::now().to_string()
}

fn format_duration(duration: Duration) -> String {
    let secs = duration.as_secs();
    if secs >= 3600 {
        let hours = secs / 3600;
        let minutes = secs % 3600 / 60;
        let rest = secs % 60;
        if rest == 0 {
            if minutes == 0 { format!("{hours}h") } else { format!("{hours}h{minutes}m") }
        } else {
            format!("{hours}h{minutes}m{rest}s")
        }
    } else if secs >= 60 {
        let minutes = secs / 60;
        let rest = secs % 60;
        if rest == 0 { format!("{minutes}m") } else { format!("{minutes}m{rest}s") }
    } else {
        format!("{secs}s")
    }
}

fn format_elapsed(ms: u64) -> String {
    let secs = ms / 1000;
    format_duration(Duration::from_secs(secs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::import_engagement_in;

    fn project(name: &str) -> (PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!("dani-governor-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let cwd = root.join("project");
        let state = root.join("state");
        fs::create_dir_all(&cwd).unwrap();
        (cwd, state)
    }

    fn write_template(cwd: &Path, body: &str) -> PathBuf {
        let path = cwd.join(".dani").join("cyber").join("engagement.toml");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, body).unwrap();
        path
    }

    fn fixture(name: &str, body: &str) -> (PathBuf, PathBuf, Governor) {
        let (cwd, state) = project(name);
        let template = write_template(&cwd, body);
        let imported = import_engagement_in(&state, &cwd, Some(&template)).unwrap();
        let governor =
            Governor::new(&cwd, &state, &imported.engagement).expect("governor builds");
        (cwd, state, governor)
    }

    fn fixture_with_engagement(
        name: &str,
        body: &str,
    ) -> (PathBuf, PathBuf, crate::scope::Engagement, Governor) {
        let (cwd, state) = project(name);
        let template = write_template(&cwd, body);
        let imported = import_engagement_in(&state, &cwd, Some(&template)).unwrap();
        let governor = Governor::new(&cwd, &state, &imported.engagement).unwrap();
        (cwd, state, imported.engagement, governor)
    }

    fn target_body(extra: &str) -> String {
        format!(
            "id = \"acme-web\"\nmode = \"blackbox\"\n[scope]\nallowed_hosts = [\"app.test\"]\n{extra}\n"
        )
    }

    fn audit_entries(governor: &Governor) -> Vec<AuditEntry> {
        fs::read_to_string(governor.audit_path())
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).expect("valid audit line"))
            .collect()
    }

    #[test]
    fn tool_budget_exhaustion_stops_and_refuses() {
        let (cwd, state, governor) = fixture("tool-budget", &target_body("max_tool_calls = 2"));
        for _ in 0..2 {
            let ticket = governor
                .admit_tool("read_file", vec!["read_file".into(), "a.txt".into()], "allowed", "mode")
                .unwrap();
            ticket.finish("ok");
        }
        let err = governor
            .admit_tool("read_file", vec!["read_file".into(), "b.txt".into()], "allowed", "mode")
            .expect_err("third call must be refused");
        assert!(err.contains("tool-call budget (2) reached"), "{err}");
        assert!(governor.check_ready().is_err());
        let status = governor.status();
        assert_eq!(status.tool_calls, 2);
        assert!(status.stop_reason.as_deref().unwrap().contains("tool-call budget (2)"));
        let summary = governor.status_summary();
        assert!(summary.contains("tool calls 2/2"), "{summary}");
        assert!(summary.contains("STOPPED"), "{summary}");
        let _ = fs::remove_dir_all(cwd.parent().unwrap());
        let _ = state;
    }

    #[test]
    fn zero_budgets_refuse_immediately() {
        let (_cwd, _state, governor) = fixture("zero-tools", &target_body("max_tool_calls = 0"));
        let err = governor
            .admit_tool("bash", vec!["bash".into()], "allowed", "allowlist")
            .expect_err("zero tool budget refuses");
        assert!(err.contains("tool-call budget is zero"), "{err}");
        assert!(governor.check_ready().unwrap_err().contains("tool-call budget is zero"));

        let (_cwd, _state, governor) = fixture("zero-requests", &target_body("max_requests = 0"));
        let err = governor
            .admit_request("app.test", "GET", "https://app.test/")
            .expect_err("zero request budget refuses");
        assert!(err.contains("request budget is zero"), "{err}");

        let (_cwd, _state, governor) = fixture("zero-tokens", &target_body("max_tokens = 0"));
        let err = governor.check_ready().expect_err("zero token budget stops");
        assert!(err.contains("token budget is zero"), "{err}");
        assert!(governor
            .admit_tool("read_file", vec!["read_file".into()], "allowed", "mode")
            .is_err());
    }

    #[test]
    fn request_budget_and_rate_governor_are_enforced() {
        let (_cwd, _state, governor) = fixture(
            "request-budget",
            &target_body("max_requests = 2\nmax_rate = 10.0\nmax_burst = 2"),
        );
        let first = governor.admit_request("app.test", "GET", "https://app.test/1").unwrap();
        assert_eq!(first.host, "app.test");
        let second = governor.admit_request("app.test", "GET", "https://app.test/2").unwrap();
        drop((first, second));
        let err = governor
            .admit_request("app.test", "GET", "https://app.test/3")
            .expect_err("request budget must stop");
        assert!(err.contains("request budget (2) reached"), "{err}");
        assert_eq!(governor.status().requests, 2);

        // A rate-limited request is refused without counting or stopping.
        let (_cwd, _state, governor) = fixture(
            "rate-refusal",
            &target_body("max_requests = 10\nmax_rate = 1.0\nmax_burst = 1\njitter_ms = 5"),
        );
        let first = governor.admit_request("app.test", "GET", "https://app.test/1").unwrap();
        assert!(first.jitter() <= Duration::from_millis(5));
        let err = governor
            .admit_request("app.test", "GET", "https://app.test/2")
            .expect_err("burst of one refuses the second immediate request");
        assert!(err.contains("rate limit reached"), "{err}");
        let status = governor.status();
        assert_eq!(status.requests, 1);
        assert!(status.stop_reason.is_none(), "{:?}", status.stop_reason);
        drop(first);
    }

    #[test]
    fn wall_clock_budget_stops_the_engagement() {
        let (_cwd, _state, governor) = fixture("wall-clock", &target_body("max_time = \"1m\""));
        // Pretend the engagement started over a minute ago.
        governor
            .with_state(|state, now| {
                state.started_unix_ms = now.saturating_sub(61_000);
                Ok(())
            })
            .unwrap();
        let err = governor
            .admit_tool("bash", vec!["bash".into()], "allowed", "allowlist")
            .expect_err("expired wall-clock budget stops");
        assert!(err.contains("wall-clock budget (1m) reached"), "{err}");
        assert_eq!(governor.status().tool_calls, 0);
    }

    #[test]
    fn host_time_budget_spends_one_host_only() {
        let (_cwd, _state, governor) =
            fixture("host-time", &target_body("max_host_time = \"1m\""));
        drop(governor.admit_request("app.test", "GET", "http://app.test/").unwrap());
        governor
            .with_state(|state, now| {
                state.hosts.get_mut("app.test").unwrap().first_ms = Some(now - 61_000);
                Ok(())
            })
            .unwrap();
        let err = governor
            .admit_request("app.test", "GET", "http://app.test/")
            .unwrap_err();
        assert!(err.contains("host time budget (1m) reached"), "{err}");
        assert!(!is_scope_reason(&err), "{err}");
        assert!(governor.admit_request("other.test", "GET", "http://other.test/").is_ok());
        assert!(governor.status().stop_reason.is_none());
        assert_eq!(governor.status().requests, 2);
    }

    #[test]
    fn token_budget_records_usage_and_stops() {
        let (_cwd, _state, governor) = fixture("tokens", &target_body("max_tokens = 10"));
        governor.record_tokens(4).unwrap();
        assert_eq!(governor.status().tokens, 4);
        let err = governor.record_tokens(6).expect_err("token budget reached");
        assert!(err.contains("token budget (10) reached"), "{err}");
        assert!(governor.check_ready().is_err());
        assert!(governor
            .admit_tool("read_file", vec!["read_file".into()], "allowed", "mode")
            .is_err());
    }

    #[test]
    fn kill_switch_flags_stop_the_engagement_and_resume() {
        let (cwd, state, governor) = fixture("kill-switch", &target_body(""));
        governor
            .admit_tool("read_file", vec!["read_file".into()], "allowed", "mode")
            .unwrap()
            .finish("ok");

        // Global flag.
        let stop = set_global_stop(&state).unwrap();
        assert!(global_stop_active(&state));
        let err = governor
            .admit_tool("read_file", vec!["read_file".into()], "allowed", "mode")
            .expect_err("global STOP stops tools");
        assert!(err.contains("kill switch flag"), "{err}");
        assert!(governor.status_summary().contains("STOPPED"));
        clear_global_stop(&state).unwrap();
        assert!(!stop.exists());

        // Per-engagement flag (also stops network requests).
        let stop = set_engagement_stop(&state, &cwd).unwrap();
        assert!(engagement_stop_active(&state, &cwd));
        let err = governor
            .admit_request("app.test", "GET", "https://app.test/")
            .expect_err("per-engagement STOP stops requests");
        assert!(err.contains("kill switch flag"), "{err}");
        clear_engagement_stop(&state, &cwd).unwrap();
        assert!(!stop.exists());
        assert!(governor
            .admit_tool("read_file", vec!["read_file".into()], "allowed", "mode")
            .is_ok());
        let events: Vec<String> = audit_entries(&governor)
            .into_iter()
            .filter(|entry| entry.event == "tool_refused" || entry.event == "network_refused")
            .map(|entry| entry.reason.unwrap_or_default())
            .collect();
        assert_eq!(events.len(), 2, "{events:?}");
        assert!(events.iter().all(|reason| reason.contains("kill switch")));
    }

    #[test]
    fn audit_records_allowed_and_refused_calls_with_outputs() {
        let (cwd, _state, governor) = fixture("audit", &target_body("max_tool_calls = 1"));
        assert!(governor.audit_path().ends_with("acme-web/runs/audit.jsonl"), "{}", governor.audit_path().display());
        let ticket = governor
            .admit_tool(
                "bash",
                vec!["bash".into(), "-c".into(), "echo hi".into()],
                "allowed",
                "allowlist",
            )
            .unwrap();
        ticket.finish("exit 0\nhi\n");
        let err = governor
            .admit_tool("read_file", vec!["read_file".into(), "x".into()], "allowed", "mode")
            .expect_err("budget exhausted");
        assert!(err.contains("tool-call budget (1) reached"), "{err}");
        governor.audit_refusal("fetch_web", vec!["fetch_web".into(), "https://evil.test/".into()], "denied", "approval", "host is not in the engagement scope");

        let entries = audit_entries(&governor);
        assert_eq!(entries.len(), 4, "{entries:?}");
        let allowed = &entries[0];
        assert_eq!(allowed.event, "tool_allowed");
        assert_eq!(allowed.tool, "bash");
        assert_eq!(allowed.argv, vec!["bash", "-c", "echo hi"]);
        assert_eq!(allowed.scope_decision, "allowed");
        assert_eq!(allowed.approval_source, "allowlist");
        assert_eq!(allowed.call_id, "call-000001");
        assert!(allowed.ts.contains('T'), "{}", allowed.ts);

        let finished = &entries[1];
        assert_eq!(finished.event, "tool_finished");
        assert_eq!(finished.call_id, "call-000001");
        assert!(finished.duration_ms.is_some());
        assert_eq!(finished.output_ref.as_deref(), Some("outputs/call-000001.txt"));

        let refused = &entries[2];
        assert_eq!(refused.event, "tool_refused");
        assert_eq!(refused.tool, "read_file");
        assert!(refused.reason.as_deref().unwrap().contains("budget exhausted"));
        assert_eq!(refused.approval_source, "mode");

        let scope_refused = &entries[3];
        assert_eq!(scope_refused.event, "tool_refused");
        assert_eq!(scope_refused.scope_decision, "denied");
        assert_eq!(scope_refused.approval_source, "approval");

        // Output is stored under runs/outputs with private permissions.
        let output = governor.runs_dir().join("outputs").join("call-000001.txt");
        assert_eq!(fs::read_to_string(&output).unwrap(), "exit 0\nhi\n");
        let mode = fs::metadata(&output).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "output file mode {mode:o}");
        let audit_mode =
            fs::metadata(governor.audit_path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(audit_mode, 0o600, "audit file mode {audit_mode:o}");

        // The audit log is append-only: earlier lines stay intact.
        let first_two: Vec<String> = fs::read_to_string(governor.audit_path())
            .unwrap()
            .lines()
            .take(2)
            .map(str::to_string)
            .collect();
        governor.audit_refusal("bash", vec!["bash".into()], "denied", "guard", "dangerous");
        let after: Vec<String> = fs::read_to_string(governor.audit_path())
            .unwrap()
            .lines()
            .take(2)
            .map(str::to_string)
            .collect();
        assert_eq!(first_two, after);
        assert_eq!(audit_entries(&governor).len(), 5);
        let _ = fs::remove_dir_all(cwd.parent().unwrap());
    }

    #[test]
    fn repeated_failures_and_validator_failures_stop() {
        let (_cwd, _state, governor) = fixture("failures", &target_body(""));
        for nth in 0..MAX_CONSECUTIVE_FAILURES {
            let ticket = governor
                .admit_tool("bash", vec!["bash".into()], "allowed", "allowlist")
                .unwrap();
            ticket.finish("exit 1\nboom\n");
            assert_eq!(governor.status().consecutive_failures, nth + 1);
        }
        let reason = governor.status().stop_reason.unwrap();
        assert!(reason.contains("repeated failures"), "{reason}");
        assert!(governor
            .admit_tool("bash", vec!["bash".into()], "allowed", "allowlist")
            .is_err());

        let (_cwd, _state, governor) = fixture("validator", &target_body(""));
        governor.record_validator_failure("positive control did not fire");
        governor.record_validator_failure("negative control fired");
        governor.record_validator_success();
        governor.record_validator_failure("still failing");
        governor.record_validator_failure("still failing again");
        assert!(governor.status().stop_reason.is_none());
        governor.record_validator_failure("third consecutive failure");
        let reason = governor.status().stop_reason.unwrap();
        assert!(reason.contains("validator failures"), "{reason}");
        assert!(governor
            .admit_tool("bash", vec!["bash".into()], "allowed", "allowlist")
            .is_err());

        let (_cwd, _state, governor) = fixture("record-failures", &target_body(""));
        for _ in 0..MAX_CONSECUTIVE_FAILURES {
            governor.record_failure("helper error");
        }
        assert!(governor.status().stop_reason.unwrap().contains("repeated failures"));
    }

    #[test]
    fn scope_violation_stops_immediately() {
        let (_cwd, _state, governor) = fixture("scope-violation", &target_body(""));
        governor.record_scope_violation("host evil.test is not in the engagement scope");
        let reason = governor.status().stop_reason.unwrap();
        assert!(reason.contains("scope violation attempt"), "{reason}");
        assert_eq!(governor.status().scope_violations, 1);
        let err = governor
            .admit_tool("bash", vec!["bash".into()], "allowed", "allowlist")
            .unwrap_err();
        assert!(err.contains("scope violation attempt"), "{err}");
        assert!(audit_entries(&governor)
            .iter()
            .any(|entry| entry.event == "scope_violation"));
    }

    #[test]
    fn no_governor_state_leaks_between_engagements() {
        let root = std::env::temp_dir().join(format!("dani-governor-isolation-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let state = root.join("state");
        let project_a = root.join("a");
        let project_b = root.join("b");
        for project in [&project_a, &project_b] {
            fs::create_dir_all(project).unwrap();
        }
        let template_a = write_template(&project_a, &target_body("max_tool_calls = 1"));
        let template_b = write_template(&project_b, &target_body("max_tool_calls = 2"));
        let imported_a = import_engagement_in(&state, &project_a, Some(&template_a)).unwrap();
        let imported_b = import_engagement_in(&state, &project_b, Some(&template_b)).unwrap();
        let governor_a = Governor::new(&project_a, &state, &imported_a.engagement).unwrap();
        let governor_b = Governor::new(&project_b, &state, &imported_b.engagement).unwrap();
        assert_ne!(governor_a.engagement_dir(), governor_b.engagement_dir());

        governor_a
            .admit_tool("read_file", vec!["read_file".into()], "allowed", "mode")
            .unwrap()
            .finish("ok");
        assert!(governor_a
            .admit_tool("read_file", vec!["read_file".into()], "allowed", "mode")
            .is_err());

        // Project B has its own counters and budget.
        assert_eq!(governor_b.status().tool_calls, 0);
        for _ in 0..2 {
            governor_b
                .admit_tool("read_file", vec!["read_file".into()], "allowed", "mode")
                .unwrap()
                .finish("ok");
        }
        assert_eq!(governor_b.status().tool_calls, 2);
        assert!(governor_b.status().stop_reason.is_none());
        assert!(governor_b
            .admit_tool("read_file", vec!["read_file".into()], "allowed", "mode")
            .is_err());

        // A per-engagement kill switch does not leak to another engagement
        // under the same state root.
        let project_c = root.join("c");
        let project_d = root.join("d");
        for project in [&project_c, &project_d] {
            fs::create_dir_all(project).unwrap();
        }
        let template = write_template(&project_c, "mode = \"source\"\n");
        let imported_c = import_engagement_in(&state, &project_c, Some(&template)).unwrap();
        let template = write_template(&project_d, "mode = \"source\"\n");
        let imported_d = import_engagement_in(&state, &project_d, Some(&template)).unwrap();
        let governor_c = Governor::new(&project_c, &state, &imported_c.engagement).unwrap();
        let governor_d = Governor::new(&project_d, &state, &imported_d.engagement).unwrap();
        set_engagement_stop(&state, &project_c).unwrap();
        assert!(governor_c.check_ready().is_err());
        assert!(governor_d.check_ready().is_ok(), "D was not stopped by C's flag");
        clear_engagement_stop(&state, &project_c).unwrap();
        assert!(governor_c.check_ready().is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn import_resets_governor_counters_but_keeps_the_audit_log() {
        let (cwd, state) = project("reimport");
        let template = write_template(&cwd, &target_body("max_tool_calls = 1"));
        let imported = import_engagement_in(&state, &cwd, Some(&template)).unwrap();
        let governor = Governor::new(&cwd, &state, &imported.engagement).unwrap();
        governor
            .admit_tool("read_file", vec!["read_file".into()], "allowed", "mode")
            .unwrap()
            .finish("ok");
        assert!(governor
            .admit_tool("read_file", vec!["read_file".into()], "allowed", "mode")
            .is_err());
        let audit_before = audit_entries(&governor).len();
        assert!(audit_before >= 2);

        // Re-importing the engagement resets counters and keeps the audit.
        let imported = import_engagement_in(&state, &cwd, Some(&template)).unwrap();
        assert!(!governor.engagement_dir().join(STATE_FILE).exists());
        let fresh = Governor::new(&cwd, &state, &imported.engagement).unwrap();
        let status = fresh.status();
        assert_eq!(status.tool_calls, 0);
        assert!(status.stop_reason.is_none());
        assert_eq!(audit_entries(&fresh).len(), audit_before);
        fresh
            .admit_tool("read_file", vec!["read_file".into()], "allowed", "mode")
            .unwrap()
            .finish("ok");
        assert_eq!(fresh.status().tool_calls, 1);
        assert!(audit_entries(&fresh).len() > audit_before);
        let _ = fs::remove_dir_all(cwd.parent().unwrap());
    }

    #[test]
    fn rate_and_concurrency_are_shared_across_governor_instances() {
        let (cwd, state, engagement, governor) = fixture_with_engagement(
            "shared-rate",
            &target_body("max_rate = 1.0\nmax_burst = 1\nmax_requests = 20"),
        );
        let first = governor.admit_request("app.test", "GET", "https://app.test/1").unwrap();
        let other = Governor::new(&cwd, &state, &engagement).unwrap();
        let err = other
            .admit_request("app.test", "GET", "https://app.test/2")
            .expect_err("a second worker shares the same per-host bucket");
        assert!(err.contains("rate limit reached"), "{err}");
        assert_eq!(other.status().requests, 1, "refused request must not count");
        let persisted = fs::read_to_string(governor.engagement_dir().join(STATE_FILE)).unwrap();
        assert!(persisted.contains("\"hosts\""), "{persisted}");
        assert!(persisted.contains("app.test"), "{persisted}");
        drop(first);
        let _ = fs::remove_dir_all(cwd.parent().unwrap());
        let _ = state;

        let (cwd, state, engagement, governor) = fixture_with_engagement(
            "shared-concurrency",
            &target_body("max_concurrency = 1\nmax_rate = 10.0\nmax_burst = 10\nmax_requests = 20"),
        );
        let held = governor.admit_request("app.test", "GET", "https://app.test/1").unwrap();
        let other = Governor::new(&cwd, &state, &engagement).unwrap();
        let err = other
            .admit_request("app.test", "GET", "https://app.test/2")
            .expect_err("a second worker shares the concurrency lease");
        assert!(err.contains("concurrency limit reached for host app.test"), "{err}");
        drop(held);
        let again = other
            .admit_request("app.test", "GET", "https://app.test/3")
            .expect("the released lease frees the slot");
        drop(again);

        // A lease left behind by a crashed worker expires and is discarded.
        governor
            .with_state(|state, now| {
                state.hosts.insert(
                    "app.test".to_string(),
                    HostBucket {
                        tokens: 10.0,
                        last_ms: now,
                        leases: vec![HostLease { id: 999, expires_ms: now.saturating_sub(1) }],
                        first_ms: None,
                    },
                );
                Ok(())
            })
            .unwrap();
        let stale = other.admit_request("app.test", "GET", "https://app.test/4");
        assert!(stale.is_ok(), "{:?}", stale.err());
        drop(stale);
        let _ = fs::remove_dir_all(cwd.parent().unwrap());
        let _ = state;
    }

    #[test]
    fn scope_reason_classifier_separates_policy_from_parse_and_dns_errors() {
        for policy in [
            "host \"evil.test\" is not in the engagement scope",
            "port 22 on app.test is not in the engagement scope",
            "path \"/admin\" is not in the engagement scope",
            "method DELETE is not allowed by the engagement scope",
            "address 10.0.0.5 is excluded by the engagement scope",
            "source-audit mode has no network scope; network access is disabled",
            "CONNECT tunnels cannot enforce path or method scope",
            "address 1.2.3.4, which is an unspecified, multicast, broadcast or reserved address and is denied",
            "host \"x\" resolves to 169.254.169.254, a metadata address; metadata IPs are denied",
        ] {
            assert!(is_scope_reason(policy), "{policy}");
        }
        for ordinary in [
            "invalid URL \"not a url\": relative URL without a base",
            "URL scheme \"ftp\" is not allowed; only http and https targets are scoped",
            "URLs with embedded credentials are not allowed",
            "could not resolve host \"app.test\": temporary failure",
            "host \"app.test\" resolved to no usable addresses",
            "invalid HTTP method \"GE T\"",
            "host \"a:1\" contains ':' but is not an IP literal; do not include a port",
        ] {
            assert!(!is_scope_reason(ordinary), "{ordinary}");
        }
    }

    #[test]
    fn dropped_tool_admission_gets_a_terminal_audit_entry() {
        let (cwd, _state, governor) = fixture("dropped-ticket", &target_body(""));
        let ticket = governor
            .admit_tool("bash", vec!["bash".into(), "-c".into(), "sleep 9".into()], "allowed", "allowlist")
            .unwrap();
        let call_id = ticket.call_id.clone();
        drop(ticket);
        let entries = audit_entries(&governor);
        let finished = entries
            .iter()
            .find(|entry| entry.event == "tool_finished")
            .unwrap_or_else(|| panic!("no terminal audit entry: {entries:?}"));
        assert_eq!(finished.call_id, call_id);
        assert!(finished.duration_ms.is_some());
        assert!(finished.reason.as_deref().unwrap().contains("before completion"));
        let output_ref = finished.output_ref.as_deref().expect("output reference");
        assert!(governor.runs_dir().join(output_ref).is_file());
        let _ = fs::remove_dir_all(cwd.parent().unwrap());
    }

    #[test]
    fn source_mode_governs_tool_budgets_without_network_scope() {
        let (_cwd, _state, governor) = fixture("source-budget", "mode = \"source\"\n[scope]\nmax_tool_calls = 1\nmax_time = \"10m\"\n");
        assert!(governor.budgets().max_time.is_some());
        assert_eq!(governor.budgets().max_requests, None);
        governor
            .admit_tool("read_file", vec!["read_file".into()], "allowed", "mode")
            .unwrap()
            .finish("ok");
        let err = governor
            .admit_tool("read_file", vec!["read_file".into()], "allowed", "mode")
            .unwrap_err();
        assert!(err.contains("tool-call budget (1) reached"), "{err}");
    }
}
