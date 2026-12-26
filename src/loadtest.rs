//! Bounded load testing and rate-limit checks (T14).
//!
//! One shared engine serves the host `load_test` tool and the
//! `dani-cyber-load` helper. Runs are opt-in and bounded by hard ceilings:
//! explicit user confirmation, the trusted engagement's
//! `[load_testing] approved = true` flag, and fixed caps on requests per
//! second, concurrency, duration and jitter that no engagement can raise.
//! Only bodyless `GET` and `HEAD` requests are sent.
//!
//! Requests go through the shared per-host token bucket in
//! [`crate::ratelimit`]: the host transport also passes the scope gate and
//! governor (`NetGuard::client_for`), which re-checks scope, DNS/IP policy,
//! budgets, rate limits and the kill switch for every request. The engine
//! records metrics and detects 429/`Retry-After` throttling, lockout
//! thresholds and escalating backoff, stops on error rate, latency, budget or
//! user cancellation, and reports suspected findings (missing rate limiting,
//! lockout weakness, DoS susceptibility) that are never treated as confirmed
//! without validation within the agreed bounds.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use reqwest::header::RETRY_AFTER;
use reqwest::{Method, Url};
use serde_json::{Value, json};

use crate::governor::is_scope_reason;
use crate::netguard::NetGuard;
use crate::ratelimit::{LimitError, Limits, Permit, RateLimiter};

/// Hard ceiling on requests per second. No engagement can raise it.
pub const MAX_RPS: f64 = 50.0;
/// Hard ceiling on concurrent requests.
pub const MAX_CONCURRENCY: u32 = 10;
/// Hard ceiling on run duration in seconds.
pub const MAX_DURATION_SECS: u64 = 60;
/// Hard ceiling on per-request uniform jitter in milliseconds.
pub const MAX_JITTER_MS: u64 = 1000;
/// Default requests per second when neither the request nor the scope sets one.
pub const DEFAULT_RPS: f64 = 5.0;
/// Default concurrent requests.
pub const DEFAULT_CONCURRENCY: u32 = 2;
/// Default run duration in seconds.
pub const DEFAULT_DURATION_SECS: u64 = 10;
/// Samples needed before the error-rate and latency stop conditions apply.
pub const MIN_SAMPLES: usize = 20;
/// A request slower than this counts towards the latency stop condition.
pub const LATENCY_STOP_MS: u64 = 5_000;
/// Responses with at least this many 401/403 results raise a lockout finding.
pub const LOCKOUT_FAILURES: u32 = 5;
/// Most response body bytes read per request.
pub const MAX_BODY: usize = 64 * 1024;
/// Per-request timeout in seconds for the host transport.
const REQUEST_TIMEOUT_SECS: u64 = 10;
/// Per-request timeout for the host transport.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(REQUEST_TIMEOUT_SECS);
/// Minimum window in which a transient governor refusal is retried. The
/// effective window is widened to cover the engagement's pacing interval and
/// the per-request timeout, so a slow authorized rate or a long in-flight
/// lease does not abort a valid run, but capped at the hard duration ceiling
/// plus one request timeout so a tiny configured rate cannot allocate a
/// multi-minute wait.
const RETRY_WINDOW: Duration = Duration::from_secs(5);
/// Hard ceiling on a transient retry window.
const MAX_RETRY_WINDOW: Duration =
    Duration::from_secs(MAX_DURATION_SECS + REQUEST_TIMEOUT_SECS);

/// One bounded reply from a transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub retry_after: Option<String>,
    pub elapsed: Duration,
}

/// Why a request did not produce an HTTP reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// Scope, governor or gate refusal: stop the run; do not retry.
    Refused(String),
    /// The request was allowed but failed (connect, timeout, I/O).
    Failed(String),
}

/// Where one bounded request is sent. Implementations must keep scope,
/// governor and per-host rate limits in force.
pub trait Transport: Sync {
    /// Sends one request. `deadline` is the end of the bounded run: retry
    /// waits must not pass it.
    fn send(
        &self,
        method: &str,
        url: &Url,
        stop: &AtomicBool,
        cancel: &AtomicBool,
        deadline: Instant,
    ) -> Result<Reply, TransportError>;
}

/// The requested bounds before defaults and ceilings are applied.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BoundsRequest {
    pub rate_per_second: Option<f64>,
    pub concurrency: Option<u32>,
    pub duration_secs: Option<u64>,
    pub jitter_ms: Option<u64>,
}

/// Validated run bounds, never above the hard ceilings or the engagement's
/// `[scope]` `max_rate` / `max_concurrency`.
#[derive(Debug, Clone, PartialEq)]
pub struct Bounds {
    pub rate_per_second: f64,
    pub concurrency: u32,
    pub duration_secs: u64,
    pub jitter_ms: u64,
}

impl Bounds {
    /// Applies defaults, refuses any value above a hard cap or the
    /// engagement limit, and computes the effective bounds. Defaults are
    /// lowered to the engagement limits; explicit requests above them are
    /// refused, never clamped.
    pub fn resolve(
        request: &BoundsRequest,
        scope_max_rate: Option<f64>,
        scope_max_concurrency: Option<u32>,
    ) -> Result<Bounds, String> {
        let rate_per_second = match request.rate_per_second {
            Some(rate) => {
                if !rate.is_finite() || rate <= 0.0 {
                    return Err(format!(
                        "rate_per_second must be greater than zero, got {rate}"
                    ));
                }
                if rate > MAX_RPS {
                    return Err(format!(
                        "rate_per_second {rate} is above the hard cap of {MAX_RPS} requests per \
                         second"
                    ));
                }
                if let Some(max) = scope_max_rate
                    && rate > max
                {
                    return Err(format!(
                        "rate_per_second {rate} is above the engagement limit of {max} requests \
                         per second"
                    ));
                }
                rate
            }
            None => scope_max_rate.map_or(DEFAULT_RPS, |max| max.min(DEFAULT_RPS)),
        };
        let concurrency = match request.concurrency {
            Some(concurrency) => {
                if concurrency == 0 {
                    return Err("concurrency must be at least 1".to_string());
                }
                if concurrency > MAX_CONCURRENCY {
                    return Err(format!(
                        "concurrency {concurrency} is above the hard cap of {MAX_CONCURRENCY}"
                    ));
                }
                if let Some(max) = scope_max_concurrency
                    && concurrency > max
                {
                    return Err(format!(
                        "concurrency {concurrency} is above the engagement limit of {max}"
                    ));
                }
                concurrency
            }
            None => scope_max_concurrency
                .map_or(DEFAULT_CONCURRENCY, |max| max.min(DEFAULT_CONCURRENCY)),
        };
        let duration_secs = match request.duration_secs {
            Some(0) => return Err("duration_secs must be at least 1".to_string()),
            Some(duration) if duration > MAX_DURATION_SECS => {
                return Err(format!(
                    "duration_secs {duration} is above the hard cap of {MAX_DURATION_SECS} \
                     seconds"
                ));
            }
            Some(duration) => duration,
            None => DEFAULT_DURATION_SECS,
        };
        let jitter_ms = match request.jitter_ms {
            Some(jitter) if jitter > MAX_JITTER_MS => {
                return Err(format!(
                    "jitter_ms {jitter} is above the hard cap of {MAX_JITTER_MS} ms"
                ));
            }
            Some(jitter) => jitter,
            None => 0,
        };
        Ok(Bounds { rate_per_second, concurrency, duration_secs, jitter_ms })
    }
}

/// Parses and validates a load-test URL: http or https, no embedded
/// credentials and a host. Scope and IP policy are still checked per request
/// by the transport.
pub fn parse_url(raw: &str) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|err| format!("invalid URL {raw:?}: {err}"))?;
    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(format!(
                "URL scheme {other:?} is not allowed; use http or https"
            ));
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("URLs with embedded credentials are not allowed".to_string());
    }
    if url.host_str().is_none() {
        return Err(format!("URL {raw:?} has no host"));
    }
    Ok(url)
}

/// Validates a load-test method: bodyless GET or HEAD only.
pub fn parse_method(raw: Option<&str>) -> Result<String, String> {
    let method = raw.unwrap_or("GET").trim().to_ascii_uppercase();
    match method.as_str() {
        "GET" | "HEAD" => Ok(method),
        other => Err(format!(
            "method {other:?} is not allowed for load tests; use GET or HEAD (no body)"
        )),
    }
}

#[derive(Debug, Default)]
struct Stats {
    statuses: BTreeMap<u16, u32>,
    latencies_ms: Vec<u64>,
    errors: u32,
    first_429: Option<usize>,
    first_protective: Option<usize>,
    retry_after: Option<String>,
    retry_after_numbers: Vec<u64>,
    throttle_events: u32,
    auth_failures: u32,
    stopped: Option<String>,
}

impl Stats {
    fn samples(&self) -> usize {
        self.latencies_ms.len() + self.errors as usize
    }

    fn record(&mut self, status: u16, retry_after: Option<&str>, elapsed: Duration) {
        self.latencies_ms.push(elapsed.as_millis() as u64);
        *self.statuses.entry(status).or_default() += 1;
        let retry_after = retry_after
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let throttled = status == 429 || (status == 503 && retry_after.is_some());
        if throttled {
            self.throttle_events = self.throttle_events.saturating_add(1);
        }
        if status == 429 || status == 423 {
            let index = self.samples();
            if status == 429 {
                self.first_429.get_or_insert(index);
            }
            self.first_protective.get_or_insert(index);
        }
        if status == 401 || status == 403 {
            self.auth_failures = self.auth_failures.saturating_add(1);
        }
        if let Some(value) = retry_after {
            if self.retry_after.is_none() {
                self.retry_after = Some(value.to_string());
            }
            if let Ok(seconds) = value.parse::<u64>() {
                self.retry_after_numbers.push(seconds);
            }
        }
    }

    /// Half of the requests failing means the target is struggling: stop.
    fn overloaded(&self) -> bool {
        let server_errors: u32 = self.statuses.range(500..600).map(|(_, count)| count).sum();
        self.samples() >= MIN_SAMPLES
            && (server_errors + self.errors) as usize * 2 >= self.samples()
    }

    /// Half of the requests slower than the latency threshold also stops.
    fn too_slow(&self) -> bool {
        let slow = self
            .latencies_ms
            .iter()
            .filter(|&&millis| millis > LATENCY_STOP_MS)
            .count();
        self.samples() >= MIN_SAMPLES && slow * 2 >= self.samples()
    }

    fn backoff_observed(&self) -> bool {
        self.retry_after_numbers
            .windows(2)
            .any(|pair| pair[1] > pair[0])
    }
}

/// A finished bounded load-test run: metrics, rate-limit analysis and stop
/// state.
#[derive(Debug, Clone)]
pub struct Report {
    pub url: String,
    pub method: String,
    pub bounds: Bounds,
    pub elapsed: Duration,
    pub completed: usize,
    pub transport_errors: u32,
    pub statuses: BTreeMap<u16, u32>,
    pub latency_p50: Option<u64>,
    pub latency_p95: Option<u64>,
    pub latency_max: Option<u64>,
    pub first_429: Option<usize>,
    pub retry_after: Option<String>,
    pub retry_after_seconds: Option<u64>,
    pub throttle_events: u32,
    pub backoff_observed: bool,
    pub lockout_threshold: Option<usize>,
    pub auth_failures: u32,
    pub stopped: Option<String>,
    pub overloaded: bool,
    pub too_slow: bool,
}

/// A suspected finding derived from a bounded run. Never confirmed: these
/// need validation within the agreed bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: &'static str,
    pub title: String,
    pub vuln_class: &'static str,
    pub status: &'static str,
    pub severity: &'static str,
    pub description: String,
}

impl Report {
    fn from_stats(
        url: &Url,
        method: &str,
        bounds: &Bounds,
        elapsed: Duration,
        stats: Stats,
    ) -> Report {
        let mut sorted = stats.latencies_ms.clone();
        sorted.sort_unstable();
        let percentile = |p: usize| {
            let last = sorted.len().checked_sub(1)?;
            sorted.get(last * p / 100).copied()
        };
        let retry_after_seconds = stats
            .retry_after
            .as_deref()
            .and_then(|value| value.parse::<u64>().ok());
        Report {
            url: url.as_str().to_string(),
            method: method.to_string(),
            bounds: bounds.clone(),
            elapsed,
            completed: stats.latencies_ms.len(),
            transport_errors: stats.errors,
            statuses: stats.statuses.clone(),
            latency_p50: percentile(50),
            latency_p95: percentile(95),
            latency_max: percentile(100),
            first_429: stats.first_429,
            retry_after: stats.retry_after.clone(),
            retry_after_seconds,
            throttle_events: stats.throttle_events,
            backoff_observed: stats.backoff_observed(),
            lockout_threshold: stats.first_protective,
            auth_failures: stats.auth_failures,
            stopped: stats.stopped.clone(),
            overloaded: stats.overloaded(),
            too_slow: stats.too_slow(),
        }
    }

    pub fn samples(&self) -> usize {
        self.completed + self.transport_errors as usize
    }

    pub fn rate_limiting_observed(&self) -> bool {
        self.throttle_events > 0
    }

    /// Suspected findings. Missing rate limiting, lockout weakness and DoS
    /// susceptibility stay `suspected`; they are never upgraded by this tool.
    pub fn findings(&self) -> Vec<Finding> {
        let mut findings = Vec::new();
        if self.completed >= MIN_SAMPLES
            && !self.rate_limiting_observed()
            && !self.overloaded
            && !self.too_slow
        {
            findings.push(Finding {
                kind: "missing_rate_limiting",
                title: "No rate limiting observed under bounded load".to_string(),
                vuln_class: "missing-rate-limiting",
                status: "suspected",
                severity: "medium",
                description: format!(
                    "Within the approved bounds ({} req/s, concurrency {}, {}s, GET/HEAD only), \
                     {} requests completed without any 429 or Retry-After throttling response. \
                     Rate limiting may be missing or set above the tested rate; suspected only, \
                     validate within the agreed bounds before reporting it.",
                    self.bounds.rate_per_second,
                    self.bounds.concurrency,
                    self.bounds.duration_secs,
                    self.completed
                ),
            });
        }
        if self.auth_failures >= LOCKOUT_FAILURES
            && self.statuses.get(&423).copied().unwrap_or(0) == 0
            && self.statuses.get(&429).copied().unwrap_or(0) == 0
        {
            findings.push(Finding {
                kind: "lockout_weakness",
                title: "No lockout or throttling after repeated authentication failures".to_string(),
                vuln_class: "lockout-weakness",
                status: "suspected",
                severity: "medium",
                description: format!(
                    "{} responses were 401/403 without any 423 Locked or 429 rate-limit response \
                     at {} req/s for {}s. Account lockout or throttling may be missing; suspected \
                     only, validate with agreed credentials and bounds.",
                    self.auth_failures,
                    self.bounds.rate_per_second,
                    self.bounds.duration_secs
                ),
            });
        }
        if self.overloaded || self.too_slow {
            let why = if self.overloaded {
                "half of the requests failed with 5xx or transport errors"
            } else {
                "half of the requests were slower than the latency threshold"
            };
            findings.push(Finding {
                kind: "dos_susceptibility",
                title: "Service degraded under bounded load".to_string(),
                vuln_class: "denial-of-service",
                status: "suspected",
                severity: "medium",
                description: format!(
                    "Under load within the approved bounds ({} req/s, concurrency {}, {}s), {}. \
                     The service may be susceptible to denial of service; suspected only and must \
                     be validated within the agreed bounds, never by escalating beyond the hard \
                     caps.",
                    self.bounds.rate_per_second,
                    self.bounds.concurrency,
                    self.bounds.duration_secs,
                    why
                ),
            });
        }
        findings
    }

    fn findings_json(&self) -> Value {
        Value::Array(
            self.findings()
                .into_iter()
                .map(|finding| {
                    json!({
                        "kind": finding.kind,
                        "title": finding.title,
                        "vuln_class": finding.vuln_class,
                        "status": finding.status,
                        "severity": finding.severity,
                        "description": finding.description,
                    })
                })
                .collect(),
        )
    }

    /// Machine-readable report (the helper's `--json` contract plus the
    /// rate-limit breakdown and suspected findings).
    pub fn to_json(&self) -> Value {
        let statuses = self
            .statuses
            .iter()
            .map(|(status, count)| (status.to_string(), json!(count)))
            .collect::<serde_json::Map<_, _>>();
        json!({
            "url": self.url,
            "method": self.method,
            "completed": self.completed,
            "transport_errors": self.transport_errors,
            "statuses": statuses,
            "rate_per_second": self.bounds.rate_per_second,
            "concurrency": self.bounds.concurrency,
            "duration_secs": self.bounds.duration_secs,
            "jitter_ms": self.bounds.jitter_ms,
            "elapsed_ms": self.elapsed.as_millis() as u64,
            "rate_limiting_observed": self.rate_limiting_observed(),
            "first_429_at_request": self.first_429,
            "retry_after": self.retry_after,
            "latency_ms": {
                "p50": self.latency_p50,
                "p95": self.latency_p95,
                "max": self.latency_max,
            },
            "rate_limit": {
                "observed": self.rate_limiting_observed(),
                "throttle_events": self.throttle_events,
                "retry_after": self.retry_after,
                "retry_after_seconds": self.retry_after_seconds,
                "backoff_observed": self.backoff_observed,
                "lockout_threshold_request": self.lockout_threshold,
                "auth_failures": self.auth_failures,
            },
            "stopped": self.stopped,
            "findings": self.findings_json(),
        })
    }

    /// Human-readable summary for the host `load_test` tool.
    pub fn render(&self) -> String {
        fn optional<T: std::fmt::Display>(value: Option<T>) -> String {
            value.map_or_else(|| "none".to_string(), |value| value.to_string())
        }
        let statuses = if self.statuses.is_empty() {
            "none".to_string()
        } else {
            self.statuses
                .iter()
                .map(|(status, count)| format!("{status}={count}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let retry_after = self
            .retry_after
            .as_deref()
            .map_or_else(|| "none".to_string(), |value| format!("{value:?}"));
        let mut text = format!(
            "Load test (bounded) {} {}\nrate {} req/s, concurrency {}, duration {}s, jitter {}ms, \
             elapsed {}ms\ncompleted: {}, transport errors: {}\nstatuses: {}\nlatency ms: p50={}, \
             p95={}, max={}\nrate limiting: observed={}, throttle_events={}, retry_after={}, \
             retry_after_seconds={}, backoff_observed={}, first_429_at_request={}, \
             lockout_threshold_request={}, auth_failures={}\nstopped: {}",
            self.method,
            self.url,
            self.bounds.rate_per_second,
            self.bounds.concurrency,
            self.bounds.duration_secs,
            self.bounds.jitter_ms,
            self.elapsed.as_millis() as u64,
            self.completed,
            self.transport_errors,
            statuses,
            optional(self.latency_p50),
            optional(self.latency_p95),
            optional(self.latency_max),
            self.rate_limiting_observed(),
            self.throttle_events,
            retry_after,
            optional(self.retry_after_seconds),
            self.backoff_observed,
            optional(self.first_429),
            optional(self.lockout_threshold),
            self.auth_failures,
            self.stopped.as_deref().unwrap_or("none"),
        );
        let findings = self.findings();
        if findings.is_empty() {
            text.push_str("\nfindings: none");
        } else {
            text.push_str("\nfindings (suspected only; validate within the agreed bounds):");
            for finding in findings {
                text.push_str(&format!(
                    "\n- [{}] ({}); {}",
                    finding.status, finding.vuln_class, finding.description
                ));
            }
        }
        text
    }
}

/// True when `stop` or `cancel` is set; sleeps in small slices so a user
/// stop ends the run promptly.
fn interrupted_wait(duration: Duration, stop: &AtomicBool, cancel: &AtomicBool) -> bool {
    let until = Instant::now() + duration;
    loop {
        if stop.load(Ordering::Relaxed) || cancel.load(Ordering::Relaxed) {
            return true;
        }
        let now = Instant::now();
        if now >= until {
            return false;
        }
        thread::sleep((until - now).min(Duration::from_millis(10)));
    }
}

fn acquire_slot(
    limiter: &RateLimiter,
    host: &str,
    stop: &AtomicBool,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Option<Permit> {
    loop {
        if stop.load(Ordering::Relaxed)
            || cancel.load(Ordering::Relaxed)
            || Instant::now() >= deadline
        {
            return None;
        }
        match limiter.acquire(host) {
            Ok((permit, jitter)) => {
                if !jitter.is_zero() {
                    // Jitter never carries a request past the run deadline.
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if jitter >= remaining || interrupted_wait(jitter, stop, cancel) {
                        return None;
                    }
                }
                if stop.load(Ordering::Relaxed)
                    || cancel.load(Ordering::Relaxed)
                    || Instant::now() >= deadline
                {
                    return None;
                }
                return Some(permit);
            }
            Err(LimitError::Rate { retry_after }) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return None;
                }
                if interrupted_wait(retry_after.min(remaining), stop, cancel) {
                    return None;
                }
            }
            Err(LimitError::Concurrency { .. }) => {
                if interrupted_wait(Duration::from_millis(10), stop, cancel) {
                    return None;
                }
            }
        }
    }
}

/// Runs the bounded engine. `limiter` is the shared per-host token bucket:
/// the host transport passes the full limits (rate, burst 1, jitter,
/// concurrency) and the helper passes a jitter-only limiter because `Net`
/// already paces and caps concurrency.
pub fn run<T: Transport + ?Sized>(
    transport: &T,
    url: &Url,
    method: &str,
    bounds: &Bounds,
    limiter: RateLimiter,
    host: &str,
    cancel: &AtomicBool,
) -> Result<Report, String> {
    let host = host.to_string();
    let total = (bounds.rate_per_second * bounds.duration_secs as f64)
        .ceil()
        .max(1.0) as u32;
    let started = Instant::now();
    let deadline = started + Duration::from_secs(bounds.duration_secs);
    let sent = AtomicU32::new(0);
    let stop = AtomicBool::new(false);
    let stats = Mutex::new(Stats::default());
    let refusal = Mutex::new(None);
    thread::scope(|threads| {
        for _ in 0..bounds.concurrency {
            threads.spawn(|| {
                while !stop.load(Ordering::Relaxed)
                    && !cancel.load(Ordering::Relaxed)
                    && Instant::now() < deadline
                    && sent.fetch_add(1, Ordering::Relaxed) < total
                {
                    let Some(_permit) = acquire_slot(&limiter, &host, &stop, cancel, deadline)
                    else {
                        break;
                    };
                    let result = transport.send(method, url, &stop, cancel, deadline);
                    let mut stats = stats
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    match result {
                        Ok(reply) => stats.record(
                            reply.status,
                            reply.retry_after.as_deref(),
                            reply.elapsed,
                        ),
                        Err(TransportError::Failed(_)) => {
                            stats.errors = stats.errors.saturating_add(1);
                        }
                        Err(TransportError::Refused(reason)) => {
                            stop.store(true, Ordering::Relaxed);
                            if stats.samples() == 0 {
                                *refusal
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                                    Some(reason.clone());
                            }
                            stats.stopped.get_or_insert(reason);
                        }
                    }
                    if stats.overloaded() {
                        stop.store(true, Ordering::Relaxed);
                        stats
                            .stopped
                            .get_or_insert_with(|| "half of the requests are failing".to_string());
                    } else if stats.too_slow() {
                        stop.store(true, Ordering::Relaxed);
                        stats.stopped.get_or_insert_with(|| {
                            format!(
                                "half of the requests are slower than {LATENCY_STOP_MS}ms"
                            )
                        });
                    }
                }
            });
        }
    });
    let mut stats = stats
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let elapsed = started.elapsed();
    if cancel.load(Ordering::Relaxed) {
        stats
            .stopped
            .get_or_insert_with(|| "stopped by user".to_string());
    }
    let refusal = refusal
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !cancel.load(Ordering::Relaxed)
        && let Some(reason) = refusal
        && stats.samples() == 0
    {
        return Err(reason);
    }
    Ok(Report::from_stats(url, method, bounds, elapsed, stats))
}

fn retry_after_ms(error: &str) -> Option<Duration> {
    let rest = error.split("retry after ").nth(1)?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok().map(Duration::from_millis)
}

/// Delay before retrying a transient rate or concurrency refusal.
fn transient(error: &str) -> Option<Duration> {
    if error.contains("rate limit reached") {
        Some(retry_after_ms(error).unwrap_or(Duration::from_millis(100)))
    } else if error.contains("concurrency limit reached") {
        Some(Duration::from_millis(50))
    } else {
        None
    }
}

fn is_refusal(error: &str) -> bool {
    error.starts_with("Blocked")
        || error.starts_with("no engagement scope")
        || is_scope_reason(error)
}

/// Retry window for transient governor refusals: at least [`RETRY_WINDOW`],
/// the engagement's rate interval plus one second (for `max_rate` slow enough
/// that its wait exceeds 5 s), and the request timeout plus one second (for a
/// concurrency lease held by a slow in-flight request).
fn guard_retry_window(guard: &NetGuard, timeout: Duration) -> Duration {
    let mut window = RETRY_WINDOW.max(timeout.saturating_add(Duration::from_secs(1)));
    if let Some(rate) = guard.scope().and_then(|scope| scope.max_rate)
        && rate.is_finite()
        && rate > 0.0
    {
        let interval = Duration::try_from_secs_f64(1.0 / rate)
            .unwrap_or(Duration::from_secs(u64::MAX))
            .saturating_add(Duration::from_secs(1));
        window = window.max(interval);
    }
    window.min(MAX_RETRY_WINDOW)
}

/// Host transport: every request re-enters the trusted scope gate and
/// governor through `NetGuard::client_for`. Transient rate/concurrency
/// refusals are retried within a bounded window; other refusals stop the run.
struct GuardTransport<'a> {
    guard: &'a NetGuard,
    timeout: Duration,
    retry_window: Duration,
}

impl Transport for GuardTransport<'_> {
    fn send(
        &self,
        method: &str,
        url: &Url,
        stop: &AtomicBool,
        cancel: &AtomicBool,
        deadline: Instant,
    ) -> Result<Reply, TransportError> {
        let verb = Method::from_bytes(method.as_bytes())
            .map_err(|_| TransportError::Refused(format!("invalid HTTP method {method:?}")))?;
        let retry_started = Instant::now();
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(TransportError::Refused("stopped by user".to_string()));
            }
            match self.guard.client_for(url.as_str(), method) {
                Ok((client, request_url, admission)) => {
                    let started = Instant::now();
                    let response = client
                        .request(verb.clone(), request_url.clone())
                        .timeout(self.timeout)
                        .send()
                        .map_err(|err| {
                            TransportError::Failed(format!(
                                "request to {request_url} failed: {err}"
                            ))
                        })?;
                    let status = response.status().as_u16();
                    let retry_after = response
                        .headers()
                        .get(RETRY_AFTER)
                        .and_then(|value| value.to_str().ok())
                        .map(|value| value.trim())
                        .filter(|value| !value.is_empty())
                        .map(|value| value.chars().take(64).collect::<String>());
                    let mut body = Vec::new();
                    let read = response
                        .take(MAX_BODY as u64)
                        .read_to_end(&mut body);
                    let elapsed = started.elapsed();
                    // Hold the governor's concurrency lease until the body is read.
                    drop(admission);
                    if let Err(err) = read {
                        return Err(TransportError::Failed(format!(
                            "could not read response from {request_url}: {err}"
                        )));
                    }
                    return Ok(Reply { status, retry_after, elapsed });
                }
                Err(err) => {
                    if let Some(wait) = transient(&err)
                        && retry_started.elapsed().saturating_add(wait) <= self.retry_window
                    {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if wait >= remaining {
                            return Err(TransportError::Refused(format!(
                                "run duration reached while waiting for the governor: {err}"
                            )));
                        }
                        if interrupted_wait(wait, stop, cancel) {
                            return Err(TransportError::Refused("stopped by user".to_string()));
                        }
                        continue;
                    }
                    if is_refusal(&err) {
                        return Err(TransportError::Refused(err));
                    }
                    return Err(TransportError::Failed(err));
                }
            }
        }
    }
}

/// Runs a bounded load test through the trusted `NetGuard`: the shared
/// per-host token bucket paces requests and caps concurrency, and every
/// request also goes through the scope gate and governor.
pub fn run_guarded(
    guard: &NetGuard,
    url: &Url,
    method: &str,
    bounds: &Bounds,
    cancel: &AtomicBool,
) -> Result<Report, String> {
    let limiter = RateLimiter::new(Limits {
        rate_per_sec: Some(bounds.rate_per_second),
        burst: Some(1),
        jitter_ms: bounds.jitter_ms,
        max_concurrency: Some(bounds.concurrency),
    });
    limiter.validate()?;
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    // A request must not outlast the whole run by more than a second.
    let timeout = REQUEST_TIMEOUT.min(Duration::from_secs(
        bounds.duration_secs.saturating_add(1),
    ));
    let retry_window = guard_retry_window(guard, timeout);
    let transport = GuardTransport { guard, timeout, retry_window };
    run(&transport, url, method, bounds, limiter, &host, cancel)
}

/// Records the run's suspected findings in the engagement ledger, skipping
/// findings that already exist for the same vuln class, title and target.
/// Returns the ids of newly saved findings.
pub fn record_suspected_findings(
    cwd: &Path,
    url: &Url,
    report: &Report,
) -> Result<Vec<String>, String> {
    let findings = report.findings();
    if findings.is_empty() {
        return Ok(Vec::new());
    }
    let store = crate::engagement::Store::open(cwd)?;
    let existing = store.load_findings()?;
    let target = url.as_str().to_ascii_lowercase();
    let endpoint = url.path().to_string();
    let mut saved = Vec::new();
    for finding in findings {
        let already = existing.iter().any(|stored| {
            stored.title == finding.title
                && stored.vuln_class == finding.vuln_class
                && stored.target == target
        });
        if already {
            continue;
        }
        let draft = crate::engagement::FindingDraft {
            title: finding.title.clone(),
            vuln_class: finding.vuln_class.to_string(),
            target: url.as_str().to_string(),
            endpoint: Some(endpoint.clone()),
            parameter: None,
            severity: Some(finding.severity.to_string()),
            status: Some(finding.status.to_string()),
            description: finding.description.clone(),
            evidence: None,
            poc: None,
            details: Default::default(),
        };
        let (stored, _) = store.save_finding(None, draft)?;
        saved.push(stored.id);
    }
    Ok(saved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    use crate::scope::{parse_engagement, Scope};

    fn bounds(rate: f64, concurrency: u32, duration: u64, jitter: u64) -> Bounds {
        Bounds { rate_per_second: rate, concurrency, duration_secs: duration, jitter_ms: jitter }
    }

    fn started_scope(port: u16) -> Scope {
        let engagement = parse_engagement(&format!(
            "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"127.0.0.1\"]\nports = [{port}]\n"
        ))
        .unwrap();
        engagement.scope
    }

    #[test]
    fn bounds_refuse_hard_cap_and_engagement_limit_violations() {
        let request = |rate, concurrency, duration, jitter| BoundsRequest {
            rate_per_second: rate,
            concurrency,
            duration_secs: duration,
            jitter_ms: jitter,
        };
        // Defaults apply when nothing is requested.
        let resolved = Bounds::resolve(&request(None, None, None, None), None, None).unwrap();
        assert_eq!(
            resolved,
            bounds(DEFAULT_RPS, DEFAULT_CONCURRENCY, DEFAULT_DURATION_SECS, 0)
        );
        // Defaults are lowered to the engagement limits.
        let resolved = Bounds::resolve(&request(None, None, None, None), Some(2.0), Some(1)).unwrap();
        assert_eq!(resolved.rate_per_second, 2.0);
        assert_eq!(resolved.concurrency, 1);

        // Hard ceilings are refused, never clamped.
        for (request_bounds, needle) in [
            (request(Some(MAX_RPS + 0.1), None, None, None), "hard cap"),
            (request(Some(0.0), None, None, None), "greater than zero"),
            (request(Some(-1.0), None, None, None), "greater than zero"),
            (request(Some(f64::NAN), None, None, None), "greater than zero"),
            (request(Some(1.0), Some(MAX_CONCURRENCY + 1), None, None), "hard cap"),
            (request(Some(1.0), Some(0), None, None), "at least 1"),
            (request(Some(1.0), None, Some(MAX_DURATION_SECS + 1), None), "hard cap"),
            (request(Some(1.0), None, Some(0), None), "at least 1"),
            (request(Some(1.0), None, None, Some(MAX_JITTER_MS + 1)), "hard cap"),
        ] {
            let err = Bounds::resolve(&request_bounds, None, None).unwrap_err();
            assert!(err.contains(needle), "{err}");
        }
        // Engagement limits also refuse explicit requests above them.
        let err = Bounds::resolve(&request(Some(5.0), None, None, None), Some(2.0), None)
            .unwrap_err();
        assert!(err.contains("engagement limit"), "{err}");
        let err =
            Bounds::resolve(&request(None, Some(4), None, None), None, Some(2)).unwrap_err();
        assert!(err.contains("engagement limit"), "{err}");
        // The hard ceiling wins even when the engagement allows more.
        let err =
            Bounds::resolve(&request(Some(60.0), None, None, None), Some(100.0), None).unwrap_err();
        assert!(err.contains("hard cap"), "{err}");
    }

    #[test]
    fn load_test_urls_and_methods_are_restricted() {
        assert!(parse_url("http://127.0.0.1:8080/ok").is_ok());
        assert!(parse_url("https://example.test/").is_ok());
        for bad in ["ftp://example.test/", "file:///etc/passwd"] {
            assert!(parse_url(bad).unwrap_err().contains("scheme"), "{bad}");
        }
        assert!(parse_url("http://user:pass@example.test/").unwrap_err().contains("credentials"));
        assert!(parse_url("not a url").is_err());
        assert_eq!(parse_method(None).unwrap(), "GET");
        assert_eq!(parse_method(Some("head")).unwrap(), "HEAD");
        for bad in ["POST", "PUT", "DELETE", "PATCH"] {
            assert!(parse_method(Some(bad)).unwrap_err().contains("GET or HEAD"), "{bad}");
        }
    }

    #[test]
    fn stats_detect_rate_limits_backoff_lockout_and_stops() {
        let mut stats = Stats::default();
        for _ in 0..3 {
            stats.record(200, None, Duration::from_millis(5));
        }
        stats.record(429, Some("7"), Duration::from_millis(9));
        assert!(!stats.overloaded());
        let url = parse_url("http://127.0.0.1:1/limited").unwrap();
        let report =
            Report::from_stats(&url, "GET", &bounds(5.0, 2, 10, 0), Duration::ZERO, stats);
        assert_eq!(report.first_429, Some(4));
        assert_eq!(report.retry_after.as_deref(), Some("7"));
        assert_eq!(report.retry_after_seconds, Some(7));
        assert_eq!(report.latency_max, Some(9));
        assert!(report.rate_limiting_observed());
        assert_eq!(report.lockout_threshold, Some(4));
        assert!(!report.backoff_observed);

        // Escalating Retry-After values count as backoff.
        let mut backoff = Stats::default();
        backoff.record(429, Some("1"), Duration::from_millis(5));
        backoff.record(429, Some("2"), Duration::from_millis(5));
        let report = Report::from_stats(
            &url,
            "GET",
            &bounds(5.0, 2, 10, 0),
            Duration::ZERO,
            backoff,
        );
        assert!(report.backoff_observed);
        assert_eq!(report.throttle_events, 2);

        // Constant Retry-After is throttling, not backoff.
        let mut constant = Stats::default();
        constant.record(429, Some("30"), Duration::from_millis(5));
        constant.record(429, Some("30"), Duration::from_millis(5));
        let report = Report::from_stats(
            &url,
            "GET",
            &bounds(5.0, 2, 10, 0),
            Duration::ZERO,
            constant,
        );
        assert!(!report.backoff_observed);
        assert_eq!(report.retry_after_seconds, Some(30));

        // 503 with Retry-After is throttling too.
        let mut throttled = Stats::default();
        throttled.record(503, Some("5"), Duration::from_millis(5));
        let report = Report::from_stats(
            &url,
            "GET",
            &bounds(5.0, 2, 10, 0),
            Duration::ZERO,
            throttled,
        );
        assert!(report.rate_limiting_observed());
        assert_eq!(report.retry_after.as_deref(), Some("5"));

        // Half failing stops and suggests DoS susceptibility.
        let mut failing = Stats::default();
        for _ in 0..3 {
            failing.record(200, None, Duration::from_millis(5));
        }
        for _ in 0..17 {
            failing.record(503, None, Duration::ZERO);
        }
        assert!(failing.overloaded());
        let report = Report::from_stats(
            &url,
            "GET",
            &bounds(5.0, 2, 10, 0),
            Duration::ZERO,
            failing,
        );
        let kinds: Vec<_> = report.findings().into_iter().map(|f| f.kind).collect();
        assert_eq!(kinds, vec!["dos_susceptibility"]);
        assert_eq!(report.findings()[0].status, "suspected");

        // Half slow also stops.
        let mut slow = Stats::default();
        for _ in 0..MIN_SAMPLES {
            slow.record(200, None, Duration::from_millis(LATENCY_STOP_MS + 1));
        }
        let report = Report::from_stats(&url, "GET", &bounds(5.0, 2, 10, 0), Duration::ZERO, slow);
        assert!(report.too_slow);
        assert!(report.findings().iter().any(|f| f.kind == "dos_susceptibility"));
    }

    #[test]
    fn findings_flag_missing_rate_limiting_and_lockout_weakness() {
        let url = parse_url("http://127.0.0.1:1/ok").unwrap();
        let mut healthy = Stats::default();
        for _ in 0..MIN_SAMPLES {
            healthy.record(200, None, Duration::from_millis(2));
        }
        let report = Report::from_stats(
            &url,
            "GET",
            &bounds(20.0, 2, 1, 0),
            Duration::ZERO,
            healthy,
        );
        let findings = report.findings();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].kind, "missing_rate_limiting");
        assert_eq!(findings[0].status, "suspected");
        assert_eq!(findings[0].vuln_class, "missing-rate-limiting");
        let json = report.to_json();
        assert_eq!(json["rate_limiting_observed"], false);
        assert_eq!(json["findings"][0]["status"], "suspected");
        assert_eq!(json["rate_limit"]["observed"], false);

        // Repeated 401/403 without 423/429 raises a lockout weakness finding.
        let mut auth = Stats::default();
        for _ in 0..LOCKOUT_FAILURES {
            auth.record(401, None, Duration::from_millis(2));
        }
        let report =
            Report::from_stats(&url, "GET", &bounds(5.0, 2, 1, 0), Duration::ZERO, auth);
        let kinds: Vec<_> = report.findings().into_iter().map(|f| f.kind).collect();
        assert!(kinds.contains(&"lockout_weakness"), "{kinds:?}");
        assert_eq!(report.auth_failures, LOCKOUT_FAILURES);

        // A 423 records the lockout threshold and is not a missing-lockout finding.
        let mut locked = Stats::default();
        for _ in 0..LOCKOUT_FAILURES {
            locked.record(401, None, Duration::from_millis(2));
        }
        locked.record(423, None, Duration::from_millis(2));
        let report =
            Report::from_stats(&url, "GET", &bounds(5.0, 2, 1, 0), Duration::ZERO, locked);
        assert_eq!(report.lockout_threshold, Some(LOCKOUT_FAILURES as usize + 1));
        assert!(!report.findings().iter().any(|f| f.kind == "lockout_weakness"));
    }

    #[test]
    fn mock_server_429_is_detected_through_the_scope_gate() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(AtomicUsize::new(0));
        let counter = seen.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                counter.fetch_add(1, Ordering::Relaxed);
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    head.push(byte[0]);
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        let guard = NetGuard::targeted(started_scope(port));
        let url = parse_url(&format!("http://127.0.0.1:{port}/limited")).unwrap();
        let bounds = bounds(20.0, 2, 1, 0);
        let cancel = AtomicBool::new(false);
        let report = run_guarded(&guard, &url, "GET", &bounds, &cancel).unwrap();
        assert!(report.rate_limiting_observed(), "{}", report.render());
        assert_eq!(report.retry_after.as_deref(), Some("30"));
        assert_eq!(report.retry_after_seconds, Some(30));
        assert_eq!(report.statuses.get(&429), Some(&(report.completed as u32)));
        assert!(report.completed <= 20, "{}", report.completed);
        assert!(seen.load(Ordering::Relaxed) >= report.completed);
        let json = report.to_json();
        assert_eq!(json["rate_limiting_observed"], true);
        assert_eq!(json["retry_after"], "30");
        assert_eq!(json["rate_limit"]["retry_after_seconds"], 30);
        assert!(!json["statuses"]["429"].is_null());
    }

    #[test]
    fn out_of_scope_target_is_refused_without_sending() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_ne!(port, 1);
        let guard = NetGuard::targeted(started_scope(1));
        let url = parse_url(&format!("http://127.0.0.1:{port}/limited")).unwrap();
        let bounds = bounds(5.0, 1, 1, 0);
        let cancel = AtomicBool::new(false);
        let err = run_guarded(&guard, &url, "GET", &bounds, &cancel).unwrap_err();
        assert!(err.contains("not in the engagement scope"), "{err}");
    }

    /// A fake transport for engine stop-condition and cancellation tests.
    struct Scripted {
        replies: Vec<(u16, Option<&'static str>, u64)>,
        calls: AtomicUsize,
    }

    impl Transport for Scripted {
        fn send(
            &self,
            _method: &str,
            _url: &Url,
            stop: &AtomicBool,
            _cancel: &AtomicBool,
            _deadline: Instant,
        ) -> Result<Reply, TransportError> {
            let index = self.calls.fetch_add(1, Ordering::Relaxed);
            let (status, retry_after, millis) =
                self.replies[index.min(self.replies.len().saturating_sub(1))];
            let _ = stop;
            Ok(Reply {
                status,
                retry_after: retry_after.map(str::to_string),
                elapsed: Duration::from_millis(millis),
            })
        }
    }

    #[test]
    fn engine_stops_on_error_rate_and_records_metrics() {
        let transport = Scripted {
            replies: vec![(503, None, 1)],
            calls: AtomicUsize::new(0),
        };
        let url = parse_url("http://127.0.0.1:1/failing").unwrap();
        let bounds = bounds(50.0, 2, 1, 0);
        let limiter = RateLimiter::new(Limits {
            rate_per_sec: Some(50.0),
            burst: Some(1),
            jitter_ms: 0,
            max_concurrency: Some(2),
        });
        let cancel = AtomicBool::new(false);
        let report = run(&transport, &url, "GET", &bounds, limiter, "127.0.0.1", &cancel).unwrap();
        assert!(report.overloaded, "{}", report.render());
        assert!(
            report.stopped.as_deref().unwrap_or_default().contains("failing"),
            "{:?}",
            report.stopped
        );
        let calls = transport.calls.load(Ordering::Relaxed);
        assert!(calls >= MIN_SAMPLES, "{calls}");
        assert!(calls <= MIN_SAMPLES + 2, "stopped promptly at {calls}");
        assert!(report.findings().iter().any(|f| f.kind == "dos_susceptibility"));
    }

    /// Succeeds once, then refuses like a governor budget stop.
    struct BudgetStop {
        calls: AtomicUsize,
    }

    impl Transport for BudgetStop {
        fn send(
            &self,
            _method: &str,
            _url: &Url,
            _stop: &AtomicBool,
            _cancel: &AtomicBool,
            _deadline: Instant,
        ) -> Result<Reply, TransportError> {
            let nth = self.calls.fetch_add(1, Ordering::Relaxed);
            if nth == 0 {
                Ok(Reply { status: 200, retry_after: None, elapsed: Duration::from_millis(1) })
            } else {
                Err(TransportError::Refused(
                    "Blocked by governor: budget exhausted: request budget (1) reached"
                        .to_string(),
                ))
            }
        }
    }

    #[test]
    fn engine_stops_on_a_mid_run_refusal_and_keeps_metrics() {
        let transport = BudgetStop { calls: AtomicUsize::new(0) };
        let url = parse_url("http://127.0.0.1:1/ok").unwrap();
        let bounds = bounds(50.0, 1, 1, 0);
        let limiter = RateLimiter::new(Limits {
            rate_per_sec: Some(50.0),
            burst: Some(1),
            jitter_ms: 0,
            max_concurrency: Some(1),
        });
        let cancel = AtomicBool::new(false);
        let report = run(&transport, &url, "GET", &bounds, limiter, "127.0.0.1", &cancel).unwrap();
        assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
        assert_eq!(report.completed, 1);
        assert!(
            report.stopped.as_deref().unwrap_or_default().contains("budget exhausted"),
            "{:?}",
            report.stopped
        );
        let json = report.to_json();
        assert_eq!(json["completed"], 1);
        assert!(
            json["stopped"].as_str().unwrap_or_default().contains("budget exhausted"),
            "{json}"
        );
    }

    /// A transport that trips the user cancel flag after its first request.
    struct CancelAfterOne {
        calls: AtomicUsize,
        cancel: Arc<AtomicBool>,
    }

    impl Transport for CancelAfterOne {
        fn send(
            &self,
            _method: &str,
            _url: &Url,
            _stop: &AtomicBool,
            _cancel: &AtomicBool,
            _deadline: Instant,
        ) -> Result<Reply, TransportError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.cancel.store(true, Ordering::Relaxed);
            Ok(Reply { status: 200, retry_after: None, elapsed: Duration::from_millis(1) })
        }
    }

    #[test]
    fn engine_aborts_promptly_on_user_cancel() {
        let cancel = Arc::new(AtomicBool::new(false));
        let transport =
            CancelAfterOne { calls: AtomicUsize::new(0), cancel: cancel.clone() };
        let url = parse_url("http://127.0.0.1:1/ok").unwrap();
        let bounds = bounds(50.0, 1, 1, 0);
        let limiter = RateLimiter::new(Limits {
            rate_per_sec: Some(50.0),
            burst: Some(1),
            jitter_ms: 0,
            max_concurrency: Some(1),
        });
        let started = Instant::now();
        let report = run(
            &transport,
            &url,
            "GET",
            &bounds,
            limiter,
            "127.0.0.1",
            cancel.as_ref(),
        )
        .unwrap();
        assert_eq!(transport.calls.load(Ordering::Relaxed), 1);
        assert!(report.completed <= 1);
        assert_eq!(report.stopped.as_deref(), Some("stopped by user"));
        assert!(started.elapsed() < Duration::from_millis(500));
    }

    /// A fake transport that records when each request was sent.
    struct Timed {
        times: Arc<Mutex<Vec<Instant>>>,
    }

    impl Transport for Timed {
        fn send(
            &self,
            _method: &str,
            _url: &Url,
            _stop: &AtomicBool,
            _cancel: &AtomicBool,
            _deadline: Instant,
        ) -> Result<Reply, TransportError> {
            self.times.lock().unwrap().push(Instant::now());
            Ok(Reply { status: 200, retry_after: None, elapsed: Duration::from_millis(1) })
        }
    }

    #[test]
    fn engine_paces_requests_with_the_shared_limiter_and_jitter() {
        let times = Arc::new(Mutex::new(Vec::<Instant>::new()));
        let transport = Timed { times: times.clone() };
        let url = parse_url("http://127.0.0.1:1/ok").unwrap();
        // 10 req/s with burst 1 and deterministic 20ms jitter.
        let bounds = bounds(10.0, 2, 1, 25);
        let limiter = RateLimiter::with_rng(
            Limits {
                rate_per_sec: Some(10.0),
                burst: Some(1),
                jitter_ms: 25,
                max_concurrency: Some(2),
            },
            Arc::new(|| 20),
        );
        let cancel = AtomicBool::new(false);
        let report =
            run(&transport, &url, "GET", &bounds, limiter, "127.0.0.1", &cancel).unwrap();
        // The hard rate ceiling is never exceeded: 10 req/s for one second
        // is at most 10 requests.
        assert!(report.completed <= 10, "{}", report.completed);
        let mut times = times.lock().unwrap().clone();
        times.sort();
        assert_eq!(times.len(), report.completed);
        // Each request waits for a token and its bounded jitter, so arrivals
        // are at least one token interval apart.
        for pair in times.windows(2) {
            let gap = pair[1].duration_since(pair[0]);
            assert!(gap >= Duration::from_millis(95), "{gap:?}");
        }
        assert_eq!(report.bounds.jitter_ms, 25);
    }

    #[test]
    fn governor_retry_window_covers_slow_rates_and_long_leases() {
        let scope = parse_engagement(
            "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"127.0.0.1\"]\n\
             ports = [80]\nmax_rate = 0.1\n",
        )
        .unwrap()
        .scope;
        let guard = NetGuard::targeted(scope);
        let window = guard_retry_window(&guard, Duration::from_secs(10));
        // 0.1 req/s waits 10 s for a token; the old 5 s window aborted here.
        assert!(window >= Duration::from_secs(11), "{window:?}");
        let refusal = "Blocked by governor: rate governor refused the request: rate limit \
                       reached; retry after 10000ms";
        let wait = transient(refusal).expect("rate refusal is transient");
        assert_eq!(wait, Duration::from_secs(10));
        assert!(RETRY_WINDOW < wait, "the retry exceeds the old fixed window");
        assert!(
            Instant::now().elapsed().saturating_add(wait) <= window,
            "{wait:?} must fit {window:?}"
        );
        assert!(is_refusal(refusal));
        // A slow in-flight request holding the only concurrency lease is
        // covered too, with or without a scope rate.
        let no_rate = parse_engagement(
            "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"127.0.0.1\"]\nports = [80]\n",
        )
        .unwrap()
        .scope;
        let guard = NetGuard::targeted(no_rate);
        assert!(
            guard_retry_window(&guard, Duration::from_secs(10)) >= Duration::from_secs(11)
        );
        assert!(guard_retry_window(&guard, Duration::from_secs(2)) >= RETRY_WINDOW);
        // A tiny configured rate cannot allocate a multi-minute/year wait:
        // the window is capped at the hard duration ceiling plus one timeout.
        let tiny = parse_engagement(
            "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"127.0.0.1\"]\n\
             ports = [80]\nmax_rate = 0.001\n",
        )
        .unwrap()
        .scope;
        let guard = NetGuard::targeted(tiny);
        assert_eq!(
            guard_retry_window(&guard, Duration::from_secs(10)),
            MAX_RETRY_WINDOW
        );
    }

    /// Imports a trusted engagement with `max_rate`, consumes its single
    /// governor burst token, and times a one-second run that must wait for
    /// the next token.
    fn depleted_governor_run(max_rate: &str) -> (Result<Report, String>, Duration) {
        let name = format!("loadtest-retry-{}", max_rate.replace('.', "_"));
        let root = crate::sandbox::test_support::temp_dir(&name);
        let project = root.join("project");
        let state = root.join("state");
        std::fs::create_dir_all(&project).unwrap();
        let template = root.join("engagement.toml");
        std::fs::write(
            &template,
            format!(
                "mode = \"blackbox\"\n[load_testing]\napproved = true\n[scope]\n\
                 allowed_hosts = [\"127.0.0.1\"]\nports = [1]\nmax_rate = {max_rate}\n"
            ),
        )
        .unwrap();
        crate::scope::import_engagement_in(&state, &project, Some(&template)).unwrap();
        let guard = NetGuard::for_cyber_in(&project, &state).unwrap();
        let url = parse_url("http://127.0.0.1:1/ok").unwrap();
        // First admission takes the single burst token; drop only its lease.
        let (_, _, admission) = guard.client_for(url.as_str(), "GET").unwrap();
        drop(admission);
        let bounds = Bounds::resolve(
            &BoundsRequest { duration_secs: Some(1), ..Default::default() },
            guard.scope().and_then(|scope| scope.max_rate),
            guard.scope().and_then(|scope| scope.max_concurrency),
        )
        .unwrap();
        let cancel = AtomicBool::new(false);
        let started = Instant::now();
        let outcome = run_guarded(&guard, &url, "GET", &bounds, &cancel);
        let elapsed = started.elapsed();
        let _ = std::fs::remove_dir_all(&root);
        (outcome, elapsed)
    }

    #[test]
    fn governor_retry_wait_past_the_run_deadline_stops_promptly() {
        // ~10 s governor wait against an approved one-second run: the retry
        // window alone would allow it, but the run deadline must not.
        let (outcome, elapsed) = depleted_governor_run("0.1");
        let err = outcome.expect_err("the run must stop instead of waiting 10 s");
        assert!(err.contains("run duration reached while waiting for the governor"), "{err}");
        assert!(elapsed < Duration::from_secs(1), "waited {elapsed:?}");
    }

    #[test]
    fn tiny_governor_rate_does_not_allocate_a_minute_long_wait() {
        // ~100 s governor wait with the retry window capped: refused promptly.
        let (outcome, elapsed) = depleted_governor_run("0.01");
        let err = outcome.expect_err("the run must stop instead of waiting 100 s");
        assert!(
            err.contains("run duration reached while waiting for the governor")
                || err.contains("rate limit reached"),
            "{err}"
        );
        assert!(elapsed < Duration::from_secs(1), "waited {elapsed:?}");
    }

    #[test]
    fn suspected_findings_are_recorded_once_without_upgrading_status() {
        let root = crate::sandbox::test_support::temp_dir("loadtest-record");
        let project = root.join("project");
        std::fs::create_dir_all(&project).unwrap();
        let url = parse_url("http://127.0.0.1:1/ok").unwrap();
        let mut stats = Stats::default();
        for _ in 0..MIN_SAMPLES {
            stats.record(200, None, Duration::from_millis(2));
        }
        let report = Report::from_stats(
            &url,
            "GET",
            &bounds(20.0, 2, 1, 0),
            Duration::ZERO,
            stats,
        );
        let ids = record_suspected_findings(&project, &url, &report).unwrap();
        assert_eq!(ids.len(), 1);
        let again = record_suspected_findings(&project, &url, &report).unwrap();
        assert!(again.is_empty(), "{again:?}");
        let store = crate::engagement::Store::open(&project).unwrap();
        let findings = store.load_findings().unwrap();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].title, "No rate limiting observed under bounded load");
        assert_eq!(findings[0].vuln_class, "missing-rate-limiting");
        assert_eq!(findings[0].status.as_str(), "suspected");
        assert_eq!(findings[0].endpoint, "/ok");
        let _ = std::fs::remove_dir_all(&root);
    }
}
