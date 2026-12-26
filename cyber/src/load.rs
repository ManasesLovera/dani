//! Bounded load and rate-limit check. Opt-in, with hard ceilings on rate,
//! concurrency and duration that no engagement can raise.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use reqwest::Url;
use serde_json::{Value, json};

use crate::net::{Net, NetArgs};
use crate::{Failure, Outcome};

const MAX_RPS: f64 = 50.0;
const DEFAULT_RPS: f64 = 5.0;
const MAX_CONCURRENCY: u32 = 10;
const DEFAULT_CONCURRENCY: u32 = 2;
const MAX_DURATION_SECS: u64 = 60;
/// Samples needed before the error-rate stop condition applies.
const MIN_SAMPLES: usize = 20;
const MAX_BODY: usize = 64 * 1024;

#[derive(Debug, clap::Parser)]
#[command(
    name = "dani-cyber-load",
    about = "Bounded load and rate-limit check against one in-scope URL"
)]
pub struct Args {
    /// Target http(s) URL.
    pub url: String,
    /// Confirms the user approved this load test (ask them first).
    #[arg(long)]
    pub confirm_load: bool,
    /// GET or HEAD.
    #[arg(long, default_value = "GET", value_parser = ["GET", "HEAD"])]
    pub method: String,
    /// Seconds to run (at most 60).
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=MAX_DURATION_SECS))]
    pub duration: u64,
    /// Parallel requests (at most 10).
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_CONCURRENCY)))]
    pub concurrency: Option<u32>,
    /// Random delay of up to this many milliseconds before each request.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u64).range(0..=1000))]
    pub jitter_ms: u64,
    /// `--rate` is the requests per second (default 5, at most 50).
    #[command(flatten)]
    pub net: NetArgs,
}

#[derive(Debug, Default)]
struct Stats {
    statuses: BTreeMap<u16, u32>,
    latencies_ms: Vec<u64>,
    errors: u32,
    first_429: Option<usize>,
    retry_after: Option<String>,
    stopped: Option<String>,
}

impl Stats {
    fn samples(&self) -> usize {
        self.latencies_ms.len() + self.errors as usize
    }

    fn record(&mut self, status: u16, retry_after: Option<&str>, elapsed: Duration) {
        self.latencies_ms.push(elapsed.as_millis() as u64);
        *self.statuses.entry(status).or_default() += 1;
        if status == 429 {
            self.first_429.get_or_insert(self.samples());
            if let Some(value) = retry_after {
                self.retry_after = Some(value.to_string());
            }
        }
    }

    /// Half of the requests failing means the target is struggling: stop.
    fn overloaded(&self) -> bool {
        let server_errors: u32 = self.statuses.range(500..600).map(|(_, count)| count).sum();
        self.samples() >= MIN_SAMPLES
            && (server_errors + self.errors) as usize * 2 >= self.samples()
    }

    fn report(&mut self) -> Value {
        self.latencies_ms.sort_unstable();
        let percentile = |p: usize| {
            let last = self.latencies_ms.len().checked_sub(1)?;
            self.latencies_ms.get(last * p / 100).copied()
        };
        json!({
            "completed": self.latencies_ms.len(),
            "transport_errors": self.errors,
            "statuses": self
                .statuses
                .iter()
                .map(|(status, count)| (status.to_string(), json!(count)))
                .collect::<serde_json::Map<_, _>>(),
            "rate_limiting_observed": self.first_429.is_some(),
            "first_429_at_request": self.first_429,
            "retry_after": self.retry_after,
            "latency_ms": {
                "p50": percentile(50),
                "p95": percentile(95),
                "max": percentile(100),
            },
            "stopped": self.stopped,
        })
    }
}

pub fn run(args: &Args) -> Result<Outcome, Failure> {
    if !args.confirm_load {
        return Err(Failure::Refused(
            "load tests need explicit user approval: ask the user, then pass --confirm-load"
                .to_string(),
        ));
    }
    if args.net.rate.is_some_and(|rate| rate > MAX_RPS) {
        return Err(Failure::Refused(format!(
            "--rate is capped at {MAX_RPS} requests per second"
        )));
    }
    let net = Net::open(&args.net, Some(DEFAULT_RPS), args.concurrency)?;
    let concurrency = args.concurrency.unwrap_or_else(|| {
        net.max_concurrency()
            .map_or(DEFAULT_CONCURRENCY, |max| max.min(DEFAULT_CONCURRENCY))
    });
    let url = Url::parse(&args.url)
        .map_err(|err| Failure::Refused(format!("invalid URL {:?}: {err}", args.url)))?;
    let rate = net.rate().min(MAX_RPS);
    let total = (rate * args.duration as f64).ceil() as u32;
    let started = Instant::now();
    let deadline = started + Duration::from_secs(args.duration);
    let sent = AtomicU32::new(0);
    let stop = AtomicBool::new(false);
    let stats = Mutex::new(Stats::default());
    let refusal = Mutex::new(None);
    thread::scope(|threads| {
        for _ in 0..concurrency {
            threads.spawn(|| {
                while !stop.load(Ordering::Relaxed)
                    && Instant::now() < deadline
                    && sent.fetch_add(1, Ordering::Relaxed) < total
                {
                    if args.jitter_ms > 0 {
                        // Clock noise is enough to spread requests out.
                        let noise = u64::from(started.elapsed().subsec_nanos());
                        thread::sleep(Duration::from_millis(noise % (args.jitter_ms + 1)));
                    }
                    let result = net.send(&args.method, &url, &[], None, MAX_BODY);
                    let mut stats = stats
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    match result {
                        Ok(reply) => {
                            stats.record(reply.status, reply.header("retry-after"), reply.elapsed)
                        }
                        Err(Failure::Failed(_)) => stats.errors += 1,
                        Err(Failure::Refused(reason)) => {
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
                    }
                }
            });
        }
    });
    let mut stats = stats
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(reason) = refusal
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        && stats.samples() == 0
    {
        return Err(Failure::Refused(reason));
    }
    let mut report = stats.report();
    report["url"] = json!(url.as_str());
    report["rate_per_second"] = json!(rate);
    report["concurrency"] = json!(concurrency);
    report["elapsed_ms"] = json!(started.elapsed().as_millis() as u64);
    Ok(Outcome::ok(report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_429_and_stops_on_a_failing_target() {
        let mut stats = Stats::default();
        for _ in 0..3 {
            stats.record(200, None, Duration::from_millis(5));
        }
        stats.record(429, Some("7"), Duration::from_millis(9));
        assert!(!stats.overloaded());
        let report = stats.report();
        assert_eq!(report["first_429_at_request"], 4);
        assert_eq!(report["retry_after"], "7");
        assert_eq!(report["latency_ms"]["max"], 9);
        for _ in 0..16 {
            stats.record(503, None, Duration::ZERO);
        }
        assert!(stats.overloaded());
    }
}
