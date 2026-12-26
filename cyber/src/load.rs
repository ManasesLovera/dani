//! Bounded load and rate-limit check. Opt-in, with hard ceilings on rate,
//! concurrency and duration that no engagement can raise.
//!
//! The bounded engine lives in `dani::loadtest` and is shared with the host
//! `load_test` tool. This helper keeps its CLI/JSON contract: it requires
//! `--confirm-load`, the trusted engagement's `[load_testing] approved =
//! true` (propagated to inside the sandbox through the gate limits), and
//! sends every request through [`crate::net::Net`] so the scope gate and
//! governor stay authoritative.

use std::sync::atomic::AtomicBool;
use std::time::Instant;

use reqwest::Url;

use dani::loadtest::{self, Bounds, BoundsRequest, Transport, TransportError};
use dani::ratelimit::{Limits, RateLimiter};

use crate::Failure;
use crate::Outcome;
use crate::net::{Net, NetArgs};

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
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=loadtest::MAX_DURATION_SECS))]
    pub duration: u64,
    /// Parallel requests (at most 10).
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=i64::from(loadtest::MAX_CONCURRENCY)))]
    pub concurrency: Option<u32>,
    /// Random delay of up to this many milliseconds before each request.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u64).range(0..=loadtest::MAX_JITTER_MS))]
    pub jitter_ms: u64,
    /// `--rate` is the requests per second (default 5, at most 50).
    #[command(flatten)]
    pub net: NetArgs,
}

/// Routes the engine's requests through [`Net`], which keeps the scope
/// gate, governor and its own pacing/concurrency in force.
struct HelperTransport<'a>(&'a Net);

impl Transport for HelperTransport<'_> {
    fn send(
        &self,
        method: &str,
        url: &Url,
        _stop: &AtomicBool,
        _cancel: &AtomicBool,
        deadline: Instant,
    ) -> Result<loadtest::Reply, TransportError> {
        match self.0.send_until(method, url, &[], None, loadtest::MAX_BODY, deadline) {
            Ok(reply) => Ok(loadtest::Reply {
                status: reply.status,
                retry_after: reply.header("retry-after").map(str::to_string),
                elapsed: reply.elapsed,
            }),
            Err(Failure::Refused(reason)) => Err(TransportError::Refused(reason)),
            Err(Failure::Failed(reason)) => Err(TransportError::Failed(reason)),
        }
    }
}

pub fn run(args: &Args) -> Result<Outcome, Failure> {
    if !args.confirm_load {
        return Err(Failure::Refused(
            "load tests need explicit user approval: ask the user, then pass --confirm-load"
                .to_string(),
        ));
    }
    let net = Net::open(&args.net, Some(loadtest::DEFAULT_RPS), args.concurrency)?;
    if !net.load_testing_approved() {
        return Err(Failure::Refused(
            "load testing is not approved for this engagement: ask the user to add \
             [load_testing] approved = true to the engagement template and re-run \
             `dani cyber import`"
                .to_string(),
        ));
    }
    let request = BoundsRequest {
        rate_per_second: args.net.rate,
        concurrency: args.concurrency,
        duration_secs: Some(args.duration),
        jitter_ms: Some(args.jitter_ms),
    };
    let bounds = Bounds::resolve(&request, net.scope_max_rate(), net.max_concurrency())
        .map_err(Failure::Refused)?;
    let url = loadtest::parse_url(&args.url).map_err(Failure::Refused)?;
    let method = loadtest::parse_method(Some(&args.method)).map_err(Failure::Refused)?;
    // `Net` already paces and caps concurrency in its own limiter; the
    // engine's limiter only spreads requests with the bounded jitter.
    let limiter = RateLimiter::new(Limits {
        jitter_ms: bounds.jitter_ms,
        ..Limits::default()
    });
    limiter.validate().map_err(Failure::Refused)?;
    let cancel = AtomicBool::new(false);
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    let report = loadtest::run(
        &HelperTransport(&net),
        &url,
        &method,
        &bounds,
        limiter,
        &host,
        &cancel,
    )
    .map_err(Failure::Refused)?;
    Ok(Outcome::ok(report.to_json()))
}
