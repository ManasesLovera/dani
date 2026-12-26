//! Per-host token-bucket rate limiting, concurrency caps and jitter.
//!
//! Shared by the T15 governor and helpers (T10/T14 load testing): the token
//! bucket gives a direct per-host rate and burst, permits enforce a
//! per-host in-flight concurrency cap, and every acquired request gets
//! uniform jitter in `0..=jitter_ms` to spread retries.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A lazily refilled token bucket for one host.
#[derive(Debug, Clone, PartialEq)]
pub struct TokenBucket {
    rate_per_sec: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    /// Creates a full bucket starting at `Instant::now()`.
    pub fn new(rate_per_sec: f64, burst: f64) -> Result<Self, String> {
        Self::new_at(rate_per_sec, burst, Instant::now())
    }

    /// Creates a full bucket whose clock starts at `now` (deterministic
    /// tests and rate limiters passing the same instant to every call).
    pub fn new_at(rate_per_sec: f64, burst: f64, now: Instant) -> Result<Self, String> {
        if !rate_per_sec.is_finite() || rate_per_sec <= 0.0 {
            return Err(format!("rate must be greater than zero, got {rate_per_sec}"));
        }
        if !burst.is_finite() || burst < 1.0 {
            return Err(format!("burst must be at least 1, got {burst}"));
        }
        Ok(Self { rate_per_sec, burst, tokens: burst, last: now })
    }

    /// Refills at `now` and returns the tokens available.
    #[allow(dead_code)]
    pub fn tokens_at(&mut self, now: Instant) -> f64 {
        self.refill(now);
        self.tokens
    }

    /// Rebuilds a bucket from persisted state at `now_ms` (milliseconds since
    /// the Unix epoch): tokens refill for the elapsed time since `last_ms`
    /// and the bucket clock starts now. Used by the governor so every worker
    /// and process shares the same per-host bucket.
    pub fn from_persisted(
        rate_per_sec: f64,
        burst: f64,
        tokens: f64,
        last_ms: u64,
        now_ms: u64,
    ) -> Result<Self, String> {
        let now = Instant::now();
        let mut bucket = Self::new_at(rate_per_sec, burst, now)?;
        if tokens.is_finite() && tokens >= 0.0 {
            let elapsed = now_ms.saturating_sub(last_ms) as f64 / 1000.0;
            bucket.tokens = (tokens + elapsed * rate_per_sec).min(burst);
        }
        bucket.last = now;
        Ok(bucket)
    }

    /// Tokens available after the last refill or take.
    pub fn tokens(&self) -> f64 {
        self.tokens
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.burst);
            self.last = now;
        }
    }

    /// Consumes one token at `now`, or returns how long until one is ready.
    pub fn try_take_at(&mut self, now: Instant) -> Result<(), Duration> {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let missing = 1.0 - self.tokens;
            Err(Duration::from_secs_f64(missing / self.rate_per_sec))
        }
    }
}

/// Per-host limiting configuration. Unset fields mean unlimited.
#[derive(Debug, Clone, PartialEq)]
pub struct Limits {
    /// Requests per second per host.
    pub rate_per_sec: Option<f64>,
    /// Token-bucket capacity per host; defaults to `ceil(rate).max(1)`.
    pub burst: Option<u32>,
    /// Maximum uniform jitter in milliseconds added after a token.
    pub jitter_ms: u64,
    /// Maximum concurrent in-flight requests per host.
    pub max_concurrency: Option<u32>,
}

impl Default for Limits {
    fn default() -> Self {
        Self { rate_per_sec: None, burst: None, jitter_ms: 0, max_concurrency: None }
    }
}

/// Why a request could not get a slot.
#[derive(Debug, Clone, PartialEq)]
pub enum LimitError {
    /// The host token bucket is empty; wait `retry_after` for the next token.
    Rate { retry_after: Duration },
    /// The host already has `max_concurrency` requests in flight.
    Concurrency { host: String },
}

impl fmt::Display for LimitError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LimitError::Rate { retry_after } => write!(
                out,
                "rate limit reached; retry after {}ms",
                retry_after.as_millis().max(1)
            ),
            LimitError::Concurrency { host } => {
                write!(out, "concurrency limit reached for host {host}")
            }
        }
    }
}

type Rng = Arc<dyn Fn() -> u64 + Send + Sync>;

struct HostState {
    bucket: Option<TokenBucket>,
    in_flight: u32,
}

/// Per-host token buckets and concurrency slots. Clones share the state.
#[derive(Clone)]
pub struct RateLimiter {
    hosts: Arc<Mutex<HashMap<String, HostState>>>,
    limits: Limits,
    rng: Rng,
}

/// A held concurrency slot; dropping it releases the slot.
pub struct Permit {
    hosts: Arc<Mutex<HashMap<String, HostState>>>,
    host: String,
}

impl fmt::Debug for Permit {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Permit").field("host", &self.host).finish()
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if let Ok(mut hosts) = self.hosts.lock() {
            if let Some(state) = hosts.get_mut(&self.host) {
                state.in_flight = state.in_flight.saturating_sub(1);
            }
        }
    }
}

impl RateLimiter {
    pub fn new(limits: Limits) -> Self {
        Self::with_rng(limits, Arc::new(random_u64))
    }

    /// Builds a limiter with an injected jitter source (deterministic tests).
    pub fn with_rng(limits: Limits, rng: Rng) -> Self {
        Self { hosts: Arc::new(Mutex::new(HashMap::new())), limits, rng }
    }

    /// Validates the limits before a limiter is used for enforcement.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(rate) = self.limits.rate_per_sec {
            let burst = self
                .limits
                .burst
                .map(f64::from)
                .unwrap_or_else(|| rate.ceil().max(1.0));
            TokenBucket::new(rate, burst)?;
        }
        if self.limits.max_concurrency == Some(0) {
            return Err("max_concurrency must be at least 1".to_string());
        }
        Ok(())
    }

    /// Acquires a token and concurrency slot for `host` at `Instant::now()`.
    /// Shared helpers without persisted state (T10/T14) use this; the T15
    /// governor keeps the authoritative buckets in trusted host state.
    #[allow(dead_code)]
    pub fn acquire(&self, host: &str) -> Result<(Permit, Duration), LimitError> {
        self.acquire_at(host, Instant::now())
    }

    /// Acquires a token and concurrency slot for `host` at `now`, returning
    /// the permit and the jitter to sleep before sending the request.
    #[allow(dead_code)]
    pub fn acquire_at(&self, host: &str, now: Instant) -> Result<(Permit, Duration), LimitError> {
        let mut hosts = self
            .hosts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let burst = self.limits.rate_per_sec.map(|rate| {
            let burst = self
                .limits
                .burst
                .map(f64::from)
                .unwrap_or_else(|| rate.ceil().max(1.0));
            (rate, burst)
        });
        let state = hosts.entry(host.to_string()).or_insert_with(|| HostState {
            bucket: burst.and_then(|(rate, burst)| TokenBucket::new_at(rate, burst, now).ok()),
            in_flight: 0,
        });
        if let Some(max) = self.limits.max_concurrency
            && state.in_flight >= max
        {
            return Err(LimitError::Concurrency { host: host.to_string() });
        }
        if let Some(bucket) = &mut state.bucket
            && let Err(retry_after) = bucket.try_take_at(now)
        {
            return Err(LimitError::Rate { retry_after });
        }
        state.in_flight += 1;
        let permit = Permit { hosts: self.hosts.clone(), host: host.to_string() };
        Ok((permit, self.jitter()))
    }

    /// Uniform random delay in `0..=jitter_ms`; zero when jitter is off.
    pub fn jitter(&self) -> Duration {
        if self.limits.jitter_ms == 0 {
            return Duration::ZERO;
        }
        let span = self.limits.jitter_ms.saturating_add(1);
        let value = (self.rng)() % span;
        Duration::from_millis(value)
    }
}

fn random_u64() -> u64 {
    // Jitter is not a security boundary: fall back to zero jitter on a
    // failing RNG instead of refusing requests.
    getrandom::u64().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket_allows_burst_then_paces_at_rate() {
        let t0 = Instant::now();
        let mut bucket = TokenBucket::new_at(2.0, 3.0, t0).unwrap();
        for nth in 0..3 {
            assert!(bucket.try_take_at(t0).is_ok(), "burst token {nth}");
        }
        let wait = bucket.try_take_at(t0).unwrap_err();
        assert!(
            wait > Duration::from_millis(490) && wait <= Duration::from_millis(500),
            "{wait:?}"
        );
        // Half a second refills exactly one token at 2 rps.
        let wait = bucket.try_take_at(t0 + Duration::from_millis(250)).unwrap_err();
        assert!(
            wait > Duration::from_millis(240) && wait <= Duration::from_millis(250),
            "{wait:?}"
        );
        assert!(bucket.try_take_at(t0 + Duration::from_millis(500)).is_ok());
        // Long idle time never exceeds the burst capacity.
        let t1 = t0 + Duration::from_secs(10);
        assert!((bucket.tokens_at(t1) - 3.0).abs() < 1e-9);
        for _ in 0..3 {
            assert!(bucket.try_take_at(t1).is_ok());
        }
        assert!(bucket.try_take_at(t1).is_err());
    }

    #[test]
    fn token_bucket_rejects_invalid_limits() {
        let now = Instant::now();
        assert!(TokenBucket::new_at(0.0, 1.0, now).is_err());
        assert!(TokenBucket::new_at(-1.0, 1.0, now).is_err());
        assert!(TokenBucket::new_at(f64::NAN, 1.0, now).is_err());
        assert!(TokenBucket::new_at(1.0, 0.0, now).is_err());
        assert!(TokenBucket::new_at(1.0, 0.5, now).is_err());
    }

    #[test]
    fn persisted_bucket_state_refills_and_consumes() {
        let mut bucket = TokenBucket::from_persisted(2.0, 3.0, 1.0, 1_000, 1_500).unwrap();
        assert!((bucket.tokens() - 2.0).abs() < 1e-9);
        assert!(bucket.try_take_at(Instant::now()).is_ok());
        assert!((bucket.tokens() - 1.0).abs() < 0.01);
        // Refill is capped at the burst even after a long idle time.
        let bucket = TokenBucket::from_persisted(2.0, 3.0, 0.0, 1_000, 100_000).unwrap();
        assert!((bucket.tokens() - 3.0).abs() < 1e-9);
        assert!(TokenBucket::from_persisted(0.0, 1.0, 0.0, 0, 0).is_err());
    }

    #[test]
    fn rate_limiter_limits_each_host_independently() {
        let limiter = RateLimiter::new(Limits {
            rate_per_sec: Some(1.0),
            burst: Some(1),
            jitter_ms: 0,
            max_concurrency: None,
        });
        let t0 = Instant::now();
        let (_permit, jitter) = limiter.acquire_at("a.test", t0).unwrap();
        assert_eq!(jitter, Duration::ZERO);
        match limiter.acquire_at("a.test", t0).unwrap_err() {
            LimitError::Rate { retry_after } => {
                assert!(
                    retry_after > Duration::from_millis(990)
                        && retry_after <= Duration::from_secs(1),
                    "{retry_after:?}"
                );
            }
            other => panic!("expected rate error, got {other:?}"),
        }
        // Another host has its own bucket.
        assert!(limiter.acquire_at("b.test", t0).is_ok());
        // After the interval a token is available again.
        assert!(limiter.acquire_at("a.test", t0 + Duration::from_secs(1)).is_ok());
    }

    #[test]
    fn rate_limiter_burst_is_enforced() {
        let limiter = RateLimiter::new(Limits {
            rate_per_sec: Some(1.0),
            burst: Some(3),
            jitter_ms: 0,
            max_concurrency: None,
        });
        let t0 = Instant::now();
        let permits: Vec<_> = (0..3)
            .map(|nth| limiter.acquire_at("a.test", t0).unwrap_or_else(|err| panic!("{nth}: {err}")))
            .collect();
        assert!(matches!(
            limiter.acquire_at("a.test", t0),
            Err(LimitError::Rate { .. })
        ));
        drop(permits);
    }

    #[test]
    fn concurrency_cap_is_per_host_and_released_on_drop() {
        let limiter = RateLimiter::new(Limits {
            rate_per_sec: None,
            burst: None,
            jitter_ms: 0,
            max_concurrency: Some(2),
        });
        let t0 = Instant::now();
        let (first, _) = limiter.acquire_at("a.test", t0).unwrap();
        let (second, _) = limiter.acquire_at("a.test", t0).unwrap();
        assert_eq!(
            limiter.acquire_at("a.test", t0).unwrap_err(),
            LimitError::Concurrency { host: "a.test".to_string() }
        );
        // Another host still has free slots.
        let (other, _) = limiter.acquire_at("b.test", t0).unwrap();
        drop(first);
        let (replacement, _) = limiter.acquire_at("a.test", t0).unwrap();
        drop((second, replacement, other));
        assert!(limiter.acquire_at("a.test", t0).is_ok());
    }

    #[test]
    fn jitter_is_bounded_and_deterministic_with_injected_rng() {
        let limits = |jitter_ms| Limits {
            rate_per_sec: None,
            burst: None,
            jitter_ms,
            max_concurrency: None,
        };
        let fixed = RateLimiter::with_rng(limits(100), Arc::new(|| 42));
        assert_eq!(fixed.jitter(), Duration::from_millis(42));
        let high = RateLimiter::with_rng(limits(100), Arc::new(|| u64::MAX));
        assert!(high.jitter() <= Duration::from_millis(100));
        let zero = RateLimiter::with_rng(limits(0), Arc::new(|| 42));
        assert_eq!(zero.jitter(), Duration::ZERO);
        // Default RNG stays within the configured bound.
        let random = RateLimiter::new(limits(25));
        for _ in 0..50 {
            assert!(random.jitter() <= Duration::from_millis(25));
        }
        // Acquire returns the jitter alongside the permit.
        let limiter = RateLimiter::with_rng(
            Limits { rate_per_sec: Some(10.0), burst: Some(1), jitter_ms: 30, max_concurrency: None },
            Arc::new(|| 7),
        );
        let (_permit, jitter) = limiter.acquire_at("a.test", Instant::now()).unwrap();
        assert_eq!(jitter, Duration::from_millis(7));
    }

    #[test]
    fn cloned_limiters_share_per_host_buckets_and_concurrency() {
        let limiter = RateLimiter::new(Limits {
            rate_per_sec: Some(1.0),
            burst: Some(1),
            jitter_ms: 0,
            max_concurrency: Some(1),
        });
        let other = limiter.clone();
        let now = Instant::now();
        let (permit, _) = limiter.acquire_at("a.test", now).unwrap();
        // The clone sees the same token bucket and concurrency slot.
        assert_eq!(
            other.acquire_at("a.test", now).unwrap_err(),
            LimitError::Concurrency { host: "a.test".to_string() }
        );
        drop(permit);
        let later = now + Duration::from_secs(1);
        let (permit, _) = other.acquire_at("a.test", later).unwrap();
        // The concurrency slot is shared too.
        assert_eq!(
            limiter.acquire_at("a.test", later).unwrap_err(),
            LimitError::Concurrency { host: "a.test".to_string() }
        );
        drop(permit);
        // The bucket consumed by the clone is empty for the original.
        match limiter.acquire_at("a.test", later).unwrap_err() {
            LimitError::Rate { retry_after } => {
                assert!(retry_after > Duration::from_millis(990), "{retry_after:?}");
            }
            other => panic!("expected rate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_zero_concurrency_in_limits() {
        let limiter = RateLimiter::new(Limits {
            max_concurrency: Some(0),
            ..Limits::default()
        });
        assert!(limiter.validate().is_err());
        let ok = RateLimiter::new(Limits {
            rate_per_sec: Some(2.0),
            burst: Some(2),
            jitter_ms: 10,
            max_concurrency: Some(1),
        });
        assert!(ok.validate().is_ok());
    }
}
