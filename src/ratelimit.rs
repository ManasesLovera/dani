//! Minimal request admission against the engagement's `max_rate` and
//! `max_time`: one slot per engagement, serialized through the state lock.
//! T15's governor replaces the internals behind `admit`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use crate::engagement::Store;
use crate::scope::Scope;

/// Longest pacing delay waited out before refusing instead.
const MAX_WAIT: Duration = Duration::from_secs(60);

/// Waits for a rate slot and records one request.
pub fn admit(store: &Store, scope: Option<&Scope>, cancel: &AtomicBool) -> Result<(), String> {
    let interval = scope
        .and_then(|scope| scope.max_rate)
        .map(|rate| Duration::try_from_secs_f64(1.0 / rate).unwrap_or(Duration::MAX));
    let max_time = scope.and_then(|scope| scope.max_time);
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".to_string());
        }
        let wait = store.admit_request(interval.unwrap_or_default(), max_time)?;
        if wait.is_zero() {
            return Ok(());
        }
        if wait > MAX_WAIT {
            return Err("the engagement rate limit leaves no request slot soon".to_string());
        }
        thread::sleep(wait.min(Duration::from_millis(50)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn paces_requests_and_refuses_an_exhausted_budget() {
        let dir = crate::sandbox::test_support::temp_dir("ratelimit");
        let store = Store::open(&dir).unwrap();
        let cancel = AtomicBool::new(false);
        let mut scope = Scope { max_rate: Some(5.0), ..Default::default() };
        let start = Instant::now();
        admit(&store, Some(&scope), &cancel).unwrap();
        admit(&store, Some(&scope), &cancel).unwrap();
        assert!(start.elapsed() >= Duration::from_millis(150));
        assert_eq!(store.budget().unwrap().requests, 2);

        scope.max_time = Some(Duration::ZERO);
        let err = admit(&store, Some(&scope), &cancel).unwrap_err();
        assert!(err.contains("time budget"), "{err}");
        assert_eq!(store.budget().unwrap().requests, 2);
    }
}
