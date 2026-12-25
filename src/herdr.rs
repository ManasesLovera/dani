//! Reports dani's state to Herdr when dani runs inside one of its panes.

use std::ffi::{OsStr, OsString};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SOURCE: &str = "dani";
const AGENT: &str = "dani";
const TIMEOUT: Duration = Duration::from_millis(500);

/// What Herdr shows beside the pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Working,
    Idle,
    Blocked,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Working => "working",
            State::Idle => "idle",
            State::Blocked => "blocked",
        }
    }
}

/// The state and the optional explanation Herdr shows for it.
pub type Status = (State, Option<&'static str>);

type SendFn = Box<dyn FnMut(&OsStr, &[String]) + Send + 'static>;

/// Keeps Herdr informed of the pane's state without ever delaying dani.
#[derive(Default)]
pub struct Reporter {
    worker: Option<Worker>,
    last: Option<Status>,
}

struct Worker {
    /// The latest state waiting to be sent and whether the reporter closed.
    slot: Arc<(Mutex<Slot>, Condvar)>,
    handle: Option<JoinHandle<()>>,
}

#[derive(Default)]
struct Slot {
    pending: Option<Status>,
    closed: bool,
}

impl Reporter {
    /// Enables reporting when the inherited environment says dani is in Herdr.
    pub fn from_env() -> Self {
        Self::from_vars(|name| std::env::var_os(name), send_command)
    }

    fn from_vars<V, S>(mut var: V, send: S) -> Self
    where
        V: FnMut(&str) -> Option<OsString>,
        S: FnMut(&OsStr, &[String]) + Send + 'static,
    {
        if var("HERDR_ENV").as_deref() != Some(OsStr::new("1")) {
            return Self::default();
        }
        let Some(pane) = non_empty(var("HERDR_PANE_ID")) else {
            return Self::default();
        };
        let Some(bin) = non_empty(var("HERDR_BIN_PATH")) else {
            return Self::default();
        };
        let Ok(pane) = pane.into_string() else {
            return Self::default();
        };
        Self {
            worker: Some(Worker::spawn(bin, pane, Box::new(send))),
            last: None,
        }
    }

    /// Sends `status` in the background unless it is already the last one
    /// reported. Only the latest state queued while a report is in flight is
    /// sent.
    pub fn report(&mut self, status: Status) {
        if self.last == Some(status) {
            return;
        }
        let Some(worker) = self.worker.as_ref() else {
            return;
        };
        let slot = worker.slot.clone();
        self.last = Some(status);
        let (lock, ready) = &*slot;
        let mut slot = lock.lock().unwrap_or_else(|err| err.into_inner());
        if slot.closed {
            return;
        }
        slot.pending = Some(status);
        ready.notify_one();
    }

    /// Releases the pane once on exit, after any report in flight.
    pub fn release(&mut self) {
        let Some(mut worker) = self.worker.take() else {
            return;
        };
        {
            let (lock, ready) = &*worker.slot;
            let mut slot = lock.lock().unwrap_or_else(|err| err.into_inner());
            slot.closed = true;
            slot.pending = None;
            ready.notify_one();
        }
        if let Some(handle) = worker.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Reporter {
    fn drop(&mut self) {
        self.release();
    }
}

impl Worker {
    fn spawn(bin: OsString, pane: String, mut send: SendFn) -> Self {
        let slot = Arc::new((Mutex::new(Slot::default()), Condvar::new()));
        let shared = slot.clone();
        let handle = thread::spawn(move || {
            let (lock, ready) = &*shared;
            let mut seq = 0;
            loop {
                let mut slot = lock.lock().unwrap_or_else(|err| err.into_inner());
                while slot.pending.is_none() && !slot.closed {
                    slot = ready.wait(slot).unwrap_or_else(|err| err.into_inner());
                }
                let closed = slot.closed;
                let status = if closed { None } else { slot.pending.take() };
                drop(slot);
                if closed {
                    seq = next_seq(seq);
                    send(&bin, &release_args(&pane, seq));
                    return;
                }
                let Some((state, message)) = status else {
                    continue;
                };
                seq = next_seq(seq);
                send(&bin, &report_args(&pane, state, seq, message));
            }
        });
        Self { slot, handle: Some(handle) }
    }
}

fn non_empty(value: Option<OsString>) -> Option<OsString> {
    value.filter(|value| !value.is_empty())
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

/// A timestamp that still rises when two reports share a millisecond.
fn next_seq(previous: u64) -> u64 {
    unix_ms().max(previous + 1)
}

fn report_args(pane: &str, state: State, seq: u64, message: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "pane".to_string(),
        "report-agent".to_string(),
        pane.to_string(),
        "--source".to_string(),
        SOURCE.to_string(),
        "--agent".to_string(),
        AGENT.to_string(),
        "--state".to_string(),
        state.as_str().to_string(),
        "--seq".to_string(),
        seq.to_string(),
    ];
    if let Some(message) = message {
        args.push("--message".to_string());
        args.push(message.to_string());
    }
    args
}

fn release_args(pane: &str, seq: u64) -> Vec<String> {
    vec![
        "pane".to_string(),
        "release-agent".to_string(),
        pane.to_string(),
        "--source".to_string(),
        SOURCE.to_string(),
        "--agent".to_string(),
        AGENT.to_string(),
        "--seq".to_string(),
        seq.to_string(),
    ]
}

fn send_command(bin: &OsStr, args: &[String]) {
    let mut command = Command::new(bin);
    command.args(args);
    let cancel = AtomicBool::new(false);
    let _ = crate::process::output(&mut command, TIMEOUT, &cancel);
}

/// Keeps Herdr's own hooks for CLIs dani starts, such as `claude` and `agy`,
/// from taking the pane over as the session owner and hiding dani's reports.
pub fn detach(command: &mut Command) {
    command.env_remove("HERDR_ENV");
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::mpsc::{self, Receiver};

    use super::*;

    const ENV: [(&str, &str); 3] = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p2"),
        ("HERDR_BIN_PATH", "/opt/herdr"),
    ];

    fn vars(pairs: &[(&str, &str)]) -> impl FnMut(&str) -> Option<OsString> {
        let map: BTreeMap<String, OsString> = pairs
            .iter()
            .map(|(key, value)| (key.to_string(), OsString::from(value)))
            .collect();
        move |name| map.get(name).cloned()
    }

    fn enabled(pairs: &[(&str, &str)]) -> (Reporter, Receiver<(OsString, Vec<String>)>) {
        let (tx, rx) = mpsc::channel();
        let reporter = Reporter::from_vars(vars(pairs), move |program: &OsStr, args: &[String]| {
            let _ = tx.send((program.to_os_string(), args.to_vec()));
        });
        (reporter, rx)
    }

    fn next(rx: &Receiver<(OsString, Vec<String>)>) -> (OsString, Vec<String>) {
        rx.recv_timeout(Duration::from_secs(2)).expect("a report")
    }

    fn seq_of(args: &[String]) -> u64 {
        let at = args.iter().position(|arg| arg == "--seq").expect("--seq");
        args[at + 1].parse().expect("numeric seq")
    }

    fn expected_report(
        pane: &str,
        state: &str,
        seq: u64,
        message: Option<&str>,
    ) -> Vec<String> {
        let mut args: Vec<String> = vec![
            "pane".into(),
            "report-agent".into(),
            pane.into(),
            "--source".into(),
            "dani".into(),
            "--agent".into(),
            "dani".into(),
            "--state".into(),
            state.into(),
            "--seq".into(),
            seq.to_string(),
        ];
        if let Some(message) = message {
            args.push("--message".to_string());
            args.push(message.to_string());
        }
        args
    }

    fn expected_release(pane: &str, seq: u64) -> Vec<String> {
        vec![
            "pane".into(),
            "release-agent".into(),
            pane.into(),
            "--source".into(),
            "dani".into(),
            "--agent".into(),
            "dani".into(),
            "--seq".into(),
            seq.to_string(),
        ]
    }

    #[test]
    fn reports_nothing_outside_herdr() {
        let cases: &[&[(&str, &str)]] = &[
            &[],
            &[("HERDR_ENV", "1")],
            &[("HERDR_ENV", "0"), ("HERDR_PANE_ID", "w1:p2"), ("HERDR_BIN_PATH", "/opt/herdr")],
            &[("HERDR_ENV", "2"), ("HERDR_PANE_ID", "w1:p2"), ("HERDR_BIN_PATH", "/opt/herdr")],
            &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", ""), ("HERDR_BIN_PATH", "/opt/herdr")],
            &[("HERDR_ENV", "1"), ("HERDR_BIN_PATH", "/opt/herdr")],
            &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2"), ("HERDR_BIN_PATH", "")],
            &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
        ];
        for case in cases {
            let mut reporter = Reporter::from_vars(vars(case), move |_: &OsStr, _: &[String]| {
                panic!("nothing may be reported outside Herdr: {case:?}");
            });
            reporter.report((State::Working, None));
            reporter.release();
            drop(reporter);
        }

        let mut reporter = Reporter::default();
        reporter.report((State::Working, None));
        reporter.release();
    }

    #[test]
    fn report_and_release_build_the_expected_argv() {
        let (mut reporter, rx) = enabled(&ENV);
        let before = unix_ms();
        reporter.report((State::Working, None));
        let (program, args) = next(&rx);
        assert_eq!(program, OsString::from("/opt/herdr"));
        let first = seq_of(&args);
        assert!(first >= before);
        assert_eq!(args, expected_report("w1:p2", "working", first, None));

        reporter.report((State::Blocked, Some("Waiting for tool approval")));
        let (program, args) = next(&rx);
        assert_eq!(program, OsString::from("/opt/herdr"));
        let second = seq_of(&args);
        assert!(second > first);
        assert_eq!(
            args,
            expected_report("w1:p2", "blocked", second, Some("Waiting for tool approval"))
        );

        reporter.report((State::Idle, None));
        let (_, args) = next(&rx);
        let third = seq_of(&args);
        assert!(third > second);
        assert_eq!(args, expected_report("w1:p2", "idle", third, None));

        reporter.release();
        let (program, args) = next(&rx);
        assert_eq!(program, OsString::from("/opt/herdr"));
        let fourth = seq_of(&args);
        assert!(fourth > third);
        assert_eq!(args, expected_release("w1:p2", fourth));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn repeated_states_are_sent_once() {
        let (mut reporter, rx) = enabled(&ENV);
        reporter.report((State::Idle, None));
        let (_, args) = next(&rx);
        assert_eq!(args[8], "idle");

        reporter.report((State::Idle, None));
        reporter.report((State::Idle, None));
        reporter.report((State::Working, None));
        let (_, args) = next(&rx);
        assert_eq!(args[8], "working");

        reporter.report((State::Working, None));
        reporter.release();
        let (_, args) = next(&rx);
        assert_eq!(args[1], "release-agent");
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn queued_states_collapse_to_the_latest() {
        let (events_tx, events_rx) = mpsc::channel::<(OsString, Vec<String>)>();
        let (started_tx, started_rx) = mpsc::channel();
        let (gate_tx, gate_rx) = mpsc::channel();
        let mut first = Some((started_tx, gate_rx));
        let mut reporter = Reporter::from_vars(vars(&ENV), move |_: &OsStr, args: &[String]| {
            let _ = events_tx.send((OsString::from("/opt/herdr"), args.to_vec()));
            if let Some((started, gate)) = first.take() {
                let _ = started.send(());
                let _ = gate.recv();
            }
        });

        reporter.report((State::Working, None));
        started_rx.recv_timeout(Duration::from_secs(2)).expect("first report starts");
        // These pile up while the first report is in flight.
        reporter.report((State::Blocked, Some("Waiting for tool approval")));
        reporter.report((State::Working, None));
        reporter.report((State::Idle, None));
        gate_tx.send(()).unwrap();

        let (_, args) = next(&events_rx);
        assert_eq!(args[8], "working");
        let (_, args) = next(&events_rx);
        assert_eq!(args[8], "idle");

        reporter.release();
        let (_, args) = next(&events_rx);
        assert_eq!(args[1], "release-agent");
        assert!(events_rx.try_recv().is_err());
    }

    #[test]
    fn seq_uses_a_millisecond_timestamp_and_always_rises() {
        let before = unix_ms();
        let first = next_seq(0);
        let after = unix_ms();
        assert!(first >= before && first <= after, "{first} not in {before}..={after}");
        let future = after + 60_000;
        assert_eq!(next_seq(future), future + 1);
        assert!(next_seq(first) > first);
    }

    #[test]
    fn release_is_sent_once_from_release_or_drop() {
        let (mut reporter, rx) = enabled(&ENV);
        reporter.report((State::Idle, None));
        next(&rx);
        reporter.release();
        let (_, args) = next(&rx);
        assert_eq!(args[1], "release-agent");
        reporter.release();
        drop(reporter);
        assert!(rx.try_recv().is_err());

        let (mut reporter, rx) = enabled(&ENV);
        reporter.report((State::Idle, None));
        next(&rx);
        drop(reporter);
        let (_, args) = next(&rx);
        assert_eq!(args[1], "release-agent");
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn detach_removes_the_herdr_environment() {
        let mut command = Command::new("sh");
        command.env("HERDR_ENV", "1").env("KEEP_ME", "yes");
        detach(&mut command);
        let envs: Vec<_> = command.get_envs().collect();
        assert!(
            envs.iter().any(|(key, value)| *key == OsStr::new("HERDR_ENV") && value.is_none()),
            "{envs:?}"
        );
        assert!(!envs.iter().any(|(key, value)| *key == OsStr::new("HERDR_ENV") && value.is_some()));
        assert!(envs.iter().any(|(key, value)| {
            *key == OsStr::new("KEEP_ME") && *value == Some(OsStr::new("yes"))
        }));
    }
}
