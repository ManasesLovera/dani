//! Small security helpers shipped in the cyber sandbox as `dani-cyber-*`.
//!
//! Every network helper goes through [`net::Net`]: on the host that is the
//! trusted engagement's scope gate and governor, inside the sandbox it is the
//! egress gate proxy. No helper opens a socket any other way.

pub mod cvss_calc;
pub mod db;
pub mod discover;
pub mod load;
pub mod net;
pub mod poc;
pub mod ports;
pub mod probe;
pub mod report;

use std::process::ExitCode;

use serde_json::{Value, json};

/// Why a helper could not complete.
#[derive(Debug, Clone, PartialEq)]
pub enum Failure {
    /// Scope, governor, egress gate or usage refusal: stop, do not retry.
    Refused(String),
    /// The operation was allowed but did not work (DNS, connect, I/O).
    Failed(String),
}

impl Failure {
    pub fn message(&self) -> &str {
        match self {
            Failure::Refused(text) | Failure::Failed(text) => text,
        }
    }
}

/// A helper result: the report and whether its checks passed.
pub struct Outcome {
    pub report: Value,
    pub passed: bool,
    /// Printed instead of the rendered report without `--json`.
    pub text: Option<String>,
}

impl Outcome {
    pub fn ok(report: Value) -> Self {
        Self {
            report,
            passed: true,
            text: None,
        }
    }
}

/// Prints the outcome. Exit codes: 0 ok, 1 failed checks or operation,
/// 2 refused.
pub fn finish(result: Result<Outcome, Failure>, as_json: bool) -> ExitCode {
    match result {
        Ok(outcome) => {
            if as_json {
                println!("{:#}", outcome.report);
            } else if let Some(text) = &outcome.text {
                print!("{}", printable(text));
            } else {
                print!("{}", render(&outcome.report, 0));
            }
            ExitCode::from(u8::from(!outcome.passed))
        }
        Err(failure) => {
            let refused = matches!(failure, Failure::Refused(_));
            if as_json {
                println!(
                    "{:#}",
                    json!({"error": failure.message(), "refused": refused})
                );
            } else {
                eprintln!(
                    "{}: {}",
                    if refused { "refused" } else { "error" },
                    failure.message()
                );
            }
            ExitCode::from(if refused { 2 } else { 1 })
        }
    }
}

/// Indented plain-text view of a report. Control characters are dropped so
/// target-controlled text cannot drive the terminal.
fn render(value: &Value, depth: usize) -> String {
    let pad = "  ".repeat(depth);
    let scalar = |value: &Value| match value {
        Value::String(text) => clean(text),
        Value::Array(items) if items.is_empty() => "[]".to_string(),
        Value::Object(map) if map.is_empty() => "{}".to_string(),
        other => other.to_string(),
    };
    let nested = |value: &Value| match value {
        Value::Object(map) => !map.is_empty(),
        Value::Array(items) => !items.is_empty(),
        _ => false,
    };
    let mut out = String::new();
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                let key = clean(key);
                if nested(item) {
                    out.push_str(&format!("{pad}{key}:\n{}", render(item, depth + 1)));
                } else {
                    out.push_str(&format!("{pad}{key}: {}\n", scalar(item)));
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                if nested(item) {
                    out.push_str(&format!("{pad}-\n{}", render(item, depth + 1)));
                } else {
                    out.push_str(&format!("{pad}- {}\n", scalar(item)));
                }
            }
        }
        other => out.push_str(&format!("{pad}{}\n", scalar(other))),
    }
    out
}

/// Replaces control characters (ANSI escapes, newlines) with spaces.
pub fn clean(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

/// Like [`clean`] for multi-line documents: keeps newlines and tabs.
pub fn printable(text: &str) -> String {
    text.chars()
        .filter(|ch| !ch.is_control() || matches!(ch, '\n' | '\t'))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_strips_terminal_escapes() {
        let text = render(&json!({"server": "x\u{1b}[2J\ny", "list": [1]}), 0);
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(text.contains("server: x [2J y\n"), "{text:?}");
        assert!(text.contains("list:\n  - 1\n"), "{text:?}");
    }
}
