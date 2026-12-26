//! PoC runner and replayer. A PoC is a declarative list of HTTP requests
//! with expectations, so it can only do what the network gate allows. The
//! capture is deterministic: no timestamps or volatile headers.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::net::{Net, NetArgs};
use crate::{Failure, Outcome};

const MAX_REQUESTS: usize = 50;
const MAX_BODY: usize = 1024 * 1024;
/// Body bytes kept in the capture; the hash covers everything read.
const KEPT_BODY: usize = 64 * 1024;
const VOLATILE: [&str; 6] = [
    "date",
    "age",
    "expires",
    "x-request-id",
    "x-runtime",
    "cf-ray",
];

#[derive(Debug, clap::Parser)]
#[command(
    name = "dani-cyber-poc",
    about = "Run or replay a PoC request file and capture the evidence"
)]
pub struct Args {
    /// PoC file (JSON): {"requests":[{"url":..., "expect":{"status":200}}]}.
    pub file: PathBuf,
    /// Folder to write capture.json into.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Earlier capture.json to compare statuses and bodies against.
    #[arg(long)]
    pub replay: Option<PathBuf>,
    #[command(flatten)]
    pub net: NetArgs,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Poc {
    #[serde(default)]
    name: String,
    requests: Vec<Step>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    #[serde(default = "get")]
    method: String,
    url: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    expect: Expect,
}

fn get() -> String {
    "GET".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expect {
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    body_contains: Vec<String>,
    #[serde(default)]
    body_not_contains: Vec<String>,
}

impl Expect {
    fn is_empty(&self) -> bool {
        self.status.is_none() && self.body_contains.is_empty() && self.body_not_contains.is_empty()
    }

    /// The unmet expectations.
    fn failures(&self, status: u16, body: &str) -> Vec<String> {
        let mut failures = Vec::new();
        if let Some(wanted) = self.status
            && wanted != status
        {
            failures.push(format!("expected status {wanted}, got {status}"));
        }
        for text in &self.body_contains {
            if !body.contains(text.as_str()) {
                failures.push(format!("body does not contain {text:?}"));
            }
        }
        for text in &self.body_not_contains {
            if body.contains(text.as_str()) {
                failures.push(format!("body contains {text:?}"));
            }
        }
        failures
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Capture {
    name: String,
    poc_sha256: String,
    passed: bool,
    results: Vec<Exchange>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Exchange {
    request: Step,
    status: u16,
    headers: Vec<(String, String)>,
    body_sha256: String,
    body: String,
    body_truncated: bool,
    failures: Vec<String>,
}

fn sha256(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn parse_poc(text: &str) -> Result<Poc, String> {
    let poc: Poc = serde_json::from_str(text).map_err(|err| format!("invalid PoC file: {err}"))?;
    if poc.requests.is_empty() || poc.requests.len() > MAX_REQUESTS {
        return Err(format!("a PoC needs between 1 and {MAX_REQUESTS} requests"));
    }
    // Without an expectation a run would "pass" whatever the target did.
    if poc.requests.iter().all(|step| step.expect.is_empty()) {
        return Err("a PoC needs at least one expectation".to_string());
    }
    Ok(poc)
}

fn differences(before: &Capture, now: &Capture) -> Vec<String> {
    let mut found = Vec::new();
    if before.poc_sha256 != now.poc_sha256 {
        found.push("the PoC file changed since the earlier capture".to_string());
    }
    if before.results.len() != now.results.len() {
        found.push("the number of requests differs".to_string());
    }
    for (index, (old, new)) in before.results.iter().zip(&now.results).enumerate() {
        if old.status != new.status {
            found.push(format!(
                "request {}: status {} became {}",
                index + 1,
                old.status,
                new.status
            ));
        }
        if old.body_sha256 != new.body_sha256 {
            found.push(format!("request {}: body differs", index + 1));
        }
    }
    found
}

pub fn run(args: &Args) -> Result<Outcome, Failure> {
    let read = |path: &PathBuf| {
        fs::read_to_string(path)
            .map_err(|err| Failure::Failed(format!("cannot read {}: {err}", path.display())))
    };
    let text = read(&args.file)?;
    let poc = parse_poc(&text).map_err(Failure::Refused)?;
    let earlier: Option<Capture> = match &args.replay {
        Some(path) => Some(
            serde_json::from_str(&read(path)?)
                .map_err(|err| Failure::Failed(format!("invalid capture: {err}")))?,
        ),
        None => None,
    };
    let net = Net::open(&args.net, None, None)?;
    let mut results = Vec::new();
    for step in &poc.requests {
        let url = Url::parse(&step.url)
            .map_err(|err| Failure::Refused(format!("invalid URL {:?}: {err}", step.url)))?;
        let headers: Vec<(String, String)> = step
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        let reply = net.send(&step.method, &url, &headers, step.body.as_deref(), MAX_BODY)?;
        let body = reply.text();
        let failures = step.expect.failures(reply.status, &body);
        let mut kept: Vec<(String, String)> = reply
            .headers
            .iter()
            .filter(|(name, _)| !VOLATILE.contains(&name.as_str()))
            .cloned()
            .collect();
        kept.sort();
        let end = body.floor_char_boundary(KEPT_BODY);
        results.push(Exchange {
            request: step.clone(),
            status: reply.status,
            headers: kept,
            body_sha256: sha256(&reply.body),
            body: body[..end].to_string(),
            body_truncated: reply.truncated || end < body.len(),
            failures,
        });
    }
    let capture = Capture {
        name: poc.name,
        poc_sha256: sha256(text.as_bytes()),
        passed: results.iter().all(|result| result.failures.is_empty()),
        results,
    };
    let mut report = json!({
        "name": capture.name,
        "poc_sha256": capture.poc_sha256,
        "passed": capture.passed,
        "results": capture
            .results
            .iter()
            .map(|result| json!({
                "method": result.request.method,
                "url": result.request.url,
                "status": result.status,
                "body_sha256": result.body_sha256,
                "failures": result.failures,
            }))
            .collect::<Vec<_>>(),
    });
    if let Some(earlier) = &earlier {
        report["differences"] = json!(differences(earlier, &capture));
    }
    if let Some(out) = &args.out {
        let path = out.join("capture.json");
        let data = serde_json::to_string_pretty(&capture)
            .map_err(|err| Failure::Failed(format!("cannot encode the capture: {err}")))?;
        fs::create_dir_all(out)
            .and_then(|()| fs::write(&path, data))
            .map_err(|err| Failure::Failed(format!("cannot write {}: {err}", path.display())))?;
        report["capture"] = json!(path.display().to_string());
    }
    Ok(Outcome {
        report,
        passed: capture.passed,
        text: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poc_files_need_expectations_and_known_fields() {
        assert!(parse_poc(r#"{"requests":[{"url":"http://h","expect":{"status":200}}]}"#).is_ok());
        for bad in [
            r#"{"requests":[]}"#,
            r#"{"requests":[{"url":"http://h"}]}"#,
            r#"{"requests":[{"url":"http://h","expects":{}}]}"#,
        ] {
            assert!(parse_poc(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reports_unmet_expectations() {
        let expect = Expect {
            status: Some(200),
            body_contains: vec!["admin".to_string()],
            body_not_contains: vec!["denied".to_string()],
        };
        assert!(expect.failures(200, "admin").is_empty());
        assert_eq!(expect.failures(403, "denied").len(), 3);
    }
}
