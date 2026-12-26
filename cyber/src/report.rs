//! Markdown and SARIF 2.1.0 export of the engagement ledger (no network).

use std::fs;
use std::path::PathBuf;

use dani::engagement::{CoverageEntry, Finding, engagement_dir};
use dani::finding::FindingStatus;
use dani::rules::redact;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::{Failure, Outcome, clean, printable};

#[derive(Debug, Clone, Copy, PartialEq, clap::ValueEnum)]
pub enum Format {
    Markdown,
    Sarif,
}

#[derive(Debug, clap::Parser)]
#[command(
    name = "dani-cyber-report",
    about = "Export engagement findings to Markdown or SARIF 2.1.0"
)]
pub struct Args {
    #[arg(long, value_enum, default_value = "markdown")]
    pub format: Format,
    /// Folder holding findings.jsonl (default: the project's engagement
    /// folder, or DANI_ENGAGEMENT_DIR inside the sandbox).
    #[arg(long)]
    pub engagement_dir: Option<PathBuf>,
    /// Project folder whose engagement is exported.
    #[arg(long, default_value = ".")]
    pub project: PathBuf,
    /// Write to this file instead of standard output.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Print a JSON summary (with the document when --out is not given).
    #[arg(long)]
    pub json: bool,
}

/// JSONL records, skipping malformed lines like the ledger itself does.
fn read_jsonl<T: DeserializeOwned>(path: PathBuf) -> Result<Vec<T>, String> {
    match fs::read_to_string(&path) {
        Ok(text) => Ok(text
            .lines()
            .filter_map(|line| serde_json::from_str(line.trim()).ok())
            .collect()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(format!("cannot read {}: {err}", path.display())),
    }
}

fn confirmed(finding: &Finding) -> bool {
    matches!(
        finding.status,
        FindingStatus::Confirmed | FindingStatus::Validated
    )
}

fn false_positive(finding: &Finding) -> bool {
    finding.status == FindingStatus::FalsePositive
}

/// Fences ledger text so it cannot inject Markdown structure.
fn fenced(text: &str) -> String {
    let text = printable(text);
    let longest = text.split(|ch| ch != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat((longest + 1).max(3));
    format!("{fence}text\n{text}\n{fence}")
}

/// One-line ledger text for headings, lists and table cells.
fn inline(text: &str) -> String {
    clean(text)
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('<', "&lt;")
        .replace('[', "\\[")
}

fn or_dash(text: &str) -> String {
    if text.is_empty() {
        "-".to_string()
    } else {
        inline(text)
    }
}

type Group = fn(&Finding) -> bool;

fn markdown(findings: &[Finding], coverage: &[CoverageEntry]) -> String {
    let mut out = String::from("# Security assessment report\n\n");
    let groups: [(&str, Group); 3] = [
        ("Confirmed findings", confirmed),
        ("Suspected findings (not validated)", |f| {
            !confirmed(f) && !false_positive(f)
        }),
        ("False positives", false_positive),
    ];
    for (title, keep) in groups {
        out.push_str(&format!("## {title}\n\n"));
        let mut any = false;
        for finding in findings.iter().filter(|finding| keep(finding)) {
            any = true;
            out.push_str(&format!(
                "### {}: {}\n\n",
                inline(&finding.id),
                inline(&finding.title)
            ));
            let score = finding
                .cvss_score
                .map(|score| score.to_string())
                .unwrap_or_default();
            for (label, value) in [
                ("Status", finding.status.as_str()),
                ("Severity", &finding.severity),
                ("CVSS", &finding.cvss_vector),
                ("CVSS score", &score),
                ("Confidence", &finding.confidence),
                ("Class", &finding.vuln_class),
                ("Target", &finding.target),
                ("Endpoint", &finding.endpoint),
                ("Parameter", &finding.parameter),
                ("PoC", &finding.poc),
                ("Negative control", &finding.negative_control.script),
            ] {
                out.push_str(&format!("- {label}: {}\n", or_dash(value)));
            }
            out.push_str(&format!("\n{}\n\n", fenced(&finding.description)));
            // Steps and outputs can quote captured secrets.
            for (label, text) in [
                ("Impact", finding.impact.clone()),
                ("Assumptions", finding.assumptions.clone()),
                ("Counterevidence", finding.counterevidence.clone()),
                ("Evidence", redact(&finding.evidence.join("\n"))),
                ("Reproduction steps", redact(&finding.reproduction_steps)),
                ("Expected result", redact(&finding.expected_result)),
                (
                    "Negative control description",
                    redact(&finding.negative_control.description),
                ),
                ("Fix", finding.fix.clone()),
                ("References", finding.references.join("\n")),
            ] {
                if !text.is_empty() {
                    out.push_str(&format!("{label}:\n\n{}\n\n", fenced(&text)));
                }
            }
        }
        if !any {
            out.push_str("None.\n\n");
        }
    }
    out.push_str("## Coverage\n\n");
    if coverage.is_empty() {
        out.push_str("No coverage was recorded: nothing can be assumed to be tested.\n");
        return out;
    }
    out.push_str("| Target | Endpoint | Parameter | Class | Status | Note |\n");
    out.push_str("| --- | --- | --- | --- | --- | --- |\n");
    for entry in coverage {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            or_dash(&entry.target),
            or_dash(&entry.endpoint),
            or_dash(&entry.parameter),
            or_dash(&entry.vuln_class),
            or_dash(&entry.status),
            or_dash(&entry.note),
        ));
    }
    out.push_str("\nAnything not listed above was not covered.\n");
    out
}

/// A URI for a finding: the endpoint URL, the target plus path, or the file.
fn location(finding: &Finding) -> String {
    let uri = if finding.endpoint.contains("://") || finding.endpoint.is_empty() {
        if finding.endpoint.is_empty() {
            finding.target.clone()
        } else {
            finding.endpoint.clone()
        }
    } else if finding.target.contains("://") {
        format!(
            "{}/{}",
            finding.target.trim_end_matches('/'),
            finding.endpoint.trim_start_matches('/')
        )
    } else {
        finding.endpoint.clone()
    };
    clean(&uri).replace(' ', "%20")
}

fn sarif(findings: &[Finding]) -> Value {
    let mut classes: Vec<&str> = findings.iter().map(|f| f.vuln_class.as_str()).collect();
    classes.sort_unstable();
    classes.dedup();
    let results: Vec<Value> = findings
        .iter()
        .map(|finding| {
            let level = match finding.severity.as_str() {
                "critical" | "high" => "error",
                "medium" => "warning",
                _ => "note",
            };
            let mut result = json!({
                "ruleId": finding.vuln_class,
                "level": level,
                "message": {"text": printable(&format!("{}\n\n{}", finding.title, finding.description))},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": location(finding)},
                }}],
                "partialFingerprints": {"daniFindingId": finding.id},
                "properties": {
                    "status": finding.status,
                    "severity": finding.severity,
                    "confirmed": confirmed(finding),
                    "parameter": finding.parameter,
                    "evidence": finding
                        .evidence
                        .iter()
                        .map(|item| printable(&redact(item)))
                        .collect::<Vec<_>>(),
                    "cvssVector": finding.cvss_vector,
                    "cvssScore": finding.cvss_score,
                    "confidence": finding.confidence,
                    "fix": printable(&finding.fix),
                    "poc": printable(&finding.poc),
                },
            });
            if false_positive(finding) {
                result["suppressions"] = json!([{"kind": "external"}]);
            }
            result
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "dani-cyber",
                "version": env!("CARGO_PKG_VERSION"),
                "rules": classes.iter().map(|id| json!({"id": id})).collect::<Vec<_>>(),
            }},
            "results": results,
        }],
    })
}

fn export(args: &Args) -> Result<Outcome, String> {
    let dir = args
        .engagement_dir
        .clone()
        .or_else(|| std::env::var_os("DANI_ENGAGEMENT_DIR").map(PathBuf::from))
        .unwrap_or_else(|| engagement_dir(&args.project));
    if !dir.is_dir() {
        return Err(format!("no engagement folder at {}", dir.display()));
    }
    let mut findings: Vec<Finding> = read_jsonl(dir.join("findings.jsonl"))?;
    // As the ledger does on load: a proof whose inputs changed is not one.
    findings
        .iter_mut()
        .for_each(|finding| finding.verify_proof(&dir));
    let coverage: Vec<CoverageEntry> = read_jsonl(dir.join("coverage.jsonl"))?;
    let document = match args.format {
        Format::Markdown => markdown(&findings, &coverage),
        Format::Sarif => format!("{:#}\n", sarif(&findings)),
    };
    let mut report = json!({"findings": findings.len(), "coverage": coverage.len()});
    let mut text = None;
    match &args.out {
        Some(path) => {
            fs::write(path, document)
                .map_err(|err| format!("cannot write {}: {err}", path.display()))?;
            report["written"] = json!(path.display().to_string());
        }
        None => {
            report["document"] = json!(document);
            text = Some(document);
        }
    }
    Ok(Outcome {
        text,
        ..Outcome::ok(report)
    })
}

pub fn run(args: &Args) -> Result<Outcome, Failure> {
    export(args).map_err(Failure::Failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(status: &str, severity: &str) -> Finding {
        Finding {
            id: "F-001".to_string(),
            title: "SQLi | <script>".to_string(),
            vuln_class: "sql-injection".to_string(),
            status: FindingStatus::parse(status).unwrap(),
            severity: severity.to_string(),
            target: "http://h/".to_string(),
            endpoint: "/login".to_string(),
            parameter: "user".to_string(),
            description: "```\n# not a heading".to_string(),
            evidence: vec!["password=hunter2hunter2\n\u{1b}]0;owned\u{7}".to_string()],
            poc: String::new(),
            fix: "use bound parameters".to_string(),
            ..Finding::default()
        }
    }

    #[test]
    fn markdown_separates_confirmed_and_neutralizes_ledger_text() {
        let text = markdown(&[finding("suspected", "high")], &[]);
        assert!(text.contains("## Confirmed findings\n\nNone."), "{text}");
        assert!(text.contains("### F-001: SQLi \\| &lt;script>"), "{text}");
        assert!(
            text.contains("````text\n```\n# not a heading\n````"),
            "{text}"
        );
        assert!(!text.contains("hunter2"), "{text}");
        assert!(!text.contains(['\u{1b}', '\u{7}']), "{text:?}");
        assert!(text.contains("nothing can be assumed"), "{text}");
        assert!(text.contains("use bound parameters"), "{text}");
    }

    #[test]
    fn sarif_maps_levels_locations_and_false_positives() {
        let report = sarif(&[
            finding("validated", "critical"),
            finding("false-positive", "low"),
        ]);
        assert_eq!(report["version"], "2.1.0");
        let results = &report["runs"][0]["results"];
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[0]["properties"]["confirmed"], true);
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "http://h/login"
        );
        assert_eq!(results[1]["level"], "note");
        assert!(results[1]["suppressions"].is_array());
        assert_eq!(
            report["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
}
