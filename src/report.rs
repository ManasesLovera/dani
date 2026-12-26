//! Honest engagement reporting (T16): Markdown report, SARIF 2.1.0 export,
//! CVSS vector validation and scoring, and a secrets/personal-data redaction
//! pass applied to every exported document.
//!
//! The report is built from engagement working data only (`findings.jsonl`,
//! `coverage.jsonl`, `suppressions.jsonl`, `budget.json`, `toolchain.json`,
//! `evidence/`, `pocs/` and `runs/`). It makes no network requests and prints
//! no wall-clock time, so identical inputs (and expiry state at export time)
//! produce identical documents. Suppressions and accepted risks appear in
//! their own section, indexed by finding, and never remove a finding; the
//! not-covered section keeps accepted-risk cells apart from untested gaps.
//!
//! Honesty rules: validated/confirmed findings are separated from suspected
//! ones and false positives are listed apart from active findings; a finding
//! is never promoted by the report; negative-control results and stale-proof
//! demotions are shown; coverage ledger gaps drive the "Not covered" section;
//! large evidence is linked by path rather than inlined.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::triage::{Anchoring, TriageRecord, TriageVerdict};
use crate::engagement::{Budget, CoverageEntry, Finding, FindingStatus, engagement_dir};
use crate::finding::{CheckRecord, MAX_EVIDENCE_BYTES, MAX_SCRIPT_BYTES, resolve_artifact};
use crate::suppression::{EffectiveStatus, FindingState, Suppression};
use crate::scope::{Engagement, HostRule, Mode, Scenario, Scope};

/// Supported report formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Markdown,
    Sarif,
}

impl Format {
    /// Parses `markdown`/`md` or `sarif`, case-insensitively.
    pub fn parse(raw: &str) -> Result<Format, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "markdown" | "md" => Ok(Format::Markdown),
            "sarif" => Ok(Format::Sarif),
            other => Err(format!(
                "unknown report format {other:?}; use markdown or sarif"
            )),
        }
    }

    /// File name of this format inside the engagement directory.
    pub fn file_name(self) -> &'static str {
        match self {
            Format::Markdown => "report.md",
            Format::Sarif => "report.sarif",
        }
    }
}

/// Report counts used by the CLI summary and the documents.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub findings: usize,
    pub validated: usize,
    pub confirmed: usize,
    pub suspected: usize,
    pub false_positive: usize,
    pub coverage: usize,
    pub not_covered: usize,
    /// Coverage cells explicitly marked `suppressed` (accepted risk), kept
    /// apart from untested gaps.
    pub suppressed_coverage: usize,
    /// Findings matched by an active accepted-risk suppression.
    pub accepted_risks: usize,
}

/// Everything the report is generated from.
#[derive(Debug, Clone)]
pub struct ReportData {
    pub dir: PathBuf,
    pub engagement: Option<Engagement>,
    pub findings: Vec<Finding>,
    pub coverage: Vec<CoverageEntry>,
    pub budget: Option<Budget>,
    pub toolchain: Option<crate::toolchain::Report>,
    pub suppressions: Vec<Suppression>,
}

impl ReportData {
    /// Loads the working data from an engagement directory. Proofs whose
    /// scripts or evidence changed are demoted exactly as the ledger does on
    /// load; nothing is written back to the ledger.
    pub fn load(dir: &Path, engagement: Option<Engagement>) -> Result<ReportData, String> {
        let meta = fs::metadata(dir)
            .map_err(|err| format!("no engagement folder at {}: {err}", dir.display()))?;
        if !meta.is_dir() {
            return Err(format!("no engagement folder at {}", dir.display()));
        }
        let mut findings: Vec<Finding> = read_jsonl(&dir.join("findings.jsonl"))?;
        for finding in &mut findings {
            finding.verify_proof(dir);
        }
        let coverage = read_jsonl(&dir.join("coverage.jsonl"))?;
        let budget = read_json_file(&dir.join("budget.json"))?;
        let toolchain = read_json_file(&dir.join("toolchain.json"))?;
        let suppressions = crate::suppression::load_from_dir(dir)?;
        Ok(ReportData {
            dir: dir.to_path_buf(),
            engagement,
            findings,
            coverage,
            budget,
            toolchain,
            suppressions,
        })
    }
}

/// Loads the report data for `project`, or for the folder
/// `.dani/cyber/<id>` when `id` is given. The trusted scope, when imported,
/// is attached for the scope section.
pub fn load_for(project: &Path, id: Option<&str>) -> Result<ReportData, String> {
    let dir = engagement_dir_in(project, id)?;
    let engagement = Engagement::load_trusted(project)?;
    ReportData::load(&dir, engagement)
}

/// The engagement directory for `project`: `.dani/cyber/<id>` when an id is
/// given, else the project's computed engagement directory.
pub fn engagement_dir_in(project: &Path, id: Option<&str>) -> Result<PathBuf, String> {
    let Some(id) = id else {
        return Ok(engagement_dir(project));
    };
    let id = id.trim();
    let mut parts = Path::new(id).components();
    let valid = matches!(
        (parts.next(), parts.next()),
        (Some(Component::Normal(name)), None) if name == id
    );
    if !valid {
        return Err(format!(
            "invalid engagement id {id:?}: expected a single folder name under .dani/cyber/"
        ));
    }
    let root = fs::canonicalize(project)
        .map_err(|err| format!("cannot use project folder {}: {err}", project.display()))?;
    let dir = root.join(".dani").join("cyber").join(id);
    let base = root.join(".dani").join("cyber");
    if let Ok(resolved) = fs::canonicalize(&dir) {
        if !resolved.starts_with(&base) {
            return Err(format!(
                "engagement directory {} resolves outside {}",
                dir.display(),
                base.display()
            ));
        }
    }
    Ok(dir)
}

fn read_jsonl<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>, String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(format!("cannot read {}: {err}", path.display())),
    }
}

fn read_json_file<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(serde_json::from_str(&text).ok()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("cannot read {}: {err}", path.display())),
    }
}

/// Validates a CVSS 3.0, 3.1 or 4.0 vector and computes its scores, returning
/// the same JSON shape as the `dani-cyber-cvss` helper: `version`, `vector`,
/// `base_score` or `score`, `severity`, optional `temporal_score` and
/// `environmental_score` (v3) and `nomenclature` (v4).
pub fn cvss_score(vector: &str) -> Result<Value, String> {
    use cvss::Cvss;
    let parsed: Cvss = vector
        .parse()
        .map_err(|err| format!("invalid CVSS vector {vector:?}: {err}"))?;
    Ok(match &parsed {
        Cvss::CvssV30(v3) | Cvss::CvssV31(v3) => {
            // The parser accepts missing base metrics and scores them as 0.
            let present = [
                v3.av.is_some(),
                v3.ac.is_some(),
                v3.pr.is_some(),
                v3.ui.is_some(),
                v3.s.is_some(),
                v3.c.is_some(),
                v3.i.is_some(),
                v3.a.is_some(),
            ];
            if present.contains(&false) {
                return Err(format!(
                    "invalid CVSS vector {vector:?}: all of AV, AC, PR, UI, S, C, I and A are \
                     required"
                ));
            }
            let base = v3.base_score();
            let mut report = json!({
                "version": format!("3.{}", v3.minor_version),
                "vector": parsed.to_string(),
                "base_score": base.value(),
                "severity": base.severity().as_str(),
            });
            if v3.e.is_some() || v3.rl.is_some() || v3.rc.is_some() {
                report["temporal_score"] = json!(v3.temporal_score().value());
            }
            let upper = vector.to_ascii_uppercase();
            let environmental = upper.split('/').any(|metric| {
                let name = metric.split(':').next().unwrap_or_default();
                matches!(name, "CR" | "IR" | "AR") || (name.len() > 1 && name.starts_with('M'))
            });
            if environmental {
                report["environmental_score"] = json!(v3.environmental_score().value());
            }
            report
        }
        Cvss::CvssV40(v4) => {
            json!({
                "version": "4.0",
                "vector": parsed.to_string(),
                "score": v4.score().value(),
                "severity": v4.score().severity().as_str(),
                "nomenclature": v4.nomenclature().to_string(),
            })
        }
        _ => return Err("only CVSS 3.0, 3.1 and 4.0 are supported".to_string()),
    })
}

/// The numeric score of a valid vector: the base score for v3 and the score
/// for v4.
pub fn cvss_base_score(vector: &str) -> Result<f64, String> {
    let report = cvss_score(vector)?;
    report
        .get("base_score")
        .or_else(|| report.get("score"))
        .and_then(Value::as_f64)
        .ok_or_else(|| format!("invalid CVSS vector {vector:?}: no numeric score"))
}

/// Counts findings by status and coverage gaps.
pub fn counts(data: &ReportData) -> Counts {
    let now = crate::engagement::unix_now();
    let mut counts = Counts {
        findings: data.findings.len(),
        coverage: data.coverage.len(),
        not_covered: not_covered(data, now).len(),
        suppressed_coverage: suppressed_coverage(data, now).len(),
        ..Counts::default()
    };
    for finding in &data.findings {
        match finding.status {
            FindingStatus::Validated => counts.validated += 1,
            FindingStatus::Confirmed => counts.confirmed += 1,
            FindingStatus::Suspected => counts.suspected += 1,
            FindingStatus::FalsePositive => counts.false_positive += 1,
        }
        if has_active_suppression(&data.suppressions, finding, now) {
            counts.accepted_risks += 1;
        }
    }
    counts
}

// ---------------------------------------------------------------------------
// Redaction

static HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(proxy-authorization|authorization|set-cookie|cookie|x-api-key|x-auth-token|x-access-token|x-session-token|x-csrf-token|api-key)\b(["']?\s*[:=]\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\r\n]*)"#,
    )
    .expect("header redaction regex compiles")
});

static CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(password|passwd|pwd|passcode|secret|client[_-]?secret|token|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?id|sessionid|auth[_-]?token|private[_-]?key|db[_-]?pass(?:word)?|credentials?)\b(["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;}\]]+)"#,
    )
    .expect("credential redaction regex compiles")
});

static CLI_CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(--(?:password|passwd|pwd|token|secret|api-key|apikey|auth-token|access-token|session-token|authorization)(?:=|\s+))("[^"]*"|'[^']*'|\S+)"#,
    )
    .expect("CLI credential redaction regex compiles")
});

static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b"#)
        .expect("email redaction regex compiles")
});

/// Replaces the last capture group (the value) of each match with a redaction
/// marker, keeping the captured prefix and the quote style.
fn mask_values(regex: &Regex, text: &str) -> String {
    regex
        .replace_all(text, |caps: &regex::Captures| {
            let whole = caps.get(0).map(|matched| matched.as_str()).unwrap_or("");
            let value = caps
                .get(caps.len() - 1)
                .map(|matched| matched.as_str())
                .unwrap_or("");
            if value.starts_with("[redacted") {
                return whole.to_string();
            }
            let masked = if value.starts_with('"') {
                "\"[redacted]\""
            } else if value.starts_with('\'') {
                "'[redacted]'"
            } else {
                "[redacted]"
            };
            let mut out = String::new();
            for index in 1..caps.len() - 1 {
                if let Some(part) = caps.get(index) {
                    out.push_str(part.as_str());
                }
            }
            out.push_str(masked);
            out
        })
        .into_owned()
}

/// Redaction pass for report text: built-in secret formats and private keys
/// (`secrets::redact`), auth/cookie/API-key headers, credential key/value
/// assignments (JSON, quoted and unquoted), CLI credential flags and email
/// addresses. It never touches CVSS vectors, timestamps, hashes or paths.
pub fn redact_text(text: &str) -> String {
    let text = crate::secrets::redact(text);
    let text = mask_values(&HEADER, &text);
    let text = mask_values(&CREDENTIAL, &text);
    let text = mask_values(&CLI_CREDENTIAL, &text);
    EMAIL.replace_all(&text, "[redacted:email]").into_owned()
}

// ---------------------------------------------------------------------------
// Shared helpers

fn clean(text: &str) -> String {
    text.chars().map(|ch| if ch.is_control() { ' ' } else { ch }).collect()
}

fn printable(text: &str) -> String {
    text.chars()
        .filter(|ch| !ch.is_control() || matches!(ch, '\n' | '\t'))
        .collect()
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

fn or_not_recorded(text: &str) -> String {
    if text.trim().is_empty() {
        "Not recorded.".to_string()
    } else {
        inline(&redact_text(text))
    }
}

fn or_not_recorded_list(items: &[String]) -> String {
    if items.is_empty() {
        "Not recorded.".to_string()
    } else {
        inline(&redact_text(&items.join(", ")))
    }
}

fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Source => "source",
        Mode::Blackbox => "blackbox",
        Mode::Greybox => "greybox",
    }
}

fn scenario_name(scenario: Option<Scenario>) -> &'static str {
    match scenario {
        Some(scenario) => scenario.id(),
        None => "Not recorded.",
    }
}

fn known_severity(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    ["critical", "high", "medium", "low", "info", "none"]
        .contains(&lower.as_str())
        .then_some(lower)
}

/// Effective severity: the recorded severity when it is a known level, else
/// derived from a valid CVSS vector, else `unknown`.
pub fn effective_severity(finding: &Finding) -> String {
    if let Some(severity) = known_severity(&finding.severity) {
        return severity;
    }
    let vector = finding.cvss_vector.trim();
    if !vector.is_empty()
        && let Ok(report) = cvss_score(vector)
        && let Some(severity) = report.get("severity").and_then(Value::as_str)
    {
        let severity = severity.trim().to_ascii_lowercase();
        if !severity.is_empty() {
            return severity;
        }
    }
    "unknown".to_string()
}

/// The numeric CVSS score: the recorded score, or the computed base score of
/// a valid vector when none was recorded.
fn cvss_score_value(finding: &Finding) -> Option<(f64, bool)> {
    if let Some(score) = finding.cvss_score {
        return Some((score, false));
    }
    let vector = finding.cvss_vector.trim();
    if vector.is_empty() {
        return None;
    }
    cvss_base_score(vector).ok().map(|score| (score, true))
}

fn cvss_score_line(finding: &Finding) -> String {
    match cvss_score_value(finding) {
        Some((score, true)) => format!("{score:.1} (computed from vector)"),
        Some((score, false)) => format!("{score:.1}"),
        None => "Not recorded.".to_string(),
    }
}

fn verdict_str(verdict: crate::finding::ValidationVerdict) -> &'static str {
    match verdict {
        crate::finding::ValidationVerdict::Passed => "passed",
        crate::finding::ValidationVerdict::Failed => "failed",
    }
}

fn negative_result(finding: &Finding) -> &'static str {
    match &finding.validation {
        Some(record) if record.negative.passed => "passed",
        Some(_) => "failed",
        None => "not replayed (no validation record)",
    }
}

fn status_group(finding: &Finding) -> &'static str {
    match finding.status {
        FindingStatus::Validated => "validated",
        FindingStatus::Confirmed => "confirmed",
        FindingStatus::Suspected => "suspected",
        FindingStatus::FalsePositive => "false positive",
    }
}

fn severity_breakdown(findings: &[&Finding]) -> String {
    let levels = ["critical", "high", "medium", "low", "info", "none", "unknown"];
    let mut counts: BTreeMap<&str, usize> = levels.iter().map(|level| (*level, 0)).collect();
    for finding in findings {
        let severity = effective_severity(finding);
        let key = levels
            .iter()
            .find(|level| **level == severity.as_str())
            .copied()
            .unwrap_or("unknown");
        *counts.entry(key).or_insert(0) += 1;
    }
    levels
        .iter()
        .map(|level| format!("{} {}", level, counts.get(level).copied().unwrap_or(0)))
        .collect::<Vec<_>>()
        .join(", ")
}

fn period(data: &ReportData) -> Option<(String, String)> {
    let mut first: Option<String> = None;
    let mut last: Option<String> = None;
    for stamp in data.findings.iter().map(|finding| &finding.created_at) {
        if !stamp.trim().is_empty() && first.as_ref().is_none_or(|current| stamp < current) {
            first = Some(stamp.clone());
        }
    }
    for stamp in data.coverage.iter().map(|entry| &entry.created_at) {
        if !stamp.trim().is_empty() && first.as_ref().is_none_or(|current| stamp < current) {
            first = Some(stamp.clone());
        }
    }
    for stamp in data.findings.iter().map(|finding| &finding.updated_at) {
        if !stamp.trim().is_empty() && last.as_ref().is_none_or(|current| stamp > current) {
            last = Some(stamp.clone());
        }
    }
    for stamp in data.coverage.iter().map(|entry| &entry.updated_at) {
        if !stamp.trim().is_empty() && last.as_ref().is_none_or(|current| stamp > current) {
            last = Some(stamp.clone());
        }
    }
    match (first, last) {
        (Some(first), Some(last)) => Some((first, last)),
        (Some(first), None) => Some((first.clone(), first)),
        (None, Some(last)) => Some((last.clone(), last)),
        (None, None) => None,
    }
}

fn normalize_status(status: &str) -> String {
    status.trim().to_ascii_lowercase().replace(['_', ' '], "-")
}

/// Coverage statuses an agent may use to claim a cell is an accepted risk.
/// Such a claim only counts when backed by an active, operator-accepted
/// suppression (see `coverage_backed_by_accepted`).
fn claims_suppressed(entry: &CoverageEntry) -> bool {
    matches!(
        normalize_status(&entry.status).as_str(),
        "suppressed" | "accepted-risk" | "risk-accepted"
    )
}

fn note_suppression_ids(note: &str) -> Vec<String> {
    note.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '-'))
        .filter(|token| {
            token.len() > 2
                && token[..2].eq_ignore_ascii_case("S-")
                && token[2..].bytes().all(|byte| byte.is_ascii_digit())
        })
        .map(str::to_string)
        .collect()
}

fn normalize_cover_text(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase().replace('\\', "/")
}

/// True when `entry` is backed by an active, unexpired operator-accepted
/// suppression: the note names its id (`S-001`) or its scope matches the
/// coverage cell (a finding with the same normalized key, or a rule scope
/// matching the target and path/class/parameter).
fn coverage_backed_by_accepted(data: &ReportData, entry: &CoverageEntry, now: u64) -> bool {
    let active: Vec<&Suppression> = data
        .suppressions
        .iter()
        .filter(|suppression| suppression.effective_status(now) == EffectiveStatus::Accepted)
        .collect();
    if active.is_empty() {
        return false;
    }
    let ids = note_suppression_ids(&entry.note);
    let cell = crate::engagement::CoverageKey::new(
        &entry.target,
        Some(&entry.endpoint),
        Some(&entry.parameter),
        &entry.vuln_class,
    );
    for suppression in active {
        if ids.iter().any(|id| id.eq_ignore_ascii_case(&suppression.id)) {
            return true;
        }
        match &suppression.scope {
            crate::suppression::Scope::Finding { id } => {
                let Some(finding) =
                    data.findings.iter().find(|finding| finding.id.eq_ignore_ascii_case(id))
                else {
                    continue;
                };
                let key = crate::engagement::CoverageKey::new(
                    &finding.target,
                    Some(&finding.endpoint),
                    Some(&finding.parameter),
                    &finding.vuln_class,
                );
                if key == cell {
                    return true;
                }
            }
            crate::suppression::Scope::Rule { rule, path, target, .. } => {
                if !target.trim().is_empty()
                    && normalize_cover_text(target) != normalize_cover_text(&entry.target)
                {
                    continue;
                }
                let rule_class =
                    crate::engagement::CoverageKey::new("x", None, None, rule).vuln_class;
                let rule_matches = rule.eq_ignore_ascii_case(entry.parameter.trim())
                    || rule_class == cell.vuln_class;
                if !rule_matches {
                    continue;
                }
                if !path.trim().is_empty() {
                    let path = normalize_cover_text(path);
                    let endpoint = normalize_cover_text(&entry.endpoint);
                    if endpoint != path
                        && !endpoint.starts_with(&format!("{path}:"))
                        && !endpoint.starts_with(&format!("{path}::"))
                    {
                        continue;
                    }
                }
                return true;
            }
        }
    }
    false
}

/// Coverage cells an agent marked suppressed that are backed by an active,
/// unexpired operator-accepted suppression. Unbacked claims stay untested
/// gaps with their raw status.
fn suppressed_coverage(data: &ReportData, now: u64) -> Vec<&CoverageEntry> {
    data.coverage
        .iter()
        .filter(|entry| claims_suppressed(entry) && coverage_backed_by_accepted(data, entry, now))
        .collect()
}

/// Coverage ledger cells that are neither `tested` nor backed suppressed
/// (accepted risk), in ledger order.
fn not_covered(data: &ReportData, now: u64) -> Vec<&CoverageEntry> {
    data.coverage
        .iter()
        .filter(|entry| {
            entry.status != "tested"
                && !(claims_suppressed(entry) && coverage_backed_by_accepted(data, entry, now))
        })
        .collect()
}

fn has_active_suppression(entries: &[Suppression], finding: &Finding, now: u64) -> bool {
    entries.iter().any(|entry| {
        entry.matches(finding) && entry.effective_status(now) == EffectiveStatus::Accepted
    })
}

fn finding_suppression_states(
    entries: &[Suppression],
    finding: &Finding,
    now: u64,
) -> Vec<FindingState> {
    crate::suppression::finding_states(entries, finding, now)
}

fn scope_list_hosts(hosts: &[HostRule]) -> String {
    if hosts.is_empty() {
        "Not recorded.".to_string()
    } else {
        inline(&redact_text(
            &hosts.iter().map(HostRule::display).collect::<Vec<_>>().join(", "),
        ))
    }
}

fn scope_ports(scope: &Scope) -> String {
    if scope.ports.is_empty() {
        return "Not recorded.".to_string();
    }
    let ports: Vec<String> = scope
        .ports
        .iter()
        .map(|(start, end)| {
            if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            }
        })
        .collect();
    inline(&ports.join(", "))
}

fn scope_strings(items: &[String]) -> String {
    if items.is_empty() {
        "any".to_string()
    } else {
        inline(&redact_text(&items.join(", ")))
    }
}

fn duration_text(duration: Option<std::time::Duration>) -> String {
    match duration {
        Some(duration) => format!("{}s", duration.as_secs()),
        None => "unlimited".to_string(),
    }
}

fn number_text<T: ToString>(value: Option<T>) -> String {
    match value {
        Some(value) => value.to_string(),
        None => "unlimited".to_string(),
    }
}

fn scope_lines(scope: &Scope) -> Vec<(&'static str, String)> {
    vec![
        ("Allowed hosts", scope_list_hosts(&scope.allowed_hosts)),
        ("Allowed domains", or_not_recorded_list(&scope.allowed_domains)),
        ("Excluded hosts", scope_list_hosts(&scope.excluded_hosts)),
        ("Ports", scope_ports(scope)),
        ("Allowed paths", scope_strings(&scope.paths)),
        ("Allowed methods", scope_strings(&scope.methods)),
        ("Target URLs", or_not_recorded_list(&scope.target_urls)),
        (
            "Max rate (requests per second)",
            number_text(scope.max_rate),
        ),
        ("Max concurrency", number_text(scope.max_concurrency)),
        ("Max time", duration_text(scope.max_time)),
        ("Max host time", duration_text(scope.max_host_time)),
        ("Max requests", number_text(scope.max_requests)),
        ("Max tool calls", number_text(scope.max_tool_calls)),
        ("Max tokens", number_text(scope.max_tokens)),
        ("Max burst", number_text(scope.max_burst)),
        ("Jitter (ms)", number_text(scope.jitter_ms)),
    ]
}

fn evidence_status(dir: &Path, reference: &str) -> String {
    let (area, max) = if reference.starts_with("evidence/") {
        ("evidence", MAX_EVIDENCE_BYTES)
    } else if reference.starts_with("pocs/") {
        ("pocs", MAX_SCRIPT_BYTES)
    } else if reference.starts_with("runs/") {
        ("runs", MAX_EVIDENCE_BYTES)
    } else {
        return "unrecognized reference".to_string();
    };
    match resolve_artifact(dir, area, reference, max) {
        Ok(path) => {
            let len = fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
            format!("present ({len} bytes)")
        }
        Err(_) => "missing or unusable".to_string(),
    }
}

/// Evidence, PoC, control and validation output references, with the findings
/// that reference them.
fn evidence_index(data: &ReportData) -> BTreeMap<String, BTreeSet<String>> {
    let mut index: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut add = |reference: &str, id: &str| {
        if !reference.trim().is_empty() {
            index
                .entry(redact_text(reference.trim()))
                .or_default()
                .insert(redact_text(id));
        }
    };
    for finding in &data.findings {
        for evidence in &finding.evidence {
            add(evidence, &finding.id);
        }
        add(&finding.poc, &finding.id);
        add(&finding.negative_control.script, &finding.id);
        if let Some(record) = &finding.validation {
            add(&record.positive.output, &finding.id);
            add(&record.negative.output, &finding.id);
        }
    }
    index
}

// ---------------------------------------------------------------------------
// Markdown

/// Still only suspected, and triage refuted it.
fn is_refuted(finding: &Finding) -> bool {
    finding.status == FindingStatus::Suspected
        && finding.triage.as_ref().is_some_and(|t| t.verdict == TriageVerdict::Refuted)
}

fn push_triage(out: &mut String, triage: &TriageRecord) {
    out.push_str("#### Triage\n\n");
    let category = triage.category.map_or_else(String::new, |c| format!(" ({})", c.as_str()));
    out.push_str(&format!("- Verdict: {}{category}\n", triage.verdict.as_str()));
    out.push_str(&format!("- Anchoring: {}\n", triage.anchoring.as_str()));
    out.push_str(&format!(
        "- By: {} at {}\n",
        inline(&redact_text(&triage.source)),
        inline(&redact_text(&triage.triaged_at))
    ));
    if let Some(primary) = &triage.duplicate_of {
        out.push_str(&format!("- Duplicate of: {}\n", inline(&redact_text(primary))));
    }
    for (label, value) in [
        ("Reason", &triage.reason),
        ("Attacker", &triage.attacker),
        ("Victim", &triage.victim),
        ("Trust boundary", &triage.trust_boundary),
        ("Preconditions", &triage.preconditions),
        ("Attacker-influenced input", &triage.attacker_influenced),
    ] {
        if !value.is_empty() {
            out.push_str(&format!("- {label}: {}\n", inline(&redact_text(value))));
        }
    }
    out.push('\n');
}

fn push_finding(
    out: &mut String,
    finding: &Finding,
    suppressions: &[Suppression],
    now: u64,
) {
    out.push_str(&format!(
        "### {}: {}\n\n",
        inline(&redact_text(&finding.id)),
        inline(&redact_text(&finding.title))
    ));
    out.push_str(&format!("- Status: {}\n", finding.status.as_str()));
    for state in finding_suppression_states(suppressions, finding, now) {
        out.push_str(&format!("- Suppression: {}\n", inline(&redact_text(&state.label()))));
    }
    out.push_str(&format!("- Class: {}\n", or_not_recorded(&finding.vuln_class)));
    out.push_str(&format!("- Severity: {}\n", or_not_recorded(&finding.severity)));
    out.push_str(&format!("- Effective severity: {}\n", effective_severity(finding)));
    out.push_str(&format!("- Confidence: {}\n", or_not_recorded(&finding.confidence)));
    out.push_str(&format!("- Target: {}\n", or_not_recorded(&finding.target)));
    out.push_str(&format!("- Endpoint: {}\n", or_not_recorded(&finding.endpoint)));
    out.push_str(&format!("- Parameter: {}\n", or_not_recorded(&finding.parameter)));
    if !finding.duplicate_of.trim().is_empty() {
        out.push_str(&format!(
            "- Duplicate of: {}\n",
            inline(&redact_text(&finding.duplicate_of))
        ));
    }
    out.push_str(&format!(
        "- CVSS vector: {}\n",
        or_not_recorded(&finding.cvss_vector)
    ));
    out.push_str(&format!("- CVSS score: {}\n", cvss_score_line(finding)));
    out.push_str(&format!("- PoC: {}\n", or_not_recorded(&finding.poc)));
    out.push_str(&format!(
        "- Negative control: {}\n",
        or_not_recorded(&finding.negative_control.script)
    ));
    out.push_str(&format!("- Created at: {}\n", or_not_recorded(&finding.created_at)));
    out.push_str(&format!("- Updated at: {}\n\n", or_not_recorded(&finding.updated_at)));

    let text_block = |out: &mut String, heading: &str, value: &str| {
        out.push_str(&format!("#### {heading}\n\n"));
        if value.trim().is_empty() {
            out.push_str("Not recorded.\n\n");
        } else {
            out.push_str(&format!("{}\n\n", fenced(&redact_text(value))));
        }
    };
    text_block(out, "Description", &finding.description);
    text_block(out, "Impact", &finding.impact);
    text_block(out, "Assumptions", &finding.assumptions);
    text_block(out, "Counterevidence", &finding.counterevidence);
    text_block(out, "Reproduction steps", &finding.reproduction_steps);
    text_block(out, "Expected result", &finding.expected_result);

    if let Some(triage) = &finding.triage {
        push_triage(out, triage);
    }
    out.push_str("#### Negative control\n\n");
    let control = &finding.negative_control;
    out.push_str(&format!(
        "- Description: {}\n",
        or_not_recorded(&control.description)
    ));
    out.push_str(&format!("- Script: {}\n", or_not_recorded(&control.script)));
    out.push_str(&format!("- Expected: {}\n", or_not_recorded(&control.expected)));
    out.push_str(&format!("- Result: {}\n\n", negative_result(finding)));

    out.push_str("#### Validation\n\n");
    match &finding.validation {
        None => out.push_str("No validation record.\n\n"),
        Some(record) => {
            out.push_str(&format!("- Run ID: {}\n", or_not_recorded(&record.run_id)));
            out.push_str(&format!("- Verdict: {}\n", verdict_str(record.verdict)));
            push_check(out, "Positive check", &record.positive);
            push_check(out, "Negative control check", &record.negative);
            out.push('\n');
        }
    }

    out.push_str("#### Evidence\n\n");
    if finding.evidence.is_empty() {
        out.push_str("Not recorded.\n\n");
    } else {
        for reference in &finding.evidence {
            out.push_str(&format!("- {}\n", inline(&redact_text(reference))));
        }
        out.push('\n');
    }

    out.push_str("#### Fix guidance\n\n");
    if finding.fix.trim().is_empty() {
        out.push_str("Not recorded.\n\n");
    } else {
        out.push_str(&format!("{}\n\n", fenced(&redact_text(&finding.fix))));
    }

    out.push_str("#### Verification steps\n\n");
    let poc = if finding.poc.trim().is_empty() {
        "the PoC".to_string()
    } else {
        format!("the PoC `{}`", inline(&redact_text(&finding.poc)))
    };
    let expected = if finding.expected_result.trim().is_empty() {
        "the recorded expected result".to_string()
    } else {
        format!(
            "`{}`",
            inline(&redact_text(&finding.expected_result))
        )
    };
    let control_script = if control.script.trim().is_empty() {
        "the negative control".to_string()
    } else {
        format!("the negative control `{}`", inline(&redact_text(&control.script)))
    };
    let control_expected = if control.expected.trim().is_empty() {
        "its recorded expected result".to_string()
    } else {
        format!("`{}`", inline(&redact_text(&control.expected)))
    };
    out.push_str(&format!(
        "1. Apply the fix guidance above to the affected component.\n\
         2. Re-run the reproduction steps or {poc}; the issue is fixed when {expected} no longer appears.\n\
         3. Re-run {control_script}; it must still produce {control_expected} so the test is known to reach the target.\n\
         4. Record a fresh validation replay with validate_finding; if the PoC no longer passes, the finding can be marked false-positive.\n\n"
    ));

    out.push_str("#### References\n\n");
    if finding.references.is_empty() {
        out.push_str("Not recorded.\n\n");
    } else {
        for reference in &finding.references {
            out.push_str(&format!("- {}\n", inline(&redact_text(reference))));
        }
        out.push('\n');
    }
}

fn push_check(out: &mut String, label: &str, check: &CheckRecord) {
    out.push_str(&format!(
        "- {label}: {} (exit code: {})\n",
        if check.passed { "passed" } else { "failed" },
        check
            .exit_code
            .map_or_else(|| "Not recorded.".to_string(), |code| code.to_string())
    ));
    out.push_str(&format!("  - Output: {}\n", or_not_recorded(&check.output)));
    out.push_str(&format!(
        "  - Script SHA-256: {}\n",
        or_not_recorded(&check.script_sha256)
    ));
    out.push_str(&format!(
        "  - Started at: {}\n",
        or_not_recorded(&check.started_at)
    ));
    out.push_str(&format!(
        "  - Finished at: {}\n",
        or_not_recorded(&check.finished_at)
    ));
}

/// Deterministic Markdown report of the engagement data.
pub fn markdown(data: &ReportData) -> String {
    let mut out = String::from("# Security assessment report\n\n");
    let counts = counts(data);
    let now = crate::engagement::unix_now();
    let active: Vec<&Finding> = data
        .findings
        .iter()
        .filter(|finding| {
            matches!(finding.status, FindingStatus::Validated | FindingStatus::Confirmed)
        })
        .collect();
    let refuted: Vec<&Finding> = data.findings.iter().filter(|finding| is_refuted(finding)).collect();
    let mut suspected: Vec<&Finding> = data
        .findings
        .iter()
        .filter(|finding| finding.status == FindingStatus::Suspected && !is_refuted(finding))
        .collect();
    suspected.sort_by_key(|finding| {
        finding.triage.as_ref().is_some_and(|t| t.anchoring == Anchoring::OffScope)
    });

    // Executive summary
    out.push_str("## Executive summary\n\n");
    let engagement = data.engagement.as_ref();
    out.push_str(&format!(
        "- Engagement: {}\n",
        engagement
            .and_then(|engagement| engagement.id.as_deref())
            .or_else(|| engagement.and_then(|engagement| engagement.name.as_deref()))
            .map_or_else(|| "Not recorded.".to_string(), |value| inline(&redact_text(value)))
    ));
    out.push_str(&format!(
        "- Mode: {}{}\n",
        engagement.map_or("Not recorded.", |engagement| mode_name(engagement.mode)),
        engagement
            .and_then(|engagement| engagement.scenario)
            .map(|scenario| format!(" (scenario: {})", scenario.id()))
            .unwrap_or_default()
    ));
    out.push_str(&format!("- Target/scope: {}\n", target_summary(engagement)));
    out.push_str(&format!(
        "- Assessment period: {}\n",
        period(data).map_or_else(
            || "Not recorded.".to_string(),
            |(first, last)| format!("{} to {}", inline(&redact_text(&first)), inline(&redact_text(&last)))
        )
    ));
    out.push_str(&format!(
        "- Findings: {} total ({} validated, {} confirmed, {} suspected, {} false positive)\n",
        counts.findings,
        counts.validated,
        counts.confirmed,
        counts.suspected,
        counts.false_positive
    ));
    out.push_str(&format!(
        "- Active findings by effective severity: {}\n",
        severity_breakdown(&active)
    ));
    out.push_str(&format!(
        "- Suspected findings by effective severity: {}\n",
        severity_breakdown(&suspected)
    ));
    if !refuted.is_empty() {
        out.push_str(&format!(
            "- Suspected findings refuted by triage (listed separately): {}\n",
            refuted.len()
        ));
    }
    let group_count = |wanted: EffectiveStatus| {
        data.suppressions
            .iter()
            .filter(|entry| entry.effective_status(now) == wanted)
            .count()
    };
    out.push_str(&format!(
        "- Suppressions: {} active accepted risk(s), {} proposed, {} expired, {} rejected, {} revoked\n",
        group_count(EffectiveStatus::Accepted),
        group_count(EffectiveStatus::Proposed),
        group_count(EffectiveStatus::Expired),
        group_count(EffectiveStatus::Rejected),
        group_count(EffectiveStatus::Revoked)
    ));
    out.push_str(&format!(
        "- Coverage: {} recorded cells, {} tested, {} suppressed (accepted risk), {} not covered\n",
        counts.coverage,
        counts.coverage
            .saturating_sub(counts.not_covered)
            .saturating_sub(counts.suppressed_coverage),
        counts.suppressed_coverage,
        counts.not_covered
    ));
    out.push_str(&format!(
        "- Evidence references: {}\n\n",
        evidence_index(data).len()
    ));

    // Scope and methodology
    out.push_str("## Scope and methodology\n\n");
    out.push_str("### Authorized scope\n\n");
    match engagement {
        None => {
            out.push_str("No trusted engagement scope is loaded for this project.\n\n");
        }
        Some(engagement) => {
            out.push_str(&format!(
                "- Engagement id: {}\n",
                or_not_recorded(engagement.id.as_deref().unwrap_or(""))
            ));
            out.push_str(&format!(
                "- Engagement name: {}\n",
                or_not_recorded(engagement.name.as_deref().unwrap_or(""))
            ));
            out.push_str(&format!("- Mode: {}\n", mode_name(engagement.mode)));
            out.push_str(&format!(
                "- Scenario: {}\n",
                scenario_name(engagement.scenario)
            ));
            for (label, value) in scope_lines(&engagement.scope) {
                out.push_str(&format!("- {label}: {value}\n"));
            }
            out.push('\n');
        }
    }
    out.push_str("### Methodology\n\n");
    out.push_str(
        "Findings and coverage are taken only from the engagement working data in this \
         report; the export runs offline and makes no network requests. A finding is \
         `suspected` until `validate_finding` replays its PoC and negative control in fresh \
         sandboxes: a passing replay sets `validated`; `confirmed` means recorded without a \
         current passing replay; `false-positive` findings are excluded from active \
         findings. A proof whose scripts or evidence changed since the replay is demoted to \
         `confirmed` before export. Exported text is redacted for credentials, secrets and \
         personal data; evidence files are linked by path and not inlined.\n\n",
    );

    // Findings
    out.push_str("## Findings\n\n");
    let validated: Vec<&Finding> = data
        .findings
        .iter()
        .filter(|finding| finding.status == FindingStatus::Validated)
        .collect();
    let confirmed: Vec<&Finding> = data
        .findings
        .iter()
        .filter(|finding| finding.status == FindingStatus::Confirmed)
        .collect();
    out.push_str("### Confirmed findings\n\n");
    if validated.is_empty() && confirmed.is_empty() {
        out.push_str("None.\n\n");
    } else {
        for finding in validated.into_iter().chain(confirmed) {
            push_finding(&mut out, finding, &data.suppressions, now);
        }
    }
    out.push_str("### Suspected findings (not validated)\n\n");
    if suspected.is_empty() {
        out.push_str("None.\n\n");
    } else {
        for finding in &suspected {
            push_finding(&mut out, finding, &data.suppressions, now);
        }
    }
    if !refuted.is_empty() {
        out.push_str("### Considered and refuted\n\n");
        out.push_str(
            "Candidates an adversarial triage refuted. Each can be sent to validation with \
             `dani cyber requeue <id> --reason <why>`.\n\n",
        );
        for finding in &refuted {
            push_finding(&mut out, finding, &data.suppressions, now);
        }
    }
    out.push_str("### False positives\n\n");
    let false_positives: Vec<&Finding> = data
        .findings
        .iter()
        .filter(|finding| finding.status == FindingStatus::FalsePositive)
        .collect();
    if false_positives.is_empty() {
        out.push_str("None.\n\n");
    } else {
        for finding in &false_positives {
            push_finding(&mut out, finding, &data.suppressions, now);
        }
    }

    // Suppressions and accepted risks
    out.push_str("## Suppressions and accepted risks\n\n");
    out.push_str(
        "Source annotations (`dani-ignore`, `cyber-safe`) are claims to verify, never \
         suppressors: deterministic built-in rule hits stay reported. Only an operator-accepted, \
         unexpired entry suppresses anything, and accepted risk never removes a finding or \
         changes its status; every finding above keeps its suppression state and justification. \
         Expired, rejected and revoked entries do not suppress anything.\n\n",
    );
    for (status, heading) in [
        (EffectiveStatus::Accepted, "Active accepted risks (by finding)"),
        (EffectiveStatus::Proposed, "Proposed (pending operator)"),
        (EffectiveStatus::Expired, "Expired"),
        (EffectiveStatus::Rejected, "Rejected"),
        (EffectiveStatus::Revoked, "Revoked"),
    ] {
        out.push_str(&format!("### {heading}\n\n"));
        let group: Vec<&Suppression> = data
            .suppressions
            .iter()
            .filter(|entry| entry.effective_status(now) == status)
            .collect();
        if group.is_empty() {
            out.push_str("None.\n\n");
            continue;
        }
        out.push_str(
            "| Suppression | Finding | Scope | Effective status | Author | Reason | Created | Expires | Decided by |\n",
        );
        out.push_str("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n");
        for entry in group {
            let findings: Vec<String> = data
                .findings
                .iter()
                .filter(|finding| entry.matches(finding))
                .map(|finding| finding.id.clone())
                .collect();
            let finding_text = if findings.is_empty() {
                "-".to_string()
            } else {
                inline(&redact_text(&findings.join(", ")))
            };
            let scope = match &entry.scope {
                crate::suppression::Scope::Finding { id } => format!("finding {id}"),
                crate::suppression::Scope::Rule { .. } => entry.scope.display(),
            };
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                inline(&redact_text(&entry.id)),
                finding_text,
                inline(&redact_text(&scope)),
                entry.effective_status(now).as_str(),
                inline(&redact_text(&entry.author)),
                or_dash_redacted(&entry.reason),
                or_dash_redacted(&entry.created_at),
                entry
                    .expires_at
                    .as_deref()
                    .map_or_else(|| "-".to_string(), or_dash_redacted),
                entry
                    .decided_by
                    .as_deref()
                    .map_or_else(|| "-".to_string(), or_dash_redacted),
            ));
        }
        out.push('\n');
    }

    // Assumptions and counterevidence
    out.push_str("## Assumptions and counterevidence\n\n");
    if data.findings.is_empty() {
        out.push_str("No findings recorded.\n\n");
    } else {
        for finding in &data.findings {
            out.push_str(&format!(
                "### {}: {}\n\n",
                inline(&redact_text(&finding.id)),
                inline(&redact_text(&finding.title))
            ));
            for (label, value) in [
                ("Assumptions", finding.assumptions.as_str()),
                ("Counterevidence", finding.counterevidence.as_str()),
            ] {
                if value.trim().is_empty() {
                    out.push_str(&format!("- {label}: Not recorded.\n"));
                } else {
                    out.push_str(&format!("- {label}:\n\n{}\n", fenced(&redact_text(value))));
                }
            }
            out.push('\n');
        }
    }

    // Not covered
    out.push_str("## Not covered\n\n");
    let gaps = not_covered(data, now);
    let suppressed_cells = suppressed_coverage(data, now);
    let suppressed_findings: Vec<(&Finding, &Suppression)> = data
        .findings
        .iter()
        .filter_map(|finding| {
            data.suppressions
                .iter()
                .find(|entry| {
                    entry.matches(finding)
                        && entry.effective_status(now) == EffectiveStatus::Accepted
                })
                .map(|entry| (finding, entry))
        })
        .collect();
    if data.coverage.is_empty() {
        out.push_str(
            "No coverage was recorded: nothing can be assumed to be tested, and cells absent \
             from the coverage ledger were not covered.\n\n",
        );
    } else if gaps.is_empty() && suppressed_cells.is_empty() {
        out.push_str(&format!(
            "All {} recorded coverage cells are marked `tested`. Cells not recorded in the \
             coverage ledger were not covered.\n\n",
            data.coverage.len()
        ));
    } else if gaps.is_empty() {
        out.push_str(&format!(
            "{} recorded coverage cells: no untested gaps; {} marked `suppressed` (accepted \
             risk, see Suppressions and accepted risks). Cells not recorded in the coverage \
             ledger were also not covered.\n\n",
            data.coverage.len(),
            suppressed_cells.len()
        ));
    } else {
        out.push_str(
            "The following coverage ledger cells are not marked `tested` and were not \
             covered. Cells not recorded in the coverage ledger were also not covered. \
             Suppressed (accepted risk) cells and findings are listed apart from untested \
             gaps.\n\n",
        );
    }
    if !data.coverage.is_empty() || !suppressed_findings.is_empty() {
        out.push_str("### Suppressed (accepted risk)\n\n");
        if suppressed_cells.is_empty() && suppressed_findings.is_empty() {
            out.push_str("None.\n\n");
        } else {
            for (finding, entry) in &suppressed_findings {
                out.push_str(&format!(
                    "- {} — accepted-risk {} ({})\n",
                    inline(&redact_text(&finding.id)),
                    inline(&redact_text(&entry.id)),
                    or_dash_redacted(&entry.reason)
                ));
            }
            for entry in &suppressed_cells {
                out.push_str(&format!(
                    "- {} {} {} {} [{}] — {}\n",
                    or_dash_redacted(&entry.target),
                    or_dash_redacted(&entry.endpoint),
                    or_dash_redacted(&entry.parameter),
                    or_dash_redacted(&entry.vuln_class),
                    or_dash_redacted(&entry.status),
                    or_dash_redacted(&entry.note)
                ));
            }
            out.push('\n');
        }
        out.push_str("### Not tested\n\n");
        if gaps.is_empty() {
            out.push_str("No untested coverage cells were recorded.\n\n");
        } else {
            out.push_str("| Target | Endpoint | Parameter | Class | Status | Note |\n");
            out.push_str("| --- | --- | --- | --- | --- | --- |\n");
            for entry in &gaps {
                out.push_str(&format!(
                    "| {} | {} | {} | {} | {} | {} |\n",
                    or_dash_redacted(&entry.target),
                    or_dash_redacted(&entry.endpoint),
                    or_dash_redacted(&entry.parameter),
                    or_dash_redacted(&entry.vuln_class),
                    or_dash_redacted(&entry.status),
                    or_dash_redacted(&entry.note),
                ));
            }
            out.push('\n');
        }
    }

    // Limitations and budgets
    out.push_str("## Limitations and budgets\n\n");
    out.push_str("### Budget counters\n\n");
    match &data.budget {
        None => out.push_str(
            "No budget counters were recorded (`budget.json` is missing or unreadable).\n\n",
        ),
        Some(budget) => {
            out.push_str(&format!("- Time spent (seconds): {}\n", budget.time_spent_secs));
            out.push_str(&format!("- Requests: {}\n", budget.requests));
            out.push_str(&format!("- Rate tokens: {}\n", budget.rate_tokens));
            out.push_str(&format!("- Tool calls: {}\n", budget.tool_calls));
            out.push_str(&format!("- Counters started at (unix): {}\n", budget.started_at));
            out.push_str(&format!("- Counters updated at (unix): {}\n\n", budget.updated_at));
        }
    }
    out.push_str("### Toolchain\n\n");
    match &data.toolchain {
        None => out.push_str(
            "No toolchain report was recorded (`toolchain.json` is missing or unreadable).\n\n",
        ),
        Some(report) => {
            out.push_str(&format!(
                "- Checked at: {}\n",
                or_not_recorded(&report.checked_at)
            ));
            out.push_str(&format!(
                "- Environment: {}\n",
                match report.environment {
                    crate::toolchain::Environment::Sandbox => "sandbox",
                    crate::toolchain::Environment::Host => "host",
                    crate::toolchain::Environment::Unavailable => "unavailable",
                }
            ));
            if report.missing.is_empty() {
                out.push_str("- Missing tools: none\n\n");
            } else {
                out.push_str(&format!(
                    "- Missing tools: {}\n\n",
                    inline(&redact_text(&report.missing.join(", ")))
                ));
            }
        }
    }
    out.push_str("### Limitations\n\n");
    for line in [
        "This report reflects only the engagement working data recorded in the ledger; \
         vulnerabilities not recorded there are not included.",
        "Suspected findings were not validated by a passing replay and must not be treated \
         as confirmed.",
        "Coverage marked `tested` is the testing agents' claim; cells absent from the \
         coverage ledger, and cells listed under \"Not tested\", were not covered.",
        "Accepted-risk suppressions are listed with their justification in \"Suppressions and \
         accepted risks\" and never remove a finding or change its status; expired, rejected \
         and revoked entries do not suppress anything, and source annotations are claims to \
         verify, never suppressors.",
        "Report generation is offline: no network requests or live target checks were made \
         while producing it.",
        "Evidence files are referenced by path and were not inlined, so the report does not \
         prove their contents beyond the recorded hashes.",
    ] {
        out.push_str(&format!("- {line}\n"));
    }
    out.push('\n');

    // Evidence appendix
    out.push_str("## Evidence appendix\n\n");
    let index = evidence_index(data);
    if index.is_empty() {
        out.push_str("No evidence files were referenced.\n");
    } else {
        out.push_str("Evidence files are linked by path and not inlined.\n\n");
        out.push_str("| File | Referenced by | Status |\n");
        out.push_str("| --- | --- | --- |\n");
        for (reference, ids) in &index {
            let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
            out.push_str(&format!(
                "| {} | {} | {} |\n",
                inline(reference),
                inline(&ids.join(", ")),
                evidence_status(&data.dir, reference),
            ));
        }
    }
    out
}

fn or_dash_redacted(text: &str) -> String {
    let text = redact_text(text);
    if text.trim().is_empty() {
        "-".to_string()
    } else {
        inline(&text)
    }
}

fn target_summary(engagement: Option<&Engagement>) -> String {
    let Some(engagement) = engagement else {
        return "Not recorded.".to_string();
    };
    let scope = &engagement.scope;
    let mut parts: Vec<String> = Vec::new();
    if !scope.allowed_hosts.is_empty() {
        parts.push(format!("allowed hosts {}", scope_list_hosts(&scope.allowed_hosts)));
    }
    if !scope.allowed_domains.is_empty() {
        parts.push(format!("allowed domains {}", or_not_recorded_list(&scope.allowed_domains)));
    }
    if !scope.target_urls.is_empty() {
        parts.push(format!("target URLs {}", or_not_recorded_list(&scope.target_urls)));
    }
    if !scope.excluded_hosts.is_empty() {
        parts.push(format!("excluded hosts {}", scope_list_hosts(&scope.excluded_hosts)));
    }
    if parts.is_empty() {
        "Not recorded.".to_string()
    } else {
        parts.join("; ")
    }
}

// ---------------------------------------------------------------------------
// SARIF 2.1.0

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
    let uri = redact_text(&uri);
    let uri = clean(&uri).replace(' ', "%20");
    if uri.trim().is_empty() {
        "unknown".to_string()
    } else {
        uri
    }
}

fn rule_id(finding: &Finding) -> String {
    let class = redact_text(finding.vuln_class.trim());
    if class.is_empty() {
        "unknown".to_string()
    } else {
        class
    }
}

fn sarif_level(severity: &str) -> &'static str {
    match severity {
        "critical" | "high" => "error",
        "medium" => "warning",
        _ => "note",
    }
}

fn sarif_kind(status: FindingStatus) -> &'static str {
    match status {
        FindingStatus::Validated | FindingStatus::Confirmed => "fail",
        FindingStatus::Suspected => "review",
        FindingStatus::FalsePositive => "informational",
    }
}

fn sarif_check(check: &CheckRecord) -> Value {
    json!({
        "passed": check.passed,
        "exitCode": check.exit_code,
        "output": redact_text(&check.output),
        "scriptSha256": redact_text(&check.script_sha256),
        "startedAt": redact_text(&check.started_at),
        "finishedAt": redact_text(&check.finished_at),
    })
}

fn sarif_validation(finding: &Finding) -> Value {
    match &finding.validation {
        None => json!({"verdict": "not-replayed"}),
        Some(record) => json!({
            "runId": redact_text(&record.run_id),
            "verdict": verdict_str(record.verdict),
            "positive": sarif_check(&record.positive),
            "negative": sarif_check(&record.negative),
            "negativeResult": if record.negative.passed { "passed" } else { "failed" },
        }),
    }
}

fn sarif_engagement(engagement: Option<&Engagement>) -> Value {
    let Some(engagement) = engagement else {
        return json!({"recorded": false});
    };
    let scope = &engagement.scope;
    let hosts = |hosts: &[HostRule]| -> Vec<String> {
        hosts.iter().map(|host| redact_text(&host.display())).collect()
    };
    let strings =
        |items: &[String]| -> Vec<String> { items.iter().map(|item| redact_text(item)).collect() };
    let ports: Vec<String> = scope
        .ports
        .iter()
        .map(|(start, end)| {
            if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            }
        })
        .collect();
    json!({
        "recorded": true,
        "id": redact_text(engagement.id.as_deref().unwrap_or("")),
        "name": redact_text(engagement.name.as_deref().unwrap_or("")),
        "mode": mode_name(engagement.mode),
        "scenario": engagement.scenario.map(Scenario::id),
        "allowedHosts": hosts(&scope.allowed_hosts),
        "allowedDomains": strings(&scope.allowed_domains),
        "excludedHosts": hosts(&scope.excluded_hosts),
        "ports": ports,
        "paths": strings(&scope.paths),
        "methods": strings(&scope.methods),
        "targetUrls": strings(&scope.target_urls),
        "maxRate": scope.max_rate,
        "maxConcurrency": scope.max_concurrency,
        "maxTimeSecs": scope.max_time.map(|time| time.as_secs()),
        "maxHostTimeSecs": scope.max_host_time.map(|time| time.as_secs()),
        "maxRequests": scope.max_requests,
        "maxToolCalls": scope.max_tool_calls,
        "maxTokens": scope.max_tokens,
    })
}

fn sarif_budget(budget: Option<&Budget>) -> Value {
    match budget {
        None => json!({"recorded": false}),
        Some(budget) => json!({
            "recorded": true,
            "startedAt": budget.started_at,
            "updatedAt": budget.updated_at,
            "timeSpentSecs": budget.time_spent_secs,
            "requests": budget.requests,
            "rateTokens": budget.rate_tokens,
            "toolCalls": budget.tool_calls,
        }),
    }
}

fn sarif_toolchain(report: Option<&crate::toolchain::Report>) -> Value {
    match report {
        None => json!({"recorded": false}),
        Some(report) => json!({
            "recorded": true,
            "checkedAt": redact_text(&report.checked_at),
            "environment": match report.environment {
                crate::toolchain::Environment::Sandbox => "sandbox",
                crate::toolchain::Environment::Host => "host",
                crate::toolchain::Environment::Unavailable => "unavailable",
            },
            "missing": report.missing.iter().map(|tool| redact_text(tool)).collect::<Vec<_>>(),
        }),
    }
}

/// SARIF 2.1.0 document mapping findings, severity/CVSS, locations and
/// evidence/PoC/negative-control data.
pub fn sarif(data: &ReportData) -> Value {
    let now = crate::engagement::unix_now();
    let mut classes: BTreeSet<String> = BTreeSet::new();
    for finding in &data.findings {
        classes.insert(rule_id(finding));
    }
    let classes: Vec<String> = classes.into_iter().enumerate().map(|(_, class)| class).collect();
    let rule_index = |class: &str| classes.iter().position(|item| item == class).unwrap_or(0);
    let rules: Vec<Value> = classes.iter().map(|id| json!({"id": id})).collect();
    let results: Vec<Value> = data
        .findings
        .iter()
        .map(|finding| {
            let class = rule_id(finding);
            let severity = effective_severity(finding);
            let status = status_group(finding);
            let control = &finding.negative_control;
            let mut properties = json!({
                "id": redact_text(&finding.id),
                "status": finding.status.as_str(),
                "statusLabel": status,
                "severity": redact_text(&finding.severity),
                "effectiveSeverity": severity,
                "validated": finding.status == FindingStatus::Validated,
                "confirmed": matches!(
                    finding.status,
                    FindingStatus::Validated | FindingStatus::Confirmed
                ),
                "falsePositive": finding.status == FindingStatus::FalsePositive,
                "vulnClass": class,
                "confidence": redact_text(&finding.confidence),
                "target": redact_text(&finding.target),
                "endpoint": redact_text(&finding.endpoint),
                "parameter": redact_text(&finding.parameter),
                "cvssVector": redact_text(&finding.cvss_vector),
                "cvssScore": cvss_score_value(finding).map(|(score, _)| score),
                "poc": redact_text(&finding.poc),
                "evidence": finding.evidence.iter().map(|item| redact_text(item)).collect::<Vec<_>>(),
                "negativeControl": {
                    "description": redact_text(&control.description),
                    "script": redact_text(&control.script),
                    "expected": redact_text(&control.expected),
                    "result": negative_result(finding),
                },
                "validation": sarif_validation(finding),
                "impact": redact_text(&finding.impact),
                "assumptions": redact_text(&finding.assumptions),
                "counterevidence": redact_text(&finding.counterevidence),
                "reproductionSteps": redact_text(&finding.reproduction_steps),
                "expectedResult": redact_text(&finding.expected_result),
                "fix": redact_text(&finding.fix),
                "references": finding.references.iter().map(|item| redact_text(item)).collect::<Vec<_>>(),
                "createdAt": redact_text(&finding.created_at),
                "updatedAt": redact_text(&finding.updated_at),
            });
            if let Some(triage) = &finding.triage {
                properties["triage"] = json!({
                    "verdict": triage.verdict.as_str(),
                    "anchoring": triage.anchoring.as_str(),
                    "reason": redact_text(&triage.reason),
                    "triagedAt": redact_text(&triage.triaged_at),
                    "operatorOverride": triage.operator_override.is_some(),
                });
            }
            if !finding.duplicate_of.trim().is_empty() {
                properties["duplicateOf"] = json!(redact_text(&finding.duplicate_of));
            }
            let states = finding_suppression_states(&data.suppressions, finding, now);
            if !states.is_empty() {
                properties["suppressions"] = json!(states
                    .iter()
                    .map(|state| json!({
                        "id": redact_text(&state.id),
                        "status": state.status.as_str(),
                        "reason": redact_text(&state.reason),
                        "annotation": state.annotation,
                    }))
                    .collect::<Vec<_>>());
            }
            let mut result = json!({
                "ruleId": class,
                "ruleIndex": rule_index(&class),
                "kind": sarif_kind(finding.status),
                "level": sarif_level(&severity),
                "message": {
                    "text": printable(&redact_text(&format!(
                        "{}\n\n{}",
                        finding.title, finding.description
                    ))),
                },
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": location(finding)},
                }}],
                "partialFingerprints": {"daniFindingId": redact_text(&finding.id)},
                "properties": properties,
            });
            let mut suppressions = Vec::new();
            if finding.status == FindingStatus::FalsePositive {
                suppressions.push(json!({
                    "kind": "external",
                    "status": "accepted",
                    "justification": "marked false-positive in the engagement ledger",
                }));
            }
            for state in states
                .iter()
                .filter(|state| state.status == EffectiveStatus::Accepted)
            {
                suppressions.push(json!({
                    "kind": "external",
                    "status": "accepted",
                    "justification": redact_text(&format!(
                        "{}: accepted risk {}",
                        state.id, state.reason
                    )),
                }));
            }
            if !suppressions.is_empty() {
                result["suppressions"] = json!(suppressions);
            }
            result
        })
        .collect();

    let counts = counts(data);
    let gaps: Vec<Value> = not_covered(data, now)
        .iter()
        .map(|entry| {
            json!({
                "id": redact_text(&entry.id),
                "target": redact_text(&entry.target),
                "endpoint": redact_text(&entry.endpoint),
                "parameter": redact_text(&entry.parameter),
                "vulnClass": redact_text(&entry.vuln_class),
                "status": redact_text(&entry.status),
                "note": redact_text(&entry.note),
            })
        })
        .collect();
    let mut coverage = json!({
        "recorded": counts.coverage,
        "tested": counts.coverage
            .saturating_sub(counts.not_covered)
            .saturating_sub(counts.suppressed_coverage),
        "notCovered": counts.not_covered,
    });
    if counts.suppressed_coverage > 0 {
        coverage["suppressed"] = json!(counts.suppressed_coverage);
    }
    let mut run_properties = json!({
        "engagement": sarif_engagement(data.engagement.as_ref()),
        "summary": {
            "findings": counts.findings,
            "validated": counts.validated,
            "confirmed": counts.confirmed,
            "suspected": counts.suspected,
            "falsePositive": counts.false_positive,
            "acceptedRisks": counts.accepted_risks,
        },
        "coverage": coverage,
        "notCovered": gaps,
        "budget": sarif_budget(data.budget.as_ref()),
        "toolchain": sarif_toolchain(data.toolchain.as_ref()),
    });
    if !data.suppressions.is_empty() {
        let entries: Vec<Value> = data
            .suppressions
            .iter()
            .map(|entry| {
                let findings: Vec<String> = data
                    .findings
                    .iter()
                    .filter(|finding| entry.matches(finding))
                    .map(|finding| finding.id.clone())
                    .collect();
                json!({
                    "id": redact_text(&entry.id),
                    "status": entry.effective_status(now).as_str(),
                    "scope": redact_text(&entry.scope.key()),
                    "findings": findings.iter().map(|id| redact_text(id)).collect::<Vec<_>>(),
                    "author": redact_text(&entry.author),
                    "reason": redact_text(&entry.reason),
                    "createdAt": redact_text(&entry.created_at),
                    "expiresAt": entry.expires_at.as_deref().map(redact_text),
                    "decidedBy": entry.decided_by.as_deref().map(redact_text),
                })
            })
            .collect();
        let mut groups = serde_json::Map::new();
        for (key, status) in [
            ("active", EffectiveStatus::Accepted),
            ("proposed", EffectiveStatus::Proposed),
            ("expired", EffectiveStatus::Expired),
            ("rejected", EffectiveStatus::Rejected),
            ("revoked", EffectiveStatus::Revoked),
        ] {
            let ids: Vec<Value> = data
                .suppressions
                .iter()
                .filter(|entry| entry.effective_status(now) == status)
                .map(|entry| json!(redact_text(&entry.id)))
                .collect();
            groups.insert(key.to_string(), json!(ids));
        }
        run_properties["suppressions"] = json!({
            "active": groups["active"],
            "proposed": groups["proposed"],
            "expired": groups["expired"],
            "rejected": groups["rejected"],
            "revoked": groups["revoked"],
            "entries": entries,
        });
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "dani-cyber",
                "version": env!("CARGO_PKG_VERSION"),
                "rules": rules,
            }},
            "results": results,
            "properties": run_properties,
        }],
    })
}

/// Renders one format, refusing to emit a document that still holds key-like
/// values after redaction.
pub fn render(data: &ReportData, format: Format) -> Result<String, String> {
    match format {
        Format::Markdown => crate::secrets::redact_report(&markdown(data)),
        Format::Sarif => {
            let text = format!("{:#}\n", sarif(data));
            crate::secrets::redact_report(&text)
        }
    }
}

/// Writes `report.md` or `report.sarif` into the engagement directory.
pub fn write_report(data: &ReportData, format: Format) -> Result<PathBuf, String> {
    let text = render(data, format)?;
    crate::engagement::write_engagement_file(&data.dir, format.file_name(), text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engagement::{CoverageMark, FindingDraft, Store, ValidationRecord};
    use crate::finding::ValidationVerdict;
    use serde_json::json;

    fn fixture_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "dani-report-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn scope() -> Engagement {
        crate::scope::parse_engagement(
            "id = \"acme-web\"\nname = \"Acme web\"\nmode = \"blackbox\"\n\
             [scope]\nallowed_hosts = [\"app.acme.test\", \"10.0.0.0/24\"]\n\
             excluded_hosts = [\"admin.acme.test\"]\nports = [80, 443, 8000]\n\
             paths = [\"/api/*\", \"/login\"]\nmethods = [\"GET\", \"POST\"]\n\
             target_urls = [\"https://app.acme.test/login\"]\n\
             max_requests = 100\nmax_tool_calls = 50\nmax_time = \"1h\"\nmax_rate = 5\n\
             max_concurrency = 2\n",
        )
        .expect("fixture scope parses")
    }

    #[test]
    fn refuted_candidates_are_listed_with_their_reason() {
        let dir = fixture_dir("refuted");
        let triage = TriageRecord {
            verdict: TriageVerdict::Refuted,
            reason: "the query is parameterized".into(),
            category: Some(crate::triage::RefuteCategory::MitigationPresent),
            duplicate_of: None,
            attacker: "anonymous".into(),
            victim: "users".into(),
            trust_boundary: "http".into(),
            preconditions: "none".into(),
            attacker_influenced: "yes".into(),
            anchoring: Anchoring::InScope,
            source: "cyber-triager".into(),
            triaged_at: "2026-12-01T10:00:00+00:00".into(),
            operator_override: None,
        };
        let finding = Finding {
            id: "F-001".into(),
            title: "refuted one".into(),
            triage: Some(triage),
            ..Default::default()
        };
        let mut data = ReportData::load(&dir, None).unwrap();
        data.findings = vec![finding];
        let text = markdown(&data);
        let (before, section) = text.split_once("### Considered and refuted").unwrap();
        assert!(before.contains("### Suspected findings (not validated)\n\nNone."), "{before}");
        let section = section.split("### False positives").next().unwrap();
        for expected in ["F-001", "parameterized", "mitigation-present", "dani cyber requeue"] {
            assert!(section.contains(expected), "{expected}: {section}");
        }
        let results = &sarif(&data)["runs"][0]["results"];
        assert_eq!(results[0]["properties"]["triage"]["verdict"], "refuted");
    }

    fn sample_record() -> ValidationRecord {
        ValidationRecord {
            run_id: "V-001".into(),
            verdict: ValidationVerdict::Passed,
            positive: CheckRecord {
                passed: true,
                exit_code: Some(0),
                output: "runs/V-001/positive.txt".into(),
                script_sha256: "a".repeat(64),
                started_at: "2026-12-01T10:00:00+00:00".into(),
                finished_at: "2026-12-01T10:00:01+00:00".into(),
            },
            negative: CheckRecord {
                passed: true,
                exit_code: Some(0),
                output: "runs/V-001/negative.txt".into(),
                script_sha256: "b".repeat(64),
                started_at: "2026-12-01T10:00:02+00:00".into(),
                finished_at: "2026-12-01T10:00:03+00:00".into(),
            },
        }
    }

    /// A fixed, deterministic ledger with every status, a validation record,
    /// redaction targets, a duplicate, coverage gaps and a budget.
    fn fixture(name: &str) -> ReportData {
        let dir = fixture_dir(name);
        let store = Store::open(&dir).unwrap();
        let dir = store.dir().to_path_buf();
        fs::create_dir_all(dir.join("evidence/F-001")).unwrap();
        fs::create_dir_all(dir.join("runs/V-001")).unwrap();
        fs::write(dir.join("evidence/F-001/request.txt"), "login request body").unwrap();
        fs::write(dir.join("pocs/f001.sh"), "./target.sh attack\n").unwrap();
        fs::write(dir.join("pocs/f001-control.sh"), "./target.sh baseline\n").unwrap();
        fs::write(dir.join("runs/V-001/positive.txt"), "LEAKED").unwrap();
        fs::write(dir.join("runs/V-001/negative.txt"), "clean").unwrap();

        let _ = store
            .save_finding(
                None,
                FindingDraft {
                    title: "SQL injection in login".into(),
                    vuln_class: "sql-injection".into(),
                    target: "https://app.acme.test".into(),
                    endpoint: Some("/login".into()),
                    parameter: Some("user".into()),
                    severity: Some("high".into()),
                    status: Some("confirmed".into()),
                    description: "Union-based injection; contact alice@example.com with token abc.".into(),
                    evidence: Some("evidence/F-001/request.txt".into()),
                    poc: Some("pocs/f001.sh".into()),
                    details: crate::finding::FindingDetails {
                        cvss_vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".into()),
                        cvss_score: None,
                        confidence: Some("high".into()),
                        impact: Some("Attacker reads any account row; password=supersecret.".into()),
                        assumptions: Some("No WAF in front of the login endpoint.".into()),
                        counterevidence: Some("Rate limiting slows guessing but does not stop SQLi.".into()),
                        reproduction_steps: Some("1. POST /login with user=' OR 1=1--".into()),
                        expected_result: Some("LEAKED".into()),
                        control_description: Some("Inert payload must render the login page.".into()),
                        control: Some("pocs/f001-control.sh".into()),
                        control_expected: Some("clean".into()),
                        fix: Some("Use bound parameters in the login query.".into()),
                        references: Some("https://owasp.org/sqli".into()),
                        ..Default::default()
                    },
                },
            )
            .unwrap();
        let _ = store
            .save_finding(
                None,
                FindingDraft {
                    title: "Missing CSP header".into(),
                    vuln_class: "security-misconfiguration".into(),
                    target: "https://app.acme.test".into(),
                    endpoint: Some("/".into()),
                    parameter: None,
                    severity: Some("medium".into()),
                    status: Some("confirmed".into()),
                    description: "No Content-Security-Policy header.".into(),
                    evidence: None,
                    poc: None,
                    details: crate::finding::FindingDetails {
                        cvss_vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N".into()),
                        ..Default::default()
                    },
                },
            )
            .unwrap();
        let _ = store
            .save_finding(
                None,
                FindingDraft {
                    title: "Reflected XSS in search".into(),
                    vuln_class: "xss".into(),
                    target: "https://app.acme.test".into(),
                    endpoint: Some("/search".into()),
                    parameter: Some("q".into()),
                    severity: Some("moderate".into()),
                    status: Some("suspected".into()),
                    description: "Search reflects q unencoded; token=hiddenvalue in response.".into(),
                    evidence: Some("evidence/F-003/search.txt".into()),
                    poc: None,
                    details: crate::finding::FindingDetails {
                        cvss_vector: Some(
                            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".into(),
                        ),
                        assumptions: Some("User content is rendered as HTML.".into()),
                        ..Default::default()
                    },
                },
            )
            .unwrap();
        let _ = store
            .save_finding(
                None,
                FindingDraft {
                    title: "SSRF through redirect".into(),
                    vuln_class: "ssrf".into(),
                    target: "https://app.acme.test".into(),
                    endpoint: Some("/fetch".into()),
                    parameter: Some("url".into()),
                    severity: Some("low".into()),
                    status: Some("false-positive".into()),
                    description: "Tested and rejected by the URL allowlist.".into(),
                    evidence: None,
                    poc: None,
                    details: Default::default(),
                },
            )
            .unwrap();

        // Record the passing validation on F-001 through the ledger API.
        let mut findings = store.load_findings().unwrap();
        let first = findings.remove(0);
        let mut record = sample_record();
        record.positive.script_sha256 = crate::finding::sha256_hex(b"./target.sh attack\n");
        record.negative.script_sha256 = crate::finding::sha256_hex(b"./target.sh baseline\n");
        store.record_validation(&first, record).unwrap();
        // Mark duplicate_of directly through JSONL to avoid a dedupe pass.
        let ledger = store.dir().join("findings.jsonl");
        let text = fs::read_to_string(&ledger).unwrap();
        let mut updated = String::new();
        for line in text.lines() {
            let mut value: Value = serde_json::from_str(line).unwrap();
            if value["id"] == "F-002" {
                value["duplicate_of"] = json!("F-001");
            }
            updated.push_str(&serde_json::to_string(&value).unwrap());
            updated.push('\n');
        }
        let fixed_findings = [
            ("2026-12-01T09:00:00+00:00", "2026-12-01T10:00:05+00:00"),
            ("2026-12-01T09:05:00+00:00", "2026-12-01T09:10:00+00:00"),
            ("2026-12-01T09:15:00+00:00", "2026-12-01T09:20:00+00:00"),
            ("2026-12-01T09:25:00+00:00", "2026-12-01T09:30:00+00:00"),
        ];
        let mut stamped = String::new();
        for (index, line) in updated.lines().enumerate() {
            let mut value: Value = serde_json::from_str(line).unwrap();
            let (created, updated_at) = fixed_findings[index % fixed_findings.len()];
            value["created_at"] = json!(created);
            value["updated_at"] = json!(updated_at);
            // Older records may carry a vector without a stored score.
            if value["id"] == "F-003" {
                value.as_object_mut().unwrap().remove("cvss_score");
            }
            stamped.push_str(&serde_json::to_string(&value).unwrap());
            stamped.push('\n');
        }
        fs::write(&ledger, stamped).unwrap();

        for (target, endpoint, parameter, class, status, note) in [
            ("https://app.acme.test", "/login", Some("user"), "sql-injection", "tested", "confirmed"),
            ("https://app.acme.test", "/search", Some("q"), "xss", "skipped", "out of time"),
            ("https://app.acme.test", "/api/users", None, "idor", "planned", "needs account"),
        ] {
            store
                .mark_coverage(CoverageMark {
                    target: target.into(),
                    endpoint: Some(endpoint.into()),
                    parameter: parameter.map(str::to_string),
                    vuln_class: class.into(),
                    status: Some(status.into()),
                    note: Some(note.into()),
                })
                .unwrap();
        }
        let coverage_ledger = store.dir().join("coverage.jsonl");
        let coverage_text = fs::read_to_string(&coverage_ledger).unwrap();
        let mut stamped_coverage = String::new();
        for line in coverage_text.lines() {
            let mut value: Value = serde_json::from_str(line).unwrap();
            value["created_at"] = json!("2026-12-01T09:35:00+00:00");
            value["updated_at"] = json!("2026-12-01T09:40:00+00:00");
            stamped_coverage.push_str(&serde_json::to_string(&value).unwrap());
            stamped_coverage.push('\n');
        }
        fs::write(&coverage_ledger, stamped_coverage).unwrap();
        fs::write(
            store.dir().join("budget.json"),
            r#"{"started_at":1767000000,"updated_at":1767000300,"time_spent_secs":300,"requests":12,"rate_tokens":12,"tool_calls":7}"#,
        )
        .unwrap();
        fs::write(
            store.dir().join("toolchain.json"),
            r#"{"checked_at":"2026-12-01T09:00:00+00:00","environment":"sandbox","host_path":"/usr/bin","sandbox":{"status":"no_runtime"},"tools":[],"missing":["nmap","zap"]}"#,
        )
        .unwrap();

        ReportData::load(&store.dir(), Some(scope())).unwrap()
    }

    fn golden(name: &str) -> String {
        match name {
            "report.md" => include_str!("../cyber/tests/golden/report.md").to_string(),
            "report.sarif" => include_str!("../cyber/tests/golden/report.sarif").to_string(),
            other => panic!("unknown golden {other}"),
        }
    }

    #[test]
    fn format_parses_and_names_files() {
        assert_eq!(Format::parse("markdown").unwrap(), Format::Markdown);
        assert_eq!(Format::parse("MD").unwrap(), Format::Markdown);
        assert_eq!(Format::parse(" sarif ").unwrap(), Format::Sarif);
        assert!(Format::parse("both").is_err());
        assert!(Format::parse("pdf").is_err());
        assert_eq!(Format::Markdown.file_name(), "report.md");
        assert_eq!(Format::Sarif.file_name(), "report.sarif");
    }

    #[test]
    fn cvss_scores_published_vectors() {
        let critical = cvss_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").unwrap();
        assert_eq!(critical["base_score"], 9.8);
        assert_eq!(critical["severity"], "critical");
        assert_eq!(critical["version"], "3.1");
        assert!(critical.get("temporal_score").is_none());
        let changed = cvss_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N").unwrap();
        assert_eq!(changed["base_score"], 5.4);
        assert_eq!(changed["severity"], "medium");
        let temporal =
            cvss_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:U").unwrap();
        assert_eq!(temporal["temporal_score"], 7.8);
        let old = cvss_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/RC:U").unwrap();
        assert_eq!(old["version"], "3.0");
        assert_eq!(old["temporal_score"], 9.3);
        let v4 = cvss_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H")
            .unwrap();
        assert_eq!(v4["score"], 10.0);
        assert_eq!(v4["severity"], "critical");
        assert_eq!(v4["nomenclature"], "CVSS-B");
        assert_eq!(cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").unwrap(), 9.8);
        assert_eq!(cvss_base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H").unwrap(), 10.0);
        for bad in ["CVSS:3.1/AV:N", "CVSS:4.0/AV:N", "AV:N/AC:L/Au:N/C:P/I:P/A:P", "nonsense", ""] {
            assert!(cvss_score(bad).is_err(), "{bad}");
            assert!(cvss_base_score(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn redaction_masks_secrets_headers_credentials_and_personal_data() {
        let token = format!("ghp_{}", "a1B2c3".repeat(6));
        let input = format!(
            "Contact Alice <alice.smith+sec@example.org> or bob@example.net.\n\
             Authorization: Bearer opaque-value-1234567890\n\
             Cookie: session=abc123; csrf=def456\n\
             X-Api-Key: k-123456\n\
             -H 'X-Auth-Token: auth-abc'\n\
             {{\"password\": \"hunter2hunter2\", \"api_key\": \"key-999\"}}\n\
             password=hunter2hunter2 db_pass=dbsecret\n\
             curl --password hunter2 --token cli-token\n\
             postgres://user:secretpw@db.internal/app\n\
             Bearer abcdefghijklmnopqrstuvwx\n\
             token {token}\n\
             route /users/alice@example.org/profile\n\
             CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\n\
             sha256 {}\n\
             2026-12-01T10:00:00+00:00\n",
            "a".repeat(64)
        );
        let clean = redact_text(&input);
        for secret in [
            "alice.smith+sec@example.org",
            "bob@example.net",
            "opaque-value-1234567890",
            "session=abc123",
            "csrf=def456",
            "auth-abc",
            "k-123456",
            "hunter2hunter2",
            "key-999",
            "dbsecret",
            "cli-token",
            "secretpw",
            "abcdefghijklmnopqrstuvwx",
            token.as_str(),
        ] {
            assert!(!clean.contains(secret), "{secret} leaked in {clean}");
        }
        assert!(clean.contains("[redacted:email]"), "{clean}");
        assert!(clean.contains("[redacted]"), "{clean}");
        assert!(clean.contains("Authorization: [redacted]"), "{clean}");
        assert!(clean.contains("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), "{clean}");
        assert!(clean.contains(&"a".repeat(64)), "{clean}");
        assert!(clean.contains("2026-12-01T10:00:00+00:00"), "{clean}");
        // Idempotent.
        assert_eq!(redact_text(&clean), clean);
    }

    #[test]
    fn effective_severity_uses_known_level_then_cvss_then_unknown() {
        let mut finding = Finding { severity: "high".into(), ..Default::default() };
        assert_eq!(effective_severity(&finding), "high");
        finding.severity = "moderate".into();
        finding.cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".into();
        assert_eq!(effective_severity(&finding), "critical");
        finding.cvss_vector = "not-a-vector".into();
        assert_eq!(effective_severity(&finding), "unknown");
        assert_eq!(cvss_score_value(&finding), None);
        finding.cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N".into();
        assert_eq!(cvss_score_value(&finding), Some((5.4, true)));
    }

    #[test]
    fn not_covered_derives_gaps_from_the_ledger() {
        let data = fixture("gaps");
        let text = markdown(&data);
        let section = text
            .split("## Not covered")
            .nth(1)
            .and_then(|rest| rest.split("## Limitations").next())
            .unwrap();
        assert!(section.contains("| https://app.acme.test | /search | q | xss | skipped | out of time |"), "{section}");
        assert!(section.contains("| https://app.acme.test | /api/users | - | idor | planned | needs account |"), "{section}");
        assert!(!section.contains("/login"), "{section}");
        assert_eq!(counts(&data).not_covered, 2);

        // All-tested ledger yields the all-tested message.
        let mut tested = fixture("gaps-tested");
        for entry in &mut tested.coverage {
            entry.status = "tested".into();
        }
        let text = markdown(&tested);
        let section = text
            .split("## Not covered")
            .nth(1)
            .and_then(|rest| rest.split("## Limitations").next())
            .unwrap();
        assert!(section.contains("All 3 recorded coverage cells are marked `tested`"), "{section}");
        assert!(section.contains("were not covered"));

        // Empty ledger says nothing can be assumed tested.
        let mut empty = fixture("gaps-empty");
        empty.coverage.clear();
        let text = markdown(&empty);
        assert!(text.contains("No coverage was recorded"), "{text}");
    }

    #[test]
    fn markdown_separates_statuses_and_shows_negative_controls_and_redaction() {
        let data = fixture("markdown");
        let text = markdown(&data);
        assert!(text.starts_with("# Security assessment report\n\n## Executive summary\n"), "{text}");
        for heading in [
            "## Executive summary",
            "## Scope and methodology",
            "### Authorized scope",
            "### Methodology",
            "## Findings",
            "### Confirmed findings",
            "### Suspected findings (not validated)",
            "### False positives",
            "## Not covered",
            "## Limitations and budgets",
            "## Evidence appendix",
        ] {
            assert!(text.contains(heading), "missing {heading}\n{text}");
        }
        let confirmed = text.split("### Confirmed findings").nth(1).unwrap().split("### Suspected findings").next().unwrap();
        let suspected = text.split("### Suspected findings").nth(1).unwrap().split("### False positives").next().unwrap();
        let fp = text.split("### False positives").nth(1).unwrap().split("## Assumptions").next().unwrap();
        // Validated findings lead the confirmed section, then confirmed.
        let validated_at = confirmed.find("### F-001:").unwrap();
        let confirmed_at = confirmed.find("### F-002:").unwrap();
        assert!(validated_at < confirmed_at, "{confirmed}");
        assert!(confirmed.contains("- Status: validated"), "{confirmed}");
        assert!(confirmed.contains("- Status: confirmed"), "{confirmed}");
        assert!(confirmed.contains("- Run ID: V-001"), "{confirmed}");
        assert!(confirmed.contains("- Negative control check: passed"), "{confirmed}");
        assert!(confirmed.contains("- Result: passed"), "{confirmed}");
        assert!(confirmed.contains("- Duplicate of: F-001"), "{confirmed}");
        assert!(suspected.contains("### F-003:"), "{suspected}");
        assert!(suspected.contains("- Status: suspected"), "{suspected}");
        assert!(suspected.contains("- Effective severity: critical"), "{suspected}");
        assert!(suspected.contains("- CVSS score: 9.8 (computed from vector)"), "{suspected}");
        assert!(suspected.contains("- Result: not replayed (no validation record)"), "{suspected}");
        assert!(suspected.contains("No validation record."), "{suspected}");
        assert!(fp.contains("### F-004:"), "{fp}");
        assert!(fp.contains("- Status: false-positive"), "{fp}");
        for leaked in ["alice@example.com", "supersecret", "hiddenvalue"] {
            assert!(!text.contains(leaked), "{leaked} leaked\n{text}");
        }
        assert!(text.contains("[redacted:email]"), "{text}");
        assert!(text.contains("#### Impact\n"), "{text}");
        assert!(text.contains("#### Verification steps"), "{text}");
        assert!(text.contains("#### Fix guidance"), "{text}");
        assert!(text.contains("#### Assumptions"), "{text}");
        assert!(text.contains("#### Counterevidence"), "{text}");
        assert!(text.contains("| evidence/F-001/request.txt | F-001 | present (18 bytes) |"), "{text}");
        assert!(text.contains("| pocs/f001.sh | F-001 | present (19 bytes) |"), "{text}");
        assert!(text.contains("| runs/V-001/positive.txt | F-001 | present (6 bytes) |"), "{text}");
        assert!(!text.contains("No budget counters were recorded"), "{text}");
        assert!(text.contains("- Requests: 12"), "{text}");
        assert!(text.contains("Missing tools: nmap, zap"), "{text}");
    }

    #[test]
    fn failed_negative_control_is_reported_honestly() {
        let mut data = fixture("failed-control");
        let mut record = sample_record();
        record.verdict = ValidationVerdict::Failed;
        record.positive.passed = false;
        record.negative.passed = false;
        data.findings[1].validation = Some(record);
        let text = markdown(&data);
        let section = text
            .split("### F-002:")
            .nth(1)
            .and_then(|rest| rest.split("### Suspected").next())
            .unwrap();
        assert!(section.contains("- Result: failed"), "{section}");
        assert!(section.contains("- Verdict: failed"), "{section}");
        assert!(section.contains("- Positive check: failed"), "{section}");
        assert!(section.contains("- Negative control check: failed"), "{section}");
        let document = sarif(&data);
        let result = &document["runs"][0]["results"][1];
        assert_eq!(result["properties"]["negativeControl"]["result"], "failed");
        assert_eq!(result["properties"]["validation"]["verdict"], "failed");
    }

    #[test]
    fn markdown_matches_golden() {
        let data = fixture("golden-md");
        let text = render(&data, Format::Markdown).unwrap();
        assert_eq!(text, golden("report.md"));
    }

    #[test]
    fn sarif_matches_golden_and_has_the_required_structure() {
        let data = fixture("golden-sarif");
        let document = sarif(&data);
        assert_eq!(document["$schema"], "https://json.schemastore.org/sarif-2.1.0.json");
        assert_eq!(document["version"], "2.1.0");
        let run = &document["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "dani-cyber");
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        let rule_ids: Vec<&str> = rules.iter().map(|rule| rule["id"].as_str().unwrap()).collect();
        assert_eq!(rule_ids, ["security-misconfiguration", "sql-injection", "ssrf", "xss"]);
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 4);
        let validated = &results[0];
        assert_eq!(validated["ruleId"], "sql-injection");
        assert_eq!(validated["level"], "error");
        assert_eq!(validated["kind"], "fail");
        assert_eq!(validated["properties"]["status"], "validated");
        assert_eq!(validated["properties"]["confirmed"], true);
        assert_eq!(validated["properties"]["validated"], true);
        assert_eq!(validated["properties"]["cvssScore"], 9.8);
        assert_eq!(validated["properties"]["negativeControl"]["result"], "passed");
        assert_eq!(validated["properties"]["validation"]["runId"], "V-001");
        assert_eq!(
            validated["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "https://app.acme.test/login"
        );
        assert!(validated["partialFingerprints"]["daniFindingId"].is_string());
        assert!(validated.get("suppressions").is_none());
        // Suspected findings are review, not fail.
        let suspected = &results[2];
        assert_eq!(suspected["kind"], "review");
        assert_eq!(suspected["properties"]["status"], "suspected");
        assert_eq!(suspected["properties"]["confirmed"], false);
        assert_eq!(suspected["properties"]["validation"]["verdict"], "not-replayed");
        assert_eq!(suspected["properties"]["negativeControl"]["result"], "not replayed (no validation record)");
        // False positives carry a structured suppression.
        let fp = &results[3];
        assert_eq!(fp["kind"], "informational");
        assert_eq!(fp["suppressions"][0]["kind"], "external");
        assert_eq!(fp["suppressions"][0]["status"], "accepted");
        // Run properties carry engagement, coverage gaps and budgets.
        let properties = &run["properties"];
        assert_eq!(properties["engagement"]["mode"], "blackbox");
        assert_eq!(properties["engagement"]["recorded"], true);
        assert_eq!(properties["summary"]["validated"], 1);
        assert_eq!(properties["summary"]["suspected"], 1);
        assert_eq!(properties["coverage"]["notCovered"], 2);
        assert_eq!(properties["notCovered"].as_array().unwrap().len(), 2);
        assert_eq!(properties["budget"]["requests"], 12);
        assert_eq!(properties["toolchain"]["missing"], json!(["nmap", "zap"]));
        // No secret or personal data leaks.
        let serialized = format!("{:#}\n", document);
        for leaked in ["alice@example.com", "supersecret", "hiddenvalue"] {
            assert!(!serialized.contains(leaked), "{leaked} leaked\n{serialized}");
        }
        let text = render(&data, Format::Sarif).unwrap();
        assert_eq!(text, golden("report.sarif"));
    }


    #[test]
    fn suppression_section_lists_every_state_and_distinguishes_suppressed_from_untested() {
        let mut data = fixture("suppressions");
        let project = data.dir.ancestors().nth(3).expect("project").to_path_buf();
        let registry = crate::suppression::Registry::from_store(Store::open(&project).unwrap());
        let (active, _) = registry
            .propose(crate::suppression::SuppressionRequest {
                finding: Some("F-001".into()),
                reason: "risk accepted by owner".into(),
                ..Default::default()
            })
            .unwrap();
        registry.accept(&active.id, "operator", None).unwrap();
        let (expired, _) = registry
            .propose(crate::suppression::SuppressionRequest {
                finding: Some("F-002".into()),
                reason: "temporary exception".into(),
                expires_at: Some("2000-01-01T00:00:00+00:00".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            expired.effective_status(crate::engagement::unix_now()),
            crate::suppression::EffectiveStatus::Expired
        );
        let (rejected, _) = registry
            .propose(crate::suppression::SuppressionRequest {
                finding: Some("F-003".into()),
                reason: "claimed false positive".into(),
                ..Default::default()
            })
            .unwrap();
        registry.reject(&rejected.id, "operator").unwrap();
        // A coverage cell explicitly marked suppressed is not an untested gap.
        Store::open(&project)
            .unwrap()
            .mark_coverage(CoverageMark {
                target: "https://app.acme.test".into(),
                endpoint: Some("/admin".into()),
                parameter: None,
                vuln_class: "idor".into(),
                status: Some("suppressed".into()),
                note: Some("accepted risk S-001".into()),
            })
            .unwrap();
        data = ReportData::load(&data.dir, data.engagement.clone()).unwrap();
        let text = markdown(&data);
        for heading in [
            "## Suppressions and accepted risks",
            "### Active accepted risks (by finding)",
            "### Proposed (pending operator)",
            "### Expired",
            "### Rejected",
            "### Revoked",
            "### Suppressed (accepted risk)",
            "### Not tested",
        ] {
            assert!(text.contains(heading), "missing {heading}\n{text}");
        }
        let active_section = text
            .split("### Active accepted risks (by finding)")
            .nth(1)
            .unwrap()
            .split("### Proposed")
            .next()
            .unwrap();
        assert!(active_section.contains("S-001"), "{active_section}");
        assert!(active_section.contains("F-001"), "{active_section}");
        assert!(active_section.contains("risk accepted by owner"), "{active_section}");
        let expired_section = text
            .split("### Expired")
            .nth(1)
            .unwrap()
            .split("### Rejected")
            .next()
            .unwrap();
        assert!(expired_section.contains("S-002") && expired_section.contains("F-002"), "{expired_section}");
        let rejected_section = text
            .split("### Rejected")
            .nth(1)
            .unwrap()
            .split("### Revoked")
            .next()
            .unwrap();
        assert!(rejected_section.contains("S-003") && rejected_section.contains("F-003"), "{rejected_section}");
        // Every finding keeps its status and shows its suppression state with
        // the visible justification, including the validated one.
        let finding = |id: &str| {
            text.split(&format!("### {id}:"))
                .nth(1)
                .unwrap()
                .split("### ")
                .next()
                .unwrap()
                .to_string()
        };
        let first = finding("F-001");
        assert!(first.contains("- Status: validated"), "{first}");
        assert!(first.contains("- Suppression: accepted-risk S-001 (risk accepted by owner)"), "{first}");
        let second = finding("F-002");
        assert!(second.contains("- Suppression: suppression-expired S-002"), "{second}");
        assert!(second.contains("finding surfaces again"), "{second}");
        let third = finding("F-003");
        assert!(third.contains("- Suppression: suppression-rejected S-003"), "{third}");

        let not_covered = text
            .split("## Not covered")
            .nth(1)
            .unwrap()
            .split("## Limitations")
            .next()
            .unwrap();
        let suppressed = not_covered
            .split("### Suppressed (accepted risk)")
            .nth(1)
            .unwrap()
            .split("### Not tested")
            .next()
            .unwrap();
        assert!(suppressed.contains("S-001") && suppressed.contains("/admin"), "{suppressed}");
        let untested = not_covered.split("### Not tested").nth(1).unwrap();
        assert!(untested.contains("/search") && untested.contains("/api/users"), "{untested}");
        assert!(!untested.contains("/admin"), "{untested}");
        assert_eq!(counts(&data).not_covered, 2);
        assert_eq!(counts(&data).suppressed_coverage, 1);
        assert_eq!(counts(&data).accepted_risks, 1);

        // SARIF carries the states, active accepted risk and run-level index.
        let document = sarif(&data);
        let properties = &document["runs"][0]["properties"];
        assert_eq!(properties["suppressions"]["active"][0], "S-001");
        assert_eq!(properties["suppressions"]["expired"][0], "S-002");
        assert_eq!(properties["suppressions"]["rejected"][0], "S-003");
        assert_eq!(properties["coverage"]["suppressed"], 1);
        let results = document["runs"][0]["results"].as_array().unwrap();
        let validated = &results[0];
        assert_eq!(validated["properties"]["suppressions"][0]["id"], "S-001");
        assert_eq!(validated["suppressions"][0]["status"], "accepted");
        assert!(format!("{document:#}").contains("risk accepted by owner"));
    }


    #[test]
    fn coverage_marked_suppressed_without_an_accepted_risk_stays_not_tested() {
        let project_dir = fixture_dir("unbacked-suppressed");
        let store = Store::open(&project_dir).unwrap();
        let mark = |endpoint: &str, class: &str, status: &str, note: &str| {
            store
                .mark_coverage(CoverageMark {
                    target: "https://app.acme.test".into(),
                    endpoint: Some(endpoint.into()),
                    parameter: None,
                    vuln_class: class.into(),
                    status: Some(status.into()),
                    note: Some(note.into()),
                })
                .unwrap();
        };
        // An agent-only claim, with no matching active accepted suppression.
        mark("/admin", "idor", "suppressed", "agent says accepted risk S-999");
        let data = ReportData::load(store.dir(), None).unwrap();
        assert_eq!(counts(&data).suppressed_coverage, 0);
        assert_eq!(counts(&data).not_covered, 1);
        let text = markdown(&data);
        let not_covered = text
            .split("## Not covered")
            .nth(1)
            .unwrap()
            .split("## Limitations")
            .next()
            .unwrap();
        let untested = not_covered.split("### Not tested").nth(1).unwrap();
        assert!(
            untested.contains("| https://app.acme.test | /admin | - | idor | suppressed | agent says accepted risk S-999 |"),
            "{not_covered}"
        );
        let suppressed = not_covered
            .split("### Suppressed (accepted risk)")
            .nth(1)
            .unwrap()
            .split("### Not tested")
            .next()
            .unwrap();
        assert!(suppressed.contains("None."), "{suppressed}");
        let document = sarif(&data);
        let properties = &document["runs"][0]["properties"];
        assert_eq!(properties["coverage"]["notCovered"], 1);
        assert_eq!(properties["notCovered"].as_array().unwrap().len(), 1);
        assert_eq!(properties["notCovered"][0]["endpoint"], "/admin");
    }

    #[test]
    fn report_without_scope_or_data_is_honest() {
        let dir = fixture_dir("empty");
        let data = ReportData::load(&dir, None).unwrap();
        let text = markdown(&data);
        assert!(text.contains("## Findings\n\n### Confirmed findings\n\nNone."), "{text}");
        assert!(text.contains("No trusted engagement scope is loaded for this project."), "{text}");
        assert!(text.contains("No coverage was recorded"), "{text}");
        assert!(text.contains("No budget counters were recorded"), "{text}");
        assert!(text.contains("No toolchain report was recorded"), "{text}");
        assert!(text.contains("No evidence files were referenced."), "{text}");
        let document = sarif(&data);
        assert_eq!(document["runs"][0]["results"], json!([]));
        assert_eq!(document["runs"][0]["properties"]["engagement"]["recorded"], false);
        assert_eq!(document["runs"][0]["properties"]["budget"]["recorded"], false);
    }

    #[test]
    fn stale_proofs_are_demoted_before_export() {
        let data = fixture("stale");
        let dir = data.dir.clone();
        // Change the PoC after validation: the proof is no longer current.
        fs::write(dir.join("pocs/f001.sh"), "./target.sh changed\n").unwrap();
        let data = ReportData::load(&dir, Some(scope())).unwrap();
        let text = markdown(&data);
        assert!(!text.contains("- Status: validated"), "{text}");
        assert!(text.split("### Confirmed findings").nth(1).unwrap().contains("- Status: confirmed"), "{text}");
        assert_eq!(counts(&data).validated, 0);
    }

    #[test]
    fn write_report_writes_into_the_engagement_directory() {
        let data = fixture("write");
        let path = write_report(&data, Format::Markdown).unwrap();
        assert_eq!(path, data.dir.join("report.md"));
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text, golden("report.md"));
        let path = write_report(&data, Format::Sarif).unwrap();
        assert_eq!(path, data.dir.join("report.sarif"));
        let sarif_text = fs::read_to_string(&path).unwrap();
        assert!(serde_json::from_str::<Value>(&sarif_text).is_ok());
    }

    #[test]
    fn engagement_id_is_a_single_folder_name() {
        let project = fixture_dir("ids");
        assert!(engagement_dir_in(&project, Some("../escape")).is_err());
        assert!(engagement_dir_in(&project, Some("a/b")).is_err());
        assert!(engagement_dir_in(&project, Some("")).is_err());
        assert!(engagement_dir_in(&project, Some(".")).is_err());
        let dir = engagement_dir_in(&project, Some("acme-web-1234")).unwrap();
        assert_eq!(dir, fs::canonicalize(&project).unwrap().join(".dani/cyber/acme-web-1234"));
    }
}
