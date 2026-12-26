//! Persistent engagement working state for cyber profiles: findings, the
//! coverage ledger, notes and budget counters.
//!
//! Layout (per project or git worktree, gitignored, writable working data and
//! never authoritative): `.dani/cyber/<engagement-id>/` with
//! `findings.jsonl`, `coverage.jsonl`, `notes.md`, `budget.json`, `evidence/`,
//! `pocs/`, `runs/` and a non-authoritative `engagement.toml` marker.
//! `report.md` and `report.sarif` are written to the same directory by the
//! reporting step (T16); T5 only defines the layout they belong to.
//! `<engagement-id>` is `scope::project_engagement_id(cwd)`, computed from the
//! chat's working directory, so a background task running in its own worktree
//! resolves its own engagement directory from the worktree cwd.
//!
//! The `engagement.toml` marker is a comment-only placeholder written when
//! missing and never loaded as scope: scope authority lives in the host state
//! directory (`~/.local/state/dani/cyber/engagements/<id>/engagement.toml`)
//! and is installed only by `dani cyber import`. An existing project-local
//! `engagement.toml` (such as an import template) is never overwritten.
//!
//! Concurrency: every read-modify-write takes an exclusive `flock` on
//! `<dir>/.lock` through `File::lock()` (standard library, stable since Rust
//! 1.89, no `unsafe`) and writes complete files atomically (a unique temp file
//! in the same directory, `sync_all`, then `rename`). Pure reads take a shared
//! lock. JSONL readers skip malformed lines; the next write repairs the file
//! by rewriting only the valid records. The budget file recovers as empty when
//! malformed.
//!
//! IDs: findings are sequential `F-001`, `F-002`, ... allocated from the
//! highest numeric suffix of the loaded findings plus one, so they survive
//! restarts. Coverage entries get a deterministic `C-<16 hex>` id: FNV-1a
//! 64-bit over the normalized key `(target, endpoint, parameter, vuln_class)`
//! with length-prefixed fields, so the same key always yields the same id
//! across restarts and concurrent writers.
//!
//! Coverage key normalization:
//! - `target`: trimmed, ASCII lowercase, one trailing `.` stripped.
//! - `endpoint`: trimmed; empty stays empty; a value starting with `/` is
//!   canonicalized with `scope::canonical_path` (falling back to the trimmed
//!   text on error); anything else is only trimmed.
//! - `parameter`: trimmed; empty means no parameter.
//! - `vuln_class`: trimmed, ASCII lowercase, runs of whitespace or `_`
//!   collapsed to `-` (`"SQL Injection"` and `"sql_injection"` both become
//!   `sql-injection`).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::finding::{FindingDetails, split_list};
use crate::triage::{TriageRecord, TriageVerdict};

/// Most characters the prompt summary may take (bytes, including ellipsis).
pub const SUMMARY_MAX_CHARS: usize = 1200;
/// How long a coverage claim holds: the longest a worker may run.
pub const CLAIM_TTL_SECS: u64 = 3600;

const LOCK_FILE: &str = ".lock";
const MARKER_FILE: &str = "engagement.toml";
const FINDINGS_FILE: &str = "findings.jsonl";
const COVERAGE_FILE: &str = "coverage.jsonl";
const NOTES_FILE: &str = "notes.md";
const BUDGET_FILE: &str = "budget.json";
/// Append-only history of every triage verdict and override.
const TRIAGE_FILE: &str = "triage.jsonl";
/// Suppression and accepted-risk registry (T22).
pub const SUPPRESSIONS_FILE: &str = "suppressions.jsonl";
const SUBDIRS: [&str; 3] = ["evidence", "pocs", "runs"];

/// Placeholder written to `engagement.toml` when the file does not exist.
/// It is a comment-only marker, not a usable scope template.
pub(crate) const MARKER_TEXT: &str = "\
# Non-authoritative working-state marker for dani cyber engagement artifacts.
# Scope authority lives in the host state directory and is installed only by:
#   dani cyber import --project <project>
# Never loaded as scope. Working data: findings.jsonl, coverage.jsonl,
# notes.md, budget.json, evidence/, pocs/, runs/, report.md, report.sarif.
";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// The working-state directory for the project or worktree at `cwd`:
/// `<cwd>/.dani/cyber/<engagement-id>/`.
pub fn engagement_dir(cwd: &Path) -> PathBuf {
    let root = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let id = crate::scope::project_engagement_id(&root);
    root.join(".dani").join("cyber").join(id)
}

/// True when `path` holds exactly the comment-only working-state marker that
/// `Store::open` writes. Template discovery (`scope::project_template_path`)
/// ignores these files so the marker never shadows or competes with a real
/// import template; a marker edited into real TOML is a candidate again.
pub fn is_marker_placeholder(path: &Path) -> bool {
    fs::read_to_string(path).is_ok_and(|text| text == MARKER_TEXT)
}

pub(crate) fn now_text() -> String {
    jiff::ZonedDateTime::now()
        .strftime("%Y-%m-%dT%H:%M:%S%:z")
        .to_string()
}

/// Seconds since the Unix epoch, used by budget counters.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

pub use crate::finding::{Finding, FindingStatus, ValidationRecord, ValidationVerdict};

/// Fields supplied by `finding_save`. Core fields are always given; optional
/// fields replace the stored value when present and keep it on update when
/// omitted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindingDraft {
    pub title: String,
    pub vuln_class: String,
    pub target: String,
    pub endpoint: Option<String>,
    pub parameter: Option<String>,
    pub severity: Option<String>,
    pub status: Option<String>,
    pub description: String,
    /// One `evidence/` path per line.
    pub evidence: Option<String>,
    pub poc: Option<String>,
    pub details: FindingDetails,
}

/// Normalized coverage key: identifies one tested cell of the ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageKey {
    pub target: String,
    pub endpoint: String,
    pub parameter: String,
    pub vuln_class: String,
}

impl CoverageKey {
    /// Normalizes the four key fields as documented in the module docs.
    pub fn new(
        target: &str,
        endpoint: Option<&str>,
        parameter: Option<&str>,
        vuln_class: &str,
    ) -> CoverageKey {
        CoverageKey {
            target: normalize_target(target),
            endpoint: normalize_endpoint(endpoint),
            parameter: normalize_parameter(parameter),
            vuln_class: normalize_vuln_class(vuln_class),
        }
    }

    /// The stable `C-<16 hex>` id for this key.
    pub fn id(&self) -> String {
        let mut hash: u64 = 0xcbf29ce484222325;
        for field in [&self.target, &self.endpoint, &self.parameter, &self.vuln_class] {
            for byte in (field.len() as u64).to_le_bytes() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x100000001b3);
            }
            for byte in field.bytes() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x100000001b3);
            }
        }
        format!("C-{hash:016x}")
    }
}

/// One coverage ledger entry stored as a JSON line in `coverage.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoverageEntry {
    pub id: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub parameter: String,
    #[serde(default)]
    pub vuln_class: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub note: String,
    /// The agent holding the claim on this cell, empty when unclaimed.
    #[serde(default)]
    pub owner: String,
    /// Unix seconds after which another agent may take over the claim.
    #[serde(default)]
    pub claim_expires: u64,
    pub created_at: String,
    pub updated_at: String,
}

/// One `coverage_mark` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageMark {
    pub target: String,
    pub endpoint: Option<String>,
    pub parameter: Option<String>,
    pub vuln_class: String,
    pub status: Option<String>,
    pub note: Option<String>,
}

/// Filters for `finding_list`; unset fields match everything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindingFilter {
    pub status: Option<String>,
    pub vuln_class: Option<String>,
    pub target: Option<String>,
}

impl FindingFilter {
    pub fn matches(&self, finding: &Finding) -> bool {
        if let Some(status) = &self.status
            && normalize_status_text(status) != finding.status.as_str()
        {
            return false;
        }
        if let Some(vuln_class) = &self.vuln_class
            && normalize_vuln_class(vuln_class) != normalize_vuln_class(&finding.vuln_class)
        {
            return false;
        }
        if let Some(target) = &self.target
            && normalize_target(target) != normalize_target(&finding.target)
        {
            return false;
        }
        true
    }
}

/// Filters for `coverage_list`; unset fields match everything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoverageFilter {
    pub target: Option<String>,
    pub endpoint: Option<String>,
    pub parameter: Option<String>,
    pub vuln_class: Option<String>,
    pub status: Option<String>,
}

impl CoverageFilter {
    pub fn matches(&self, entry: &CoverageEntry) -> bool {
        if let Some(target) = &self.target
            && normalize_target(target) != normalize_target(&entry.target)
        {
            return false;
        }
        if let Some(endpoint) = &self.endpoint
            && normalize_endpoint(Some(endpoint)) != normalize_endpoint(Some(&entry.endpoint))
        {
            return false;
        }
        if let Some(parameter) = &self.parameter
            && normalize_parameter(Some(parameter))
                != normalize_parameter(Some(&entry.parameter))
        {
            return false;
        }
        if let Some(vuln_class) = &self.vuln_class
            && normalize_vuln_class(vuln_class) != normalize_vuln_class(&entry.vuln_class)
        {
            return false;
        }
        if let Some(status) = &self.status
            && normalize_status_text(status) != normalize_status_text(&entry.status)
        {
            return false;
        }
        true
    }
}

/// Persistent budget counters stored in `budget.json`. T15's governor owns
/// the enforcement; these are the shared counters it consumes.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Budget {
    /// Unix seconds when the engagement counters started.
    #[serde(default)]
    pub started_at: u64,
    /// Unix seconds when the counters were last updated.
    #[serde(default)]
    pub updated_at: u64,
    /// Wall-clock seconds spent between the first and last update.
    #[serde(default)]
    pub time_spent_secs: u64,
    /// Requests issued against targets.
    #[serde(default)]
    pub requests: u64,
    /// Rate-limit tokens consumed from token buckets.
    #[serde(default)]
    pub rate_tokens: u64,
    /// Tool calls made in the engagement.
    #[serde(default)]
    pub tool_calls: u64,
}

impl Budget {
    /// Folds the wall-clock time since the last update into `time_spent_secs`.
    fn touch(&mut self, now: u64) {
        if self.started_at == 0 {
            self.started_at = now;
            self.updated_at = now;
        } else if now > self.updated_at {
            self.time_spent_secs = self.time_spent_secs.saturating_add(now - self.updated_at);
            self.updated_at = now;
        }
    }

    pub fn record_tool_call(&mut self, now: u64) {
        self.touch(now);
        self.tool_calls = self.tool_calls.saturating_add(1);
    }

    pub fn record_request(&mut self, now: u64, rate_tokens: u64) {
        self.touch(now);
        self.requests = self.requests.saturating_add(1);
        self.rate_tokens = self.rate_tokens.saturating_add(rate_tokens);
    }

    /// Wall-clock seconds spent including time since the last update.
    pub fn elapsed_secs(&self, now: u64) -> u64 {
        if self.started_at == 0 {
            0
        } else {
            self.time_spent_secs.saturating_add(now.saturating_sub(self.updated_at))
        }
    }
}

fn normalize_target(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    lower.strip_suffix('.').map(str::to_string).unwrap_or(lower)
}

fn normalize_endpoint(raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        return String::new();
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('/') {
        crate::scope::canonical_path(trimmed).unwrap_or_else(|_| trimmed.to_string())
    } else {
        trimmed.to_string()
    }
}

fn normalize_parameter(raw: Option<&str>) -> String {
    raw.map(str::trim).unwrap_or("").to_string()
}

fn normalize_vuln_class(raw: &str) -> String {
    let mut out = String::new();
    let mut pending_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_whitespace() || ch == '_' {
            pending_dash = !out.is_empty();
        } else {
            if pending_dash {
                out.push('-');
                pending_dash = false;
            }
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

/// Lowercases and maps runs of whitespace, `_` and `-` to a single `-`.
/// Shared by status storage (`normalize_token`) and status filters so
/// `"In Progress"`, `"in_progress"` and `"in-progress"` all name the same
/// status.
fn normalize_status_text(raw: &str) -> String {
    let mut out = String::new();
    let mut pending_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_whitespace() || ch == '_' || ch == '-' {
            pending_dash = !out.is_empty();
        } else {
            if pending_dash {
                out.push('-');
                pending_dash = false;
            }
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

/// Validates a short lowercase token such as a coverage status.
fn normalize_token(raw: &str, what: &str) -> Result<String, String> {
    let cleaned = normalize_status_text(raw);
    if cleaned.is_empty() {
        return Err(format!("{what} must not be empty"));
    }
    if cleaned.len() > 32 {
        return Err(format!("{what} {cleaned:?} is longer than 32 characters"));
    }
    if !cleaned
        .chars()
        .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
    {
        return Err(format!(
            "{what} {cleaned:?} must be a lowercase token such as \"tested\" or \"in-progress\""
        ));
    }
    Ok(cleaned)
}

/// The ledger key every coverage writer uses: redacted, normalized and
/// validated, so a claim and a later mark name the same cell.
fn coverage_key(
    target: &str,
    endpoint: Option<&str>,
    parameter: Option<&str>,
    vuln_class: &str,
) -> Result<CoverageKey, String> {
    let redact = crate::secrets::redact;
    let key = CoverageKey::new(
        &redact(target),
        endpoint.map(redact).as_deref(),
        parameter.map(redact).as_deref(),
        &redact(vuln_class),
    );
    if key.target.is_empty() {
        return Err("coverage target must not be empty".to_string());
    }
    if key.vuln_class.is_empty() {
        return Err("coverage vuln_class must not be empty".to_string());
    }
    if key.vuln_class.chars().count() > 64 {
        return Err("coverage vuln_class is longer than 64 characters".to_string());
    }
    Ok(key)
}

/// The entry for `key`. A hash collision would give an existing id a
/// different key; refuse rather than corrupt the ledger.
fn find_cell(entries: &[CoverageEntry], key: &CoverageKey) -> Result<Option<usize>, String> {
    let key_of = |entry: &CoverageEntry| {
        CoverageKey::new(
            &entry.target,
            Some(&entry.endpoint),
            Some(&entry.parameter),
            &entry.vuln_class,
        )
    };
    let id = key.id();
    if entries.iter().any(|entry| entry.id == id && key_of(entry) != *key) {
        return Err(format!(
            "coverage id {id} collides with a different coverage key; refusing to overwrite it"
        ));
    }
    Ok(entries.iter().position(|entry| key_of(entry) == *key))
}

/// Handle to one engagement working directory. Cheap to clone; every method
/// re-opens the lock file so separate handles and processes serialize.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// Opens (creating when missing) the engagement directory for `cwd`: the
    /// directory itself, the `evidence/`, `pocs/` and `runs/` subdirectories,
    /// and the non-authoritative `engagement.toml` marker.
    pub fn open(cwd: &Path) -> Result<Store, String> {
        let dir = engagement_dir(cwd);
        // Before creating anything: a link here would redirect every write.
        for name in SUBDIRS.into_iter().chain([LOCK_FILE, MARKER_FILE, TRIAGE_FILE, SUPPRESSIONS_FILE]) {
            crate::scope::refuse_links(&dir.join(name))?;
        }
        fs::create_dir_all(&dir)
            .map_err(|err| format!("cannot create engagement directory {}: {err}", dir.display()))?;
        for sub in SUBDIRS {
            let path = dir.join(sub);
            fs::create_dir_all(&path).map_err(|err| {
                format!("cannot create engagement directory {}: {err}", path.display())
            })?;
        }
        let marker = dir.join(MARKER_FILE);
        if !marker.exists() {
            atomic_write(&dir, MARKER_FILE, MARKER_TEXT.as_bytes())?;
        }
        Ok(Store { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Writes `evidence/<name>` and returns that reference.
    pub fn write_evidence(&self, name: &str, text: &str) -> Result<String, String> {
        let dir = self.dir.join("evidence");
        atomic_write(&dir, name, crate::secrets::redact(text).as_bytes())?;
        Ok(format!("evidence/{name}"))
    }

    /// All valid findings in file order. Malformed lines are skipped.
    pub fn load_findings(&self) -> Result<Vec<Finding>, String> {
        let _lock = lock_shared(&self.dir)?;
        self.read_findings()
    }

    /// Creates a finding (`id` is None) or updates the existing finding with
    /// `id`, preserving its `created_at`. Returns the saved record and whether
    /// it was newly created.
    pub fn save_finding(
        &self,
        id: Option<&str>,
        draft: FindingDraft,
    ) -> Result<(Finding, bool), String> {
        let FindingDraft {
            title,
            vuln_class,
            target,
            endpoint,
            parameter,
            severity,
            status,
            description,
            evidence,
            poc,
            details,
        } = draft;

        let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
        let title = crate::secrets::redact(&title);
        if title.is_empty() {
            return Err("finding title must not be empty".to_string());
        }
        if title.chars().count() > 200 {
            return Err("finding title is longer than 200 characters".to_string());
        }
        let description = crate::secrets::redact(description.trim());
        if description.is_empty() {
            return Err("finding description must not be empty".to_string());
        }
        if description.chars().count() > 8000 {
            return Err("finding description is longer than 8000 characters".to_string());
        }
        // Redacted before normalizing, which would change a token's shape.
        let redact = crate::secrets::redact;
        let (vuln_class, target) = (redact(&vuln_class), redact(&target));
        let endpoint = endpoint.as_deref().map(redact);
        let parameter = parameter.as_deref().map(redact);
        let vuln_class = normalize_vuln_class(&vuln_class);
        if vuln_class.is_empty() {
            return Err("finding vuln_class must not be empty".to_string());
        }
        if vuln_class.chars().count() > 64 {
            return Err("finding vuln_class is longer than 64 characters".to_string());
        }
        let target = normalize_target(&target);
        if target.is_empty() {
            return Err("finding target must not be empty".to_string());
        }

        let endpoint_value = normalize_endpoint(endpoint.as_deref());
        let parameter_value = normalize_parameter(parameter.as_deref());
        let severity_value = match severity.as_deref() {
            Some(raw) if !raw.trim().is_empty() => normalize_token(raw, "finding severity")?,
            _ => String::new(),
        };
        let evidence_value: Vec<String> = evidence
            .as_deref()
            .map(split_list)
            .unwrap_or_default()
            .into_iter()
            .map(|item| crate::secrets::redact(&item))
            .collect();
        let status = status.as_deref().map(FindingStatus::parse).transpose()?;
        if status == Some(FindingStatus::Validated) {
            return Err("only validate_finding can set the validated status".to_string());
        }
        let poc_value = crate::secrets::redact(poc.as_deref().map(str::trim).unwrap_or(""));

        let _lock = lock_exclusive(&self.dir)?;
        let mut findings = self.read_findings()?;
        let now = now_text();

        match id {
            Some(raw_id) => {
                let wanted = raw_id.trim().to_ascii_uppercase();
                let index = findings
                    .iter()
                    .position(|finding| finding.id == wanted)
                    .ok_or_else(|| {
                        format!(
                            "unknown finding id {wanted:?}; use finding_list to see existing ids"
                        )
                    })?;
                let finding = &mut findings[index];
                let before = finding.replay_key();
                // A verdict answers one claim; a different one needs its own.
                if (&finding.vuln_class, &finding.target) != (&vuln_class, &target)
                    || (endpoint.is_some() && finding.endpoint != endpoint_value)
                    || (parameter.is_some() && finding.parameter != parameter_value)
                {
                    finding.triage = None;
                }
                finding.title = title;
                finding.vuln_class = vuln_class;
                finding.target = target;
                finding.description = description;
                if endpoint.is_some() {
                    finding.endpoint = endpoint_value;
                }
                if parameter.is_some() {
                    finding.parameter = parameter_value;
                }
                if severity.is_some() {
                    finding.severity = severity_value;
                }
                if evidence.is_some() {
                    finding.evidence = evidence_value;
                }
                if poc.is_some() {
                    finding.poc = poc_value;
                }
                details.apply(finding)?;
                if finding.replay_key() != before {
                    finding.validation = None;
                    finding.enforce_status();
                }
                if let Some(status) = status {
                    if finding.status == FindingStatus::Validated {
                        finding.validation = None;
                    }
                    finding.status = status;
                }
                finding.updated_at = now;
                let saved = finding.clone();
                self.write_findings(&findings)?;
                Ok((saved, false))
            }
            None => {
                let next = next_finding_number(&findings);
                let mut finding = Finding {
                    id: format!("F-{next:03}"),
                    title,
                    vuln_class,
                    status: status.unwrap_or_default(),
                    severity: severity_value,
                    target,
                    endpoint: endpoint_value,
                    parameter: parameter_value,
                    description,
                    evidence: evidence_value,
                    poc: poc_value,
                    created_at: now.clone(),
                    updated_at: now,
                    ..Finding::default()
                };
                details.apply(&mut finding)?;
                findings.push(finding.clone());
                self.write_findings(&findings)?;
                Ok((finding, true))
            }
        }
    }

    /// The finding with `id`.
    pub fn finding(&self, id: &str) -> Result<Finding, String> {
        let wanted = id.trim().to_ascii_uppercase();
        self.load_findings()?
            .into_iter()
            .find(|finding| finding.id == wanted)
            .ok_or_else(|| format!("unknown finding id {wanted:?}"))
    }

    /// Replaces the triage record of `id` with what `decide` returns, under
    /// one lock, and appends it to the audit history.
    pub fn update_triage(
        &self,
        id: &str,
        decide: impl FnOnce(&Finding, &[Finding]) -> Result<TriageRecord, String>,
    ) -> Result<Finding, String> {
        let wanted = id.trim().to_ascii_uppercase();
        let _lock = lock_exclusive(&self.dir)?;
        let mut findings = self.read_findings()?;
        let index = findings
            .iter()
            .position(|finding| finding.id == wanted)
            .ok_or_else(|| format!("unknown finding id {wanted:?}"))?;
        let record = decide(&findings[index], &findings)?;
        let mut history = match fs::read_to_string(self.dir.join(TRIAGE_FILE)) {
            Ok(text) => text,
            Err(err) if err.kind() == ErrorKind::NotFound => String::new(),
            Err(err) => return Err(format!("cannot read {TRIAGE_FILE}: {err}")),
        };
        let entry = serde_json::json!({"finding": wanted, "triage": record});
        history.push_str(&format!("{entry}\n"));
        atomic_write(&self.dir, TRIAGE_FILE, history.as_bytes())?;
        findings[index].triage = Some(record);
        findings[index].updated_at = now_text();
        self.write_findings(&findings)?;
        Ok(findings.swap_remove(index))
    }

    /// Stores a replay's outcome on the finding it ran, refusing when its
    /// replay-bound fields, status, scripts or evidence changed meanwhile. Only a passed record
    /// sets `validated`; a failed one demotes a validated finding.
    pub fn record_validation(
        &self,
        replayed: &Finding,
        record: ValidationRecord,
    ) -> Result<FindingStatus, String> {
        let _lock = lock_exclusive(&self.dir)?;
        let mut findings = self.read_findings()?;
        let finding = findings
            .iter_mut()
            .find(|finding| finding.id == replayed.id)
            .filter(|finding| {
                finding.replay_key() == replayed.replay_key() && finding.status == replayed.status
            })
            .ok_or_else(|| format!("{} changed during validation; run it again", replayed.id))?;
        let passed = record.verdict == ValidationVerdict::Passed;
        finding.validation = Some(record);
        // The files may have changed since they were read and run.
        if !finding.proof_is_current(&self.dir) {
            return Err(format!("{} changed during validation; run it again", replayed.id));
        }
        if passed {
            finding.status = FindingStatus::Validated;
        }
        finding.enforce_status();
        finding.updated_at = now_text();
        let status = finding.status;
        self.write_findings(&findings)?;
        Ok(status)
    }

    /// All valid coverage entries in file order. Malformed lines are skipped.
    pub fn load_coverage(&self) -> Result<Vec<CoverageEntry>, String> {
        let _lock = lock_shared(&self.dir)?;
        self.read_coverage()
    }

    /// Marks a coverage cell identified by the normalized key
    /// `(target, endpoint, parameter, vuln_class)`. A second mark of the same
    /// key updates `status`, `note` (when given), `updated_at` and keeps the
    /// existing `id` and `created_at`; no duplicate line is written.
    pub fn mark_coverage(&self, mark: CoverageMark) -> Result<(CoverageEntry, bool), String> {
        let redact = crate::secrets::redact;
        let key = coverage_key(
            &mark.target,
            mark.endpoint.as_deref(),
            mark.parameter.as_deref(),
            &mark.vuln_class,
        )?;
        let status = match mark.status.as_deref() {
            Some(raw) => normalize_token(raw, "coverage status")?,
            None => "tested".to_string(),
        };
        let note = mark
            .note
            .as_deref()
            .map(|note| redact(&note.split_whitespace().collect::<Vec<_>>().join(" ")))
            .unwrap_or_default();
        if note.chars().count() > 1000 {
            return Err("coverage note is longer than 1000 characters".to_string());
        }
        let note_given = mark.note.is_some();
        let id = key.id();

        let _lock = lock_exclusive(&self.dir)?;
        let mut entries = self.read_coverage()?;
        let now = now_text();

        if let Some(index) = find_cell(&entries, &key)? {
            let entry = &mut entries[index];
            entry.status = status;
            if note_given {
                entry.note = note;
            }
            entry.updated_at = now;
            let saved = entry.clone();
            self.write_coverage(&entries)?;
            return Ok((saved, false));
        }

        let entry = CoverageEntry {
            id,
            target: key.target,
            endpoint: key.endpoint,
            parameter: key.parameter,
            vuln_class: key.vuln_class,
            status,
            note,
            owner: String::new(),
            claim_expires: 0,
            created_at: now.clone(),
            updated_at: now,
        };
        entries.push(entry.clone());
        self.write_coverage(&entries)?;
        Ok((entry, true))
    }

    /// Claims a coverage cell for `owner` for `ttl_secs`, under the same
    /// exclusive lock as every writer, so only one agent can win a cell.
    /// Refused when the cell is already tested or another agent holds an
    /// unexpired claim.
    pub fn claim_coverage(
        &self,
        target: &str,
        endpoint: Option<&str>,
        parameter: Option<&str>,
        vuln_class: &str,
        owner: &str,
        ttl_secs: u64,
    ) -> Result<CoverageEntry, String> {
        let key = coverage_key(target, endpoint, parameter, vuln_class)?;
        let id = key.id();
        let _lock = lock_exclusive(&self.dir)?;
        let mut entries = self.read_coverage()?;
        let (now, stamp) = (unix_now(), now_text());
        let expires = now.saturating_add(ttl_secs);
        let found = find_cell(&entries, &key)?;
        let index = match found {
            Some(index) => {
                let entry = &mut entries[index];
                if entry.owner != owner {
                    if entry.status == "tested" {
                        return Err(format!("{} is already tested; pick another cell", entry.id));
                    }
                    if !entry.owner.is_empty() && entry.claim_expires > now {
                        return Err(format!(
                            "{} is claimed by {}; pick another cell",
                            entry.id, entry.owner
                        ));
                    }
                    entry.status = "claimed".to_string();
                }
                entry.owner = owner.to_string();
                entry.claim_expires = expires;
                entry.updated_at = stamp;
                index
            }
            None => {
                entries.push(CoverageEntry {
                    id,
                    target: key.target,
                    endpoint: key.endpoint,
                    parameter: key.parameter,
                    vuln_class: key.vuln_class,
                    status: "claimed".to_string(),
                    note: String::new(),
                    owner: owner.to_string(),
                    claim_expires: expires,
                    created_at: stamp.clone(),
                    updated_at: stamp,
                });
                entries.len() - 1
            }
        };
        let saved = entries[index].clone();
        self.write_coverage(&entries)?;
        Ok(saved)
    }

    /// Links findings with the same target, endpoint, parameter and class to
    /// one primary (a validated one first, else the oldest id) through
    /// `duplicate_of`. Nothing is deleted and no replay input changes.
    /// Without an endpoint the title must match too. Returns the
    /// `(duplicate, primary)` pairs found now.
    pub fn dedupe_findings(&self) -> Result<Vec<(String, String)>, String> {
        let _lock = lock_exclusive(&self.dir)?;
        let mut findings = self.read_findings()?;
        let number = |id: &str| id.strip_prefix("F-").and_then(|n| n.parse::<u32>().ok());
        let mut order: Vec<usize> = (0..findings.len())
            .filter(|&at| findings[at].status != FindingStatus::FalsePositive)
            .collect();
        order.sort_by_key(|&at| {
            let finding = &findings[at];
            let refuted = finding
                .triage
                .as_ref()
                .is_some_and(|triage| triage.verdict == TriageVerdict::Refuted);
            (finding.status != FindingStatus::Validated, refuted, number(&finding.id))
        });
        let mut primaries = BTreeMap::new();
        let mut pairs = Vec::new();
        for at in order {
            let finding = &findings[at];
            let title = if finding.endpoint.is_empty() {
                finding.title.to_lowercase()
            } else {
                String::new()
            };
            let key = (
                finding.target.clone(),
                finding.endpoint.clone(),
                finding.parameter.clone(),
                finding.vuln_class.clone(),
                title,
            );
            let primary = primaries.entry(key).or_insert_with(|| finding.id.clone()).clone();
            if primary != finding.id && finding.duplicate_of != primary {
                pairs.push((finding.id.clone(), primary.clone()));
                findings[at].duplicate_of = primary;
            }
        }
        if !pairs.is_empty() {
            self.write_findings(&findings)?;
        }
        Ok(pairs)
    }

    /// Appends one timestamped entry to `notes.md`.
    pub fn append_note(&self, note: &str) -> Result<(), String> {
        let note = crate::secrets::redact(&note.split_whitespace().collect::<Vec<_>>().join(" "));
        if note.is_empty() {
            return Err("note must not be empty".to_string());
        }
        if note.chars().count() > 4000 {
            return Err("note is longer than 4000 characters".to_string());
        }
        let _lock = lock_exclusive(&self.dir)?;
        let mut text = self.read_notes()?;
        if text.is_empty() {
            text.push_str("# Notes\n\n");
        } else if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&format!("- {}: {note}\n", now_text()));
        atomic_write(&self.dir, NOTES_FILE, text.as_bytes())
    }

    /// Raw contents of `notes.md` (empty when missing).
    pub fn notes(&self) -> Result<String, String> {
        let _lock = lock_shared(&self.dir)?;
        self.read_notes()
    }

    pub fn budget(&self) -> Result<Budget, String> {
        let _lock = lock_shared(&self.dir)?;
        self.read_budget()
    }

    pub fn record_tool_call(&self) -> Result<Budget, String> {
        self.update_budget(unix_now(), |budget, now| budget.record_tool_call(now))
    }

    /// Records one request against a target, consuming `rate_tokens` from the
    /// rate budget.
    pub fn record_request(&self, rate_tokens: u64) -> Result<Budget, String> {
        self.update_budget(unix_now(), |budget, now| budget.record_request(now, rate_tokens))
    }

    fn update_budget(
        &self,
        now: u64,
        update: impl FnOnce(&mut Budget, u64),
    ) -> Result<Budget, String> {
        let _lock = lock_exclusive(&self.dir)?;
        let mut budget = self.read_budget()?;
        update(&mut budget, now);
        let mut text = serde_json::to_string_pretty(&budget)
            .map_err(|err| format!("cannot encode {BUDGET_FILE}: {err}"))?;
        text.push('\n');
        atomic_write(&self.dir, BUDGET_FILE, text.as_bytes())?;
        Ok(budget)
    }

    /// A concise, bounded summary of the state for the system prompt. It
    /// contains no clock-derived values, so the prompt stays cacheable until
    /// the state actually changes.
    pub fn summary(&self) -> Result<String, String> {
        let _lock = lock_shared(&self.dir)?;
        let findings = self.read_findings()?;
        let coverage = self.read_coverage()?;
        let budget = self.read_budget()?;
        let notes = self.read_notes()?;
        let note_count = notes.lines().filter(|line| line.trim_start().starts_with("- ")).count();
        let id = self.dir().file_name().and_then(|name| name.to_str()).unwrap_or("engagement");

        let mut text = format!(
            "Engagement state (.dani/cyber/{id}; files are authoritative, this is a summary):"
        );
        if findings.is_empty() {
            text.push_str("\nfindings: none");
        } else {
            let statuses = count_summary(findings.iter().map(|finding| finding.status.as_str()), 4);
            let latest = &findings[findings.len() - 1];
            text.push_str(&format!(
                "\nfindings: {} ({statuses}); latest {} [{}] {}: {}",
                findings.len(),
                latest.id,
                latest.status,
                latest.vuln_class,
                clip(&latest.title, 60)
            ));
        }
        if coverage.is_empty() {
            text.push_str("\ncoverage: none");
        } else {
            let statuses =
                count_summary(coverage.iter().map(|entry| entry.status.as_str()), 4);
            let classes =
                count_summary(coverage.iter().map(|entry| entry.vuln_class.as_str()), 4);
            text.push_str(&format!(
                "\ncoverage: {} entries ({statuses}); classes: {classes}",
                coverage.len()
            ));
        }
        text.push_str(&format!(
            "\nbudget: time_spent={}s requests={} rate_tokens={} tool_calls={}; notes: {note_count}",
            budget.time_spent_secs, budget.requests, budget.rate_tokens, budget.tool_calls
        ));
        text.push_str(
            "\nTools: finding_save, finding_list, coverage_mark, coverage_list, engagement_note, \
             budget_status, validate_finding, suppression_propose, suppression_list, \
             suppression_revoke.",
        );
        Ok(clip(&text, SUMMARY_MAX_CHARS))
    }

    pub(crate) fn read_findings(&self) -> Result<Vec<Finding>, String> {
        let mut findings: Vec<Finding> = read_jsonl(&self.dir.join(FINDINGS_FILE))?;
        findings.iter_mut().for_each(|finding| finding.verify_proof(&self.dir));
        Ok(findings)
    }

    fn write_findings(&self, findings: &[Finding]) -> Result<(), String> {
        write_jsonl(&self.dir, FINDINGS_FILE, findings)
    }

    fn read_coverage(&self) -> Result<Vec<CoverageEntry>, String> {
        read_jsonl(&self.dir.join(COVERAGE_FILE))
    }

    fn write_coverage(&self, entries: &[CoverageEntry]) -> Result<(), String> {
        write_jsonl(&self.dir, COVERAGE_FILE, entries)
    }

    fn read_notes(&self) -> Result<String, String> {
        let path = self.dir.join(NOTES_FILE);
        match fs::read_to_string(&path) {
            Ok(text) => Ok(text),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(String::new()),
            Err(err) => Err(format!("cannot read {}: {err}", path.display())),
        }
    }

    fn read_budget(&self) -> Result<Budget, String> {
        let path = self.dir.join(BUDGET_FILE);
        match fs::read_to_string(&path) {
            Ok(text) => Ok(serde_json::from_str(&text).unwrap_or_default()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(Budget::default()),
            Err(err) => Err(format!("cannot read {}: {err}", path.display())),
        }
    }
}

/// Atomically writes `name` inside the engagement directory `dir`, refusing
/// symlinks on the way.
pub fn write_engagement_file(dir: &Path, name: &str, content: &[u8]) -> Result<PathBuf, String> {
    let path = dir.join(name);
    crate::scope::refuse_links(&path)?;
    fs::create_dir_all(dir)
        .map_err(|err| format!("cannot create engagement directory {}: {err}", dir.display()))?;
    atomic_write(dir, name, content)?;
    Ok(path)
}

/// The bounded engagement summary for the chat working directory `cwd`.
/// Never fails: errors are reported as a short bounded line.
pub fn summary(cwd: &Path) -> String {
    match Store::open(cwd).and_then(|store| store.summary()) {
        Ok(text) => text,
        Err(err) => clip(&format!("Engagement state unavailable: {err}"), SUMMARY_MAX_CHARS),
    }
}

fn next_finding_number(findings: &[Finding]) -> u32 {
    findings
        .iter()
        .filter_map(|finding| finding.id.strip_prefix("F-"))
        .filter_map(|rest| rest.parse::<u32>().ok())
        .max()
        .unwrap_or(0)
        .saturating_add(1)
}

fn count_summary<'a>(values: impl Iterator<Item = &'a str>, max: usize) -> String {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for value in values {
        *counts.entry(value).or_insert(0) += 1;
    }
    let mut sorted: Vec<(&str, usize)> = counts.into_iter().collect();
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let total = sorted.len();
    let mut text = sorted
        .into_iter()
        .take(max)
        .map(|(name, count)| format!("{name} {count}"))
        .collect::<Vec<_>>()
        .join(", ");
    if total > max {
        text.push_str(&format!(", +{} more", total - max));
    }
    text
}

/// Clips `text` to at most `max` bytes on a character boundary, appending an
/// ellipsis when it had to cut.
fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let ellipsis = '…';
    if max <= ellipsis.len_utf8() {
        let mut end = 0;
        for (index, ch) in text.char_indices() {
            if index + ch.len_utf8() > max {
                break;
            }
            end = index + ch.len_utf8();
        }
        return text[..end].to_string();
    }
    let budget = max - ellipsis.len_utf8();
    let mut end = 0;
    for (index, ch) in text.char_indices() {
        if index + ch.len_utf8() > budget {
            break;
        }
        end = index + ch.len_utf8();
    }
    let mut out = String::with_capacity(end + ellipsis.len_utf8());
    out.push_str(&text[..end]);
    out.push(ellipsis);
    out
}

pub(crate) fn read_jsonl<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Vec<T>, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("cannot read {}: {err}", path.display())),
    };
    Ok(text
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() {
                None
            } else {
                serde_json::from_str::<T>(line).ok()
            }
        })
        .collect())
}

pub(crate) fn write_jsonl<T: Serialize>(dir: &Path, name: &str, records: &[T]) -> Result<(), String> {
    let mut text = String::new();
    for record in records {
        let line = serde_json::to_string(record)
            .map_err(|err| format!("cannot encode {name}: {err}"))?;
        text.push_str(&line);
        text.push('\n');
    }
    atomic_write(dir, name, text.as_bytes())
}

/// Opens the engagement lock file and takes an exclusive `flock`. The lock is
/// released when the returned `File` drops.
pub(crate) fn lock_exclusive(dir: &Path) -> Result<File, String> {
    let path = dir.join(LOCK_FILE);
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|err| format!("cannot open lock {}: {err}", path.display()))?;
    file.lock().map_err(|err| format!("cannot lock {}: {err}", path.display()))?;
    Ok(file)
}

pub(crate) fn lock_shared(dir: &Path) -> Result<File, String> {
    let path = dir.join(LOCK_FILE);
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|err| format!("cannot open lock {}: {err}", path.display()))?;
    file.lock_shared().map_err(|err| format!("cannot lock {}: {err}", path.display()))?;
    Ok(file)
}

/// Replaces `dir/name` atomically: write a unique temp file in the same
/// directory, `sync_all`, then `rename` over the target.
pub(crate) fn atomic_write(dir: &Path, name: &str, content: &[u8]) -> Result<(), String> {
    let target = dir.join(name);
    let mut last_error = None;
    for _ in 0..64 {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp = dir.join(format!(".tmp-{name}-{}-{seq}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&temp) {
            Ok(mut file) => {
                let written = file.write_all(content).and_then(|()| file.sync_all());
                drop(file);
                if let Err(err) = written {
                    let _ = fs::remove_file(&temp);
                    return Err(format!("cannot write {}: {err}", temp.display()));
                }
                if let Err(err) = fs::rename(&temp, &target) {
                    let _ = fs::remove_file(&temp);
                    return Err(format!("cannot replace {}: {err}", target.display()));
                }
                return Ok(());
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                last_error = Some(err);
            }
            Err(err) => {
                return Err(format!("cannot create a temp file in {}: {err}", dir.display()));
            }
        }
    }
    Err(format!(
        "cannot create a temp file in {}: {}",
        dir.display(),
        last_error.map(|err| err.to_string()).unwrap_or_default()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn temp_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dani-engagement-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn draft(title: &str) -> FindingDraft {
        FindingDraft {
            title: title.to_string(),
            vuln_class: "SQL Injection".to_string(),
            target: "Example.COM.".to_string(),
            endpoint: Some("/login".to_string()),
            parameter: Some(" q ".to_string()),
            severity: Some("High".to_string()),
            status: None,
            description: "Error-based injection in the login query.".to_string(),
            evidence: Some("evidence/F-001/request.txt".to_string()),
            poc: None,
            details: Default::default(),
        }
    }

    fn mark(target: &str, endpoint: Option<&str>, parameter: Option<&str>, vuln: &str) -> CoverageMark {
        CoverageMark {
            target: target.to_string(),
            endpoint: endpoint.map(str::to_string),
            parameter: parameter.map(str::to_string),
            vuln_class: vuln.to_string(),
            status: None,
            note: None,
        }
    }

    #[test]
    fn open_creates_layout_and_placeholder_is_never_authoritative() {
        let root = temp_root("layout");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let store = Store::open(&project).unwrap();
        let dir = engagement_dir(&project);
        assert_eq!(store.dir(), dir);
        assert_eq!(dir.parent().unwrap().file_name().unwrap(), "cyber");
        assert_eq!(
            dir.file_name().unwrap().to_str().unwrap(),
            crate::scope::project_engagement_id(&fs::canonicalize(&project).unwrap())
        );
        for sub in ["evidence", "pocs", "runs"] {
            assert!(dir.join(sub).is_dir(), "{sub}");
        }
        let marker = dir.join("engagement.toml");
        let text = fs::read_to_string(&marker).unwrap();
        assert!(text.starts_with('#'), "{text}");
        // The marker is not a trusted engagement and not a valid template.
        assert!(
            crate::scope::Engagement::load_trusted_in(&root.join("state"), &project)
                .unwrap()
                .is_none()
        );
        assert!(crate::scope::parse_engagement(&text).is_err());

        // An existing template is never overwritten by the marker.
        let template = "mode = \"source\"\n# keep me\n";
        fs::write(&marker, template).unwrap();
        let _ = Store::open(&project).unwrap();
        assert_eq!(fs::read_to_string(&marker).unwrap(), template);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn findings_round_trip_and_ids_survive_restart() {
        let root = temp_root("findings");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let store = Store::open(&project).unwrap();
        let (first, created) = store.save_finding(None, draft("Login SQL injection")).unwrap();
        assert!(created);
        assert_eq!(first.id, "F-001");
        assert_eq!(first.vuln_class, "sql-injection");
        assert_eq!(first.target, "example.com");
        assert_eq!(first.endpoint, "/login");
        assert_eq!(first.parameter, "q");
        assert_eq!(first.severity, "high");
        assert_eq!(first.status.as_str(), "suspected");
        assert_eq!(first.evidence, ["evidence/F-001/request.txt"]);
        assert_eq!(first.poc, "");

        let (second, created) = store.save_finding(None, draft("Reflected XSS")).unwrap();
        assert!(created);
        assert_eq!(second.id, "F-002");

        // A fresh Store (new process equivalent) continues the sequence.
        let reopened = Store::open(&project).unwrap();
        let loaded = reopened.load_findings().unwrap();
        assert_eq!(loaded, vec![first.clone(), second.clone()]);
        let (third, created) = reopened.save_finding(None, draft("Path traversal")).unwrap();
        assert!(created);
        assert_eq!(third.id, "F-003");

        // Updating by id keeps created_at and the position in the file.
        let (updated, created) = reopened
            .save_finding(
                Some("f-001"),
                FindingDraft {
                    title: "Login SQL injection".to_string(),
                    vuln_class: "sql-injection".to_string(),
                    target: "example.com".to_string(),
                    endpoint: None,
                    parameter: None,
                    severity: None,
                    status: Some("Confirmed".to_string()),
                    description: "Confirmed with UNION.".to_string(),
                    evidence: None,
                    poc: Some("pocs/f001.sh".to_string()),
                    details: Default::default(),
                },
            )
            .unwrap();
        assert!(!created);
        assert_eq!(updated.id, "F-001");
        assert_eq!(updated.created_at, first.created_at);
        assert_eq!(updated.status.as_str(), "confirmed");
        assert_eq!(updated.endpoint, "/login");
        assert_eq!(updated.parameter, "q");
        assert_eq!(updated.severity, "high");
        assert_eq!(updated.evidence, ["evidence/F-001/request.txt"]);
        assert_eq!(updated.poc, "pocs/f001.sh");
        assert_eq!(updated.target, "example.com");

        let loaded = reopened.load_findings().unwrap();
        assert_eq!(loaded.len(), 3);
        assert_eq!(loaded[0], updated);
        assert_eq!(loaded[1].id, "F-002");
        assert_eq!(loaded[2].id, "F-003");

        // Unknown ids are an error.
        let err = reopened
            .save_finding(Some("F-999"), draft("Nope"))
            .unwrap_err();
        assert!(err.contains("unknown finding id"), "{err}");

        // JSONL is one serialized finding per line.
        let text = fs::read_to_string(engagement_dir(&project).join("findings.jsonl")).unwrap();
        assert_eq!(text.lines().count(), 3);
        assert!(text.lines().all(|line| serde_json::from_str::<Finding>(line).is_ok()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn coverage_is_keyed_by_normalized_tuple_and_dedupes() {
        let root = temp_root("coverage");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let store = Store::open(&project).unwrap();

        let (first, created) = store
            .mark_coverage(CoverageMark {
                status: Some("Planned".to_string()),
                note: Some("first pass".to_string()),
                ..mark("Example.COM.", Some("/api/../login"), Some(" q "), "SQL Injection")
            })
            .unwrap();
        assert!(created);
        assert!(first.id.starts_with("C-"), "{}", first.id);
        assert_eq!(first.id.len(), 18);
        assert_eq!(first.target, "example.com");
        assert_eq!(first.endpoint, "/login");
        assert_eq!(first.parameter, "q");
        assert_eq!(first.vuln_class, "sql-injection");
        assert_eq!(first.status.as_str(), "planned");
        assert_eq!(first.note, "first pass");

        // Same key with different spelling and case: same id, one entry.
        let (second, created) = store
            .mark_coverage(CoverageMark {
                status: Some("tested".to_string()),
                note: Some("second pass".to_string()),
                ..mark(" example.com ", Some("/login"), Some("q"), "sql_injection")
            })
            .unwrap();
        assert!(!created);
        assert_eq!(second.id, first.id);
        assert_eq!(second.target, "example.com");
        assert_eq!(second.endpoint, "/login");
        assert_eq!(second.parameter, "q");
        assert_eq!(second.vuln_class, "sql-injection");
        assert_eq!(second.status.as_str(), "tested");
        assert_eq!(second.note, "second pass");
        assert_eq!(second.created_at, first.created_at);
        // Omitting the note keeps the stored one.
        let (third, created) = store
            .mark_coverage(CoverageMark {
                status: Some("retested".to_string()),
                note: None,
                ..mark("example.com", Some("/login"), Some("q"), "sql-injection")
            })
            .unwrap();
        assert!(!created);
        assert_eq!(third.id, first.id);
        assert_eq!(third.created_at, first.created_at);
        assert_eq!(third.status.as_str(), "retested");
        assert_eq!(third.note, "second pass");

        // A different parameter, endpoint or class is a distinct entry. An
        // endpoint that is not a path keeps its case and is only trimmed.
        let entries = [
            mark("example.com", Some("/login"), Some("user"), "sql-injection"),
            mark("example.com", Some("/logout"), Some("q"), "sql-injection"),
            mark("example.com", Some("/login"), Some("q"), "xss"),
            mark("example.com", Some("/login"), None, "sql-injection"),
            mark("example.com", Some("File.PHP"), None, "xss"),
            mark("example.com", Some("file.php"), None, "xss"),
            mark("example.com", None, None, "xss"),
        ];
        let mut ids = HashSet::from([first.id.clone()]);
        for m in entries {
            let (entry, created) = store.mark_coverage(m).unwrap();
            assert!(created, "{entry:?}");
            assert!(ids.insert(entry.id.clone()), "duplicate id {}", entry.id);
        }
        assert_eq!(ids.len(), 1 + 7);
        let loaded = store.load_coverage().unwrap();
        assert_eq!(loaded.len(), 8, "{loaded:#?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn coverage_ids_are_deterministic_across_restarts() {
        let root = temp_root("coverage-ids");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let store = Store::open(&project).unwrap();
        let key = CoverageKey::new("example.com", Some("/login"), Some("q"), "SQL Injection");
        assert_eq!(key.id(), CoverageKey::new("EXAMPLE.com.", Some("/login"), Some("q"), "sql_injection").id());
        assert_ne!(key.id(), CoverageKey::new("example.com", Some("/login"), None, "sql-injection").id());
        assert_ne!(key.id(), CoverageKey::new("example.com", Some("/login"), Some("q"), "xss").id());
        let (entry, created) = store
            .mark_coverage(mark("example.com", Some("/login"), Some("q"), "sql-injection"))
            .unwrap();
        assert!(created);
        assert_eq!(entry.id, key.id());

        // A fresh handle after "restart" resolves the same key to the same id.
        let reopened = Store::open(&project).unwrap();
        let (again, created) = reopened
            .mark_coverage(mark("EXAMPLE.COM.", Some("/api/../login"), Some(" q "), "SQL Injection"))
            .unwrap();
        assert!(!created);
        assert_eq!(again.id, entry.id);
        assert_eq!(again.created_at, entry.created_at);
        assert_eq!(reopened.load_coverage().unwrap().len(), 1);

        // Length-prefixed fields: shifting bytes between fields must change
        // the id (no ambiguity between ("ab","c") and ("a","bc")).
        let left = CoverageKey::new("ab", Some("c"), None, "x").id();
        let right = CoverageKey::new("a", Some("bc"), None, "x").id();
        assert_ne!(left, right);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn coverage_lists_filter_by_normalized_fields() {
        let root = temp_root("coverage-filter");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let store = Store::open(&project).unwrap();
        store
            .mark_coverage(CoverageMark {
                status: Some("tested".to_string()),
                ..mark("example.com", Some("/login"), Some("q"), "SQL Injection")
            })
            .unwrap();
        store
            .mark_coverage(CoverageMark {
                status: Some("planned".to_string()),
                ..mark("example.com", Some("/login"), Some("q"), "xss")
            })
            .unwrap();
        store
            .mark_coverage(CoverageMark {
                status: Some("planned".to_string()),
                ..mark("api.example.com", Some("/users"), None, "xss")
            })
            .unwrap();

        let all = store.load_coverage().unwrap();
        let list = |filter: CoverageFilter| -> Vec<String> {
            all.iter().filter(|entry| filter.matches(entry)).map(|entry| entry.id.clone()).collect()
        };
        assert_eq!(list(CoverageFilter::default()).len(), 3);
        assert_eq!(
            list(CoverageFilter {
                target: Some("EXAMPLE.COM.".to_string()),
                ..Default::default()
            })
            .len(),
            2
        );
        assert_eq!(
            list(CoverageFilter {
                vuln_class: Some("SQL Injection".to_string()),
                ..Default::default()
            })
            .len(),
            1
        );
        assert_eq!(
            list(CoverageFilter {
                status: Some("planned".to_string()),
                ..Default::default()
            })
            .len(),
            2
        );
        assert_eq!(
            list(CoverageFilter {
                endpoint: Some("/login".to_string()),
                parameter: Some("q".to_string()),
                vuln_class: Some("xss".to_string()),
                ..Default::default()
            })
            .len(),
            1
        );
        // Empty parameter matches "no parameter".
        assert_eq!(
            list(CoverageFilter {
                parameter: Some(String::new()),
                ..Default::default()
            })
            .len(),
            1
        );
        assert_eq!(
            list(CoverageFilter {
                target: Some("missing.test".to_string()),
                ..Default::default()
            })
            .len(),
            0
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn finding_filters_match_normalized_fields() {
        let root = temp_root("finding-filter");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let store = Store::open(&project).unwrap();
        let (one, _) = store.save_finding(None, draft("First")).unwrap();
        let (two, _) = store
            .save_finding(
                None,
                FindingDraft {
                    status: Some("confirmed".to_string()),
                    ..draft("Second")
                },
            )
            .unwrap();
        let findings = store.load_findings().unwrap();
        let ids = |filter: FindingFilter| -> Vec<String> {
            findings.iter().filter(|f| filter.matches(f)).map(|f| f.id.clone()).collect()
        };
        assert_eq!(ids(FindingFilter::default()), vec![one.id.clone(), two.id.clone()]);
        assert_eq!(ids(FindingFilter { status: Some("confirmed".into()), ..Default::default() }), vec![two.id.clone()]);
        assert_eq!(ids(FindingFilter { status: Some("suspected".into()), ..Default::default() }), vec![one.id.clone()]);
        assert_eq!(ids(FindingFilter { vuln_class: Some("SQL Injection".into()), ..Default::default() }).len(), 2);
        assert_eq!(ids(FindingFilter { target: Some("EXAMPLE.com.".into()), ..Default::default() }).len(), 2);
        assert_eq!(ids(FindingFilter { target: Some("other.test".into()), ..Default::default() }).len(), 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn status_filters_use_the_stored_status_normalization() {
        let root = temp_root("status-filters");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let store = Store::open(&project).unwrap();
        let (finding, _) = store
            .save_finding(
                None,
                FindingDraft {
                    status: Some(" Confirmed ".to_string()),
                    ..draft("Work in progress")
                },
            )
            .unwrap();
        assert_eq!(finding.status.as_str(), "confirmed");
        let (second, _) = store
            .save_finding(
                None,
                FindingDraft {
                    status: Some("false_positive".to_string()),
                    ..draft("Not an issue")
                },
            )
            .unwrap();
        assert_eq!(second.status.as_str(), "false-positive");
        let (entry, _) = store
            .mark_coverage(CoverageMark {
                status: Some("In Progress".to_string()),
                ..mark("example.com", Some("/login"), Some("q"), "SQL Injection")
            })
            .unwrap();
        assert_eq!(entry.status.as_str(), "in-progress");
        let (other, _) = store
            .mark_coverage(CoverageMark {
                status: Some("false_positive".to_string()),
                ..mark("example.com", Some("/login"), Some("q"), "xss")
            })
            .unwrap();
        assert_eq!(other.status.as_str(), "false-positive");

        let findings = store.load_findings().unwrap();
        for spelling in ["Confirmed", "confirmed", " CONFIRMED "] {
            let matched: Vec<&Finding> = findings
                .iter()
                .filter(|finding| {
                    FindingFilter { status: Some(spelling.to_string()), ..Default::default() }
                        .matches(finding)
                })
                .collect();
            assert_eq!(matched.len(), 1, "{spelling:?}");
            assert_eq!(matched[0].id, finding.id, "{spelling:?}");
        }
        for spelling in ["false_positive", "False Positive", "false-positive"] {
            let matched: Vec<&Finding> = findings
                .iter()
                .filter(|finding| {
                    FindingFilter { status: Some(spelling.to_string()), ..Default::default() }
                        .matches(finding)
                })
                .collect();
            assert_eq!(matched.len(), 1, "{spelling:?}");
            assert_eq!(matched[0].id, second.id, "{spelling:?}");
        }

        let coverage = store.load_coverage().unwrap();
        for spelling in ["In Progress", "in_progress", "in-progress"] {
            let matched: Vec<&CoverageEntry> = coverage
                .iter()
                .filter(|entry| {
                    CoverageFilter { status: Some(spelling.to_string()), ..Default::default() }
                        .matches(entry)
                })
                .collect();
            assert_eq!(matched.len(), 1, "{spelling:?}");
            assert_eq!(matched[0].id, entry.id, "{spelling:?}");
        }
        for spelling in ["false_positive", "False Positive", "false-positive"] {
            let matched: Vec<&CoverageEntry> = coverage
                .iter()
                .filter(|entry| {
                    CoverageFilter { status: Some(spelling.to_string()), ..Default::default() }
                        .matches(entry)
                })
                .collect();
            assert_eq!(matched.len(), 1, "{spelling:?}");
            assert_eq!(matched[0].id, other.id, "{spelling:?}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn malformed_lines_are_skipped_and_repaired_on_write() {
        let root = temp_root("malformed");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let store = Store::open(&project).unwrap();
        let dir = engagement_dir(&project);
        let (first, _) = store.save_finding(None, draft("Kept")).unwrap();
        let good_line = serde_json::to_string(&first).unwrap();
        // A truncated line, garbage, an empty line and a wrong result type.
        fs::write(
            dir.join("findings.jsonl"),
            format!("{good_line}\n{{\"id\":\"F-002\",\"title\":\"cut\"\nnot json\n\n[1,2]\n"),
        )
        .unwrap();
        let loaded = store.load_findings().unwrap();
        assert_eq!(loaded, vec![first.clone()]);

        let (second, created) = store.save_finding(None, draft("After repair")).unwrap();
        assert!(created);
        assert_eq!(second.id, "F-002");
        let text = fs::read_to_string(dir.join("findings.jsonl")).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
        assert!(text.lines().all(|line| serde_json::from_str::<Finding>(line).is_ok()));
        assert!(!text.contains("not json") && !text.contains("cut"));

        let (entry, _) = store
            .mark_coverage(mark("example.com", Some("/login"), Some("q"), "xss"))
            .unwrap();
        let valid = serde_json::to_string(&entry).unwrap();
        fs::write(dir.join("coverage.jsonl"), format!("{valid}\n{{\"broken\":\n")).unwrap();
        let loaded = store.load_coverage().unwrap();
        assert_eq!(loaded, vec![entry.clone()]);
        store
            .mark_coverage(mark("example.com", Some("/login"), Some("q"), "sqli"))
            .unwrap();
        let text = fs::read_to_string(dir.join("coverage.jsonl")).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
        assert!(text.lines().all(|line| serde_json::from_str::<CoverageEntry>(line).is_ok()));

        // A malformed budget file recovers as empty on the next update.
        fs::write(dir.join("budget.json"), "{broken").unwrap();
        assert_eq!(store.budget().unwrap(), Budget::default());
        let budget = store.record_tool_call().unwrap();
        assert_eq!(budget.tool_calls, 1);
        assert_ne!(budget.started_at, 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn concurrent_writers_do_not_lose_records_or_corrupt_files() {
        let root = temp_root("concurrent");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let store = Store::open(&project).unwrap();
        let threads = 8;
        let per_thread = 10;
        let mut handles = Vec::new();
        for worker in 0..threads {
            let store = store.clone();
            handles.push(std::thread::spawn(move || {
                for index in 0..per_thread {
                    let m = mark(
                        "example.com",
                        Some("/login"),
                        Some(&format!("p{worker}")),
                        &format!("class-{index}"),
                    );
                    store.mark_coverage(m).unwrap();
                    store
                        .save_finding(None, draft(&format!("Finding {worker}-{index}")))
                        .unwrap();
                    store.record_tool_call().unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let findings = store.load_findings().unwrap();
        assert_eq!(findings.len(), threads * per_thread);
        let ids: HashSet<&str> = findings.iter().map(|finding| finding.id.as_str()).collect();
        assert_eq!(ids.len(), findings.len());
        assert!(ids.contains("F-001"));
        assert!(ids.contains(format!("F-{:03}", threads * per_thread).as_str()));
        let coverage = store.load_coverage().unwrap();
        assert_eq!(coverage.len(), threads * per_thread);
        let coverage_ids: HashSet<&str> = coverage.iter().map(|entry| entry.id.as_str()).collect();
        assert_eq!(coverage_ids.len(), coverage.len());

        // Every line parses and each budget update survived.
        let dir = engagement_dir(&project);
        let lines = fs::read_to_string(dir.join("findings.jsonl")).unwrap();
        assert_eq!(lines.lines().count(), threads * per_thread);
        assert!(lines.lines().all(|line| serde_json::from_str::<Finding>(line).is_ok()));
        assert_eq!(store.budget().unwrap().tool_calls, (threads * per_thread) as u64);
        // No temp files are left behind.
        let leftovers: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .filter(|name| name.starts_with(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn same_key_concurrent_marks_dedupe_to_one_entry() {
        let root = temp_root("concurrent-dedupe");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let store = Store::open(&project).unwrap();
        let mut handles = Vec::new();
        for _ in 0..8 {
            let store = store.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..5 {
                    store
                        .mark_coverage(mark("example.com", Some("/login"), Some("q"), "SQL Injection"))
                        .unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let entries = store.load_coverage().unwrap();
        assert_eq!(entries.len(), 1, "{entries:#?}");
        let text = fs::read_to_string(engagement_dir(&project).join("coverage.jsonl")).unwrap();
        assert_eq!(text.lines().count(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn only_one_concurrent_agent_wins_a_coverage_claim() {
        let root = temp_root("claims");
        let store = Store::open(&root).unwrap();
        let claim = |store: &Store, path: &str, owner: &str, ttl| {
            store.claim_coverage("a.test", Some(path), None, "xss", owner, ttl)
        };
        let winners: Vec<String> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|n| {
                    let store = store.clone();
                    scope.spawn(move || {
                        let owner = format!("cyber-worker#{n}");
                        claim(&store, "/login", &owner, 60).map(|_| owner)
                    })
                })
                .collect();
            handles.into_iter().filter_map(|handle| handle.join().unwrap().ok()).collect()
        });
        assert_eq!(winners.len(), 1);
        assert_eq!(store.load_coverage().unwrap().len(), 1);

        // The owner may renew; a tested cell is closed to others.
        claim(&store, "/login", &winners[0], 60).unwrap();
        store.mark_coverage(mark("a.test", Some("/login"), None, "xss")).unwrap();
        let err = claim(&store, "/login", "late", 60).unwrap_err();
        assert!(err.contains("already tested"), "{err}");

        // A claim left behind by a dead agent expires.
        claim(&store, "/search", "dead", 0).unwrap();
        assert_eq!(claim(&store, "/search", "next", 60).unwrap().owner, "next");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_claim_redacts_secrets_and_names_the_same_cell_as_a_mark() {
        let root = temp_root("claim-redact");
        let store = Store::open(&root).unwrap();
        // Assembled here so the repository holds no token-shaped literal.
        let token = format!("ghp_{}", "a1B2c3D4e".repeat(4));
        let endpoint = format!("/cb/{token}");
        let claimed = store
            .claim_coverage("a.test", Some(&endpoint), None, "xss", "cyber-worker#2", 60)
            .unwrap();
        let (marked, created) =
            store.mark_coverage(mark("a.test", Some(&endpoint), None, "xss")).unwrap();
        assert!(!created);
        assert_eq!(marked.id, claimed.id);
        let ledger = std::fs::read_to_string(store.dir().join(COVERAGE_FILE)).unwrap();
        assert!(!ledger.contains(&token), "{ledger}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn dedupe_links_repeats_without_deleting_them() {
        let root = temp_root("dedupe");
        let store = Store::open(&root).unwrap();
        let at = |title: &str, endpoint: Option<&str>| FindingDraft {
            endpoint: endpoint.map(str::to_string),
            ..draft(title)
        };
        store.save_finding(None, at("one", Some("/a"))).unwrap();
        store.save_finding(None, at("same place", Some("/a"))).unwrap();
        store.save_finding(None, at("elsewhere", Some("/b"))).unwrap();
        store.save_finding(None, at("no place", None)).unwrap();
        store.save_finding(None, at("another with no place", None)).unwrap();
        assert_eq!(store.dedupe_findings().unwrap(), [("F-002".to_string(), "F-001".to_string())]);
        assert!(store.dedupe_findings().unwrap().is_empty());
        let findings = store.load_findings().unwrap();
        assert_eq!(findings.len(), 5);
        assert_eq!(findings[1].duplicate_of, "F-001");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn notes_and_budget_round_trip() {
        let root = temp_root("notes-budget");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let store = Store::open(&project).unwrap();
        assert_eq!(store.notes().unwrap(), "");
        store.append_note("scope is example.com only").unwrap();
        store.append_note("login form\nuses CSRF token").unwrap();
        let notes = store.notes().unwrap();
        assert!(notes.starts_with("# Notes\n"), "{notes}");
        assert_eq!(notes.lines().filter(|line| line.starts_with("- ")).count(), 2);
        assert!(notes.contains("scope is example.com only"));
        assert!(notes.contains("login form uses CSRF token"));
        assert!(store.append_note("   ").is_err());
        let reopened = Store::open(&project).unwrap();
        assert_eq!(reopened.notes().unwrap(), notes);

        assert!(reopened.append_note(&"x".repeat(4001)).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn budget_counters_accumulate_with_locked_updates() {
        let root = temp_root("budget");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let store = Store::open(&project).unwrap();
        assert_eq!(store.budget().unwrap(), Budget::default());

        let mut budget = Budget::default();
        assert_eq!(budget.elapsed_secs(500), 0);
        budget.record_tool_call(100);
        assert_eq!((budget.started_at, budget.updated_at, budget.tool_calls), (100, 100, 1));
        budget.record_request(104, 3);
        assert_eq!(budget.time_spent_secs, 4);
        budget.record_tool_call(120);
        assert_eq!(budget.time_spent_secs, 20);
        assert_eq!(budget.elapsed_secs(125), 25);
        budget.record_tool_call(90);
        assert_eq!((budget.updated_at, budget.time_spent_secs), (120, 20));

        let budget = store.record_tool_call().unwrap();
        assert_eq!(budget.tool_calls, 1);
        assert_ne!(budget.started_at, 0);
        let budget = store.record_request(4).unwrap();
        assert_eq!(budget.tool_calls, 1);
        assert_eq!(budget.requests, 1);
        assert_eq!(budget.rate_tokens, 4);
        let reopened = Store::open(&project).unwrap();
        let budget = reopened.budget().unwrap();
        assert_eq!(
            (budget.requests, budget.rate_tokens, budget.tool_calls),
            (1, 4, 1)
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn summary_is_bounded_and_reflects_state() {
        let root = temp_root("summary");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let store = Store::open(&project).unwrap();
        let empty = summary(&project);
        assert!(empty.contains("findings: none"), "{empty}");
        assert!(empty.contains("coverage: none"), "{empty}");
        assert!(empty.contains("budget: time_spent=0s requests=0 rate_tokens=0 tool_calls=0"), "{empty}");
        assert!(empty.contains("notes: 0"), "{empty}");
        assert!(empty.contains("finding_save"));
        assert!(empty.len() <= SUMMARY_MAX_CHARS);
        assert_eq!(summary(&project), empty, "summary is stable without changes");

        for index in 0..40 {
            store
                .save_finding(None, FindingDraft {
                    title: format!("A very long finding title number {index} {}", "x".repeat(150)),
                    vuln_class: format!("class-{}", index % 5),
                    target: "example.com".to_string(),
                    endpoint: Some(format!("/path/{index}")),
                    parameter: None,
                    severity: Some("high".to_string()),
                    status: Some(if index % 2 == 0 { "suspected".into() } else { "confirmed".into() }),
                    description: "desc".to_string(),
                    evidence: None,
                    poc: None,
                    details: Default::default(),
                })
                .unwrap();
            for class in 0..3 {
                store
                    .mark_coverage(mark(
                        "example.com",
                        Some(&format!("/path/{index}")),
                        None,
                        &format!("class-{class}"),
                    ))
                    .unwrap();
            }
            store.append_note(&format!("note {index}")).unwrap();
            store.record_tool_call().unwrap();
        }
        let text = summary(&project);
        assert!(text.len() <= SUMMARY_MAX_CHARS, "{} bytes", text.len());
        assert!(text.contains("findings: 40"), "{text}");
        assert!(text.contains("suspected 20") && text.contains("confirmed 20"), "{text}");
        assert!(text.contains("coverage: 120 entries"), "{text}");
        assert!(text.contains("classes: class-0 40, class-1 40, class-2 40"), "{text}");
        assert!(text.contains("notes: 40"), "{text}");
        assert!(text.contains("tool_calls=40"), "{text}");
        assert!(text.contains("latest F-040"), "{text}");
        assert!(text.chars().all(|ch| ch == '\n' || !ch.is_control()), "{text:?}");
        assert_eq!(text.lines().count(), 5, "{text}");
        // Unchanged state yields the same summary.
        let reopened = Store::open(&project).unwrap();
        assert_eq!(reopened.summary().unwrap(), text);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn clip_keeps_character_boundaries_and_byte_bound() {
        assert_eq!(clip("hello", 10), "hello");
        assert_eq!(clip("hello", 5), "hello");
        let clipped = clip("hello world", 8);
        assert!(clipped.len() <= 8, "{clipped:?}");
        assert!(clipped.ends_with('…'));
        let wide = "áéíóú";
        let clipped = clip(wide, 7);
        assert!(clipped.len() <= 7, "{clipped:?}");
        assert!(clipped.ends_with('…'));
        assert!(clip("abc", 0).is_empty());
        assert!(clip("abc", 2).len() <= 2);
    }

    #[test]
    fn summaries_for_different_worktrees_are_independent() {
        let root = temp_root("worktrees");
        let main = root.join("main");
        let worktree = root.join("worktree");
        fs::create_dir_all(&main).unwrap();
        fs::create_dir_all(&worktree).unwrap();
        let main_store = Store::open(&main).unwrap();
        let worktree_store = Store::open(&worktree).unwrap();
        assert_ne!(main_store.dir(), worktree_store.dir());
        assert!(engagement_dir(&worktree).starts_with(&fs::canonicalize(&worktree).unwrap()));
        main_store.save_finding(None, draft("Main finding")).unwrap();
        assert_eq!(main_store.load_findings().unwrap().len(), 1);
        assert!(worktree_store.load_findings().unwrap().is_empty());
        assert!(summary(&main).contains("findings: 1"));
        assert!(summary(&worktree).contains("findings: none"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fine_grained_normalization_rules() {
        assert_eq!(normalize_target(" Example.COM. "), "example.com");
        assert_eq!(normalize_target("example.com.."), "example.com.");
        assert_eq!(normalize_target("127.0.0.1"), "127.0.0.1");
        assert_eq!(normalize_endpoint(Some(" /a/../b ")), "/b");
        assert_eq!(normalize_endpoint(Some(" /%2e%2e/x ")), "/x");
        assert_eq!(normalize_endpoint(Some("/bad\\path")), "/bad\\path");
        assert_eq!(normalize_endpoint(Some(" src/Login.rs ")), "src/Login.rs");
        assert_eq!(normalize_endpoint(Some("  ")), "");
        assert_eq!(normalize_endpoint(None), "");
        assert_eq!(normalize_parameter(Some(" q ")), "q");
        assert_eq!(normalize_parameter(None), "");
        assert_eq!(normalize_vuln_class(" SQL__Injection  "), "sql-injection");
        assert_eq!(normalize_vuln_class("XSS"), "xss");
        assert_eq!(normalize_vuln_class("auth_bypass"), "auth-bypass");
        assert_eq!(normalize_token("In Progress", "status").unwrap(), "in-progress");
        assert_eq!(normalize_token("tested", "status").unwrap(), "tested");
        assert!(normalize_token("", "status").is_err());
        assert!(normalize_token("bad/token", "status").is_err());
        assert!(normalize_token(&"a".repeat(33), "status").is_err());
        assert_eq!(
            count_summary(["a", "b", "c", "d", "e"].into_iter(), 4),
            "a 1, b 1, c 1, d 1, +1 more"
        );
    }
}
