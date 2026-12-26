//! Candidate triage (T21): an adversarial refutation of every candidate
//! finding before the expensive replay. The verdict is orthogonal to the
//! finding status: a refuted candidate stays in the ledger, is listed in the
//! report with its reason and can be requeued by the operator. The harness,
//! not the model, decides whether a candidate is anchored in scope.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::engagement::{Store, now_text};
use crate::finding::{Finding, FindingStatus};
use crate::scope::{NormalizedHost, Scope};

/// Most characters of any one triage field.
const MAX_FIELD_CHARS: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TriageVerdict {
    Refuted,
    NeedsValidation,
    CannotDetermine,
}

impl TriageVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            TriageVerdict::Refuted => "refuted",
            TriageVerdict::NeedsValidation => "needs-validation",
            TriageVerdict::CannotDetermine => "cannot-determine",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match token(raw).as_str() {
            "refuted" => Ok(TriageVerdict::Refuted),
            "needs-validation" => Ok(TriageVerdict::NeedsValidation),
            "cannot-determine" => Ok(TriageVerdict::CannotDetermine),
            _ => Err(format!(
                "verdict {raw:?} must be refuted, needs-validation or cannot-determine"
            )),
        }
    }
}

/// The concrete grounds a refutation may rest on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RefuteCategory {
    NoPath,
    MitigationPresent,
    PreExisting,
    SelfHarm,
    Duplicate,
}

impl RefuteCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            RefuteCategory::NoPath => "no-path",
            RefuteCategory::MitigationPresent => "mitigation-present",
            RefuteCategory::PreExisting => "pre-existing",
            RefuteCategory::SelfHarm => "self-harm",
            RefuteCategory::Duplicate => "duplicate",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match token(raw).as_str() {
            "no-path" => Ok(RefuteCategory::NoPath),
            "mitigation-present" => Ok(RefuteCategory::MitigationPresent),
            "pre-existing" => Ok(RefuteCategory::PreExisting),
            "self-harm" => Ok(RefuteCategory::SelfHarm),
            "duplicate" => Ok(RefuteCategory::Duplicate),
            _ => Err(format!(
                "category {raw:?} must be no-path, mitigation-present, pre-existing, self-harm \
                 or duplicate"
            )),
        }
    }
}

/// Where a candidate sits relative to the reviewed diff and the scope.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Anchoring {
    InDiff,
    #[default]
    InScope,
    OnTarget,
    OffScope,
}

impl Anchoring {
    pub fn as_str(self) -> &'static str {
        match self {
            Anchoring::InDiff => "in-diff",
            Anchoring::InScope => "in-scope",
            Anchoring::OnTarget => "on-target",
            Anchoring::OffScope => "off-scope",
        }
    }
}

/// The operator's decision to replay a candidate whatever triage said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageOverride {
    pub reason: String,
    pub overridden_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageRecord {
    pub verdict: TriageVerdict,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<RefuteCategory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<String>,
    #[serde(default)]
    pub attacker: String,
    #[serde(default)]
    pub victim: String,
    #[serde(default)]
    pub trust_boundary: String,
    #[serde(default)]
    pub preconditions: String,
    /// `yes`, `no` or `unknown`.
    #[serde(default)]
    pub attacker_influenced: String,
    #[serde(default)]
    pub anchoring: Anchoring,
    /// The agent that judged it, or `operator`.
    pub source: String,
    pub triaged_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_override: Option<TriageOverride>,
}

/// The arguments of `triage_save`, as the model gave them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TriageInput {
    pub id: String,
    pub verdict: String,
    pub reason: String,
    pub category: Option<String>,
    pub duplicate_of: Option<String>,
    pub attacker: String,
    pub victim: String,
    pub trust_boundary: String,
    pub preconditions: String,
    pub attacker_influenced: String,
}

fn token(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace([' ', '_'], "-")
}

/// A required field, redacted.
fn field(value: &str, name: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(format!("{name} is required (write \"none\" when there is none)"));
    }
    if value.chars().count() > MAX_FIELD_CHARS {
        return Err(format!("{name} is longer than {MAX_FIELD_CHARS} characters"));
    }
    Ok(crate::secrets::redact(value))
}

impl TriageInput {
    /// Checks the input against the ledger and builds the record.
    fn record(
        &self,
        finding: &Finding,
        all: &[Finding],
        anchoring: Anchoring,
        unchanged: bool,
        source: &str,
    ) -> Result<TriageRecord, String> {
        let verdict = TriageVerdict::parse(&self.verdict)?;
        let given = |value: &Option<String>| {
            value.as_deref().map(str::trim).filter(|value| !value.is_empty()).map(str::to_string)
        };
        let category = given(&self.category)
            .map(|raw| RefuteCategory::parse(&raw))
            .transpose()?;
        let duplicate_of = given(&self.duplicate_of).map(|id| id.to_ascii_uppercase());
        let attacker_influenced = token(&self.attacker_influenced);
        if !["yes", "no", "unknown"].contains(&attacker_influenced.as_str()) {
            return Err("attacker_influenced must be yes, no or unknown".to_string());
        }
        if verdict == TriageVerdict::Refuted {
            if finding.status != FindingStatus::Suspected {
                return Err(format!(
                    "{} is {}; only a suspected candidate can be refuted",
                    finding.id, finding.status
                ));
            }
            let category = category.ok_or("a refutation needs a category")?;
            if category == RefuteCategory::PreExisting && !unchanged {
                return Err("pre-existing refutes only a file left unchanged by the reviewed \
                            diff, when the review is limited to new issues"
                    .to_string());
            }
            if category == RefuteCategory::Duplicate {
                let primary = duplicate_of.as_deref().ok_or("duplicate needs duplicate_of")?;
                let other = all
                    .iter()
                    .find(|other| other.id == primary && other.id != finding.id)
                    .ok_or_else(|| format!("duplicate_of {primary:?} is not another finding"))?;
                if other.triage.as_ref().is_some_and(|t| t.verdict == TriageVerdict::Refuted) {
                    return Err(format!("{primary} is itself refuted; refute on the same grounds"));
                }
            }
        } else if category.is_some() {
            return Err("category is only for refuted".to_string());
        }
        Ok(TriageRecord {
            verdict,
            reason: field(&self.reason, "reason")?,
            category,
            duplicate_of: duplicate_of.filter(|_| category == Some(RefuteCategory::Duplicate)),
            attacker: field(&self.attacker, "attacker")?,
            victim: field(&self.victim, "victim")?,
            trust_boundary: field(&self.trust_boundary, "trust_boundary")?,
            preconditions: field(&self.preconditions, "preconditions")?,
            attacker_influenced,
            anchoring,
            source: source.to_string(),
            triaged_at: now_text(),
            operator_override: None,
        })
    }
}

/// Records the verdict of `triage_save` and returns the tool result. `scope`
/// is the pinned network scope (None for a source audit) and `changed` the
/// `changed_files` of a review limited to a diff.
pub fn save(
    cwd: &Path,
    input: &TriageInput,
    scope: Option<&Scope>,
    changed: Option<&BTreeSet<PathBuf>>,
    source: &str,
) -> Result<String, String> {
    let finding = Store::open(cwd)?.update_triage(&input.id, |finding, all| {
        if finding.triage.as_ref().is_some_and(|t| t.operator_override.is_some()) {
            return Err(format!(
                "the operator requeued {}; validate it instead of triaging it again",
                finding.id
            ));
        }
        let anchoring = anchor(finding, cwd, scope, changed);
        let unchanged = changed.is_some_and(|changed| {
            local_file(finding, cwd).is_some_and(|file| file.is_file() && !changed.contains(&file))
        });
        input.record(finding, all, anchoring, unchanged, source)
    })?;
    let record = finding.triage.as_ref().ok_or("triage was not stored")?;
    Ok(format!(
        "Triaged {}: {} (anchoring: {}); status stays {}.",
        finding.id,
        record.verdict.as_str(),
        record.anchoring.as_str(),
        finding.status
    ))
}

/// The operator's override: the candidate goes to validation whatever the
/// verdict or anchoring said. The earlier verdict stays in `triage.jsonl`.
pub fn requeue(cwd: &Path, id: &str, reason: &str) -> Result<Finding, String> {
    let reason = field(reason, "reason")?;
    Store::open(cwd)?.update_triage(id, |finding, _| {
        let now = now_text();
        let mut record = finding.triage.clone().unwrap_or_else(|| TriageRecord {
            verdict: TriageVerdict::NeedsValidation,
            reason: String::new(),
            category: None,
            duplicate_of: None,
            attacker: String::new(),
            victim: String::new(),
            trust_boundary: String::new(),
            preconditions: String::new(),
            attacker_influenced: String::new(),
            anchoring: Anchoring::default(),
            source: String::new(),
            triaged_at: String::new(),
            operator_override: None,
        });
        record.verdict = TriageVerdict::NeedsValidation;
        record.reason = reason.clone();
        record.category = None;
        record.duplicate_of = None;
        record.source = "operator".to_string();
        record.triaged_at = now.clone();
        record.operator_override = Some(TriageOverride { reason, overridden_at: now });
        Ok(record)
    })
}

/// Why `validate_finding` will not replay this candidate yet, if it will not.
/// Untriaged findings and operator overrides always pass.
pub fn validation_gate(finding: &Finding) -> Result<(), String> {
    let Some(triage) = &finding.triage else {
        return Ok(());
    };
    if triage.operator_override.is_some() {
        return Ok(());
    }
    let why = match triage.verdict {
        TriageVerdict::Refuted => format!("triage refuted it: {}", triage.reason),
        TriageVerdict::CannotDetermine => {
            format!("triage could not determine it: {}", triage.reason)
        }
        TriageVerdict::NeedsValidation if triage.anchoring == Anchoring::OffScope => {
            "it is off-scope and needs the operator to opt in".to_string()
        }
        TriageVerdict::NeedsValidation => return Ok(()),
    };
    Err(format!(
        "{why} (the operator can run `dani cyber requeue {} --reason <why>`)",
        finding.id
    ))
}

/// Absolute paths of the files that differ between `base` and the working tree.
pub fn changed_files(cwd: &Path, base: &str) -> Result<BTreeSet<PathBuf>, String> {
    let repo = crate::baseline::Repo::open(cwd)?.ok_or("diff_base needs a git repository")?;
    let base = repo.commit(base)?;
    let now = repo.snapshot()?;
    Ok(repo
        .changes(&base, &now.tree)?
        .into_iter()
        .map(|change| repo.root().join(change.path))
        .collect())
}

/// The file an endpoint such as `src/a.rs:12` or `src/a.rs::f` names.
fn endpoint_file(endpoint: &str) -> Option<&str> {
    if endpoint.starts_with('/') || endpoint.contains("://") {
        return None;
    }
    let file = endpoint.split("::").next()?.split(':').next()?.trim();
    Path::new(file).extension().map(|_| file)
}

/// The absolute path of the project file the endpoint names, if it is one that
/// stays inside `cwd`. It need not exist: the diff may have deleted it.
fn local_file(finding: &Finding, cwd: &Path) -> Option<PathBuf> {
    let relative = Path::new(endpoint_file(&finding.endpoint)?);
    let inside = relative
        .components()
        .all(|part| matches!(part, Component::Normal(_) | Component::CurDir));
    let root = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    inside.then(|| root.join(relative.components().collect::<PathBuf>()))
}

/// Anchors a candidate without any network access. What cannot be told apart
/// stays in scope, so nothing is deprioritized by guesswork.
pub fn anchor(
    finding: &Finding,
    cwd: &Path,
    scope: Option<&Scope>,
    changed: Option<&BTreeSet<PathBuf>>,
) -> Anchoring {
    let file = local_file(finding, cwd);
    if let Some(scope) = scope {
        if !on_target(scope, &finding.target) {
            return Anchoring::OffScope;
        }
        // A URL path such as `api/users.json` is no file of this project.
        return match (changed, file) {
            (Some(changed), Some(file)) if changed.contains(&file) => Anchoring::InDiff,
            (Some(_), Some(file)) if file.is_file() => Anchoring::OffScope,
            _ => Anchoring::OnTarget,
        };
    }
    if endpoint_file(&finding.endpoint).is_none() {
        return Anchoring::InScope;
    }
    match (file, changed) {
        (None, _) => Anchoring::OffScope,
        (Some(_), None) => Anchoring::InScope,
        (Some(file), Some(changed)) if changed.contains(&file) => Anchoring::InDiff,
        (Some(_), Some(_)) => Anchoring::OffScope,
    }
}

fn on_target(scope: &Scope, target: &str) -> bool {
    let host_port = |host: &str, port: u16| scope.check_host_port(host, port).is_ok();
    if target.contains("://") {
        return reqwest::Url::parse(target).is_ok_and(|url| {
            matches!(
                (url.host_str(), url.port_or_known_default()),
                (Some(host), Some(port)) if host_port(host, port)
            )
        });
    }
    if let Some((host, port)) = target.rsplit_once(':')
        && let Ok(port) = port.parse::<u16>()
        && (!host.contains(':') || host.ends_with(']'))
    {
        return host_port(host, port);
    }
    match crate::scope::normalize_host(target) {
        Ok(NormalizedHost::Ip(ip)) => scope.ip_allowed(ip) && !scope.ip_excluded(ip),
        Ok(NormalizedHost::Name(name)) => {
            scope.name_allowed(&name) && !scope.name_excluded(&name)
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engagement::FindingDraft;

    fn save_candidate(cwd: &Path, title: &str, endpoint: &str) -> Finding {
        let draft = FindingDraft {
            title: title.into(),
            vuln_class: "sql-injection".into(),
            target: "repository".into(),
            endpoint: Some(endpoint.into()),
            description: "candidate".into(),
            ..Default::default()
        };
        Store::open(cwd).unwrap().save_finding(None, draft).unwrap().0
    }

    fn input(id: &str, verdict: &str, category: Option<&str>) -> TriageInput {
        TriageInput {
            id: id.into(),
            verdict: verdict.into(),
            reason: "the query is parameterized".into(),
            category: category.map(str::to_string),
            duplicate_of: None,
            attacker: "anonymous user".into(),
            victim: "other users".into(),
            trust_boundary: "http to database".into(),
            preconditions: "none".into(),
            attacker_influenced: "yes".into(),
        }
    }

    #[test]
    fn verdicts_and_categories_parse() {
        assert_eq!(TriageVerdict::parse("Needs_Validation"), Ok(TriageVerdict::NeedsValidation));
        assert_eq!(RefuteCategory::parse("no path"), Ok(RefuteCategory::NoPath));
        assert!(TriageVerdict::parse("false-positive").is_err());
        assert!(RefuteCategory::parse("unlikely").is_err());
    }

    #[test]
    fn incomplete_or_ungrounded_verdicts_are_refused_and_change_nothing() {
        let cwd = crate::sandbox::test_support::temp_dir("triage-refused");
        save_candidate(&cwd, "one", "a.rs:1");
        let mut no_attacker = input("F-001", "needs-validation", None);
        no_attacker.attacker.clear();
        let mut self_duplicate = input("F-001", "refuted", Some("duplicate"));
        self_duplicate.duplicate_of = Some("F-001".into());
        for bad in [
            no_attacker,
            self_duplicate,
            input("F-001", "refuted", None),
            input("F-001", "cannot-determine", Some("no-path")),
            // Without a reviewed diff the policy is not new-only.
            input("F-001", "refuted", Some("pre-existing")),
            input("F-009", "refuted", Some("no-path")),
        ] {
            assert!(save(&cwd, &bad, None, None, "t").is_err(), "{bad:?}");
        }
        assert_eq!(Store::open(&cwd).unwrap().finding("F-001").unwrap().triage, None);
    }

    #[test]
    fn a_refuted_candidate_stays_listed_and_the_operator_can_requeue_it() {
        let cwd = crate::sandbox::test_support::temp_dir("triage-requeue");
        let finding = save_candidate(&cwd, "one", "a.rs:1");
        assert!(validation_gate(&finding).is_ok(), "untriaged findings still validate");
        save(&cwd, &input("F-001", "refuted", Some("mitigation-present")), None, None, "triager")
            .unwrap();
        let store = Store::open(&cwd).unwrap();
        let refuted = store.finding("F-001").unwrap();
        assert_eq!(refuted.status, FindingStatus::Suspected);
        assert!(validation_gate(&refuted).unwrap_err().contains("parameterized"));

        let requeued = requeue(&cwd, "f-001", "the ORM is bypassed here").unwrap();
        assert!(validation_gate(&requeued).is_ok());
        let again = input("F-001", "refuted", Some("no-path"));
        assert!(save(&cwd, &again, None, None, "triager").is_err());

        let audit = std::fs::read_to_string(store.dir().join("triage.jsonl")).unwrap();
        assert_eq!(audit.lines().count(), 2, "{audit}");
        assert!(audit.contains("mitigation-present") && audit.contains("operator"), "{audit}");
    }

    #[test]
    fn a_new_claim_voids_its_verdict() {
        let cwd = crate::sandbox::test_support::temp_dir("triage-changed");
        save_candidate(&cwd, "one", "a.rs:1");
        save(&cwd, &input("F-001", "refuted", Some("no-path")), None, None, "t").unwrap();
        let draft = FindingDraft {
            title: "one".into(),
            vuln_class: "sql-injection".into(),
            target: "repository".into(),
            endpoint: Some("b.rs:2".into()),
            description: "another sink".into(),
            ..Default::default()
        };
        let (updated, _) = Store::open(&cwd).unwrap().save_finding(Some("F-001"), draft).unwrap();
        assert_eq!(updated.triage, None);
    }

    #[test]
    fn candidates_outside_the_reviewed_diff_are_off_scope_until_opted_in() {
        let cwd = crate::sandbox::test_support::temp_dir("triage-diff");
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .current_dir(&cwd)
                .args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"])
                .args(args)
                .output()
                .unwrap();
            assert!(status.status.success(), "git {args:?}");
        };
        git(&["init", "-q"]);
        std::fs::write(cwd.join("old.rs"), "old\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-qm", "base"]);
        std::fs::write(cwd.join("new.rs"), "new\n").unwrap();
        save_candidate(&cwd, "old", "old.rs:1");
        save_candidate(&cwd, "new", "new.rs:1");

        let changed = changed_files(&cwd, "HEAD").unwrap();
        for id in ["F-001", "F-002"] {
            save(&cwd, &input(id, "needs-validation", None), None, Some(&changed), "t").unwrap();
        }
        let store = Store::open(&cwd).unwrap();
        let old = store.finding("F-001").unwrap();
        assert_eq!(old.triage.as_ref().unwrap().anchoring, Anchoring::OffScope);
        assert!(validation_gate(&old).unwrap_err().contains("off-scope"));
        let new = store.finding("F-002").unwrap();
        assert_eq!(new.triage.as_ref().unwrap().anchoring, Anchoring::InDiff);
        assert!(validation_gate(&new).is_ok());
        assert!(validation_gate(&requeue(&cwd, "F-001", "in scope after all").unwrap()).is_ok());

        // A targeted engagement honours the diff too.
        let scope = crate::scope::parse_engagement(
            "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"app.test\"]\n",
        )
        .unwrap()
        .scope;
        let at = |target: &str, endpoint: &str| {
            let finding = Finding {
                target: target.into(),
                endpoint: endpoint.into(),
                ..Default::default()
            };
            anchor(&finding, &cwd, Some(&scope), Some(&changed))
        };
        assert_eq!(at("app.test", "new.rs:1"), Anchoring::InDiff);
        assert_eq!(at("app.test", "old.rs:1"), Anchoring::OffScope);
        assert_eq!(at("app.test", "/login"), Anchoring::OnTarget);
        assert_eq!(at("app.test", "api/users.json"), Anchoring::OnTarget);
        assert_eq!(at("other.test", "new.rs:1"), Anchoring::OffScope);

        // Only a file proven unchanged is pre-existing.
        save_candidate(&cwd, "changed", "new.rs:2");
        save_candidate(&cwd, "no file", "");
        save_candidate(&cwd, "unchanged", "old.rs:2");
        for (id, accepted) in [("F-003", false), ("F-004", false), ("F-005", true)] {
            let refuted = input(id, "refuted", Some("pre-existing"));
            let saved = save(&cwd, &refuted, Some(&scope), Some(&changed), "t");
            assert_eq!(saved.is_ok(), accepted, "{id}: {saved:?}");
        }
    }
}
