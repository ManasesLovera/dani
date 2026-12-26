//! Evidence-bound finding schema (T6). `engagement.rs` stores these records as
//! JSON lines in `findings.jsonl`; `validate.rs` replays them. A finding is
//! `validated` only when it carries a passed `ValidationRecord`.

use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_SCRIPT_BYTES: u64 = 32 * 1024;
pub const MAX_EVIDENCE_BYTES: u64 = 16 * 1024 * 1024;

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum FindingStatus {
    #[default]
    Suspected,
    Confirmed,
    Validated,
    FalsePositive,
}

impl FindingStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            FindingStatus::Suspected => "suspected",
            FindingStatus::Confirmed => "confirmed",
            FindingStatus::Validated => "validated",
            FindingStatus::FalsePositive => "false-positive",
        }
    }

    /// Accepts any case, with spaces or `_` in place of `-`.
    pub fn parse(raw: &str) -> Result<FindingStatus, String> {
        match raw.trim().to_ascii_lowercase().replace([' ', '_'], "-").as_str() {
            "suspected" => Ok(FindingStatus::Suspected),
            "confirmed" => Ok(FindingStatus::Confirmed),
            "validated" => Ok(FindingStatus::Validated),
            "false-positive" => Ok(FindingStatus::FalsePositive),
            _ => Err(format!(
                "finding status {raw:?} must be suspected, confirmed, validated or false-positive"
            )),
        }
    }
}

impl fmt::Display for FindingStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Records written before T6 may hold any status token. Unknown ones load as
/// `suspected`: failing the line would drop the finding on the next rewrite.
impl<'de> Deserialize<'de> for FindingStatus {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(FindingStatus::parse(&raw).unwrap_or_default())
    }
}

/// Accepts a list, or the single string T5 stored.
fn string_list<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        One(String),
        Many(Vec<String>),
    }
    Ok(match Raw::deserialize(deserializer)? {
        Raw::One(text) => split_list(&text),
        Raw::Many(list) => list,
    })
}

/// One entry per non-empty line.
pub fn split_list(text: &str) -> Vec<String> {
    text.lines().map(str::trim).filter(|line| !line.is_empty()).map(str::to_string).collect()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NegativeControl {
    /// What the control sends and why it must not trigger the issue.
    #[serde(default)]
    pub description: String,
    /// Shell script under `pocs/`.
    #[serde(default)]
    pub script: String,
    /// Text the control's stdout must show, proving it reached the target.
    #[serde(default)]
    pub expected: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ValidationVerdict {
    Passed,
    Failed,
}

/// The outcome of one replayed script.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckRecord {
    pub passed: bool,
    pub exit_code: Option<i32>,
    /// Captured output, relative to the engagement directory.
    pub output: String,
    /// SHA-256 of the exact script bytes that ran.
    pub script_sha256: String,
    pub started_at: String,
    pub finished_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidationRecord {
    pub run_id: String,
    pub verdict: ValidationVerdict,
    pub positive: CheckRecord,
    pub negative: CheckRecord,
}

/// One finding stored as a JSON line in `findings.jsonl`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub vuln_class: String,
    /// The primary finding this one repeats, set by the lead's dedupe.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub duplicate_of: String,
    pub status: FindingStatus,
    pub severity: String,
    pub cvss_vector: String,
    pub cvss_score: Option<f64>,
    pub confidence: String,
    pub target: String,
    pub endpoint: String,
    pub parameter: String,
    pub description: String,
    pub impact: String,
    pub assumptions: String,
    pub counterevidence: String,
    /// Files under `evidence/`: exact requests, responses or command output.
    #[serde(deserialize_with = "string_list")]
    pub evidence: Vec<String>,
    /// Shell script under `pocs/`.
    pub poc: String,
    pub reproduction_steps: String,
    /// Text the PoC's stdout must show when the issue is present.
    pub expected_result: String,
    pub negative_control: NegativeControl,
    pub fix: String,
    pub references: Vec<String>,
    pub validation: Option<ValidationRecord>,
    /// The refutation pass before replay (T21); independent of `status`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub triage: Option<crate::triage::TriageRecord>,
    pub created_at: String,
    pub updated_at: String,
}

impl Finding {
    /// The fields a validation vouches for: changing any voids it.
    pub fn replay_key(&self) -> [String; 10] {
        [
            self.vuln_class.clone(),
            self.target.clone(),
            self.endpoint.clone(),
            self.parameter.clone(),
            self.poc.clone(),
            self.expected_result.clone(),
            self.negative_control.script.clone(),
            self.negative_control.expected.clone(),
            self.negative_control.description.clone(),
            self.evidence.join("\n"),
        ]
    }

    /// Voids a proof whose inputs under `dir` changed since the replay: the
    /// scripts must still hash to what ran and the evidence must still exist.
    pub fn verify_proof(&mut self, dir: &Path) {
        if self.status == FindingStatus::Validated && !self.proof_is_current(dir) {
            self.validation = None;
        }
        self.enforce_status();
    }

    pub(crate) fn proof_is_current(&self, dir: &Path) -> bool {
        let Some(record) = &self.validation else {
            return false;
        };
        let unchanged = |reference: &str, check: &CheckRecord| {
            read_artifact(dir, "pocs", reference, MAX_SCRIPT_BYTES)
                .is_ok_and(|bytes| sha256_hex(&bytes) == check.script_sha256)
        };
        unchanged(&self.poc, &record.positive)
            && unchanged(&self.negative_control.script, &record.negative)
            && !self.evidence.is_empty()
            && self.evidence.iter().all(|reference| {
                resolve_artifact(dir, "evidence", reference, MAX_EVIDENCE_BYTES).is_ok()
            })
    }

    /// `validated` without a passed record (hand edits, T5 data) is only
    /// `confirmed`.
    pub fn enforce_status(&mut self) {
        let proven = self
            .validation
            .as_ref()
            .is_some_and(|record| record.verdict == ValidationVerdict::Passed);
        if self.status == FindingStatus::Validated && !proven {
            self.status = FindingStatus::Confirmed;
        }
    }
}

/// The T6 fields of `finding_save`; given values replace the stored ones.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FindingDetails {
    pub cvss_vector: Option<String>,
    pub cvss_score: Option<String>,
    pub confidence: Option<String>,
    pub impact: Option<String>,
    pub assumptions: Option<String>,
    pub counterevidence: Option<String>,
    pub reproduction_steps: Option<String>,
    pub expected_result: Option<String>,
    pub control_description: Option<String>,
    pub control: Option<String>,
    pub control_expected: Option<String>,
    pub fix: Option<String>,
    /// One per line.
    pub references: Option<String>,
}

impl FindingDetails {
    /// Validates every given field, then writes them onto `finding`.
    pub fn apply(&self, finding: &mut Finding) -> Result<(), String> {
        fn set(slot: &mut String, value: &Option<String>, name: &str) -> Result<(), String> {
            if let Some(value) = value {
                if value.chars().count() > 8000 {
                    return Err(format!("finding {name} is longer than 8000 characters"));
                }
                *slot = value.trim().to_string();
            }
            Ok(())
        }
        let given_vector = self
            .cvss_vector
            .as_deref()
            .map(str::trim)
            .filter(|vector| !vector.is_empty());
        if let Some(raw) = &self.cvss_vector {
            let vector = raw.trim();
            if !vector.is_empty() && !vector.starts_with("CVSS:") {
                return Err("cvss_vector must start with `CVSS:`".to_string());
            }
        }
        // Validates the vector and computes its score when none was given.
        let computed_score = given_vector
            .map(crate::report::cvss_base_score)
            .transpose()?;
        if let Some(raw) = &self.cvss_score {
            let score = raw.trim().parse::<f64>().ok().filter(|s| (0.0..=10.0).contains(s));
            finding.cvss_score =
                Some(score.ok_or_else(|| format!("cvss_score {raw:?} must be from 0 to 10"))?);
        } else if let Some(score) = computed_score {
            finding.cvss_score = Some(score);
        }
        if let Some(raw) = &self.confidence {
            let confidence = raw.trim().to_ascii_lowercase();
            if !["", "low", "medium", "high"].contains(&confidence.as_str()) {
                return Err(format!("confidence {raw:?} must be low, medium or high"));
            }
            finding.confidence = confidence;
        }
        set(&mut finding.cvss_vector, &self.cvss_vector, "cvss_vector")?;
        set(&mut finding.impact, &self.impact, "impact")?;
        set(&mut finding.assumptions, &self.assumptions, "assumptions")?;
        set(&mut finding.counterevidence, &self.counterevidence, "counterevidence")?;
        set(&mut finding.reproduction_steps, &self.reproduction_steps, "reproduction_steps")?;
        set(&mut finding.expected_result, &self.expected_result, "expected_result")?;
        let control = &mut finding.negative_control;
        set(&mut control.description, &self.control_description, "control_description")?;
        set(&mut control.script, &self.control, "control")?;
        set(&mut control.expected, &self.control_expected, "control_expected")?;
        set(&mut finding.fix, &self.fix, "fix")?;
        if let Some(raw) = &self.references {
            finding.references = split_list(raw);
        }
        Ok(())
    }
}

/// Resolves the artifact `reference`, a relative path under `<dir>/<area>/`.
/// Escapes (`..`, absolute paths, symlinks), missing, empty, non-regular and
/// oversized files are refused.
pub fn resolve_artifact(
    dir: &Path,
    area: &str,
    reference: &str,
    max_bytes: u64,
) -> Result<PathBuf, String> {
    let path = Path::new(reference);
    let mut parts = path.components();
    let in_area = parts.next() == Some(Component::Normal(area.as_ref()))
        && parts.all(|part| matches!(part, Component::Normal(_)));
    if !in_area {
        return Err(format!("{reference:?} must be a relative path under {area}/"));
    }
    let resolve = |path: &Path| {
        fs::canonicalize(path).map_err(|err| format!("cannot read {reference:?}: {err}"))
    };
    let base = resolve(dir)?.join(area);
    let file = resolve(&dir.join(path))?;
    if !file.starts_with(&base) {
        return Err(format!("{reference:?} resolves outside {area}/"));
    }
    // Checked before opening, so a FIFO cannot block the read.
    let meta = fs::metadata(&file).map_err(|err| format!("cannot read {reference:?}: {err}"))?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(format!("{reference:?} must be a non-empty file"));
    }
    if meta.len() > max_bytes {
        return Err(format!("{reference:?} is larger than {max_bytes} bytes"));
    }
    Ok(file)
}

/// The contents of the artifact accepted by `resolve_artifact`.
pub fn read_artifact(
    dir: &Path,
    area: &str,
    reference: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let file = resolve_artifact(dir, area, reference, max_bytes)?;
    fs::read(&file).map_err(|err| format!("cannot read {reference:?}: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_round_trips() {
        let finding = Finding {
            id: "F-001".into(),
            status: FindingStatus::FalsePositive,
            cvss_score: Some(9.8),
            evidence: vec!["evidence/a.txt".into()],
            negative_control: NegativeControl {
                script: "pocs/c.sh".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let json = serde_json::to_string(&finding).unwrap();
        assert!(json.contains("\"false-positive\""), "{json}");
        assert_eq!(serde_json::from_str::<Finding>(&json).unwrap(), finding);
    }

    #[test]
    fn t5_records_load_without_losing_data() {
        let old = r#"{"id":"F-001","title":"t","status":"in-progress","evidence":"evidence/a","poc":"curl x","created_at":"a","updated_at":"a"}"#;
        let finding: Finding = serde_json::from_str(old).unwrap();
        assert_eq!(finding.status, FindingStatus::Suspected);
        assert_eq!(finding.evidence, ["evidence/a"]);
        assert_eq!(finding.poc, "curl x");
    }

    #[test]
    fn validated_needs_a_passed_record() {
        let mut finding = Finding { status: FindingStatus::Validated, ..Default::default() };
        finding.enforce_status();
        assert_eq!(finding.status, FindingStatus::Confirmed);
    }

    #[test]
    fn valid_cvss_vectors_are_scored_and_invalid_ones_rejected() {
        let mut finding = Finding::default();
        FindingDetails {
            cvss_vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".into()),
            ..Default::default()
        }
        .apply(&mut finding)
        .unwrap();
        assert_eq!(finding.cvss_score, Some(9.8));
        assert_eq!(finding.cvss_vector, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");

        FindingDetails {
            cvss_vector: Some("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H".into()),
            ..Default::default()
        }
        .apply(&mut finding)
        .unwrap();
        assert_eq!(finding.cvss_score, Some(10.0));

        let mut bad = Finding::default();
        for vector in ["CVSS:3.1/AV:N", "CVSS:9.9/AV:N", "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P"] {
            assert!(
                FindingDetails { cvss_vector: Some(vector.into()), ..Default::default() }
                    .apply(&mut bad)
                    .is_err(),
                "{vector}"
            );
        }
        // An explicit score is kept when given.
        let mut explicit = Finding::default();
        FindingDetails {
            cvss_vector: Some("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N".into()),
            cvss_score: Some("5.3".into()),
            ..Default::default()
        }
        .apply(&mut explicit)
        .unwrap();
        assert_eq!(explicit.cvss_score, Some(5.3));
    }

    #[test]
    fn details_reject_bad_values() {
        for details in [
            FindingDetails { cvss_score: Some("11".into()), ..Default::default() },
            FindingDetails { cvss_score: Some("NaN".into()), ..Default::default() },
            FindingDetails { cvss_vector: Some("AV:N".into()), ..Default::default() },
            FindingDetails { confidence: Some("sure".into()), ..Default::default() },
        ] {
            assert!(details.apply(&mut Finding::default()).is_err(), "{details:?}");
        }
    }

    #[test]
    fn artifacts_stay_inside_their_area() {
        let dir = crate::sandbox::test_support::temp_dir("finding-artifacts");
        fs::create_dir_all(dir.join("evidence")).unwrap();
        fs::write(dir.join("evidence/ok"), "x").unwrap();
        fs::write(dir.join("evidence/empty"), "").unwrap();
        fs::write(dir.join("secret"), "x").unwrap();
        std::os::unix::fs::symlink(dir.join("secret"), dir.join("evidence/link")).unwrap();
        assert_eq!(read_artifact(&dir, "evidence", "evidence/ok", 10).unwrap(), b"x");
        for bad in [
            "evidence/empty",
            "evidence/link",
            "evidence/missing",
            "evidence/../secret",
            "secret",
            "/etc/hostname",
            "evidence",
        ] {
            assert!(read_artifact(&dir, "evidence", bad, 10).is_err(), "{bad}");
        }
    }
}
