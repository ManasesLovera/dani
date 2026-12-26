//! Deterministic PoC replay behind the `validate_finding` tool (T6).
//!
//! The PoC and its negative control each run in their own fresh sandbox
//! container with every mount read-only. The exact bytes that were read,
//! checked and hashed are what runs (`sh -c`), so a script cannot change
//! between approval and execution. Each script must be allowed outright by the
//! approval rules: nobody sees its contents to confirm them. Network access
//! goes through the engagement's scope gate, where the governor admits every
//! request; the governor also stops replays and counts failed ones.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::approval::{Rules, Verdict, evaluate_command};
use crate::engagement::{Store, now_text};
use crate::finding::{
    CheckRecord, Finding, FindingStatus, MAX_EVIDENCE_BYTES, MAX_SCRIPT_BYTES, ValidationRecord,
    ValidationVerdict, read_artifact, resolve_artifact, sha256_hex,
};
use crate::netguard::NetGuard;
use crate::process::Output;
use crate::sandbox::{self, Limits, NetPolicy, Sandbox};

/// Bytes of each output echoed in the tool result.
const EXCERPT: usize = 600;

/// Validates finding `id` in real sandbox containers and returns the tool
/// result.
pub fn run(
    cwd: &Path,
    id: &str,
    guard: &NetGuard,
    rules: &Rules,
    sandbox: &Sandbox,
    state_root: &Path,
    offline: bool,
    cancel: &AtomicBool,
) -> String {
    let result = Store::open(cwd).and_then(|store| {
        let mut mounts = sandbox::default_mounts_with_state(cwd, state_root)?;
        for mount in &mut mounts {
            mount.read_only = true;
        }
        let gate = if guard.is_targeted() && !offline {
            Some(guard.start_sandbox_gate().map_err(|err| format!("egress gate: {err}"))?)
        } else {
            None
        };
        let policy = match gate.as_ref().and_then(|gate| gate.gate_dir()) {
            Some(dir) => NetPolicy::Egress { gate_dir: dir.to_path_buf() },
            None => NetPolicy::None,
        };
        replay(&store, id, guard, rules, cancel, |script| {
            sandbox.run(script, &mounts, policy.clone(), &Limits::default(), cancel)
        })
    });
    result.unwrap_or_else(|err| format!("Validation not run: {err}"))
}

/// A script that passed every check and may be executed.
struct Script {
    text: String,
    sha256: String,
}

fn load_script(dir: &Path, reference: &str, rules: &Rules, guard: &NetGuard) -> Result<Script, String> {
    let bytes = read_artifact(dir, "pocs", reference, MAX_SCRIPT_BYTES)?;
    let sha256 = sha256_hex(&bytes);
    let text = String::from_utf8(bytes).map_err(|_| format!("{reference:?} is not UTF-8 text"))?;
    crate::guard::check(&text).map_err(|err| format!("{reference}: {err}"))?;
    match evaluate_command(rules, guard, &text) {
        Verdict::Allow => Ok(Script { text, sha256 }),
        Verdict::Confirm(reason) | Verdict::Deny(reason) => Err(format!(
            "{reference}: every command needs an `[approval] allow` rule and no pipes, \
             redirects or expansions ({reason}); ask the user to add rules if needed"
        )),
    }
}

/// Rejects findings that are not ready to be replayed.
fn check_complete(store: &Store, finding: &Finding) -> Result<(), String> {
    if finding.status == FindingStatus::FalsePositive {
        return Err("it is marked false-positive; change its status first".to_string());
    }
    if finding.evidence.is_empty() {
        return Err("it has no evidence files under evidence/".to_string());
    }
    for reference in &finding.evidence {
        resolve_artifact(store.dir(), "evidence", reference, MAX_EVIDENCE_BYTES)?;
    }
    let control = &finding.negative_control;
    for (value, name) in [
        (&finding.poc, "poc"),
        (&finding.expected_result, "expected_result"),
        (&control.description, "control_description"),
        (&control.script, "control"),
        (&control.expected, "control_expected"),
    ] {
        if value.is_empty() {
            return Err(format!("it has no {name}; add it with finding_save"));
        }
    }
    if control.expected.contains(&finding.expected_result) {
        return Err("control_expected must not contain expected_result".to_string());
    }
    Ok(())
}

/// The finding's target must itself be in scope before anything runs.
fn check_target(guard: &NetGuard, target: &str) -> Result<(), String> {
    if !guard.has_engagement() {
        return Err("no trusted engagement is loaded".to_string());
    }
    if !guard.is_targeted() {
        return Ok(());
    }
    // Host and port only: the gate checks each request's path and method.
    let checked = if target.contains("://") {
        let url = reqwest::Url::parse(target).map_err(|err| format!("invalid target: {err}"))?;
        match (url.host_str(), url.port_or_known_default()) {
            (Some(host), Some(port)) => guard.check_host_port(host, port),
            _ => return Err(format!("target {target:?} has no host and port")),
        }
    } else {
        match target.rsplit_once(':').map(|(host, port)| (host, port.parse::<u16>())) {
            Some((host, Ok(port))) if !host.contains(':') || host.ends_with(']') => {
                guard.check_host_port(host, port)
            }
            _ => guard.check_host(target),
        }
    };
    checked.map(drop).map_err(|err| {
        if let Some(governor) = guard.governor()
            && crate::governor::is_scope_reason(&err)
        {
            governor.record_scope_violation(&err);
        }
        format!("blocked by engagement scope: {err}")
    })
}

struct Ran {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    started_at: String,
    finished_at: String,
}

/// Replays finding `id`, running each script through `run_script`. A run that
/// cannot complete returns an error and leaves the finding untouched.
fn replay(
    store: &Store,
    id: &str,
    guard: &NetGuard,
    rules: &Rules,
    cancel: &AtomicBool,
    mut run_script: impl FnMut(&str) -> Result<Output, String>,
) -> Result<String, String> {
    let finding = store.finding(id)?;
    check_complete(store, &finding)?;
    crate::triage::validation_gate(&finding)?;
    check_target(guard, &finding.target)?;
    let control = &finding.negative_control;
    let poc = load_script(store.dir(), &finding.poc, rules, guard)?;
    let negative = load_script(store.dir(), &control.script, rules, guard)?;
    if poc.sha256 == negative.sha256 {
        return Err("the negative control is identical to the PoC".to_string());
    }

    let mut execute = |script: &Script| -> Result<Ran, String> {
        // The kill switch or a budget may have tripped since admission.
        if let Some(governor) = guard.governor() {
            governor.check_ready()?;
        }
        let started_at = now_text();
        let output = run_script(&script.text)?;
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".to_string());
        }
        Ok(Ran {
            code: output.code,
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            started_at,
            finished_at: now_text(),
        })
    };
    let attack = execute(&poc)?;
    let baseline = execute(&negative)?;

    // Only stdout can satisfy a marker (`curl -v` echoes payloads to stderr),
    // but the attack marker on either stream fails the control.
    let marker = finding.expected_result.as_str();
    let attack_passed = attack.code == Some(0) && attack.stdout.contains(marker);
    let baseline_passed = baseline.code == Some(0)
        && baseline.stdout.contains(&control.expected)
        && !baseline.stdout.contains(marker)
        && !baseline.stderr.contains(marker);
    let verdict = if attack_passed && baseline_passed {
        ValidationVerdict::Passed
    } else {
        ValidationVerdict::Failed
    };

    let (run_id, run_dir) = create_run_dir(store.dir())?;
    let save = |name: &str, content: &str| -> Result<String, String> {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(run_dir.join(name))
            .and_then(|mut file| file.write_all(content.as_bytes()))
            .map_err(|err| format!("cannot record {name}: {err}"))?;
        Ok(format!("runs/{run_id}/{name}"))
    };
    let check = |name: &str, script: &Script, ran: &Ran, passed: bool| -> Result<CheckRecord, String> {
        save(&format!("{name}.sh"), &script.text)?;
        let output = save(
            &format!("{name}.txt"),
            &format!("--- stdout ---\n{}\n--- stderr ---\n{}", ran.stdout, ran.stderr),
        )?;
        Ok(CheckRecord {
            passed,
            exit_code: ran.code,
            output,
            script_sha256: script.sha256.clone(),
            started_at: ran.started_at.clone(),
            finished_at: ran.finished_at.clone(),
        })
    };
    let record = ValidationRecord {
        run_id: run_id.clone(),
        verdict,
        positive: check("positive", &poc, &attack, attack_passed)?,
        negative: check("negative", &negative, &baseline, baseline_passed)?,
    };
    let json = serde_json::to_string_pretty(&record).map_err(|err| err.to_string())?;
    save("record.json", &json)?;
    let status = store.record_validation(&finding, record.clone())?;
    if let Some(governor) = guard.governor() {
        match verdict {
            ValidationVerdict::Passed => governor.record_validator_success(),
            ValidationVerdict::Failed => {
                governor.record_validator_failure(&format!("{} did not reproduce", finding.id));
            }
        }
    }

    let line = |name: &str, check: &CheckRecord, ran: &Ran| {
        let mut end = ran.stdout.len().min(EXCERPT);
        while !ran.stdout.is_char_boundary(end) {
            end -= 1;
        }
        format!(
            "{name}: {} (exit {:?}), output {}\n{}",
            if check.passed { "ok" } else { "FAILED" },
            check.exit_code,
            check.output,
            &ran.stdout[..end]
        )
    };
    Ok(format!(
        "Validation {run_id} of {}: {}; status {status}\n{}\n{}",
        finding.id,
        if verdict == ValidationVerdict::Passed { "passed" } else { "failed" },
        line("PoC", &record.positive, &attack),
        line("negative control", &record.negative, &baseline),
    ))
}

/// A new `runs/<run-id>/`. The sandbox can write the engagement directory, so
/// a `runs` symlink pointing elsewhere is refused.
fn create_run_dir(dir: &Path) -> Result<(String, std::path::PathBuf), String> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let runs = dir.join("runs");
    if !fs::symlink_metadata(&runs).is_ok_and(|meta| meta.is_dir()) {
        return Err(format!("{} is not a directory", runs.display()));
    }
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis());
    let run_id = format!(
        "V-{millis}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let path = runs.join(&run_id);
    fs::create_dir(&path).map_err(|err| format!("cannot create {}: {err}", path.display()))?;
    Ok((run_id, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engagement::FindingDraft;
    use crate::finding::FindingDetails;
    use crate::sandbox::test_support::{put_script, temp_dir};

    /// A fake vulnerable target: the injection payload dumps a secret.
    const TARGET: &str = "#!/bin/sh\n\
        case \"$1\" in\n\
        *\"OR 1=1\"*) echo 'LEAKED admin-hash' ;;\n\
        *) echo 'no results' ;;\n\
        esac\n";
    const POC: &str = "#!/bin/sh\n# injection\n./target.sh \"' OR 1=1\"\n";
    const CONTROL: &str = "./target.sh alice\n";

    struct Fixture {
        cwd: std::path::PathBuf,
        store: Store,
        rules: Rules,
    }

    impl Fixture {
        fn new(name: &str) -> Fixture {
            let cwd = temp_dir(name);
            put_script(&cwd, "target.sh", TARGET);
            let store = Store::open(&cwd).unwrap();
            fs::write(store.dir().join("evidence/response.txt"), "LEAKED").unwrap();
            fs::write(store.dir().join("pocs/poc.sh"), POC).unwrap();
            fs::write(store.dir().join("pocs/control.sh"), CONTROL).unwrap();
            let rules = Rules::from_lists(&["./target.sh".to_string()], &[]).unwrap();
            Fixture { cwd, store, rules }
        }

        fn save(&self, id: Option<&str>, edit: impl FnOnce(&mut FindingDraft)) -> Result<Finding, String> {
            let mut draft = FindingDraft {
                title: "SQL injection".into(),
                vuln_class: "sqli".into(),
                target: "app".into(),
                description: "d".into(),
                evidence: Some("evidence/response.txt".into()),
                poc: Some("pocs/poc.sh".into()),
                details: FindingDetails {
                    expected_result: Some("LEAKED".into()),
                    control_description: Some("benign name".into()),
                    control: Some("pocs/control.sh".into()),
                    control_expected: Some("no results".into()),
                    ..Default::default()
                },
                ..Default::default()
            };
            edit(&mut draft);
            self.store.save_finding(id, draft).map(|(finding, _)| finding)
        }

        fn replay(&self, guard: &NetGuard) -> Result<String, String> {
            replay(&self.store, "F-001", guard, &self.rules, &AtomicBool::new(false), |script| {
                let mut command = std::process::Command::new("sh");
                command.args(["-c", script]).current_dir(&self.cwd);
                crate::process::output(
                    &mut command,
                    std::time::Duration::from_secs(10),
                    &AtomicBool::new(false),
                )
                .map_err(|err| err.to_string())
            })
        }

        fn finding(&self) -> Finding {
            self.store.finding("F-001").unwrap()
        }
    }

    #[test]
    fn a_code_finding_validates_by_local_reproduction() {
        let fixture = Fixture::new("validate-code");
        fixture
            .save(None, |d| {
                d.target = "repository".into();
                d.endpoint = Some("target.sh:3".into());
            })
            .unwrap();
        let engagement = crate::scope::parse_engagement("scenario = \"source-audit\"\n").unwrap();
        let out = fixture.replay(&NetGuard::from_engagement(&engagement)).unwrap();
        assert!(out.contains("passed; status validated"), "{out}");
        assert_eq!(fixture.finding().endpoint, "target.sh:3");
    }

    #[test]
    fn replay_validates_and_records_the_run() {
        let fixture = Fixture::new("validate-pass");
        fixture.save(None, |_| {}).unwrap();
        let out = fixture.replay(&NetGuard::source()).unwrap();
        assert!(out.contains("passed; status validated"), "{out}");

        let record = fixture.finding().validation.unwrap();
        assert_eq!(record.verdict, ValidationVerdict::Passed);
        assert_eq!(record.positive.script_sha256.len(), 64);
        let dir = fixture.store.dir();
        assert!(fs::read_to_string(dir.join(&record.positive.output)).unwrap().contains("LEAKED"));
        assert!(fs::read_to_string(dir.join(&record.negative.output)).unwrap().contains("no results"));
    }

    #[test]
    fn a_control_that_fires_or_proves_nothing_fails_validation() {
        for (name, control) in [
            ("fires", "./target.sh \"x OR 1=1\"\n"),
            ("silent", "./target.sh alice extra\n./missing\n"),
        ] {
            let mut fixture = Fixture::new(&format!("validate-{name}"));
            fixture.rules = Rules::from_lists(&["./target.sh".into(), "./missing".into()], &[]).unwrap();
            fs::write(fixture.store.dir().join("pocs/control.sh"), control).unwrap();
            fixture.save(None, |d| d.status = Some("confirmed".into())).unwrap();
            let out = fixture.replay(&NetGuard::source()).unwrap();
            assert!(out.contains("failed; status confirmed"), "{out}");
        }
    }

    #[test]
    fn incomplete_or_unapproved_findings_are_rejected_before_running() {
        let fixture = Fixture::new("validate-reject");
        fixture.save(None, |d| d.evidence = None).unwrap();
        let reject = |guard: &NetGuard, needle: &str| {
            let err = fixture.replay(guard).unwrap_err();
            assert!(err.contains(needle), "{needle}: {err}");
        };
        let source = NetGuard::source();
        reject(&source, "no evidence");
        let update = |edit: fn(&mut FindingDraft)| {
            fixture.save(Some("F-001"), edit).unwrap();
        };
        update(|d| d.poc = Some(String::new()));
        reject(&source, "no poc");
        update(|d| d.details.control = Some(String::new()));
        reject(&source, "no control");
        update(|_| {});
        reject(&NetGuard::closed(), "no trusted engagement");
        reject(&NetGuard::targeted(Default::default()), "blocked by engagement scope");
        fs::write(fixture.store.dir().join("pocs/poc.sh"), "./target.sh x | cat\n").unwrap();
        reject(&source, "approval");
        update(|d| d.status = Some("false-positive".into()));
        reject(&source, "false-positive");
    }

    #[test]
    fn only_replay_sets_validated_and_edits_void_it() {
        let fixture = Fixture::new("validate-transitions");
        let err = fixture.save(None, |d| d.status = Some("validated".into())).unwrap_err();
        assert!(err.contains("validate_finding"), "{err}");
        fixture.save(None, |_| {}).unwrap();
        fixture.replay(&NetGuard::source()).unwrap();

        // Prose edits keep the proof; replay-bound edits drop it.
        fixture.save(Some("F-001"), |_| {}).unwrap();
        assert_eq!(fixture.finding().status, FindingStatus::Validated);
        fixture.save(Some("F-001"), |d| d.details.expected_result = Some("admin".into())).unwrap();
        assert_eq!(fixture.finding().status, FindingStatus::Confirmed);
        assert!(fixture.finding().validation.is_none());
    }

    #[test]
    fn changed_or_missing_inputs_void_validation() {
        let validated = |name: &str| {
            let fixture = Fixture::new(name);
            fixture.save(None, |_| {}).unwrap();
            fixture.replay(&NetGuard::source()).unwrap();
            assert_eq!(fixture.finding().status, FindingStatus::Validated);
            fixture
        };
        let demoted = |fixture: &Fixture, what: &str| {
            let finding = fixture.finding();
            assert_eq!(finding.status, FindingStatus::Confirmed, "{what}");
            assert!(finding.validation.is_none(), "{what}");
        };

        for (name, edit) in [
            ("void-evidence", (|d| d.evidence = Some(String::new())) as fn(&mut FindingDraft)),
            ("void-description", |d| d.details.control_description = Some("other".into())),
        ] {
            let fixture = validated(name);
            fixture.save(Some("F-001"), edit).unwrap();
            demoted(&fixture, name);
        }
        for file in ["pocs/poc.sh", "pocs/control.sh"] {
            let fixture = validated(&format!("void-edit-{}", &file[5..]));
            fs::write(fixture.store.dir().join(file), "./target.sh changed\n").unwrap();
            demoted(&fixture, file);
        }
        for file in ["pocs/poc.sh", "pocs/control.sh", "evidence/response.txt"] {
            let fixture = validated(&format!("void-delete-{}", file.replace('/', "-")));
            fs::remove_file(fixture.store.dir().join(file)).unwrap();
            demoted(&fixture, file);
        }
    }

    #[test]
    fn files_changed_during_the_run_are_not_validated() {
        for (file, content) in [
            ("pocs/poc.sh", Some("./target.sh changed\n")),
            ("pocs/control.sh", None),
            ("evidence/response.txt", None),
        ] {
            let fixture = Fixture::new(&format!("validate-race-{}", file.replace('/', "-")));
            fixture.save(None, |_| {}).unwrap();
            let path = fixture.store.dir().join(file);
            let mut runs = 0;
            let result = replay(
                &fixture.store,
                "F-001",
                &NetGuard::source(),
                &fixture.rules,
                &AtomicBool::new(false),
                |_| {
                    // Change the file once both scripts have been read.
                    runs += 1;
                    if runs == 2 {
                        match content {
                            Some(content) => fs::write(&path, content).unwrap(),
                            None => fs::remove_file(&path).unwrap(),
                        }
                    }
                    let stdout = if runs == 1 { "LEAKED" } else { "no results" };
                    Ok(Output { code: Some(0), stdout: stdout.into(), stderr: Vec::new() })
                },
            );
            let err = result.expect_err(file);
            assert!(err.contains("changed during validation"), "{file}: {err}");
            // The raw line, not only the load-time view, must be unproven.
            let raw = fs::read_to_string(fixture.store.dir().join("findings.jsonl")).unwrap();
            assert!(raw.contains(r#""status":"suspected""#), "{file}: {raw}");
            assert!(raw.contains(r#""validation":null"#), "{file}: {raw}");
        }
    }

    #[test]
    fn a_finding_edited_during_the_run_is_not_validated() {
        let fixture = Fixture::new("validate-race");
        fixture.save(None, |_| {}).unwrap();
        let err = replay(
            &fixture.store,
            "F-001",
            &NetGuard::source(),
            &fixture.rules,
            &AtomicBool::new(false),
            |_| {
                fixture.save(Some("F-001"), |d| d.target = "other".into()).unwrap();
                Ok(Output { code: Some(0), stdout: b"x".to_vec(), stderr: Vec::new() })
            },
        )
        .unwrap_err();
        assert!(err.contains("changed"), "{err}");
        assert_eq!(fixture.finding().status, FindingStatus::Suspected);
    }
}
