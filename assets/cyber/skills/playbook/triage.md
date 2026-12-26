---
name: triage
description: Finding triage: evidence quality, status, confidence, deduplication and severity
category: playbook
tags: triage, findings, evidence, confidence, dedupe, status, methodology, playbook
triggers: triage, finding, confidence, false positive, dedupe, duplicate, status, severity, evidence
---

# Finding triage and quality

Status lifecycle:
- `suspected`: a plausible signal from scanner, source reading or a single observation; missing a clean reproduction or control.
- `confirmed`: reproduced manually with evidence, but not yet independently validated with a negative control.
- `validated`: a fresh validator reproduced the positive and the negative control did not fire; evidence and PoC hashes recorded.
- `false-positive`: the signal did not reproduce or a control/explanation shows the control exists.

Checklist for every finding:
- Title states the issue and location, not the payload only.
- Class and target/endpoint/parameter, auth context and role used.
- Evidence: exact file:line or raw request/response saved in the engagement evidence area; no secrets or personal data.
- Reproduction: minimal steps or standalone PoC that another tester can run; expected vs actual result.
- Negative control: what was run and its result (see `negative-controls`).
- Impact: realistic attacker path, privileges needed, data/state affected; separate what was observed from what is inferred.
- Confidence: high/medium/low with the reason (deterministic response vs timing vs inference).
- Counterevidence and assumptions: known mitigations, environment caveats, things not tested.
- Fix: concrete change, where, and how to verify; references (advisory/CWE/OWASP).

Deduplication:
- Normalize by (target, endpoint, parameter, class, root cause). Same root cause on many URLs is one finding with a list of affected locations.
- Same endpoint with SQLi and authz is two findings unless the root cause is shared.
- Link duplicate scanner ids (CVE/GHSA/rule id) under references instead of creating new findings.

Severity:
- Use CVSS plus practical context (exposure, auth, data sensitivity, blast radius). Do not inflate by version presence or theoretical chains; do not hide a validated critical because a scanner listed it low.
- Separate `confirmed`/`validated` findings from `suspected` ones in the report; never present a guess as a fact.

See the `recall-first` skill for candidate generation; candidates are refuted before replay by a `cyber-triager` or `cyber-validator`. Only use `triage_save` or `triage_findings` if you have them; otherwise save candidates as `suspected` and say in your report that they need triage.
