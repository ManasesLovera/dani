---
name: report-template
description: Report structure, finding fields, honest reporting, redaction and not-covered section
category: report
tags: report, template, markdown, findings, redaction, guidance
triggers: report, template, write-up, deliverable, summary, findings report, markdown report
---

# Report template

Use this structure for the engagement report (adapt headings to the request; keep evidence links to files rather than pasting large outputs). Never include secrets, passwords, tokens or personal data; mask identifiers and reference evidence files.

```markdown
# Security assessment report

## Executive summary
- Target/scope, mode (source / blackbox / greybox), dates, assessor.
- Key risks in business terms; count of validated / confirmed / suspected findings by severity.

## Scope and methodology
- Authorized targets, hosts/ports/paths, exclusions, accounts/roles used.
- Tools and versions, rates/budgets, constraints, what was not tested.
- Trusted engagement scope source (host-side import) and budget/limits.

## Findings
### F-001: <title>
- Status: validated | confirmed | suspected | false-positive
- Class: <vuln class>   Severity: critical/high/medium/low/info   CVSS: <vector> (<score>, v3.1/v4.0)
- Confidence: high/medium/low (why)
- Target/endpoint/parameter/role: <location>
- Impact: realistic attacker path and affected data/state
- Evidence: <paths to request/response, file:line, command output>
- Reproduction: numbered steps or PoC path; expected vs actual result
- Negative control: description and result (positive fires, control does not)
- Assumptions and counterevidence: <known mitigations, gaps>
- Fix and verification: concrete change, where, how to verify
- References: CWE/OWASP/CVE/advisory links

## Not covered
- Endpoints/files/classes not reviewed, tests skipped and why (budget, missing tool, approval not granted).

## Limitations and budgets
- Time/requests used, tool database dates, environment caveats, out-of-scope boundaries.

## Evidence appendix
- Index of evidence files with descriptions; keep secrets redacted.
```

Rules:
- Separate validated/confirmed findings from suspected ones clearly; never promote a guess.
- Include negative-control results for every validated finding.
- Include the exact vector and version with each CVSS score.
- Mention degraded conditions honestly (no vulnerability DB, tool missing, target unreachable during replay).
- Keep reproduction steps deterministic and self-contained; link the PoC file and its hash if recorded.
- Redact session cookies, auth headers, API keys, personal data and hostnames only when required; mask rather than deleting the proof.
