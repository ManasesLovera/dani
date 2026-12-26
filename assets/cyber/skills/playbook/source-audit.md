---
name: source-audit
description: White-box source audit workflow: trust boundaries, coverage, offline tools and proof
category: playbook
tags: source-audit, whitebox, code-review, offline, methodology, playbook
triggers: source audit, white-box, code review, repository review, audit source, no network
---

# Source audit playbook

Use for the `source-audit` scenario (`scenario = "source-audit"` in the engagement file, mode `source`). Run it with the `cyber-source` agent: the repository is mounted read-only, there is no network, and only `.dani/cyber/` (`/engagement`) is writable. Sandboxed commands still need `[approval] allow` rules in the engagement.

1. Confirm scope and inputs: approved repository paths, rules of engagement, forbidden data, time budget. Do not modify project code; use temp dirs for scripts and tests.
2. Inventory: languages, frameworks, versions (`Cargo.toml`/`Cargo.lock`, `package.json`, `pyproject.toml`, `go.mod`), deployment files (Dockerfile, K8s, CI), entry points (routes, handlers, CLI, queue consumers, cron), config and secrets locations. Load the matching stack skill(s) and tool skills.
3. Trust boundaries: list external inputs (HTTP params/headers/cookies/files, WebSocket, queues, uploads, DNS, third-party callbacks) and privileged sinks (SQL, shell, files, template/eval, deserialization, outbound HTTP, auth decisions). Draw flows between them before reading details.
4. Automated first pass: `security_scan` and `secret_scan` over the tree and git history with `record: true`, then `trivy fs`, `osv-scanner`, `gitleaks`, `semgrep` with local rules (see tool skills; respect offline/egress limits). Treat outputs as leads, not findings.
5. Manual review: trace each boundary across validation, encoding and auth. Start with authz and auth/session, then injection, SSRF, traversal, secrets, and stack-specific pitfalls. For each candidate note file:line, input source, sink and missing control.
6. Coverage ledger: track what was reviewed with `coverage_mark` (target `repository`, endpoint `<file>::<function>`, parameter = trust boundary, plus vuln class) so unreviewed areas are explicit in the report. Do not claim coverage from a scan alone.
7. Validate each finding: write a small unit test or temporary script under `pocs/` (copy code to `/tmp` if it must change) and replay it with `validate_finding`, or write a step-by-step code-path proof for a fresh `cyber-validator`, which alone marks it `confirmed`. No target network needed. Prefer a failing test over a prose claim.
8. Record evidence in the engagement working files: the finding endpoint as `<file>:<line>`, code snippet, command output, reasoning, assumptions, counterevidence and a negative control (benign value or patched code path).
9. Report honestly: separate confirmed/validated from suspected, list not-covered areas, map severity and CVSS, and avoid dumping secrets.

Exit criteria: every in-scope entry point has an authz review and a class coverage entry; every reported finding has evidence and a proof or a clear suspected label.

See the `recall-first` skill for candidate generation; candidates are refuted before replay by a `cyber-triager` or `cyber-validator`. Only use `triage_save` or `triage_findings` if you have them; otherwise save candidates as `suspected` and say in your report that they need triage.
