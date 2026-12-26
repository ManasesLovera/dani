---
name: semgrep
description: Semgrep syntax for local and registry scans, JSON/SARIF output, offline use
category: tool
tags: semgrep, sast, static-analysis, rules, tool
triggers: semgrep, sast, static analysis, rules, pattern, scan code
---

# Semgrep

Check `semgrep --version` and `semgrep scan --help` first: subcommand and flags vary by version.

Common commands:
- Whole repo with community rules: `semgrep scan --config auto --json --output semgrep.json .`
- One rule pack: `semgrep scan --config p/owasp-top-ten --json .`
- Local rules (offline): `semgrep scan --config ./rules --metrics=off --json --output semgrep.json .`
- SARIF for reports: `semgrep scan --config auto --sarif --output semgrep.sarif .`
- Single language/severity filter: `semgrep scan --config auto --include='*.rs' --severity ERROR .`

Offline and privacy:
- `--config auto` and `p/...` fetch rules from semgrep.dev; add `--metrics=off` and do not run against sensitive source if network policy forbids egress.
- Fully local: pass a rule file or directory (`--config rules.yaml` or `--config ./rules`), and set `SEMGREP_SEND_METRICS=off` when needed.

Reading results:
- Each finding has rule id, path, line range and severity; round trip through `jq '.results[] | {rule_id: .check_id, path, start: .start.line, message: .extra.message}' semgrep.json`.
- Verify every finding in source; SAST patterns miss sanitization and generate false positives. Record the file:line and reachable data flow.
- Use `--autofix` only on a copy; never let a scanner rewrite the target.

Scope/limits: scan only files in scope, keep `--max-target-bytes`/timeouts reasonable, and do not upload target source. Stop and use local rules if a network request would leave the engagement.
