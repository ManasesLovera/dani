---
name: gitleaks
description: Gitleaks v8 syntax for git history and directory secret scans with redaction
category: tool
tags: gitleaks, secrets, git-history, scan, tool
triggers: gitleaks, secret scan, git history, credential scan, leak detection
---

# Gitleaks

Check `gitleaks version` first. In v8.19+ the commands are `git`, `dir` and `stdin`; older versions use `detect`/`protect`.

Commands:
- Git history: `gitleaks git . --report-format json --report-path gitleaks.json --redact`
- Working directory (not a git repo): `gitleaks dir . --report-format json --report-path gitleaks.json --redact`
- With a repo config: `gitleaks git . -c .gitleaks.toml --report-format json --report-path gitleaks.json --redact`
- Legacy v8 early versions: `gitleaks detect --source . --report-format json --report-path gitleaks.json --redact`
- Recent commits only: add `--log-opts="--since=2024-01-01"` to `git`/`detect` when `--help` shows support.

Notes:
- Always pass `--redact` (or `--redact=100`): findings in the JSON should not contain the raw secret. Do not paste report contents into findings either; record masked values only.
- The tool exits non-zero when leaks are found; that is expected, read the report instead of stopping.
- False positives are common in tests, docs and lockfiles; tune with `.gitleaks.toml` allowlists instead of deleting the report. Report the actual pattern and key type.
- Upstream describes gitleaks as feature-complete with security fixes only; treat it as a stable scanner and mention its version in reports.
- Scan only the target repository/worktree in scope.
