---
name: zap-baseline
description: OWASP ZAP baseline passive scan syntax in Podman/Docker, with scope and limits
category: tool
tags: zap, owasp-zap, baseline, web-scan, passive, tool
triggers: zap, zap baseline, passive scan, web scanner, spider, report html
---

# OWASP ZAP baseline scan

Check that the image/runtime is available first (`podman images` / `docker images`); do not pull or install silently. Use Podman by default, Docker as fallback, matching dani's sandbox runtime.

Baseline (passive by default):
- `podman run --rm -t --network host zaproxy/zap-stable zap-baseline.py -t https://TARGET/ -r zap-report.html -J zap-report.json -m 5`
- Docker fallback: `docker run --rm -t --network host zaproxy/zap-stable zap-baseline.py ...`
- `-m 5` caps spider time; `-T` sets the per-request timeout if the installed image supports it (check `zap-baseline.py --help` for the image version).
- `-I` makes warnings not fail the exit code; `-c config.conf` passes scan config; avoid `-j`/AJAX unless in scope.

Rules of engagement:
- Baseline is passive: it spiders and reports headers/config, but it still sends requests. Keep targets strictly in scope and rate-limited; check `--network host` against the sandbox network policy before use.
- Never run active scans (`zap-full-scan.py`, active rules) or authenticated attacks without explicit user approval and an agreed rate/time budget.
- Do not send real credentials or personal data to the ZAP API/logs; redact URLs and tokens in the report.
- Prefer a local `zap-baseline.py`/ZAP installation if no container runtime is available and the host has it; otherwise report what is missing and why it helps.

Reading results: JSON report contains `site[].alerts[]` with `name`, `riskcode`, `confidence`, `url`, `evidence` and `solution`. Triage passive alerts as leads: verify headers/TLS in actual responses; many are informational or policy warnings. Record ZAP version and scan date.
