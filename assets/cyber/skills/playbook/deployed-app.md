---
name: deployed-app
description: Deployed-app scenario workflow: discovery, fingerprint, ports, DB exposure, PoC and validation
category: playbook
tags: deployed-app, blackbox, greybox, endpoints, ports, database, fingerprint, playbook
triggers: deployed app, running app, endpoint discovery, port scan, database exposure, live target
---

# Deployed-app scenario playbook

Use for `scenario = "deployed-app"` (mode `blackbox` or `greybox`) with the `cyber` agent. Load `blackbox-web`, `negative-controls` and the vuln skills that fit. Every command needs an `[approval]` rule; every request goes through the scope gate and rate governor. A refusal is final: do not work around it.

1. Scope: state hosts, ports, paths, methods, `target_urls` and budgets (`budget_status`). A redirect or discovered link outside scope is recorded, never followed.
2. Discovery: `dani-cyber-discover <url>` from each target URL (crawl, robots, sitemap, OpenAPI, JS bundles, source maps). Read traffic captures (HAR, proxy logs, curl commands) only when the user provides them, and redact their cookies and tokens.
3. Fingerprint: `dani-cyber-http <url>` for headers, TLS certificate and technology hints; also well-known files and one benign error page. Note the evidence behind each stack, OS or version claim and its confidence; a guess is not a finding.
4. Ports and services (ask_user first): `dani-cyber-ports <host> --ports <list>`, only ports in scope.
5. Databases (ask_user first): `dani-cyber-db <host> --port <port>`, only scoped hosts and ports. Report reachability, posture and unauthenticated access. No credential guessing, data dumps or writes.
6. Per-endpoint checklist, one `coverage_mark` cell per endpoint, parameter and class (tested, skipped or out-of-scope): authentication, authorization (IDOR, function level), injection, SSRF (no out-of-band or third-party callback services), XSS, CSRF, security headers and TLS, CORS, file handling, information disclosure, rate limiting (observe only; load tests are a separate, approved step). Ask before anything that changes state.
7. PoC: for each candidate save evidence under `evidence/`, then a standalone reproduction under `pocs/` (for example a `dani-cyber-poc` JSON file plus the one-line script that runs it) and a negative control: the same check against a case that must not fire (own resource, benign input, protected endpoint). Both scripts must exit 0: the control asserts the safe behaviour. No pipes or redirects in scripts; they run from the project folder, so give paths relative to it.
8. Record with `finding_save` as suspected, then `validate_finding`. Only a passing positive check with a silent control makes it validated.
9. Report validated, suspected and not-covered items separately, including skipped ports, databases and endpoints.

See the `recall-first` skill for candidate generation; candidates are refuted before replay by a `cyber-triager` or `cyber-validator`. Only use `triage_save` or `triage_findings` if you have them; otherwise save candidates as `suspected` and say in your report that they need triage.
