---
name: blackbox-web
description: Deployed web app assessment: discovery, fingerprinting, safe checks and evidence
category: playbook
tags: blackbox, web-app, deployment, endpoints, fingerprint, methodology, playbook
triggers: blackbox, greybox, deployed app, web assessment, endpoints, fingerprint, live target
---

# Deployed web application playbook

Use for black-box or grey-box (some credentials/source) testing of a live app. Scope, rate and time budgets come first.

1. Confirm trusted scope: allowed hosts/domains/ports/paths/methods, exclusions, budgets. Never probe an unlisted host, port or path; if a redirect or callback leaves scope, stop and record it.
2. Discovery (bounded): fetch `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, OpenAPI/Swagger paths, manifest and JS bundles; read source maps if exposed; extract links/forms/params with a small script or browsing. Record every discovered endpoint and parameter.
3. Fingerprint: response headers, cookies, TLS certificate, error page signatures, framework hints, JS filenames, server banners (only scoped hosts). Mark guesses as low-confidence; separate evidence from inference.
4. Coverage plan: for each endpoint, list the relevant classes (authz, auth/session, injection, SSRF, XSS, CSRF, headers/TLS, file handling, rate limits) and record planned, tested and skipped in the coverage ledger.
5. Safe testing order: read-only GETs and baseline requests first; verify behavior with benign markers; then targeted checks per loaded vuln skill. Do not change shared data except your own test records; clean up markers. Ask before intrusive, load, authenticated brute-force or out-of-band tests.
6. Evidence: save raw request/response pairs per finding (headers and body), exact URL/method/headers/body, timestamp, auth context and tool version. Redact cookies, tokens and personal data.
7. PoC: for each suspected finding, create a minimal standalone reproduction (curl command or small script) under the engagement `pocs/` area when available. Run it once cleanly.
8. Negative control: pair every positive with a control that should not trigger the issue (benign input, own resource, valid token, patched endpoint) and record the result.
9. Triage and report: classify suspected/confirmed, severity/CVSS, impact, fix and verification. List endpoints not covered and tests skipped due to budget or missing tools.

Rate and safety: default to single-threaded, low rate, max-time on every request; no denial-of-service, stress, fuzzing floods, credential stuffing or data exfiltration. Stop on signs of production damage.
