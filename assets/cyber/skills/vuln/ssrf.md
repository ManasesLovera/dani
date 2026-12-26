---
name: ssrf
description: Server-side request forgery: blind, redirect, parser and metadata-endpoint abuse
category: vuln
tags: ssrf, oob, metadata, url-fetch, internal-network, owasp-a10
triggers: ssrf, server-side request, url fetch, webhook, image url, metadata, internal network, dns rebinding
---

# Server-side request forgery

Goal: show a server can be induced to request a destination the user should not control.

Checklist:
- Find fetchers: URL previews, webhooks, image/avatar import, PDF/HTML rendering, XML/SVG fetch, RSS, OAuth callback fetching, package installers, open redirects combined with fetchers.
- Allowed-target checks to audit: regex on the URL string, string `starts_with`, `url::Url` parsing issues (userinfo `@`, backslashes, mixed IPv4/IPv6/octal/hex/decimal IP forms, trailing dot, IDN), DNS resolution vs connection target (rebinding), redirects followed without re-validation, protocol allowlist (`http`, `https`, `file`, `gopher`, `dict`, `ftp`, `jar`).
- Test with a listener you own (localhost:port on the target or an allowed callback): first prove the fetcher works against a benign URL, then against an internal address, then restricted schemes.
- Metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`, `metadata.google.internal`) are high impact but only test them if explicitly in scope and never fetch response bodies containing credentials; prove reachability with headers/status only.
- Blind SSRF: use a unique callback path or timing difference; do not scan internal networks beyond the engagement scope. A single in-scope internal target is enough proof.
- Redirect test: an owned endpoint that redirects to an internal target checks per-hop validation. DNS rebinding needs a controlled domain; describe the test instead of running it unless approved.

Evidence:
- Positive: server-side request observed at your listener or distinct response/timing for an internal target versus a refused external one.
- Negative control: a normal external URL succeeds and a blocked internal target fails when the check is bypassed correctly; do not confuse a WAF block with a working fetcher.
- Save request, response and callback log; note what protocol and whether the response body is reflected.

Common false positives:
- A 200 that echoes the URL without fetching it.
- A DNS lookup of a hostname you supplied that never connects (e.g. CSP or redirect check) unless it leaks data.
- Cloud credentials not actually reachable; classify as suspected until confirmed.

Severity: cloud metadata credentials is critical; internal service access with data read is high; blind callback only is medium unless it enables escalation.
