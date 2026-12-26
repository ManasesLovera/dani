---
name: curl
description: Curl syntax for reproducible HTTP checks, headers, payloads and safe traversal tests
category: tool
tags: curl, http, requests, headers, api, tool
triggers: curl, http request, headers, cookies, api call, post, get, reproduce request
---

# Curl

Keep every probe reproducible and within scope/rate limits. Use `--max-time` on every call.

Baseline:
- `curl -sS -g --max-time 10 --max-redirs 3 -D headers.txt -o body.txt -w '%{http_code} %{size_download} %{url_effective}\\n' URL`
- Headers only: `curl -sS -I --max-time 10 URL`
- JSON POST: `curl -sS --max-time 10 -H 'Content-Type: application/json' --data-binary @payload.json URL`
- Form: `curl -sS --max-time 10 --data-urlencode 'q=value' URL`
- Auth/session: pass cookies with `-b cookies.txt -c cookies.txt`; use `-u` or an `Authorization` header and never leave real credentials in a report or command log.
- Host testing without DNS changes: `--resolve host:443:127.0.0.1` or `-H 'Host: vhost'`; TLS: `-k` only to inspect a misconfigured endpoint, state it in notes.
- Path/payload precision: `--path-as-is` stops curl normalizing `..`; `-g` stops globbing on `[]/{}` in injection payloads.
- Redirects: follow with `-L`, check each hop (`-D` with `--max-redirs`); do not silently follow to out-of-scope hosts.
- Rate/time: throttle requests with `--limit-rate` or pacing in a loop; avoid concurrency spikes unless the engagement allows load testing.
- Egress: use the proxy environment/args configured for the sandbox; never bypass the gate with a direct socket.

Save raw request/response pairs as evidence (`headers.txt`, `body.txt`, `-w` line) and note the exact command.
