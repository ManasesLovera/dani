---
name: load-testing
description: Opt-in bounded load and rate-limit checks with hard ceilings and suspected findings
category: playbook
tags: load, rate-limit, throttling, 429, retry-after, lockout, dos, playbook
triggers: load test, rate limit, 429, retry-after, throttling, lockout, backoff, denial of service
---

# Load testing and rate-limit playbook

Use only for the `load-testing` scenario (`scenario = "load-testing"` with mode `blackbox` or `greybox`) and only after explicit approval. This is not a stress or denial-of-service exercise: runs are bounded and low-volume by design.

1. Confirm authorization before any request. Ask the user with `ask_user` about the exact target URL, method, rate, concurrency, duration and jitter, and explain the risk to a shared service. The trusted engagement must also contain `[load_testing] approved = true`; ask the user to add it to the engagement template and run `dani cyber import` for this project path. Never edit trusted state yourself.
2. Stay inside the trusted scope. One in-scope URL per run, `http` or `https`, only bodyless `GET` or `HEAD`. Never target hosts, ports, paths or methods outside the engagement scope, and never add payloads, bodies, headers or authentication data. The scope gate and governor check every request.
3. Respect the hard ceilings. `load_test` and `dani-cyber-load` refuse values above 50 requests per second, 10 concurrent requests, 60 seconds and 1000 ms jitter; the engagement `[scope]` `max_rate` and `max_concurrency` can only lower them. Start low (for example 5 req/s, concurrency 2, 10 seconds) and never try to raise the ceilings.
4. Run the approved check. Prefer the `load_test` tool; the host confirmation shows the exact bounds before any request. `dani-cyber-load <url> --confirm-load` is the equivalent helper. The engine stops on a 50% error rate, 50% of requests slower than the latency threshold, any budget or scope refusal, or a user stop.
5. Read the results honestly. Record observed statuses, latency percentiles, `429` responses, `Retry-After` values, throttling events, `423` lockout thresholds, escalating backoff and transport errors. A 429 or `Retry-After` proves rate limiting exists; its absence over a short low-volume run does not prove it is missing.
6. Treat derived findings as suspected. Missing rate limiting, lockout weakness and DoS susceptibility are saved as `suspected` only; validate them within the agreed bounds and wording (for example, throttling behavior, not outage) before reporting. Never escalate beyond the approved bounds to confirm them.
7. Stop and report on any sign of production impact: rising 5xx, timeouts, slow responses, budget exhaustion or a user stop. An aborted run is a result, not a failure to hide.
8. Evidence: keep the bounded metrics report and the approval source in the engagement notes; do not include credentials, tokens or personal data in reports.
