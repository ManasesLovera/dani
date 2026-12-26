---
name: negative-controls
description: Negative-control conventions per vulnerability class for evidence-bound findings
category: playbook
tags: negative-control, validation, evidence, false-positive, methodology, playbook
triggers: negative control, control, baseline, false positive, validation, reproduce, proof
---

# Negative-control conventions

A finding is only `validated` when a fresh reproduction shows the positive check firing and a negative control that must not fire staying quiet. Record both commands/responses and their outputs.

General rules:
- Run the control under the same conditions as the positive: same endpoint, account, headers, timing and tool version, changing only the variable that matters.
- Choose a control that would fail if the tool or test harness is broken (e.g. a request that must return 200 and does).
- Never use a control that causes harm or out-of-scope traffic; it must be inert.
- Keep the control next to the PoC and include its output in evidence.

Per-class controls:
- authz / IDOR: access the object you own (or as the owner) -> allowed, no foreign data; access a random nonexistent id -> 404/403, no leak. Positive: user A reads/changes user B's record.
- injection-sql: benign/parameterized value returns normal result; a false condition matches nothing; for timing, confirm a normal request has no delay. Do not rely on error text alone.
- injection-command: same payload inside quotes/non-executed field has no effect; a normal input returns normal output; marker file from positive is absent in control.
- injection-template: literal escaped text renders as text; engine delimiter with invalid syntax is inert; a non-template field does not evaluate.
- path-traversal: a normal in-root path succeeds; a nonexistent traversal path fails; a file outside the root with no traversal is unreachable.
- ssrf: a benign in-scope/external URL fetch works; an internal target blocked by the guard fails when the bypass is absent; callback log shows no request in the control.
- xss: HTML-encoded or sanitized input renders as text; inert marker changes DOM only where intended; page without input has no script execution.
- csrf: same request with a valid token succeeds; missing/invalid token from a foreign origin is rejected; no state change in the control.
- auth-session: wrong password/expired token/wrong signature is rejected; normal login works; logged-out old token no longer works.
- tls: current protocol + matching hostname succeeds; old protocol fails unless misconfigured; certificate date/host check with correct SNI.
- secrets: known placeholder/example values are not flagged; masked value matches the file; the same string in a properly ignored file is not reported.
- dependency-sca: fixed version or non-matching range produces no finding; the same scanner on the lockfile reproduces the positive; reachable import is checked.
- container-os: the hardened counterpart setting is present (e.g. non-root user); the flagged config line is absent in baseline image/manifests where applicable.
- db-exposure: closed/out-of-scope port is refused; an auth-required service returns an auth challenge and no data; read-only command changes nothing.

If a control fires too, the finding is suspected or false-positive, not confirmed. Report the control result either way.
