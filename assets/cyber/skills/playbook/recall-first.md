---
name: recall-first
description: High-miss methodology for generating candidate findings before adversarial triage
category: playbook
tags: recall, candidates, methodology, data-flow, authz, review, playbook
triggers: recall, candidate, review, audit, missed, data flow, entry point, sink
---

# Recall-first candidate generation

First find broadly, then let triage refute. Record every plausible candidate as `suspected`; do not discard one because it looks unlikely.

Base pass:

- Read every touched file or endpoint in full, not only the changed lines.
- Map entry points to sinks; trace data flow forward, then returns and callers backwards.
- Distrust safety comments, names and docs; verify the claim in code.

Commonly missed:

- Parser and validator differentials: what is checked differs from what is used.
- Sibling-path gate parity: every route to the same action has the same checks.
- Fail-open paths on errors, timeouts, missing config or version drift.
- Gate and action field mismatch: authorization reads one field, the action uses another.
- Security-registry fanout: a new route, type or role missing from one of the lists that guard it.
- Secrets and personal data in logs, metrics, traces and error messages.
- Resource caps placed after the expensive work, or per item instead of in total.
- Allowlist semantic escape: allowed prefixes, hosts or commands that reach disallowed effects.
- CI trust: untrusted input in privileged jobs, mutable action refs, secrets exposed to forks.
- IaC omitted arguments whose defaults are unsafe.
- Over-broad grants to roles, tokens and service accounts.
- Stale identity mapping: reused ids, cached roles, sessions that outlive revocation.
- Control regressions: a check, limit or audit record removed or weakened.

Deployed applications:

- Compare authorization across users and roles on the same endpoint, method and object id.
- Cover every endpoint and parameter, including old versions, hidden fields and alternative content types; record untested cells in the coverage ledger.
