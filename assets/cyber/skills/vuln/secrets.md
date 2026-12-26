---
name: secrets
description: Hardcoded secrets, credential leaks in repo, bundles, logs and config
category: vuln
tags: secrets, credentials, api-keys, hardcoded, gitleaks, owasp-a02
triggers: secret, credential, api key, password, token, leak, hardcoded, env, keystore, private key
---

# Secrets and credential hygiene

Goal: find live or likely-live credentials exposed to the wrong audience, without using them.

Checklist:
- Locations: source, config files, `.env*`, CI files, Dockerfiles, test fixtures, docs, git history and unreachable commits, build artifacts, frontend JS maps, logs, error messages, crash dumps, backups, Terraform state.
- Types: cloud keys (AWS, GCP, Azure), payment keys, database URLs with passwords, private keys, JWT signing secrets, SMTP/OAuth tokens, webhook secrets, session signing keys.
- Built in: `secret_scan` (source `tree`, `changes`, `push` or `history` with range `all`; `record: true` saves suspected findings) never shows values; validate a hit by scanning again.
- Source: manual grep for key prefixes and assignments plus `gitleaks` skill; verify entropy and context, not just pattern.
- Danger: do not use a discovered credential to authenticate, do not send it to third parties, do not include it verbatim in notes or reports. Mask to the first/last few characters and record a hash prefix if deduplication is needed.
- Check whether the key is public by design (publishable Stripe key, Firebase web config, public Maps key) and whether restrictions exist (referrer, IP, scope).
- Assess blast radius from code and docs: what does the key access, is it scoped/read-only, can it be rotated by the owner, is it already revoked.

Evidence:
- Positive: file:line or commit hash, masked value, key type, and why it is privileged or harmful; include the repo's reachability (public/private, branch).
- Negative control: a known placeholder, example value or test key from docs/fixtures must be filtered out; show why this one is different.
- Record repository visibility and whether the secret exists in current HEAD, history only, or a built bundle.

Common false positives:
- Test/example keys, environment variable names without values, public client-side keys, hashed passwords with strong KDF.
- Already revoked or scoped to a sandbox; state status if verifiable without using it.

Severity: live private key or admin credential is critical; limited-scope key is high/medium; informational patterns with no secret are low. Recommend rotation and history purge.
