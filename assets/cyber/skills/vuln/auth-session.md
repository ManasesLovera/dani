---
name: auth-session
description: Authentication and session handling: login, reset, MFA, JWT, OAuth/OIDC, cookies
category: vuln
tags: auth, session, jwt, oauth, oidc, cookies, mfa, owasp-a07, owasp-a02
triggers: authentication, login, session, jwt, token, oauth, oidc, mfa, password reset, cookie, sso
---

# Authentication and sessions

Goal: find a way to obtain, keep, downgrade or bypass a session without valid credentials.

Checklist:
- Login: SQL/form injection, username enumeration via timing/messages/status, lockout or rate-limit absence (test only with approval and few attempts), default or documented credentials in scope, password policy gaps.
- Password reset: token predictability/expiry/reuse, token bound to user, host-header or link poisoning, reset of other users, response leaks.
- MFA/OTP: bypass by skipping step, replaying an OTP, response manipulation, backup codes, remember-device tokens, reset flow disabling MFA.
- Sessions: cookie flags (HttpOnly, Secure, SameSite, Path), fixation before/after login, logout invalidation, server-side session expiry, concurrent sessions, predictable ids.
- JWTs: `alg: none` or algorithm confusion, weak HMAC secret (offline only if in scope), missing signature check, `kid`/`jku` injection, expired/not-before handling, audience/issuer validation, token storage and leak in URLs/logs.
- OAuth/OIDC: redirect_uri matching (prefix, path traversal, open redirect), state/PKCE absence, token leakage in referrer, mix-up, unverified email linking, implicit flow.
- Remember-me and API keys: rotation, scope, revocation, persistence after password change.

Evidence:
- Positive: a concrete session/token obtained or an authentication step skipped, with before/after requests.
- Negative control: invalid, expired or wrongly signed credentials are rejected, and the normal flow still works.
- Never print full tokens, passwords or personal data; redact values in reports and keep proof minimal.

Common false positives:
- A generic error difference caused by account existence check at registration only.
- `alg: none` accepted but the server still validates another claim or rejects the token.
- Missing cookie `Secure` on localhost/HTTP test setups; state deployment context.

Severity: auth bypass or session takeover is critical/high; weak flags or enumeration is low/medium. Note required access and whether MFA is bypassed.
