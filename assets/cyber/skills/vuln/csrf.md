---
name: csrf
description: Cross-site request forgery, SameSite, token checks and CORS confusions
category: vuln
tags: csrf, cors, same-site, cookies, state-change, owasp-a01
triggers: csrf, cross-site request forgery, same-site, cors, origin, referer, token, cookie
---

# CSRF and related browser trust flaws

Goal: show a state-changing request can be triggered from a foreign origin without a valid anti-CSRF credential.

Checklist:
- List state-changing requests: password/email change, settings, payment, invitation, delete, admin actions, OAuth link, logout.
- Check defenses: anti-CSRF token (bound to session, checked server-side, not bypassable by omitting), SameSite=Lax/Strict cookies, Origin/Referer validation, `Content-Type` enforcement, custom headers forcing preflight.
- Look for token gaps: token not verified, token reused across sessions/users, token in a GET URL, permissive CORS (`Access-Control-Allow-Origin: *` with credentials or reflected Origin), JSON CSRF with `text/plain` accepted.
- Test with two accounts you own where possible: profile A submits a change to profile B while logged in as B, or a simple HTML form/auto-submitting page served from a different origin.
- Login CSRF and OAuth state tampering are separate checks; confirm session fixation and account binding.
- Avoid changing real user data: use your own test accounts and reversible settings.

Evidence:
- Positive: a request without a valid token (or from a foreign origin) changes server state for the victim session, shown with before/after state.
- Negative control: the same request with a valid token succeeds, and with an invalid or missing token is rejected.
- Save the HTML/curl reproduction and the exact state change.

Common false positives:
- Missing CSRF token on JSON only if a simple cross-origin request cannot be sent (CORS preflight blocks it) and Content-Type is enforced; verify with a real cross-origin HTML form.
- SameSite=Lax blocks cross-site POST in modern browsers; report the browser condition.
- A GET endpoint that leaks data is not CSRF; classify as authz or information disclosure.

Severity: CSRF on account, admin or payment actions is high; logout or low-impact toggles are low. State browser prerequisites.
