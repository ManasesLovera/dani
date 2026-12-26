---
name: authz
description: Broken access control: IDOR, missing function checks, role and tenant boundaries
category: vuln
tags: authz, idor, access-control, rbac, privilege-escalation, owasp-a01
triggers: authorization, access control, idor, privilege, permission, role, tenant, admin, object reference
---

# Authorization and access control

Goal: prove whether a principal can read or change a resource it must not reach.

Checklist:
- Map every entry point (route, RPC, GraphQL field, CLI) to the required role and ownership rule.
- Look for checks only in the client, route name or UI; verify the server enforces each rule.
- Test horizontal (same role, other user or tenant) and vertical (lower to higher role) access.
- Enumerate object references: sequential ids, UUIDs from other sessions, slugs, filenames, parent ids.
- Try method and path alternatives: other verbs, trailing slash, case, extension, `X-HTTP-Method-Override`, JSON duplicate keys, mass assignment of role/owner fields.
- Check multi-tenant boundaries through shared tokens, invite links, exports, search, batch endpoints and GraphQL resolvers.
- Look for hidden endpoints and admin APIs (robots.txt, JS bundles, OpenAPI, error messages).

Evidence:
- Positive: a request as a low-privileged principal that returns another principal's record or changes it.
- Negative control: the same request against the caller's own record (or without identity) behaves as designed and returns no foreign data.
- Record the exact request, response status and foreign record id, never a dump of personal data.

Common false positives:
- A 403 or an empty body that does not change state; verify the state actually changed.
- Public or intentionally shared resources are not IDOR; confirm the object was meant to be private.
- A missing rate limit is not an access-control flaw.

Severity: access to sensitive data or privilege escalation is usually high/critical; a harmless field or no-op is low. Confirm blast radius and tenant boundary.
