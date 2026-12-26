---
name: api-testing
description: REST, GraphQL and JSON-RPC API testing: auth matrix, object access, input parsing
category: playbook
tags: api, rest, graphql, json-rpc, authz, methodology, playbook
triggers: api, rest, graphql, json-rpc, swagger, openapi, endpoint, mobile api, token
---

# API testing playbook

Use for REST/GraphQL/JSON-RPC services, including mobile backends; load `authz`, `auth-session` and `injection-*` as needed.

1. Inventory from the API contract: OpenAPI/Swagger, GraphQL schema/introspection (only if in scope), client bundles, mobile traffic or source. List every route, method, auth requirement, request schema and role.
2. Auth matrix: for each operation test anonymous, normal user A, user B (other tenant), admin and expired/invalid tokens. Record expected vs observed status and body. Check object-level (BOLA) and function-level (BFLA) authorization separately.
3. Input handling: JSON schema/type confusion (strings vs numbers vs arrays vs objects), duplicate keys, extra/missing fields, mass assignment (`role`, `owner`, `is_admin`), null bytes/types, oversized payloads (bounded), pagination/filter injection, sort/order parameters.
4. Injection and SSRF: use the class skills; JSON APIs often hide SQL/NoSQL/template injection in search and filter fields. Check webhooks, URL import and callback fields for SSRF.
5. Protocol checks: method override headers, HTTP/1.1 smuggling indicators only if approved, CORS preflight, content-type confusion, response cache headers, error verbosity, versioned legacy endpoints.
6. GraphQL specifics: introspection exposure, field-level authz, aliases/batching to bypass limits, query depth/complexity DoS (do not run heavy tests without approval), mutations on other users' objects, error suggestion leaks.
7. Tokens: JWT/session checks from `auth-session`; API keys in query strings; rate limiting and lockout behavior (test lightly, with approval for brute force).
8. Evidence and controls: minimal request/response pairs per finding; for authz use two controlled accounts; for input bugs use a negative control that is rejected/accepted as designed. Save a reproducible curl/script.

Boundaries: do not test outside scoped hosts/paths, do not exfiltrate data, do not perform load/stress tests, and stop before any destructive mutation.
