---
name: injection-sql
description: SQL and NoSQL injection: detection, payloads, ORM and database-specific pitfalls
category: vuln
tags: injection, sql, sqli, nosql, nosqli, orm, database, owasp-a03
triggers: sql injection, sqli, query, database, orm, nosql, mongo, graphql query
---

# SQL and NoSQL injection

Goal: show untrusted input changes a query's structure or matches unintended rows.

Checklist:
- Find inputs that reach queries: path/query parameters, JSON fields, headers, sort/order/filter, `LIKE`, pagination, stored values used later (second order).
- In source, grep for string-built queries, `format!`/`f"..."` SQL, raw queries (`queryRaw`, `execute`, cursors), ORM `.extra`/`.raw`, and dynamic table or column names. Parameterized values are safe; identifiers are not.
- In black box, test one parameter at a time with comparison-based payloads first (quote, doubled quote, boolean true/false) before time-based or error-based probes.
- NoSQL: operator injection via JSON objects (`{"$ne": null}`, `{"$gt": ""}`), prototype/mass assignment, `$where` or regex DoS. Check whether the parser accepts objects where a string is expected.
- GraphQL/SQL: injection through filter arguments, aliases and batch parameters; authorization may vary per query.
- Use only enough data to prove the issue; read a constant (`SELECT 1`, version) rather than dumping rows. Never modify or delete data.
- Out-of-band and stacked queries need explicit approval; do not attempt them by default.

Evidence:
- Positive: paired true/false requests returning distinct, repeatable responses or a controlled time delta (use short delays, e.g. 2s, once).
- Negative control: a benign value and a properly escaped or parameterized request return the normal result, and a false condition behaves like a normal miss.
- Save raw requests/responses and a minimal reproduction command; note the affected parameter, injection context and DB engine if known.

Common false positives:
- Input reflected into an error message without reaching the query; show the parse or syntax change.
- A generic 500 from input validation; confirm a baseline control response and server-side query error.
- Boolean differences caused by caching or pagination; repeat in both orders.

Severity: unauthenticated SQLi with data access is critical; authenticated or limited read is high; blind injection with clear timing proof is high. Note required privileges and any data exposed.
