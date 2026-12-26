---
name: rust
description: Rust and web-stack review: web frameworks, unsafe, SQLx, serde, cargo audit
category: stack
tags: rust, cargo, axum, actix, rocket, sqlx, unsafe, stack
triggers: rust, cargo, axum, actix, rocket, sqlx, diesel, unsafe, rustls, tokio, tower
---

# Rust stack audit

Where to look:
- Web frameworks: Axum/Actix/Rocket/Tower handlers, extractors (`Json`, `Query`, `Path`, `Form`), middleware order, CORS layer, auth extractors, error responses.
- Unsafe: `unsafe` blocks, `transmute`, raw pointers, `slice::from_raw_parts`, FFI (`extern "C"`), `get_unchecked`, `set_len`; check preconditions and `# Safety` docs.
- Exec/injection: `std::process::Command` (`arg` vs shell string), `sh -c`, `sqlx::query`/`query_as` with `format!`, `diesel::sql_query`, raw SQL, `serde_yaml`/`bincode`/`rmp-serde` with untrusted input.
- Files: `Path::join` with user input, `canonicalize` order, symlink following, archive crates (zip/tar) extraction, temp file races (`tempfile` is safer).
- Crypto/auth: `jsonwebtoken` algorithm validation, password hashing (argon2/bcrypt cost), random (`rand::rngs::OsRng` for tokens), constant-time compare, cookie flags in tower-sessions/axum-extra.
- Deserialization: `serde` enums/tag confusion, overly permissive `Value` flows, `Deserialize` on privileged structs (mass assignment).
- Dependencies: `Cargo.toml`/`Cargo.lock`, `cargo audit`, `cargo deny`, git/path deps, `[patch]`, build scripts (`build.rs`) and proc macros; check `Cargo.lock` for multiple versions of security crates.
- Config/runtime: `RUST_LOG` debug leaks, panic backtraces, `unwrap()` on request data, blocking calls in async tasks.

Commands:
- `cargo audit` or `osv-scanner scan source -r .` (offline if needed).
- `semgrep scan --config auto` is remote; prefer local rules or manual grep when source is sensitive.
- `cargo metadata --format-version 1` for dependency graph; review `build.rs` before building untrusted code.

Checklist: input -> handler -> database/shell/file edge; auth extractor applied on every route; state changes protected; error paths do not leak secrets; release profile has overflow checks considered (`overflow-checks`), `panic = "abort"` trade-offs.

Evidence: file:line, data flow, and a local reproduction (unit test or small cargo project) for confirmed issues.
