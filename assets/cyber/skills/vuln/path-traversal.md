---
name: path-traversal
description: Path traversal, local file read and archive extraction escapes
category: vuln
tags: traversal, lfi, path-traversal, file-read, zip-slip, owasp-a01
triggers: path traversal, directory traversal, lfi, file read, ../, archive extraction, zip slip
---

# Path traversal and file read

Goal: show user input controls a path and can leave the intended directory.

Checklist:
- Find inputs used in file operations: download, preview, template/include, locale, attachment, log viewer, avatar, backup, upload destination, unzip/untar.
- Source: `join` with user input, `canonicalize` missing or applied after reading, string checks (only `../`), `Path::starts_with` without normalization, symlink following.
- Test with encoded forms: `../`, `..%2f`, `%2e%2e/`, double encoding, backslashes, UTF-8 overlong sequences, null bytes, absolute paths, `/proc/self/...` (Linux).
- Read only benign files to prove access: `/etc/hostname`, a test file you created, a README. Do not read shadow, keys, tokens or personal data; report the capability and note what would be reachable.
- Archives: check Zip Slip (entry names with `..` or absolute path) and symlink entries during extraction; test in a temp dir on an owned machine.
- Windows targets: drive letters, UNC paths, ADS and case folding.

Evidence:
- Positive: request with a traversal path returns a known file outside the root or an error clearly showing it was attempted.
- Negative control: a normal in-root path succeeds, and a nonexistent traversal path fails without leaking content.
- Record the parameter, encoding that worked and the sandbox user/permissions.

Common false positives:
- Path input restricted to an allowlist that maps names to files; confirm arbitrary names are rejected.
- Served file is already public via another route; impact is only what is newly reachable.

Severity: unauthenticated read of sensitive files is high/critical; read of non-sensitive files is low/medium. Prefer showing reachability of a sensitive path without exfiltrating its contents.
