---
name: go
description: Go stack: net/http, Gin/Echo, database/sql, templates, gosec and Go modules
category: stack
tags: go, golang, gin, echo, net-http, gosec, gorilla, stack
triggers: go, golang, gin, echo, chi, gorilla, net/http, gorm, sqlx, gosec, module
---

# Go stack audit

Where to look:
- Handlers and middleware: `net/http`, Gin/Echo/Chi/Fiber routes, auth middleware coverage, path params, `http.Error` details, panic recovery, timeouts on server and client.
- Injection: `database/sql` with `fmt.Sprintf` queries, `gorm` raw/`Where` with user strings, `exec.Command("sh","-c", ...)`, `text/template` with user templates; `html/template` is contextual but `template.HTML` bypasses escaping.
- Files/paths: `filepath.Join` with user input, `http.FileServer`/`http.ServeFile` traversal, archive (`archive/zip`, `archive/tar`) extraction, `os.Open` symlink.
- Network/SSRF: `http.Get(userURL)`, custom clients without timeout, redirect policy, proxy env, `net.Dial` with user-supplied host/port.
- Concurrency/DoS: goroutine leaks, unbounded `io.ReadAll`, missing `http.MaxBytesReader`, decompression bombs, regexp DoS.
- Auth/crypto: JWT library validation (`alg` pinned), `math/rand` for tokens, TLS `InsecureSkipVerify`, plaintext comparisons, password hashing (`bcrypt`/`argon2`), cookie flags.
- Deserialization: `encoding/gob`, `encoding/xml` (Go XML decoder is safer but watch external entities), `yaml.v2/v3`, `protobuf` field confusion.
- Modules: `go.mod`/`go.sum` pinned versions, `replace` directives, `go:generate`/cgo, `govulncheck` (reachability-aware), `osv-scanner`.

Commands:
- `govulncheck ./...` or `osv-scanner scan source -r .`; `gosec ./...` if installed.
- `grep -rn "InsecureSkipVerify\\|exec.Command\\|fmt.Sprintf" --include=*.go .`.

Evidence: file:line and call path; note handler authentication and whether the route is reachable from outside.
