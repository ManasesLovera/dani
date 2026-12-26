---
name: osv-scanner
description: OSV-Scanner syntax for lockfile, directory and container scans (v1 and v2)
category: tool
tags: osv-scanner, osv, sca, dependencies, lockfile, tool
triggers: osv-scanner, osv, lockfile scan, sbom, dependency scan, vulnerability database
---

# OSV-Scanner

Check the major version first: `osv-scanner --version` and `osv-scanner --help` (v2 uses subcommands, v1 accepted `-r` directly).

Commands:
- v2 source scan: `osv-scanner scan source -r . --format json > osv.json`
- v2 single lockfile: `osv-scanner scan source --lockfile Cargo.lock --format json > osv.json`
- v2 container image: `osv-scanner scan image IMAGE --format json > osv-image.json`
- v1 equivalent: `osv-scanner -r . --format json > osv.json`
- Include ignored/gitignored files if needed: `--no-ignore`; check `--help` for exact placement.
- SARIF: `--format sarif` (redirect to a file).

Notes:
- OSV-Scanner resolves lockfiles and queries the OSV API; network may be blocked in the sandbox. If offline, use a pre-fetched OSV database or `trivy`/local `cargo audit` data, and record which source was used.
- Results group by package/ecosystem and include `groups[].ids` (CVE/GHSA/OSV), `packages[].package.name/version`, and `vulnerabilities[].affected[].ranges`.
- Avoid `--licenses` unless asked; license data is noisy for vulnerability triage.
- Limit scope with `-r ./subdir` and explicit lockfiles; do not scan home directories or unrelated repos.
