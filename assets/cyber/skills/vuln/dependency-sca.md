---
name: dependency-sca
description: Dependency and supply-chain risk: SCA, advisories, reachability and false positives
category: vuln
tags: sca, dependencies, supply-chain, osv, cve, owasp-a06, owasp-a03
triggers: dependency, sca, cve, advisory, library version, lockfile, supply chain, npm, cargo, pip, transitive
---

# Dependency and supply-chain analysis

Goal: identify dependencies with known vulnerabilities and decide whether the vulnerable code is reachable.

Checklist:
- Inventory: lockfiles (`Cargo.lock`, `package-lock.json`/`pnpm-lock.yaml`/`yarn.lock`, `go.sum`, `requirements*.txt`/`poetry.lock`/`uv.lock`, `pom.xml`/Gradle, `Gemfile.lock`, `composer.lock`), vendored dirs, container base image packages.
- Scan with OSV-Scanner, Trivy or `cargo audit`/`npm audit`/`pip-audit`; see tool skills for exact syntax. Prefer offline/local data when source is sensitive.
- For each finding record package, installed version, fixed version, advisory id (CVE/GHSA/OSV), severity, and whether it is direct or transitive.
- Reachability: does the app import the vulnerable function/feature? Is the service exposed? Are there compensating controls? Distro backports may show the old version with the fix applied; verify changelogs.
- Supply chain: floating tags, git dependencies, unpinned versions, typosquatting, abandoned packages, install scripts, internal registries, SBOM drift.
- Check both runtime and dev/build dependencies for severity relevance; dev-only issues are usually lower.

Evidence:
- Positive: manifest/lockfile location, package, version, advisory link and reachable call site or exposed feature.
- Negative control: fixed version or non-matching version range is not flagged; verify the scanner result is reproducible from the lockfile.
- Note scanner name/version and database date so the result can be reproduced; deduplicate multiple advisories for one package.

Common false positives:
- Vulnerable package present but only a safe API used; label as suspected with the code reason.
- Advisories for a different ecosystem/product name (npm package with the same name as a C library).
- Version range parsed differently by the scanner; compare with the lockfile and advisory range.
- Distro-patched package backport; verify with the distro advisory.

Severity: base on CVSS/KEV and reachability; unauthenticated remote code in a reachable dependency is critical/high. Do not inflate purely on version presence.
