---
name: trivy
description: Trivy syntax for filesystem, image, config and secret scans with JSON output
category: tool
tags: trivy, sca, secrets, misconfig, image, tool
triggers: trivy, vulnerability scan, container scan, image scan, misconfig, filesystem scan
---

# Trivy

Check `trivy --version`; flags have changed between major versions.

Common commands:
- Filesystem (dependencies, secrets, IaC): `trivy fs --scanners vuln,secret,misconfig --format json --output trivy.json .`
- Dependencies only: `trivy fs --scanners vuln --severity HIGH,CRITICAL --format json .`
- Container image: `trivy image --scanners vuln --format json --output trivy-image.json IMAGE`
- IaC/config only: `trivy config --format json --output trivy-config.json .`
- Skip noisy directories: `trivy fs --scanners vuln,secret,misconfig --skip-dirs vendor,node_modules .`
- Offline posture: `trivy fs --offline-scan --scanners vuln,secret,misconfig .`

Caveats:
- The first run downloads the vulnerability DB from the network; in a no-network sandbox use `--offline-scan` with a pre-populated cache (`TRIVY_CACHE_DIR`) and say so if the DB is missing.
- `--offline-scan` avoids API calls for dependency identification but still needs the DB; do not assume network access.
- Results include `Results[].Vulnerabilities[]` (VulnerabilityID, PkgName, InstalledVersion, FixedVersion, Severity) and `Results[].Misconfigurations[]` / `Secrets[]`. Use `jq` to extract package, version, fixed version and target file.
- Trivy checks for newer versions occasionally; `--skip-version-check` and `--skip-db-update` (when cached) keep runs offline and quiet.
- Scanner findings are leads: verify reachability and lockfile version; fixed-version fields indicate remediation.
