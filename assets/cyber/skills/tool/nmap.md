---
name: nmap
description: Nmap syntax for scoped service discovery, safe rate limits and output options
category: tool
tags: nmap, ports, scanning, service-detection, tool
triggers: nmap, port scan, service scan, ports, discovery, banner, nmap syntax
---

# Nmap

Check `nmap --version` and confirm every target is inside the engagement scope before running. Prefer a small targeted scan over full exploitation scripts.

Safe baseline:
- `nmap -sT -sV -Pn -n -p 80,443 --max-rate 50 --host-timeout 2m -oN scan.txt HOST`
- Top ports: `nmap -sT -sV -Pn --top-ports 200 --max-rate 100 --host-timeout 5m -oX scan.xml HOST`
- Unprivileged/rootless container: use `-sT` (TCP connect). `-sS` (SYN) and OS detection `-O` need raw socket privileges and may fail.
- Speed: `-T2` or `-T3`; avoid `-T4`/`-T5`, `--min-rate` and wide `-p-` unless the engagement explicitly allows load. Respect per-host rate and time budgets.
- Service/version: `-sV --version-light` is faster; `-sC` runs default safe scripts; `--script vuln` can be intrusive and noisy, ask before running it and never use `-A` by default.
- Output: `-oN` text, `-oX` XML, `-oG` grepable (or `-oA name` for all); `-v` for progress.
- Host discovery may be blocked; `-Pn` treats hosts as up, so verify ports directly.
- Never scan hosts or ports outside scope, and resolve hostnames only through allowed DNS/scope gate.

Reading results: distinguish open, closed and filtered; a filtered port is not proof the service is absent. Include service/version evidence and scan timestamps/options in the finding.
