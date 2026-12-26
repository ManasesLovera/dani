---
name: container-os
description: OS and container hardening: users, permissions, services, Dockerfiles, Kubernetes
category: vuln
tags: container, docker, kubernetes, hardening, os, privilege, cis, owasp-a05, k8s
triggers: container, dockerfile, kubernetes, k8s, hardening, host, os, sudo, permissions, image, pod
---

# OS and container hardening

Goal: find configuration that widens compromise beyond what the application needs.

Checklist:
- Host/OS: kernel and key package versions, pending advisories, sshd config (root login, password auth, weak ciphers/MACs), sudo rules, SUID/SGID files, writable system paths, cron/at jobs, systemd units, world-readable secrets, firewall/network exposure, logging and auditd.
- Accounts: password hashes in `/etc/shadow` (never copy), inactive accounts, UID 0 duplicates, empty passwords, authorized_keys, shell configs.
- Containers (Dockerfile): `USER` non-root, pinned base image/digest, minimal packages, no secrets in `ARG`/`ENV`/layers, no `add` of untrusted URLs, healthcheck and read-only filesystem, no `--cap-add` or `privileged`, dropped caps, `no-new-privileges`, seccomp/AppArmor, `--network none` where possible.
- Kubernetes: `runAsNonRoot`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem`, dropped capabilities, hostPath/hostNetwork/hostPID, privileged pods, service account token automount, RBAC wildcards, secrets in Git, NetworkPolicies, ingress TLS.
- Escape indicators: mounted `docker.sock` or container runtime socket, `/proc` and device access, writable hostPath, PID namespace sharing.

Commands:
- `id`, `sudo -n -l 2>/dev/null`, `ss -lntup` or `netstat -lntup`, `ps aux`.
- `find / -xdev -perm -4000 -type f 2>/dev/null` (only in scope).
- `checksec`/`lynis` if installed; read configuration files first.

Evidence:
- Positive: file/config line (e.g. Dockerfile `USER root` or `sudoers` NOPASSWD), with why it is exploitable and what it grants.
- Negative control: counterpart already hardened (e.g. `USER 1000`, dropped caps) shows the check is meaningful.
- Do not dump `/etc/shadow` or private keys; record the permission or path that exposes them.

Common false positives:
- Root inside a rootless user namespace or a heavily restricted container with read-only rootfs, dropped caps and seccomp.
- Development Dockerfiles not used in production; check deployment manifests and image tags.
- A writable path with no path from an untrusted actor; explain the chain.

Severity: privileged host access or public SSH root login is critical/high; container misconfigurations depend on escape primitives; hardening gaps without a reachable attack path are low.
