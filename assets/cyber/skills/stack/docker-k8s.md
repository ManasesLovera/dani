---
name: docker-k8s
description: Dockerfile, container image and Kubernetes manifest review
category: stack
tags: docker, dockerfile, kubernetes, k8s, container, manifests, helm, stack
triggers: dockerfile, docker, kubernetes, k8s, helm, manifest, container image, compose, pod
---

# Dockerfile and Kubernetes manifests

Dockerfile checklist:
- Base image: pinned tag or digest, official/minimal (distroless, alpine, slim), fresh and updated, no `latest` in production.
- `USER`: non-root numeric UID, no root default; group writable paths limited.
- Secrets: no `ENV`/`ARG`/`RUN` with tokens, keys, passwords; build secrets via BuildKit `--mount=type=secret`; check image history and layers for leaked files.
- `RUN`: pin package versions or clean caches, no `curl ... | sh` from unpinned URLs, no `apt-get upgrade` drift, verify checksums for downloaded binaries.
- Filesystem: `COPY` only needed files, `.dockerignore`, no `.git`/`.env`, `COPY --chown`, read-only rootfs support, no setuid binaries needed.
- Runtime: `EXPOSE` minimal, healthcheck, signal handling (PID 1), no SSH server inside container.
- Compose: `privileged`, `network_mode: host`, mounted `docker.sock`, bind mounts of host sensitive dirs, published ports on `0.0.0.0`.

Kubernetes checklist:
- Pod security: `runAsNonRoot: true`, non-zero `runAsUser`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, seccomp `RuntimeDefault`, no `privileged`, no host namespaces.
- Volumes and mounts: `hostPath`, `hostNetwork`, `hostPID`, `hostIPC`, `docker.sock`, writable secret mounts, service account token automount (`automountServiceAccountToken: false`).
- RBAC: wildcard verbs/resources, `cluster-admin` bindings, default service accounts with permissions, RoleBinding to secrets.
- Secrets/config: Secret values in Git/manifests, plaintext env, missing `secretKeyRef` rotation, ConfigMap injection into templates, imagePullSecrets.
- Network: NetworkPolicies default deny, ingress TLS, permissive egress, exposed NodePorts/LoadBalancers.
- Workload hygiene: resource limits/requests, probes, image pull policy and pinned digest, PodDisruptionBudget, annotations with secrets, Helm values overrides exposing dev settings.

Commands:
- `trivy config .` or `trivy fs --scanners misconfig .`; check `trivy --help` for version.
- Read rendered manifests (`helm template`, `kubectl get -o yaml`) rather than only templates.

Evidence: file:line or rendered manifest location, the effective pod/container spec, and the concrete attack path (e.g. token mount + RBAC wildcard).
