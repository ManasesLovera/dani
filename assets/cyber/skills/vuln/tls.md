---
name: tls
description: TLS configuration: protocols, ciphers, certificate chain, hostname and HSTS
category: vuln
tags: tls, ssl, certificate, x509, hsts, crypto, owasp-a02
triggers: tls, ssl, certificate, x509, hsts, cipher, https, starttls, chain, expiry
---

# TLS and certificate configuration

Goal: verify transport security uses current protocols, ciphers and a valid certificate.

Checklist:
- Certificate: hostname/SAN match, chain includes intermediates, trust anchor, expiry and not-before, key type/size (RSA >= 2048, ECDSA P-256+), signature algorithm (no SHA-1/MD5).
- Protocols: TLS 1.2 and 1.3 enabled; TLS 1.0/1.1 and SSLv3 disabled; check each separately.
- Ciphers: no NULL, anonymous, export, RC4, 3DES, CBC-only preference; prefer AEAD (AES-GCM, ChaCha20-Poly1305); forward secrecy (ECDHE).
- Extensions: HSTS on HTTPS (max-age, includeSubDomains, preload), OCSP stapling, ALPN, SNI handling, secure renegotiation (legacy).
- Non-HTTP services: STARTTLS for SMTP/IMAP/POP3/FTP, database TLS modes (Postgres `sslmode`, MySQL `require`), weak internal CA trust, self-signed certs in prod.
- Renewal and monitoring: expiry windows, automation, revocation handling; check all hosts in scope, not only the main domain.

Commands (check `openssl version` and target scope first):
- `openssl s_client -connect HOST:443 -servername HOST -showcerts </dev/null` then `openssl x509 -noout -text -in cert.pem`.
- `openssl s_client -connect HOST:443 -servername HOST -tls1_1 </dev/null` (expect failure) and `-tls1_3`.
- `curl -sS -I https://HOST` and `curl -sS -D - -o /dev/null --max-time 10 https://HOST`.

Evidence:
- Positive: command output showing a weak protocol/cipher accepted, expired or mismatched certificate, or missing HSTS.
- Negative control: a current protocol and matching hostname succeeds; test with `-servername` set correctly so SNI is not the cause.
- Save the exact handshake output and endpoint; do not paste private keys.

Common false positives:
- A self-signed cert in a local/dev fixture; note environment.
- Expiry warnings from clock skew; check UTC dates.
- HSTS missing on plain HTTP; only HTTPS responses matter.

Severity: expired/mismatched cert or TLS 1.0 on an internet-facing login is medium/high; internal self-signed or missing HSTS is low/medium. State exposure and data sensitivity.
