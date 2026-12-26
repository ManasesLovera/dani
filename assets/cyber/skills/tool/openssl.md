---
name: openssl
description: OpenSSL s_client and x509 commands for TLS handshakes, certs and protocols
category: tool
tags: openssl, tls, s_client, x509, certificate, tool
triggers: openssl, s_client, x509, certificate, handshake, tls version, cipher
---

# OpenSSL

Check `openssl version`. Use `timeout` around handshakes so stalled services do not hang the run.

Handshake/certificate:
- `timeout 10 openssl s_client -connect HOST:443 -servername HOST -showcerts </dev/null`
- Chain summary: `timeout 10 openssl s_client -connect HOST:443 -servername HOST </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName`
- Verify against a CA file: `-CAfile ca.pem -verify_return_error`; check mismatch diagnostics.
- Save the leaf: add `-showcerts`, split the PEM blocks, then `openssl x509 -in leaf.pem -noout -text`.

Protocol/cipher probes (expect failures for old versions, note output):
- `timeout 10 openssl s_client -connect HOST:443 -servername HOST -tls1_2 </dev/null` and `-tls1_3`.
- `timeout 10 openssl s_client -connect HOST:443 -servername HOST -tls1_1 </dev/null` (should fail on modern servers).
- `-cipher 'HIGH:!aNULL:!MD5'` or specific weak suites to test accepted ciphers; avoid denial-of-service or repeated negotiation loops.

Other services:
- `-starttls smtp|imap|pop3|ftp` for mail/FTP; check `openssl s_client -help` for supported protocols.
- Database TLS must be verified with the database client or protocol handshake where OpenSSL STARTTLS is unsupported.

Notes: always set `-servername` for virtual hosting/SNI. Do not copy private keys into notes. Record the exact command and output snippet as evidence.
