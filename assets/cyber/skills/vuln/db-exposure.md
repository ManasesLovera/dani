---
name: db-exposure
description: Exposed database and datastore services: reachability, posture and safe checks
category: vuln
tags: database, db-exposure, ports, redis, mongo, postgres, mysql, exposure, elasticsearch
triggers: database exposure, db, port, redis, mongodb, postgres, mysql, elasticsearch, memcached, datastore
---

# Database and datastore exposure

Goal: determine whether a datastore is reachable beyond its intended network and lacks authentication, using non-destructive checks.

Checklist:
- Identify services on scoped hosts/ports: PostgreSQL 5432, MySQL/MariaDB 3306, MongoDB 27017, Redis 6379, Elasticsearch 9200/9300, Memcached 11211, MSSQL 1433, Oracle 1521, CouchDB 5984, Cassandra 9042, Kafka 9092.
- Reachability: TCP connect, banner/version, TLS presence (Postgres STARTTLS? `openssl s_client` support varies), and whether the port is exposed on a public interface.
- Posture checks only: protocol handshake or read-only command that requires no credentials and changes nothing. Examples: Redis `PING`/`INFO server` (never `CONFIG`/`SET`/`FLUSHALL`), Elasticsearch `GET /` and `/_cluster/health` (no writes), MongoDB `hello`/`isMaster` (no database listing), Postgres startup packet to see `AuthenticationSASL`/`trust` requirement (no password guessing), Memcached `version`/`stats` (no keys).
- Do not run credential brute force, dictionary attacks, default password sprays, data dumps, `KEYS *`, or destructive commands. If authentication is required, record that and stop.
- Capture the minimal metadata: service, version, auth required or open, TLS yes/no, host/port.

Evidence:
- Positive: banner/handshake showing the service is reachable and responding without authentication, with a minimal non-mutating command and output.
- Negative control: an out-of-scope or closed port is refused; a service that requires auth returns an auth error rather than data.
- Save output redacted of hostnames/credentials; do not paste data samples or keys.

Common false positives:
- A TCP handshake alone does not prove unauthenticated access; show the protocol response.
- A dev/test instance exposed only to localhost or a private network with no untrusted path; note exposure context.
- Port open but service is a proxy/firewall or requires mutual TLS.

Severity: unauthenticated public datastore exposing data or allowing write is critical/high; exposed requiring auth with weak defaults is medium pending approval to test; reachable-but-authenticated is informational/low. Note data sensitivity and whether writes are possible without performing them.
