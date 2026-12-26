# Security assessment report

## Executive summary

- Engagement: acme-web
- Mode: blackbox
- Target/scope: allowed hosts app.acme.test, 10.0.0.0/24; target URLs https://app.acme.test/login; excluded hosts admin.acme.test
- Assessment period: 2026-12-01T09:00:00+00:00 to 2026-12-01T10:00:05+00:00
- Findings: 4 total (1 validated, 1 confirmed, 1 suspected, 1 false positive)
- Active findings by effective severity: critical 0, high 1, medium 1, low 0, info 0, none 0, unknown 0
- Suspected findings by effective severity: critical 1, high 0, medium 0, low 0, info 0, none 0, unknown 0
- Suppressions: 0 active accepted risk(s), 0 proposed, 0 expired, 0 rejected, 0 revoked
- Coverage: 3 recorded cells, 1 tested, 0 suppressed (accepted risk), 2 not covered
- Evidence references: 6

## Scope and methodology

### Authorized scope

- Engagement id: acme-web
- Engagement name: Acme web
- Mode: blackbox
- Scenario: Not recorded.
- Allowed hosts: app.acme.test, 10.0.0.0/24
- Allowed domains: Not recorded.
- Excluded hosts: admin.acme.test
- Ports: 80, 443, 8000
- Allowed paths: /api/*, /login
- Allowed methods: GET, POST
- Target URLs: https://app.acme.test/login
- Max rate (requests per second): 5
- Max concurrency: 2
- Max time: 3600s
- Max host time: unlimited
- Max requests: 100
- Max tool calls: 50
- Max tokens: unlimited
- Max burst: unlimited
- Jitter (ms): unlimited

### Methodology

Findings and coverage are taken only from the engagement working data in this report; the export runs offline and makes no network requests. A finding is `suspected` until `validate_finding` replays its PoC and negative control in fresh sandboxes: a passing replay sets `validated`; `confirmed` means recorded without a current passing replay; `false-positive` findings are excluded from active findings. A proof whose scripts or evidence changed since the replay is demoted to `confirmed` before export. Exported text is redacted for credentials, secrets and personal data; evidence files are linked by path and not inlined.

## Findings

### Confirmed findings

### F-001: SQL injection in login

- Status: validated
- Class: sql-injection
- Severity: high
- Effective severity: high
- Confidence: high
- Target: https://app.acme.test
- Endpoint: /login
- Parameter: user
- CVSS vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
- CVSS score: 9.8
- PoC: pocs/f001.sh
- Negative control: pocs/f001-control.sh
- Created at: 2026-12-01T09:00:00+00:00
- Updated at: 2026-12-01T10:00:05+00:00

#### Description

```text
Union-based injection; contact [redacted:email] with token abc.
```

#### Impact

```text
Attacker reads any account row; password=[redacted]
```

#### Assumptions

```text
No WAF in front of the login endpoint.
```

#### Counterevidence

```text
Rate limiting slows guessing but does not stop SQLi.
```

#### Reproduction steps

```text
1. POST /login with user=' OR 1=1--
```

#### Expected result

```text
LEAKED
```

#### Negative control

- Description: Inert payload must render the login page.
- Script: pocs/f001-control.sh
- Expected: clean
- Result: passed

#### Validation

- Run ID: V-001
- Verdict: passed
- Positive check: passed (exit code: 0)
  - Output: runs/V-001/positive.txt
  - Script SHA-256: 80dd060dbdaf6a828ca0996bcbd6bd09a9c71ff4f5f31244ce84f6a5a668d100
  - Started at: 2026-12-01T10:00:00+00:00
  - Finished at: 2026-12-01T10:00:01+00:00
- Negative control check: passed (exit code: 0)
  - Output: runs/V-001/negative.txt
  - Script SHA-256: 038c198a13c85a2fb7313594dcc6a7ca840c229c0ea35edff1982a1df8958d74
  - Started at: 2026-12-01T10:00:02+00:00
  - Finished at: 2026-12-01T10:00:03+00:00

#### Evidence

- evidence/F-001/request.txt

#### Fix guidance

```text
Use bound parameters in the login query.
```

#### Verification steps

1. Apply the fix guidance above to the affected component.
2. Re-run the reproduction steps or the PoC `pocs/f001.sh`; the issue is fixed when `LEAKED` no longer appears.
3. Re-run the negative control `pocs/f001-control.sh`; it must still produce `clean` so the test is known to reach the target.
4. Record a fresh validation replay with validate_finding; if the PoC no longer passes, the finding can be marked false-positive.

#### References

- https://owasp.org/sqli

### F-002: Missing CSP header

- Status: confirmed
- Class: security-misconfiguration
- Severity: medium
- Effective severity: medium
- Confidence: Not recorded.
- Target: https://app.acme.test
- Endpoint: /
- Parameter: Not recorded.
- Duplicate of: F-001
- CVSS vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N
- CVSS score: 4.3
- PoC: Not recorded.
- Negative control: Not recorded.
- Created at: 2026-12-01T09:05:00+00:00
- Updated at: 2026-12-01T09:10:00+00:00

#### Description

```text
No Content-Security-Policy header.
```

#### Impact

Not recorded.

#### Assumptions

Not recorded.

#### Counterevidence

Not recorded.

#### Reproduction steps

Not recorded.

#### Expected result

Not recorded.

#### Negative control

- Description: Not recorded.
- Script: Not recorded.
- Expected: Not recorded.
- Result: not replayed (no validation record)

#### Validation

No validation record.

#### Evidence

Not recorded.

#### Fix guidance

Not recorded.

#### Verification steps

1. Apply the fix guidance above to the affected component.
2. Re-run the reproduction steps or the PoC; the issue is fixed when the recorded expected result no longer appears.
3. Re-run the negative control; it must still produce its recorded expected result so the test is known to reach the target.
4. Record a fresh validation replay with validate_finding; if the PoC no longer passes, the finding can be marked false-positive.

#### References

Not recorded.

### Suspected findings (not validated)

### F-003: Reflected XSS in search

- Status: suspected
- Class: xss
- Severity: moderate
- Effective severity: critical
- Confidence: Not recorded.
- Target: https://app.acme.test
- Endpoint: /search
- Parameter: q
- CVSS vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
- CVSS score: 9.8 (computed from vector)
- PoC: Not recorded.
- Negative control: Not recorded.
- Created at: 2026-12-01T09:15:00+00:00
- Updated at: 2026-12-01T09:20:00+00:00

#### Description

```text
Search reflects q unencoded; token=[redacted] in response.
```

#### Impact

Not recorded.

#### Assumptions

```text
User content is rendered as HTML.
```

#### Counterevidence

Not recorded.

#### Reproduction steps

Not recorded.

#### Expected result

Not recorded.

#### Negative control

- Description: Not recorded.
- Script: Not recorded.
- Expected: Not recorded.
- Result: not replayed (no validation record)

#### Validation

No validation record.

#### Evidence

- evidence/F-003/search.txt

#### Fix guidance

Not recorded.

#### Verification steps

1. Apply the fix guidance above to the affected component.
2. Re-run the reproduction steps or the PoC; the issue is fixed when the recorded expected result no longer appears.
3. Re-run the negative control; it must still produce its recorded expected result so the test is known to reach the target.
4. Record a fresh validation replay with validate_finding; if the PoC no longer passes, the finding can be marked false-positive.

#### References

Not recorded.

### False positives

### F-004: SSRF through redirect

- Status: false-positive
- Class: ssrf
- Severity: low
- Effective severity: low
- Confidence: Not recorded.
- Target: https://app.acme.test
- Endpoint: /fetch
- Parameter: url
- CVSS vector: Not recorded.
- CVSS score: Not recorded.
- PoC: Not recorded.
- Negative control: Not recorded.
- Created at: 2026-12-01T09:25:00+00:00
- Updated at: 2026-12-01T09:30:00+00:00

#### Description

```text
Tested and rejected by the URL allowlist.
```

#### Impact

Not recorded.

#### Assumptions

Not recorded.

#### Counterevidence

Not recorded.

#### Reproduction steps

Not recorded.

#### Expected result

Not recorded.

#### Negative control

- Description: Not recorded.
- Script: Not recorded.
- Expected: Not recorded.
- Result: not replayed (no validation record)

#### Validation

No validation record.

#### Evidence

Not recorded.

#### Fix guidance

Not recorded.

#### Verification steps

1. Apply the fix guidance above to the affected component.
2. Re-run the reproduction steps or the PoC; the issue is fixed when the recorded expected result no longer appears.
3. Re-run the negative control; it must still produce its recorded expected result so the test is known to reach the target.
4. Record a fresh validation replay with validate_finding; if the PoC no longer passes, the finding can be marked false-positive.

#### References

Not recorded.

## Suppressions and accepted risks

Source annotations (`dani-ignore`, `cyber-safe`) are claims to verify, never suppressors: deterministic built-in rule hits stay reported. Only an operator-accepted, unexpired entry suppresses anything, and accepted risk never removes a finding or changes its status; every finding above keeps its suppression state and justification. Expired, rejected and revoked entries do not suppress anything.

### Active accepted risks (by finding)

None.

### Proposed (pending operator)

None.

### Expired

None.

### Rejected

None.

### Revoked

None.

## Assumptions and counterevidence

### F-001: SQL injection in login

- Assumptions:

```text
No WAF in front of the login endpoint.
```
- Counterevidence:

```text
Rate limiting slows guessing but does not stop SQLi.
```

### F-002: Missing CSP header

- Assumptions: Not recorded.
- Counterevidence: Not recorded.

### F-003: Reflected XSS in search

- Assumptions:

```text
User content is rendered as HTML.
```
- Counterevidence: Not recorded.

### F-004: SSRF through redirect

- Assumptions: Not recorded.
- Counterevidence: Not recorded.

## Not covered

The following coverage ledger cells are not marked `tested` and were not covered. Cells not recorded in the coverage ledger were also not covered. Suppressed (accepted risk) cells and findings are listed apart from untested gaps.

### Suppressed (accepted risk)

None.

### Not tested

| Target | Endpoint | Parameter | Class | Status | Note |
| --- | --- | --- | --- | --- | --- |
| https://app.acme.test | /search | q | xss | skipped | out of time |
| https://app.acme.test | /api/users | - | idor | planned | needs account |

## Limitations and budgets

### Budget counters

- Time spent (seconds): 300
- Requests: 12
- Rate tokens: 12
- Tool calls: 7
- Counters started at (unix): 1767000000
- Counters updated at (unix): 1767000300

### Toolchain

- Checked at: 2026-12-01T09:00:00+00:00
- Environment: sandbox
- Missing tools: nmap, zap

### Limitations

- This report reflects only the engagement working data recorded in the ledger; vulnerabilities not recorded there are not included.
- Suspected findings were not validated by a passing replay and must not be treated as confirmed.
- Coverage marked `tested` is the testing agents' claim; cells absent from the coverage ledger, and cells listed under "Not tested", were not covered.
- Accepted-risk suppressions are listed with their justification in "Suppressions and accepted risks" and never remove a finding or change its status; expired, rejected and revoked entries do not suppress anything, and source annotations are claims to verify, never suppressors.
- Report generation is offline: no network requests or live target checks were made while producing it.
- Evidence files are referenced by path and were not inlined, so the report does not prove their contents beyond the recorded hashes.

## Evidence appendix

Evidence files are linked by path and not inlined.

| File | Referenced by | Status |
| --- | --- | --- |
| evidence/F-001/request.txt | F-001 | present (18 bytes) |
| evidence/F-003/search.txt | F-003 | missing or unusable |
| pocs/f001-control.sh | F-001 | present (21 bytes) |
| pocs/f001.sh | F-001 | present (19 bytes) |
| runs/V-001/negative.txt | F-001 | present (5 bytes) |
| runs/V-001/positive.txt | F-001 | present (6 bytes) |
