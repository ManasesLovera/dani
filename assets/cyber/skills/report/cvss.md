---
name: cvss
description: CVSS guidance: v3.1 base formula and v4.0 vector order, scoring rules
category: report
tags: cvss, scoring, severity, vector, guidance, report
triggers: cvss, score, vector, severity, cvss 3.1, cvss 4.0, rating, impact
---

# CVSS guidance

Always show the vector and score together, and say which version was used. Score only the demonstrated impact; note extra factors in the narrative. Compute with a helper/calculator when available; do not do mental arithmetic.

## CVSS v3.1 (deterministic base score)

Vector order: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (AV, AC, PR, UI, S, C, I, A).

Metric values:
- AV: N 0.85, A 0.62, L 0.55, P 0.2
- AC: L 0.77, H 0.44
- PR (S=U): N 0.85, L 0.62, H 0.27; PR (S=C): N 0.85, L 0.68, H 0.5
- UI: N 0.85, R 0.62
- C/I/A: H 0.56, L 0.22, N 0

Formulas:
- `ISS = 1 - (1 - C) * (1 - I) * (1 - A)`
- Impact: S=U -> `6.42 * ISS`; S=C -> `7.52 * (ISS - 0.029) - 3.25 * (ISS - 0.02)^15`
- Exploitability: `8.22 * AV * AC * PR * UI`
- If Impact <= 0: Base = 0.
- S=U: `Roundup(min(Impact + Exploitability, 10))`; S=C: `Roundup(min(1.08 * (Impact + Exploitability), 10))`
- Roundup: smallest one-decimal value >= input. Reference: `int_input = round(x * 100000); if int_input % 10000 == 0 { int_input / 100000 } else { (floor(int_input / 10000) + 1) / 10 }`.

Severity ranges: None 0.0, Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0.

Scoring practice: PR reflects the attacker's privileges before the attack; S=C when the attack crosses a security scope (e.g. from web user to admin/host). Temporal metrics (`E`, `RL`, `RC`) are optional and must be appended in order.

## CVSS v4.0 (current version)

Use v4.0 when requested or when the report consumer expects it; cite the version. Base vector order is fixed:

`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H`

Optional metrics follow the spec order: Threat `E`, then Environmental (`CR`, `IR`, `AR`, `MAV`, `MAC`, `MAT`, `MPR`, `MUI`, `MVC`, `MVI`, `MVA`, `MSC`, `MSI`, `MSA`), then Supplemental (`S` Safety, `AU` Automatable, `R` Recovery, `V` Value Density, `RE` Vulnerability Response Effort, `U` Provider Urgency). Omit values equal to their default rather than inventing shortcuts.

Nomenclature: `CVSS-B` (base only), `CVSS-BT` (base + threat), `CVSS-BE` (base + environmental), `CVSS-BTE` (all). v4.0 scoring requires the official FIRST calculator/lookup (macro-vector/interpolation), not a hand formula; if no helper is available, state the vector and say the score was not computed. Severity ranges match v3.1 labels.

Do not mix v3.1 and v4.0 metrics in one vector, and do not copy a scanner's base score blindly without checking the vector against the demonstrated impact.
