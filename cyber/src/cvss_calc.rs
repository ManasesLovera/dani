//! CVSS v3.0/v3.1/v4.0 vector validation and scoring (no network).

use cvss::Cvss;
use serde_json::{Value, json};

use crate::{Failure, Outcome};

#[derive(Debug, clap::Parser)]
#[command(
    name = "dani-cyber-cvss",
    about = "Validate a CVSS 3.0, 3.1 or 4.0 vector and compute its scores"
)]
pub struct Args {
    /// Vector, for example CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H.
    pub vector: String,
    /// Print JSON.
    #[arg(long)]
    pub json: bool,
}

/// CVSS v3 "round up to one decimal".
fn roundup(value: f64) -> f64 {
    let scaled = (value * 100_000.0).round() as i64;
    if scaled % 10_000 == 0 {
        scaled as f64 / 100_000.0
    } else {
        (scaled / 10_000 + 1) as f64 / 10.0
    }
}

/// Temporal multiplier of an E, RL or RC value (specification section 7.4).
fn temporal_weight(metric: &str) -> Option<f64> {
    Some(match metric {
        "E:X" | "E:H" | "RL:X" | "RL:U" | "RC:X" | "RC:C" => 1.0,
        "E:F" | "RL:W" => 0.97,
        "E:P" => 0.94,
        "E:U" => 0.91,
        "RL:T" | "RC:R" => 0.96,
        "RL:O" => 0.95,
        "RC:U" => 0.92,
        _ => return None,
    })
}

pub fn score(vector: &str) -> Result<Value, String> {
    let parsed: Cvss = vector
        .parse()
        .map_err(|err| format!("invalid CVSS vector {vector:?}: {err}"))?;
    Ok(match &parsed {
        Cvss::CvssV30(v3) | Cvss::CvssV31(v3) => {
            // The parser accepts missing base metrics and scores them as 0.
            let present = [
                v3.av.is_some(),
                v3.ac.is_some(),
                v3.pr.is_some(),
                v3.ui.is_some(),
                v3.s.is_some(),
                v3.c.is_some(),
                v3.i.is_some(),
                v3.a.is_some(),
            ];
            if present.contains(&false) {
                return Err(format!(
                    "invalid CVSS vector {vector:?}: all of AV, AC, PR, UI, S, C, I and A are \
                     required"
                ));
            }
            let base = v3.base_score();
            let mut report = json!({
                "version": format!("3.{}", v3.minor_version),
                "vector": parsed.to_string(),
                "base_score": base.value(),
                "severity": base.severity().as_str(),
            });
            let upper = vector.to_ascii_uppercase();
            let weights: Vec<f64> = upper.split('/').filter_map(temporal_weight).collect();
            if !weights.is_empty() {
                let temporal = roundup(base.value() * weights.iter().product::<f64>());
                report["temporal_score"] = json!(temporal);
            }
            let environmental = upper.split('/').any(|metric| {
                let name = metric.split(':').next().unwrap_or_default();
                matches!(name, "CR" | "IR" | "AR") || (name.len() > 1 && name.starts_with('M'))
            });
            if environmental {
                report["environmental_score"] = json!(v3.environmental_score().value());
            }
            report
        }
        Cvss::CvssV40(v4) => {
            json!({
                "version": "4.0",
                "vector": parsed.to_string(),
                "score": v4.score().value(),
                "severity": v4.score().severity().as_str(),
                "nomenclature": v4.nomenclature().to_string(),
            })
        }
        _ => return Err("only CVSS 3.0, 3.1 and 4.0 are supported".to_string()),
    })
}

pub fn run(args: &Args) -> Result<Outcome, Failure> {
    score(&args.vector)
        .map(Outcome::ok)
        .map_err(Failure::Failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_published_vectors() {
        let critical = score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").unwrap();
        assert_eq!(critical["base_score"], 9.8);
        assert_eq!(critical["severity"], "critical");
        assert!(critical.get("temporal_score").is_none());
        let changed = score("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N").unwrap();
        assert_eq!(changed["base_score"], 5.4);
        // 9.8 * 0.91 * 0.95 * 0.92 = 7.795, rounded up.
        let temporal = score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:U").unwrap();
        assert_eq!(temporal["temporal_score"], 7.8);
        let v4 = score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H").unwrap();
        assert_eq!(v4["score"], 10.0);
        assert_eq!(v4["nomenclature"], "CVSS-B");
    }

    #[test]
    fn rejects_incomplete_or_unknown_vectors() {
        for bad in [
            "CVSS:3.1/AV:N",
            "CVSS:4.0/AV:N",
            "AV:N/AC:L/Au:N/C:P/I:P/A:P",
            "nonsense",
        ] {
            assert!(score(bad).is_err(), "{bad}");
        }
    }
}
