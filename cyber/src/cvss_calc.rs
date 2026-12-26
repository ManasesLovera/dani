//! CVSS v3.0/v3.1/v4.0 vector validation and scoring (no network).

use serde_json::Value;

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

pub fn score(vector: &str) -> Result<Value, String> {
    dani::report::cvss_score(vector)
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
        // 3.0 rounds 10 * 0.92 up in floating point, like FIRST's calculator.
        let old = score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/RC:U").unwrap();
        assert_eq!(old["temporal_score"], 9.3);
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
