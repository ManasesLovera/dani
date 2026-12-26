//! Markdown and SARIF 2.1.0 export of the engagement ledger (no network).
//!
//! A thin CLI wrapper around `dani::report`, so this helper, the
//! `write_report` tool and `dani cyber report` produce the same documents.

use std::fs;
use std::path::PathBuf;

use dani::report::{Format as ReportFormat, ReportData};
use serde_json::json;

use crate::{Failure, Outcome};

#[derive(Debug, Clone, Copy, PartialEq, clap::ValueEnum)]
pub enum Format {
    Markdown,
    Sarif,
}

#[derive(Debug, clap::Parser)]
#[command(
    name = "dani-cyber-report",
    about = "Export engagement findings to Markdown or SARIF 2.1.0"
)]
pub struct Args {
    #[arg(long, value_enum, default_value = "markdown")]
    pub format: Format,
    /// Folder holding findings.jsonl (default: the project's engagement
    /// folder, or DANI_ENGAGEMENT_DIR inside the sandbox).
    #[arg(long)]
    pub engagement_dir: Option<PathBuf>,
    /// Project folder whose engagement is exported.
    #[arg(long, default_value = ".")]
    pub project: PathBuf,
    /// Write to this file instead of standard output.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Print a JSON summary (with the document when --out is not given).
    #[arg(long)]
    pub json: bool,
}

fn selected(format: Format) -> ReportFormat {
    match format {
        Format::Markdown => ReportFormat::Markdown,
        Format::Sarif => ReportFormat::Sarif,
    }
}

fn export(args: &Args) -> Result<Outcome, String> {
    let dir = args
        .engagement_dir
        .clone()
        .or_else(|| std::env::var_os("DANI_ENGAGEMENT_DIR").map(PathBuf::from))
        .unwrap_or_else(|| dani::engagement::engagement_dir(&args.project));
    // The trusted scope lives in host state, which the sandbox does not
    // mount: a missing trusted engagement is expected here.
    let engagement = dani::scope::Engagement::load_trusted(&args.project)
        .ok()
        .flatten();
    let data = ReportData::load(&dir, engagement)?;
    let document = dani::report::render(&data, selected(args.format))?;
    let counts = dani::report::counts(&data);
    let mut report = json!({"findings": counts.findings, "coverage": counts.coverage});
    let mut text = None;
    match &args.out {
        Some(path) => {
            fs::write(path, document)
                .map_err(|err| format!("cannot write {}: {err}", path.display()))?;
            report["written"] = json!(path.display().to_string());
        }
        None => {
            report["document"] = json!(document);
            text = Some(document);
        }
    }
    Ok(Outcome {
        text,
        ..Outcome::ok(report)
    })
}

pub fn run(args: &Args) -> Result<Outcome, Failure> {
    export(args).map_err(Failure::Failed)
}
