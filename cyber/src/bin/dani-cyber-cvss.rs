use std::process::ExitCode;

use clap::Parser;
use dani_cyber::{cvss_calc, finish};

fn main() -> ExitCode {
    let args = cvss_calc::Args::parse();
    finish(cvss_calc::run(&args), args.json)
}
