use std::process::ExitCode;

use clap::Parser;
use dani_cyber::{finish, report};

fn main() -> ExitCode {
    let args = report::Args::parse();
    finish(report::run(&args), args.json)
}
