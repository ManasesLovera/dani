use std::process::ExitCode;

use clap::Parser;
use dani_cyber::{finish, probe};

fn main() -> ExitCode {
    let args = probe::Args::parse();
    finish(probe::run(&args), args.net.json)
}
