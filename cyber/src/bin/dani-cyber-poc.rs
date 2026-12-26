use std::process::ExitCode;

use clap::Parser;
use dani_cyber::{finish, poc};

fn main() -> ExitCode {
    let args = poc::Args::parse();
    finish(poc::run(&args), args.net.json)
}
