use std::process::ExitCode;

use clap::Parser;
use dani_cyber::{db, finish};

fn main() -> ExitCode {
    let args = db::Args::parse();
    finish(db::run(&args), args.net.json)
}
