use std::process::ExitCode;

use clap::Parser;
use dani_cyber::{discover, finish};

fn main() -> ExitCode {
    let args = discover::Args::parse();
    finish(discover::run(&args), args.net.json)
}
