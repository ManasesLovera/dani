use std::process::ExitCode;

use clap::Parser;
use dani_cyber::{finish, ports};

fn main() -> ExitCode {
    let args = ports::Args::parse();
    finish(ports::run(&args), args.net.json)
}
