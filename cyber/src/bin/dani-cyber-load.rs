use std::process::ExitCode;

use clap::Parser;
use dani_cyber::{finish, load};

fn main() -> ExitCode {
    let args = load::Args::parse();
    finish(load::run(&args), args.net.json)
}
