// ©AngelaMos | 2026
// main.rs
//
// Entry point of the tlsfp binary
//
// Parses the command line, starts the log, and runs the command. A command that ends
// because nobody reads its output any more, as behind | head, counts as a success.
// Any other error of a command is printed to stderr and makes the exit status 1. What
// clap refuses, such as an unknown option or a missing argument, ends with 2 instead.
//
// Connects to:
//   cli.rs - Cli, which holds the arguments and runs the command

mod checks;
mod cli;
mod live;
mod report;
mod serve;
mod shutdown;

use std::io::ErrorKind;

use anyhow::Result;
use clap::Parser;

use crate::cli::Cli;

fn main() -> Result<()> {
    let cli = Cli::parse();
    cli.init_tracing();
    match cli.run() {
        Err(error) if nobody_is_reading(&error) => Ok(()),
        outcome => outcome,
    }
}

fn nobody_is_reading(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|cause| cause.kind() == ErrorKind::BrokenPipe)
}
