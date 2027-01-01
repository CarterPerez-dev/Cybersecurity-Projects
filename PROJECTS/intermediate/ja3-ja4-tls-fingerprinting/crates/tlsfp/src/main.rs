// ©AngelaMos | 2026
// main.rs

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

/// True when a command ended because its output went to a program that has
/// stopped reading, as `head` does once it has seen enough.
fn nobody_is_reading(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|cause| cause.kind() == ErrorKind::BrokenPipe)
}
