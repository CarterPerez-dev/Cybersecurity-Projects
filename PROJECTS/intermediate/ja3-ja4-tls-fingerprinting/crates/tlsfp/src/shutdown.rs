// ©AngelaMos | 2026
// shutdown.rs

//! How the commands that run until somebody ends them hear about it.

use anyhow::{Context, Result};
use tokio::signal::unix::{Signal, SignalKind, signal};

/// What a shell adds to the number of the signal that ended a process.
const KILLED_BY: i32 = 128;

/// The two signals that ask the program to end: ctrl-c in a terminal, and the
/// one that `docker stop`, systemd, and a plain `kill` send.
///
/// Until something listens for them, either one kills the process on the spot.
/// The first process of a container does not even get them, and Docker kills it
/// after ten seconds. So this has to exist before the program says that it is
/// running.
pub struct ShutdownRequests {
    interrupt: Signal,
    terminate: Signal,
}

impl ShutdownRequests {
    pub fn listen() -> Result<Self> {
        let on = |kind| signal(kind).context("listening for the signals that end the program");
        Ok(Self {
            interrupt: on(SignalKind::interrupt())?,
            terminate: on(SignalKind::terminate())?,
        })
    }

    /// Waits for the next request, and returns the exit code of a process that
    /// was killed by it.
    pub async fn next(&mut self) -> i32 {
        let kind = tokio::select! {
            _ = self.interrupt.recv() => SignalKind::interrupt(),
            _ = self.terminate.recv() => SignalKind::terminate(),
        };
        KILLED_BY + kind.as_raw_value()
    }
}
