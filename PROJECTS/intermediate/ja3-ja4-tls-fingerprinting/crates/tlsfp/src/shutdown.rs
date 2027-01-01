// ©AngelaMos | 2026
// shutdown.rs
//
// How the commands that run until somebody ends them hear about it
//
// The two signals are ctrl-c in a terminal and SIGTERM, which docker stop, systemd,
// and a plain kill send. Until listen has run, either one kills the process on the
// spot, and the first process of a container does not get them at all. So listen has
// to come before a command says that it is up. next returns the exit code a shell
// reports for a process that the signal killed, for a caller that exits at once.
//
// Key exports:
//   ShutdownRequests - listen() starts listening, next() waits for one request
//
// Connects to:
//   cli.rs - the first request drains a live capture, a second one exits
//   serve.rs - one request ends the dashboard

use anyhow::{Context, Result};
use tokio::signal::unix::{Signal, SignalKind, signal};

const KILLED_BY: i32 = 128;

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

    pub async fn next(&mut self) -> i32 {
        let kind = tokio::select! {
            _ = self.interrupt.recv() => SignalKind::interrupt(),
            _ = self.terminate.recv() => SignalKind::terminate(),
        };
        KILLED_BY + kind.as_raw_value()
    }
}
