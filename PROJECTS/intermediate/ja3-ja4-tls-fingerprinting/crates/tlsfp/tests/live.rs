// ©AngelaMos | 2026
// live.rs
//
// A live capture as a service manager runs it, which ends with a signal and not with
// the last packet
//
// Captures on the loopback interface, sends SIGINT or SIGTERM, and expects status 0
// and the log line that says the capture stopped. The test is ignored unless it is
// asked for, because capturing needs root or CAP_NET_RAW.
//
// Connects to:
//   cli.rs - drains the capture after the first signal and logs what it counted
//   shutdown.rs - listens for the two signals

use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};

use rustix::process::{Pid, Signal, kill_process};

#[test]
#[ignore = "needs CAP_NET_RAW or root: sudo -E cargo test -p tlsfp -- --ignored"]
fn both_ways_to_ask_for_the_end_drain_the_capture_and_count_it() {
    for signal in [Signal::INT, Signal::TERM] {
        let mut sensor = Command::new(env!("CARGO_BIN_EXE_tlsfp"))
            .args(["live", "lo"])
            .env("NO_COLOR", "1")
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stderr = BufReader::new(sensor.stderr.take().unwrap());
        let mut log = String::new();
        while !log.contains("live capture started") {
            assert_ne!(stderr.read_line(&mut log).unwrap(), 0, "it died: {log}");
        }

        kill_process(Pid::from_child(&sensor), signal).unwrap();
        stderr.read_to_string(&mut log).unwrap();
        let status = sensor.wait().unwrap();
        assert!(status.success(), "{signal:?}: {status}");
        assert!(log.contains("live capture stopped"), "{signal:?}: {log}");
    }
}
