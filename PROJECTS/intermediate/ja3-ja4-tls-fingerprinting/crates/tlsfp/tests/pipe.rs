// ©AngelaMos | 2026
// pipe.rs

//! Output that goes to a program like `head`, which stops reading once it has
//! seen enough. That is what the user asked for, so no command may call it an
//! error. Output that is lost for any other reason still is one.

mod common;

use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Output, Stdio};

use common::{capture, path_str, run, text, write_pcap};
use etherparse::PacketBuilder;
use tempfile::TempDir;

/// The JA3 one of the bundled feeds lists for the trojan TrickBot.
const LISTED: &str = "1aa7bf8b97e540ca5edd75f7b8384bfa";

const LIST: &str = "Application,ja4\nChromium,t13d1516h2_8daaf6152771_02713d6af862\n";

fn run_into(args: &[&str], stdout: impl Into<Stdio>) -> (Output, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_tlsfp"))
        .args(args)
        .env("NO_COLOR", "1")
        .stdout(stdout)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let log = String::from_utf8(output.stderr.clone()).unwrap();
    (output, log)
}

/// The end of a connection to a reader that is gone already.
fn nobody() -> OwnedFd {
    let (reader, writer) = UnixStream::pair().unwrap();
    drop(reader);
    writer.into()
}

/// Every command that prints something, on a database with alerts in it.
fn commands(dir: &TempDir) -> Vec<Vec<String>> {
    let db = path_str(&dir.path().join("intel.db")).to_owned();
    let list = path_str(&dir.path().join("list.csv")).to_owned();
    std::fs::write(&list, LIST).unwrap();
    let session = capture("tls-handshake.pcapng");
    text(&["intel", "seed", "--db", &db]);
    text(&["pcap", &session, "--detect", "--db", &db]);

    let commands = [
        &["pcap", &session][..],
        &["pcap", &session, "--json"],
        &["pcap", &session, "--report"],
        &["pcap", &session, "--report", "--json"],
        &["intel", "seed"],
        &["intel", "import", &list],
        &["intel", "lookup", "ja3", LISTED],
        &["intel", "lookup", "ja3", LISTED, "--json"],
        &["intel", "stats"],
        &["intel", "stats", "--json"],
        &["intel", "alerts"],
        &["intel", "alerts", "--json"],
    ];
    let on_the_database = commands.map(|command| [command, &["--db", &db]].concat());
    on_the_database
        .map(|command| command.into_iter().map(str::to_owned).collect())
        .into()
}

#[test]
fn a_reader_that_stops_reading_ends_a_command_without_an_error() {
    let dir = TempDir::new().unwrap();
    for command in commands(&dir) {
        let args: Vec<&str> = command.iter().map(String::as_str).collect();
        let (output, log) = run_into(&args, nobody());
        assert!(output.status.success(), "{args:?}: {log}");
        assert!(!log.contains("panicked"), "{args:?}: {log}");
    }
}

/// A capture can be larger than anybody wants to wait for. This one ends in a
/// record that makes no sense, so a command that gets there fails.
#[test]
fn a_capture_is_not_read_on_for_nobody() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("long.pcap");
    let syns: Vec<Vec<u8>> = (1..=500)
        .map(|port| {
            let mut syn = Vec::new();
            PacketBuilder::ethernet2([1; 6], [2; 6])
                .ipv4([10, 0, 0, 5], [203, 0, 113, 9], 64)
                .tcp(port, 443, 1, 64_240)
                .syn()
                .write(&mut syn, &[])
                .unwrap();
            syn
        })
        .collect();
    write_pcap(&path, &syns, usize::MAX);
    let mut file = OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(&[0xff; 16]).unwrap();

    let args = ["pcap", path_str(&path)];
    assert!(
        !run(&args).status.success(),
        "nothing is wrong with its end"
    );
    let (output, log) = run_into(&args, nobody());
    assert!(output.status.success(), "{log}");
}

/// Linux has a file that is always full.
#[cfg(target_os = "linux")]
#[test]
fn output_that_cannot_be_written_is_an_error() {
    let dir = TempDir::new().unwrap();
    for command in commands(&dir) {
        let args: Vec<&str> = command.iter().map(String::as_str).collect();
        let full = std::fs::File::create("/dev/full").unwrap();
        let (output, log) = run_into(&args, full);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {log}");
        assert!(log.contains("No space left"), "{args:?}: {log}");
    }
}
