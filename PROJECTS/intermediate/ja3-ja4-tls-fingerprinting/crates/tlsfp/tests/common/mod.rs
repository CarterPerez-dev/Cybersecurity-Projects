// ©AngelaMos | 2026
// mod.rs

//! Running the real binary the way a user does, and making captures for it.
//!
//! Each integration test binary links this module on its own, so a helper one
//! of them does not call would read as dead code there.
#![allow(dead_code)]

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The magic number of a little endian pcap file with microsecond timestamps.
const PCAP_MAGIC: u32 = 0xa1b2_c3d4;
const PCAP_VERSION: u32 = 0x0004_0002;
const PCAP_SNAPLEN: u32 = 0x0004_0000;
const LINKTYPE_ETHERNET: u32 = 1;

/// A capture from the vendored corpus.
pub fn capture(name: &str) -> String {
    path_str(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/pcap")).to_owned()
        + "/"
        + name
}

pub fn path_str(path: &Path) -> &str {
    path.to_str().expect("test paths are UTF-8")
}

/// A file of the project, from its top folder.
pub fn project_file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(name)
}

pub fn runs_as_root() -> bool {
    rustix::process::geteuid().is_root()
}

pub fn protect(path: &Path) {
    let mode = path.metadata().unwrap().permissions().mode();
    set_mode(path, mode & !0o222);
}

pub fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// Where this machine has a command, if it has it.
pub fn installed(command: &str) -> Option<PathBuf> {
    let runs = |file: &PathBuf| {
        file.metadata()
            .is_ok_and(|data| data.is_file() && data.permissions().mode() & 0o111 != 0)
    };
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|folder| folder.join(command))
        .find(runs)
}

pub fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tlsfp"))
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("running the tlsfp binary")
}

/// Runs a command that has to succeed and returns what it printed.
pub fn text(args: &[&str]) -> String {
    let output = run(args);
    assert!(
        output.status.success(),
        "{args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("output is UTF-8")
}

pub fn json(args: &[&str]) -> serde_json::Value {
    serde_json::from_str(&text(args)).expect("output is valid JSON")
}

/// Writes Ethernet frames to a pcap file, one millisecond apart. Of each frame
/// the file keeps at most `snap_length` bytes, along with its true length.
pub fn write_pcap(path: &Path, frames: &[Vec<u8>], snap_length: usize) {
    let word = |value: usize| u32::try_from(value).unwrap().to_le_bytes();
    let mut out = Vec::new();
    for field in [
        PCAP_MAGIC,
        PCAP_VERSION,
        0,
        0,
        PCAP_SNAPLEN,
        LINKTYPE_ETHERNET,
    ] {
        out.extend_from_slice(&field.to_le_bytes());
    }
    for (index, frame) in frames.iter().enumerate() {
        let kept = &frame[..frame.len().min(snap_length)];
        let (seconds, micros) = (index / 1_000, index % 1_000 * 1_000);
        for field in [seconds, micros, kept.len(), frame.len()] {
            out.extend_from_slice(&word(field));
        }
        out.extend_from_slice(kept);
    }
    std::fs::write(path, out).expect("writing a capture");
}
