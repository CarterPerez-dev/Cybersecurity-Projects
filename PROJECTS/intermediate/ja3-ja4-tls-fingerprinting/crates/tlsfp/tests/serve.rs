// ©AngelaMos | 2026
// serve.rs

//! The dashboard server as an operator runs it, up to and including ctrl-c.
//!
//! Each test starts the real binary on a free loopback port. The deadlines only
//! bound how long a failure takes to show, because a server that works is done
//! long before them.

mod common;

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use common::{capture, path_str, project_file, protect, runs_as_root, set_mode};
use rusqlite::Connection;
use rustix::process::{Pid, Signal, kill_process};
use tempfile::TempDir;
use tlsfp_core::{FingerprintEvent, StreamEvent};
use tlsfp_intel::IntelStore;

const DEADLINE: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(20);

struct Server {
    child: Child,
    address: String,
    said_at_the_start: String,
    /// Everything it logged after it was up, once it has ended.
    log: Receiver<String>,
    db: PathBuf,
    dir: TempDir,
}

impl Server {
    /// Starts replaying a capture for ever, with this pause after each event.
    fn replay(interval_ms: &str) -> Self {
        let capture = capture("tls-alpn-h2.pcap");
        Self::start(&["--loop", "--replay", &capture, "--interval-ms", interval_ms])
    }

    fn start(args: &[&str]) -> Self {
        Self::start_in(TempDir::new().unwrap(), args)
    }

    fn start_in(dir: TempDir, args: &[&str]) -> Self {
        let db = dir.path().join("intel.db");
        let mut command = Command::new(env!("CARGO_BIN_EXE_tlsfp"));
        command
            .args(["serve", "127.0.0.1:0"])
            .args(args)
            .args(["--db", path_str(&db)]);
        Self::run(command, dir)
    }

    /// Starts what a container of the production image starts, with a folder of
    /// this test for its volume. The user of the image has no home folder.
    fn of_the_image() -> Self {
        let dockerfile = project_file("infra/docker/tlsfp.prod.dockerfile");
        let dockerfile = std::fs::read_to_string(dockerfile).unwrap();
        let default = dockerfile
            .lines()
            .find_map(|line| line.strip_prefix("CMD "));
        let args: Vec<String> = serde_json::from_str(default.unwrap()).unwrap();
        let dir = TempDir::new().unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_tlsfp"));
        command
            .args(args.iter().map(|arg| {
                arg.replace("0.0.0.0:8080", "127.0.0.1:0")
                    .replace("/data", path_str(dir.path()))
            }))
            .env("HOME", "/dev/null")
            .env_remove("XDG_DATA_HOME");
        Self::run(command, dir)
    }

    /// Runs a command that starts the server with its database in this folder,
    /// and waits until it is up.
    fn run(mut command: Command, dir: TempDir) -> Self {
        let mut child = command
            .env("NO_COLOR", "1")
            .stderr(Stdio::piped())
            .spawn()
            .expect("starting the server");
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        let mut said = String::new();
        let address = loop {
            let line = said.len();
            assert_ne!(stderr.read_line(&mut said).unwrap(), 0, "it died: {said}");
            if let Some((_, address)) = said[line..].split_once("listening on http://") {
                break address.split_whitespace().next().unwrap().to_owned();
            }
        };
        // A server that logs into a full pipe stands still, so somebody has to
        // read along.
        let (sender, log) = channel();
        thread::spawn(move || {
            let mut rest = String::new();
            stderr.read_to_string(&mut rest).unwrap();
            let _ = sender.send(rest);
        });
        Self {
            child,
            address,
            said_at_the_start: said,
            log,
            db: dir.path().join("intel.db"),
            dir,
        }
    }

    fn get(&self, path: &str) -> BufReader<TcpStream> {
        let mut socket = TcpStream::connect(&self.address).unwrap();
        socket.set_read_timeout(Some(DEADLINE)).unwrap();
        write!(socket, "GET {path} HTTP/1.0\r\nHost: x\r\n\r\n").unwrap();
        BufReader::new(socket)
    }

    /// The status line of an answer, and what it says.
    fn page(&self, path: &str) -> (String, String) {
        let mut answer = String::new();
        self.get(path).read_to_string(&mut answer).unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        (head.lines().next().unwrap().to_owned(), body.to_owned())
    }

    /// Opens the event stream like a browser tab and waits for its first event.
    fn watch(&self) -> BufReader<TcpStream> {
        let mut tab = self.get("/api/stream");
        next_event(&mut tab);
        tab
    }

    /// Waits until the replay has recorded its first event, which is when it
    /// pauses.
    fn wait_for_the_first_event(&self) {
        let started = Instant::now();
        loop {
            let mut stats = String::new();
            self.get("/api/stats").read_to_string(&mut stats).unwrap();
            if !stats.contains("\"alert_total\":0") {
                return;
            }
            assert!(started.elapsed() < DEADLINE, "nothing was replayed");
            thread::sleep(POLL_INTERVAL);
        }
    }

    /// Presses ctrl-c once and waits for the process to end.
    fn interrupt(&mut self) -> Option<ExitStatus> {
        self.end_with(Signal::INT)
    }

    /// Sends the process this signal once and waits for it to end.
    fn end_with(&mut self, signal: Signal) -> Option<ExitStatus> {
        kill_process(Pid::from_child(&self.child), signal).unwrap();
        let sent = Instant::now();
        while sent.elapsed() < DEADLINE {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Some(status);
            }
            thread::sleep(POLL_INTERVAL);
        }
        None
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        set_mode(self.dir.path(), 0o755);
    }
}

fn next_event(tab: &mut BufReader<TcpStream>) -> String {
    let started = Instant::now();
    let mut line = String::new();
    while !line.starts_with("data: ") {
        assert!(started.elapsed() < DEADLINE, "nothing but keep-alives");
        line.clear();
        assert_ne!(tab.read_line(&mut line).unwrap(), 0, "the stream ended");
    }
    line
}

#[test]
fn a_dashboard_says_that_its_feeds_are_those_of_another_version() {
    if runs_as_root() {
        return;
    }
    for is_outdated in [false, true] {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("intel.db");
        IntelStore::open(&db).unwrap().seed_bundled().unwrap();
        if is_outdated {
            let update = "UPDATE intel_source SET checksum = 'another'";
            Connection::open(&db).unwrap().execute(update, []).unwrap();
        }
        protect(&db);
        let server = Server::start_in(dir, &[]);
        let (status, answer) = server.page("/api/stats");
        assert!(status.contains("200"), "{status}: {answer}");
        assert!(answer.contains("abuse.ch SSLBL"), "{answer}");
        let start = &server.said_at_the_start;
        let warns = start.contains("WARN") && start.contains("another version of tlsfp");
        assert_eq!(warns, is_outdated, "{start}");
    }
}

#[test]
fn a_replay_into_a_write_protected_database_does_not_start() {
    if runs_as_root() {
        return;
    }
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("intel.db");
    drop(IntelStore::open(&db).unwrap());
    protect(&db);
    let mut server = Command::new(env!("CARGO_BIN_EXE_tlsfp"))
        .args(["serve", "127.0.0.1:0", "--db", path_str(&db)])
        .args(["--replay", &capture("tls-alpn-h2.pcap")])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = String::new();
    for line in BufReader::new(server.stderr.take().unwrap()).lines() {
        said += &line.unwrap();
        if said.contains("listening on") {
            server.kill().unwrap();
        }
    }
    assert!(!said.contains("listening on"), "{said}");
    assert!(said.contains("write-protected"), "{said}");
    assert_eq!(server.wait().unwrap().code(), Some(1));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn a_dashboard_says_why_it_can_no_longer_read_its_database() {
    if runs_as_root() {
        return;
    }
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("intel.db");
    drop(IntelStore::open(&db).unwrap());
    protect(&db);
    let server = Server::start_in(dir, &[]);
    let file = File::open(&server.db).unwrap();
    file.set_modified(SystemTime::UNIX_EPOCH).unwrap();
    set_mode(&server.db, 0o000);
    let (status, answer) = server.page("/api/stats");
    assert!(status.contains("500"), "{status}: {answer}");
    assert!(answer.contains("unable to open"), "{answer}");
}

#[test]
fn a_dashboard_shows_the_alerts_of_a_sensor_that_starts_later() {
    if runs_as_root() {
        return;
    }
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("intel.db");
    drop(IntelStore::open(&db).unwrap());
    protect(&db);
    protect(dir.path());
    let server = Server::start_in(dir, &[]);
    let mut tab = server.get("/api/stream");
    let mut subscribed = String::new();
    tab.read_line(&mut subscribed).unwrap();
    assert!(subscribed.contains("200"), "{subscribed}");

    set_mode(server.dir.path(), 0o755);
    set_mode(&server.db, 0o644);
    let mut sensor = IntelStore::open(&server.db).unwrap();
    protect(&server.db);
    protect(server.dir.path());
    let syn = FingerprintEvent {
        ts_nanos: 1_000_000_000,
        src: "10.0.0.7:40000".parse().unwrap(),
        dst: "203.0.113.9:443".parse().unwrap(),
        event: StreamEvent::TcpSyn {
            ja4t: "64240_2-1-3-1-1-4_1460_8".into(),
        },
    };
    assert_eq!(sensor.detect(&syn).unwrap().len(), 1);
    let alert = next_event(&mut tab);
    assert!(alert.contains("10.0.0.7"), "{alert}");
}

#[test]
fn ctrl_c_stops_the_server_while_a_dashboard_is_open() {
    let mut server = Server::replay("20");
    let _tab = server.watch();
    let status = server.interrupt().expect("the open tab kept it running");
    assert!(status.success(), "{status}");
}

#[test]
fn ctrl_c_does_not_wait_for_the_pause_between_replayed_events() {
    const ONE_HOUR: &str = "3600000";
    let mut server = Server::replay(ONE_HOUR);
    server.wait_for_the_first_event();
    let status = server.interrupt().expect("the pause kept it running");
    assert!(status.success(), "{status}");
}

/// This is the signal `docker stop` sends. Whoever does not listen for it is
/// killed, in a container only after ten seconds.
#[test]
fn a_request_to_terminate_ends_the_server_like_ctrl_c() {
    let mut server = Server::replay("20");
    let _tab = server.watch();
    let status = server.end_with(Signal::TERM).expect("it was ignored");
    assert!(status.success(), "{status}");
    let log = server.log.recv().unwrap();
    assert!(log.contains("shutting down the dashboard"), "{log}");
}

#[test]
fn the_image_serves_the_database_of_its_volume() {
    let server = Server::of_the_image();
    let (status, answer) = server.page("/api/stats");
    assert!(status.contains("200"), "{status}: {answer}");
    assert!(server.db.is_file());
}

/// The binary comes without the dashboard, which is built from another folder of
/// the repository. A blank page would leave the reader to find that out.
#[test]
fn a_dashboard_that_was_never_built_says_how_to_build_it() {
    let mut server = Server::start(&["--web", "nowhere/dist"]);
    for path in ["/", "/scope", "/intel"] {
        let (_, page) = server.page(path);
        for part in ["nowhere/dist", "pnpm build", "--web"] {
            assert!(page.contains(part), "{path} answers without {part}: {page}");
        }
    }
    let (status, health) = server.page("/api/health");
    assert!(status.contains("200"), "{status}");
    assert_eq!(health, r#"{"status":"ok"}"#);

    server.interrupt().expect("the server ends");
    let log = server.log.recv().unwrap();
    assert!(
        log.contains("WARN") && log.contains("nowhere/dist"),
        "{log}"
    );
}

#[test]
fn every_page_of_a_built_dashboard_is_its_index() {
    let web = TempDir::new().unwrap();
    std::fs::write(web.path().join("index.html"), "<h1>the dashboard</h1>").unwrap();
    let mut server = Server::start(&["--web", path_str(web.path())]);
    for path in ["/", "/scope", "/intel"] {
        let (status, page) = server.page(path);
        assert_eq!(page, "<h1>the dashboard</h1>", "{path}: {status}");
    }
    server.interrupt().expect("the server ends");
    let log = server.log.recv().unwrap();
    assert!(!log.contains("WARN"), "{log}");
}

/// The stream carries on when detections are lost, so the log is the only place
/// that can say so.
#[test]
fn detections_the_store_refuses_are_logged() {
    let mut server = Server::replay("20");
    server.wait_for_the_first_event();
    let db = Connection::open(&server.db).unwrap();
    db.busy_timeout(DEADLINE).unwrap();
    db.execute_batch("DROP TABLE observation").unwrap();

    let mut tab = server.watch();
    next_event(&mut tab);
    drop(tab);
    server.interrupt().expect("the server ends");

    let log = server.log.recv().unwrap();
    assert!(log.contains("detection failed"), "{log}");
}
