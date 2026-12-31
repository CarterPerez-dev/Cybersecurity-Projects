// ©AngelaMos | 2026
// server.rs
//
// Tests of the built server on a PostgreSQL database
//
// sqlx::test gives each test a new database with the
// migrations already applied, and Server runs the binary on
// it at a free port until the test ends. Requests go over a
// plain socket, so a test can stop in the middle of one.
// TWINS are two endings that give hello_elf SHA-256 hashes
// with the same first twelve digits. All of these tests are
// ignored unless they are asked for, because they need a
// PostgreSQL server in DATABASE_URL.
//
// Connects to:
//   src/main.rs   - start, health check, shutdown
//   src/routes/   - upload, analysis, health
//   src/db/       - migrations, replace_analysis
//   common/mod.rs - fixture

mod common;

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use common::fixture;
use serde_json::Value;
use sqlx::{ConnectOptions, PgPool};

const PATIENCE: Duration = Duration::from_secs(10);
const RETRY_DELAY: Duration = Duration::from_millis(20);
const UPLOAD_LINE: &str = "POST /api/upload HTTP/1.1\r\n";

const TWINS: [&[u8]; 2] = [b"643549ef76ed", b"bfa9fc47a6dd"];

struct Server {
    process: Child,
    address: String,
}

impl Server {
    fn start(db: &PgPool) -> Self {
        let port = free_port();
        let mut server = Self {
            process: command(db, port).spawn().unwrap(),
            address: format!("127.0.0.1:{port}"),
        };
        let started = Instant::now();
        while TcpStream::connect(&server.address).is_err() {
            assert_eq!(server.process.try_wait().unwrap(), None);
            assert!(started.elapsed() < PATIENCE);
            thread::sleep(RETRY_DELAY);
        }
        server
    }

    fn ask(&self, request: &[u8]) -> (u16, Value) {
        let mut connection = TcpStream::connect(&self.address).unwrap();
        connection.write_all(request).unwrap();
        read_answer(connection)
    }

    fn upload(&self, content: &[u8]) -> (u16, Value) {
        self.ask(&upload_request("sample", content))
    }

    fn analysis_of(&self, upload: &Value) -> Value {
        let slug = upload["slug"].as_str().unwrap();
        let (status, analysis) = self.ask(&get_request(&format!("/api/analysis/{slug}")));
        assert_eq!(status, 200, "{analysis}");
        analysis
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn command(db: &PgPool, port: u16) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_axumortem"));
    command
        .env_clear()
        .env("DATABASE_URL", db.connect_options().to_url_lossy().as_str())
        .args(["--host", "127.0.0.1", "--port", &port.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn get_request(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").into_bytes()
}

fn upload_request(file_name: &str, content: &[u8]) -> Vec<u8> {
    let form = [
        b"--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"",
        file_name.as_bytes(),
        b"\"\r\n\r\n",
        content,
        b"\r\n--x--\r\n",
    ]
    .concat();
    let head = format!(
        "{UPLOAD_LINE}\
         Host: localhost\r\n\
         Connection: close\r\n\
         Content-Type: multipart/form-data; boundary=x\r\n\
         Content-Length: {}\r\n\r\n",
        form.len()
    );
    [head.as_bytes(), &form].concat()
}

fn read_answer(mut connection: TcpStream) -> (u16, Value) {
    let mut answer = String::new();
    connection.read_to_string(&mut answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, serde_json::from_str(body).unwrap())
}

#[sqlx::test]
#[ignore = "needs a PostgreSQL server in DATABASE_URL"]
async fn new_file_sent_to_two_servers_at_once_is_stored_once(db: PgPool) {
    const ROUNDS: u8 = 10;
    const UPLOADS: usize = 8;
    let servers = [Server::start(&db), Server::start(&db)];
    let hello = fixture("hello_elf");

    for round in 0..ROUNDS {
        let file = [hello.as_slice(), &[round]].concat();
        let answers: Vec<(u16, Value)> = thread::scope(|scope| {
            let uploads: Vec<_> = (0..UPLOADS)
                .map(|index| {
                    let (server, file) = (&servers[index % servers.len()], &file);
                    scope.spawn(move || server.upload(file))
                })
                .collect();
            uploads.into_iter().map(|u| u.join().unwrap()).collect()
        });

        for (status, answer) in &answers {
            assert_eq!(*status, 200, "{answer}");
            assert_eq!(answer["slug"], answers[0].1["slug"]);
        }
        let new = answers.iter().filter(|(_, a)| a["cached"] == false).count();
        assert_eq!(new, 1);
    }

    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM analyses")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(stored, i64::from(ROUNDS));
}

#[sqlx::test]
#[ignore = "needs a PostgreSQL server in DATABASE_URL"]
async fn files_with_similar_hashes_have_an_analysis_each(db: PgPool) {
    let server = Server::start(&db);
    let hello = fixture("hello_elf");
    let mut hashes = HashSet::new();

    for twin in TWINS {
        let (status, answer) = server.upload(&[hello.as_slice(), twin].concat());
        assert_eq!(status, 200, "{answer}");
        hashes.insert(server.analysis_of(&answer)["sha256"].to_string());
    }

    assert_eq!(hashes.len(), TWINS.len());
    assert!(hashes.iter().all(|hash| hash.starts_with("\"7c41ef02e853")));
}

#[sqlx::test]
#[ignore = "needs a PostgreSQL server in DATABASE_URL"]
async fn analysis_does_not_tell_what_the_uploader_called_the_file(db: PgPool) {
    let server = Server::start(&db);
    let request = upload_request("acme-payroll.elf", &fixture("hello_elf"));
    let (_, answer) = server.ask(&request);
    let analysis = server.analysis_of(&answer);
    let rows: Vec<String> = sqlx::query_scalar("SELECT analyses::text FROM analyses")
        .fetch_all(&db)
        .await
        .unwrap();

    assert!(!analysis.to_string().contains("acme"));
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].contains("acme"), "{}", rows[0]);
}

#[sqlx::test]
#[ignore = "needs a PostgreSQL server in DATABASE_URL"]
async fn entry_point_in_the_upper_half_comes_back_unchanged(db: PgPool) {
    let server = Server::start(&db);
    let (_, answer) = server.upload(&fixture("elf_high_addresses"));

    assert_eq!(
        server.analysis_of(&answer)["entry_point"],
        "0xffffffff8100129c"
    );
}

#[sqlx::test]
#[ignore = "needs a PostgreSQL server in DATABASE_URL"]
async fn health_check_needs_a_running_server(db: PgPool) {
    let check = |port| {
        let mut command = command(&db, port);
        command.arg("--healthcheck").status().unwrap().success()
    };
    let server = Server::start(&db);
    let (_, port) = server.address.split_once(':').unwrap();

    assert!(check(port.parse().unwrap()));
    assert!(!check(free_port()));
}

#[sqlx::test]
#[ignore = "needs a PostgreSQL server in DATABASE_URL"]
#[cfg(target_os = "linux")]
async fn server_does_not_keep_the_memory_of_a_large_result(db: PgPool) {
    const RESULT_BYTES: i32 = 64_000_000;
    const ENLARGE: &str = "UPDATE pass_results SET result = to_json(repeat('x', $1)) \
        WHERE pass_name = 'strings'";
    let server = Server::start(&db);
    let (_, upload) = server.upload(&fixture("hello_elf"));
    let enlarge = sqlx::query(ENLARGE).bind(RESULT_BYTES);
    assert_eq!(enlarge.execute(&db).await.unwrap().rows_affected(), 1);
    let status_file = format!("/proc/{}/status", server.process.id());
    let memory = || -> i32 {
        let status = std::fs::read_to_string(&status_file).unwrap();
        let line = status.lines().find(|l| l.starts_with("RssAnon:"));
        let kilobytes = line.unwrap().split_whitespace().nth(1).unwrap();
        kilobytes.parse::<i32>().unwrap() * 1024
    };

    let before = memory();
    let strings = server.analysis_of(&upload)["passes"]["strings"].take();
    assert_eq!(strings.as_str().unwrap().len(), RESULT_BYTES as usize);
    let read = Instant::now();
    while memory() - before > RESULT_BYTES / 2 {
        assert!(read.elapsed() < PATIENCE);
        thread::sleep(RETRY_DELAY);
    }
}

#[sqlx::test]
#[ignore = "needs a PostgreSQL server in DATABASE_URL"]
#[cfg(target_os = "linux")]
async fn terminated_server_finishes_the_upload_it_has_begun(db: PgPool) {
    use rustix::process::{Pid, Signal, kill_process};

    const HANDLER_READS_THE_BODY: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
    let mut server = Server::start(&db);
    let request = upload_request("sample", &fixture("hello_elf"));
    let (request_line, headers_and_body) = request.split_at(UPLOAD_LINE.len());
    let (first_half, second_half) = headers_and_body.split_at(request.len() / 2);
    let mut upload = TcpStream::connect(&server.address).unwrap();
    upload.write_all(request_line).unwrap();
    upload.write_all(b"Expect: 100-continue\r\n").unwrap();
    upload.write_all(first_half).unwrap();
    let mut answer = [0; HANDLER_READS_THE_BODY.len()];
    upload.read_exact(&mut answer).unwrap();
    assert_eq!(answer, HANDLER_READS_THE_BODY);

    kill_process(Pid::from_child(&server.process), Signal::TERM).unwrap();
    while TcpStream::connect(&server.address).is_ok() {
        thread::sleep(RETRY_DELAY);
    }
    upload.write_all(second_half).unwrap();
    let (status, answer) = read_answer(upload);

    assert_eq!(status, 200, "{answer}");
    assert!(server.process.wait().unwrap().success());
}
