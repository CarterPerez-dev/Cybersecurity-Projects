// ©AngelaMos | 2026
// requests.rs

//! What the pipeline makes of the requests on one HTTP connection.
//!
//! A connection between a reverse proxy and its backend stays open for hours
//! and carries the requests of every client, so a sensor there has to read all
//! of them, not only the first. These tests cover how the end of one request is
//! found, what may sit between two of them, and that neither a segment missing
//! from the capture nor a forged packet costs the requests that come later.

mod common;

use common::ClientHelloBuilder;
use common::packets::{Endpoint, Flag, SECOND, Sensor, confirming, segment};
use proptest::prelude::*;
use tlsfp_core::{Counters, FingerprintEvent, PipelineConfig, StreamEvent};

const CLIENT: Endpoint = ([10, 0, 0, 5], 49801);
const SERVER: Endpoint = ([203, 0, 113, 9], 80);
const PROXY: Endpoint = ([10, 0, 0, 80], 3128);
const HOUR: u64 = 3_600 * SECOND;

/// What a body looks like that wants to be taken for a request.
const DECOY: &[u8] = b"GET /decoy HTTP/1.1\r\nUser-Agent: decoy\r\n\r\n";

fn get(agent: &str) -> Vec<u8> {
    request("GET", agent, "", b"")
}

fn request(method: &str, agent: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let head = format!("{method} / HTTP/1.1\r\nHost: a.example\r\nUser-Agent: {agent}\r\n");
    [head.as_bytes(), headers.as_bytes(), b"\r\n", body].concat()
}

fn post(agent: &str, body: &[u8]) -> Vec<u8> {
    let length = format!("Content-Length: {}\r\n", body.len());
    request("POST", agent, &length, body)
}

fn post_in_chunks(agent: &str, chunks: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for chunk in chunks {
        body.extend_from_slice(format!("{:X};note=1\r\n", chunk.len()).as_bytes());
        body.extend_from_slice(chunk);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(b"0\r\nExpires: never\r\n\r\n");
    request("POST", agent, "Transfer-Encoding: chunked\r\n", &body)
}

/// Fifty requests and the User-Agents in them.
fn fifty() -> Vec<(Vec<u8>, String)> {
    let agents = (0..50).map(|n| format!("client/{n}"));
    agents.map(|agent| (get(&agent), agent)).collect()
}

fn len(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).unwrap()
}

/// One connection whose ends send their segments one after another, and confirm what
/// they have received.
struct Connection {
    sensor: Sensor,
    server: Endpoint,
    seq: u32,
    server_seq: u32,
    now: u64,
}

impl Connection {
    fn open() -> Self {
        Self::open_to(SERVER, 1_000)
    }

    fn open_to(server: Endpoint, isn: u32) -> Self {
        let mut connection = Self {
            server,
            ..Self::joined()
        };
        connection.open_next(isn);
        connection
    }

    /// Opens another connection between the same two ports.
    fn open_next(&mut self, isn: u32) {
        let syn = segment(CLIENT, self.server, isn, Flag::Syn, &[]);
        self.sensor.feed(self.now, &syn);
        self.seq = isn + 1;
    }

    /// Lets the server accept the connection.
    fn accept(&mut self, isn: u32) {
        let syn_ack = segment(self.server, CLIENT, isn, Flag::SynAck, &[]);
        self.sensor.feed(self.now, &syn_ack);
        self.server_seq = isn + 1;
    }

    /// A connection that is older than the capture.
    fn joined() -> Self {
        Self {
            sensor: Sensor::new(),
            server: SERVER,
            seq: 5_000,
            server_seq: 9_000,
            now: SECOND,
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        self.send_at(self.seq, bytes);
        self.lose(bytes);
    }

    fn send_at(&mut self, seq: u32, bytes: &[u8]) {
        let frame = confirming(CLIENT, self.server, seq, self.server_seq, bytes);
        self.sensor.feed(self.now, &frame);
    }

    /// Lets the server send something.
    fn answer(&mut self, bytes: &[u8]) {
        self.answer_at(self.server_seq, bytes);
        self.server_seq = self.server_seq.wrapping_add(len(bytes));
    }

    fn answer_at(&mut self, seq: u32, bytes: &[u8]) {
        let frame = confirming(self.server, CLIENT, seq, self.seq, bytes);
        self.sensor.feed(self.now, &frame);
    }

    /// Opens a tunnel, and has the server behind it answer a hello.
    fn shake_hands_in_a_tunnel(&mut self) {
        self.send(&connect(""));
        self.answer(ESTABLISHED);
        self.send(&hello("hidden.example"));
        self.answer(&server_hello());
    }

    /// Lets a segment pass that the capture does not see.
    fn lose(&mut self, bytes: &[u8]) {
        self.seq = self.seq.wrapping_add(len(bytes));
    }

    /// Lets the server confirm everything sent so far.
    fn confirm(&mut self) {
        self.answer(&[]);
    }

    fn agents(&self) -> Vec<&str> {
        agents(&self.sensor)
    }

    /// Ends the capture and returns what it counted.
    fn finish(mut self) -> Counters {
        self.sensor.pipeline.finish();
        *self.sensor.pipeline.counters()
    }
}

/// The User-Agent of every request seen, in order.
fn agents(sensor: &Sensor) -> Vec<&str> {
    sensor
        .events
        .iter()
        .filter_map(|event| match &event.event {
            StreamEvent::HttpRequest { user_agent, .. } => user_agent.as_deref(),
            _ => None,
        })
        .collect()
}

#[test]
fn every_request_on_a_connection_is_read() {
    let mut connection = Connection::open();
    for agent in ["curl/8.4.0", "Chrome/120.0", "python-requests/2.31"] {
        connection.send(&get(agent));
    }
    assert_eq!(
        connection.agents(),
        ["curl/8.4.0", "Chrome/120.0", "python-requests/2.31"]
    );
}

#[test]
fn requests_sent_without_waiting_for_the_answer_are_read_from_one_segment() {
    let mut connection = Connection::open();
    connection.send(&[get("one"), get("two"), get("three")].concat());
    assert_eq!(connection.agents(), ["one", "two", "three"]);
}

#[test]
fn a_body_is_not_taken_for_a_request() {
    for (framing, first) in [
        ("a length", post("one", DECOY)),
        ("chunks", post_in_chunks("one", &[DECOY, b"more", DECOY])),
    ] {
        let mut connection = Connection::open();
        connection.send(&[first, get("two")].concat());
        assert_eq!(connection.agents(), ["one", "two"], "framed by {framing}");
    }
}

/// Some old clients send a line break after a body that its length leaves out.
/// RFC 9112 asks servers to look past it and allows them to look past any other
/// whitespace, so a sensor that does not is one that a single byte can switch off.
#[test]
fn whitespace_before_a_request_is_passed_over() {
    for space in ["\r\n", "\n", "\r", "\n\n", "\r\n\n\r\r\n", " ", "\t\r\n "] {
        let space = space.as_bytes();
        let requests = [post("one", b"a=1"), get("two"), get("three")];
        let requests = requests.map(|request| [space, &request].concat());
        let expected = ["one", "two", "three"];

        let mut connection = Connection::open();
        connection.send(&requests.concat());
        assert_eq!(connection.agents(), expected, "{space:?} in one segment");

        let mut connection = Connection::open();
        for request in &requests {
            connection.send(request);
        }
        assert_eq!(connection.agents(), expected, "{space:?} opens a segment");

        let mut connection = Connection::open();
        for request in &requests {
            let (space, request) = request.split_at(space.len());
            connection.send(space);
            connection.send(request);
        }
        assert_eq!(connection.agents(), expected, "{space:?} on its own");
        let counters = connection.finish();
        assert_eq!(counters.http_heads_unread + counters.http_gaps, 0);
    }
}

/// None of these is well formed, and some version of nginx, of Go, or of Python's
/// own web server answers each of them.
#[test]
fn a_request_with_a_flaw_that_servers_forgive_is_read_and_so_is_the_next_one() {
    for (flaw, head) in [
        (
            "LF line ends",
            "GET / HTTP/1.1\nHost: a.example\nUser-Agent: odd\n\n",
        ),
        (
            "a second CR",
            "GET / HTTP/1.1\r\r\nHost: a.example\r\r\nUser-Agent: odd\r\r\n\r\r\n",
        ),
        (
            "a line without a colon",
            "GET / HTTP/1.1\r\nHost: a.example\r\nFoo\r\nUser-Agent: odd\r\n\r\n",
        ),
        (
            "a folded header",
            "GET / HTTP/1.1\r\nHost: a.example\r\nUser-Agent:\r\n\todd\r\n\r\n",
        ),
        (
            "two spaces",
            "GET  /  HTTP/1.1\r\nHost: a.example\r\nUser-Agent: odd\r\n\r\n",
        ),
        (
            "tabs",
            "GET\t/\tHTTP/1.1\r\nHost: a.example\r\nUser-Agent: odd\r\n\r\n",
        ),
        (
            "chunks with LF line ends",
            "PUT / HTTP/1.1\nTransfer-Encoding: chunked\nUser-Agent: odd\n\n5;x\nGET /\n1\n\n\n0\nA: b\n\n",
        ),
    ] {
        let requests = vec![head.as_bytes().to_vec(), get("next"), head.into()];
        for segments in [vec![requests.concat()], requests] {
            let mut connection = Connection::open();
            for part in &segments {
                connection.send(part);
            }
            assert_eq!(connection.agents(), ["odd", "next", "odd"], "{flaw}");
            assert_eq!(heads_unread(connection), 0, "{flaw}");
        }
    }
}

/// WebDAV and UPnP have methods of their own, and most servers go on with the
/// connection after one they have never heard of.
#[test]
fn a_request_is_read_whatever_its_method_is() {
    for method in ["PROPFIND", "M-SEARCH", "get", "X"] {
        let odd = request(method, "odd", "Content-Length: 0\r\n", b"");
        let stream = [odd.clone(), get("next"), odd].concat();
        for cut in [stream.len(), 3, 12] {
            let mut connection = Connection::open();
            for part in stream.chunks(cut) {
                connection.send(part);
            }
            let expected = ["odd", "next", "odd"];
            assert_eq!(connection.agents(), expected, "{method} cut at {cut}");
        }
    }
}

#[test]
fn http_2_does_not_open_with_a_request() {
    let mut connection = Connection::open();
    connection.send(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0");
    connection.send(b"\0\0\x01\x01\x05\0\0\0\x01\x82");
    assert!(connection.agents().is_empty());
    assert_eq!(heads_unread(connection), 0);
}

#[test]
fn a_head_is_read_however_many_segments_it_takes() {
    let cookie = format!("Cookie: session={}\r\n", "a".repeat(20_000));
    let mut connection = Connection::open();
    connection.send(&get("first"));
    for byte in request("GET", "big", &cookie, b"") {
        connection.send(&[byte]);
    }
    connection.send(&get("last"));
    assert_eq!(connection.agents(), ["first", "big", "last"]);
}

fn heads_unread(connection: Connection) -> u64 {
    connection.finish().http_heads_unread
}

/// A client that pads its head can keep any request from being read. It cannot
/// do that without leaving a trace.
#[test]
fn a_head_that_cannot_be_read_is_counted_and_costs_only_itself() {
    let padding = format!("Cookie: session={}\r\n", "a".repeat(100_000));
    for (what, head) in [
        ("too long", request("GET", "padded", &padding, b"")),
        ("senseless", b"GET without the rest\r\n\r\n".to_vec()),
    ] {
        let mut connection = Connection::open();
        connection.send(&get("first"));
        for part in head.chunks(1_400) {
            connection.send(part);
        }
        connection.send(&get("last"));
        assert_eq!(connection.agents(), ["first", "last"], "{what}");
        assert_eq!(heads_unread(connection), 1, "{what}");
    }
}

#[test]
fn a_head_that_never_ends_is_counted_when_its_connection_is_over() {
    for (sent, unread) in [(30, 1), (get("whole").len(), 0)] {
        let mut connection = Connection::open();
        connection.send(&get("whole")[..sent]);
        assert_eq!(heads_unread(connection), unread, "{sent} bytes");
    }
}

fn hello(name: &str) -> Vec<u8> {
    ClientHelloBuilder::new()
        .ciphers(&[0x1301, 0x1302])
        .sni(name)
        .build_record()
}

fn connect(headers: &str) -> Vec<u8> {
    let head = "CONNECT hidden.example:443 HTTP/1.1\r\nHost: hidden.example:443\r\n";
    format!("{head}{headers}\r\n").into_bytes()
}

/// How a proxy answers that the tunnel is open.
const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";

fn server_hello() -> Vec<u8> {
    let mut record = vec![0x16, 3, 3, 0, 44, 2, 0, 0, 40, 3, 3];
    record.extend_from_slice(&[0; 33]);
    record.extend_from_slice(&[0xc0, 0x2f, 0, 0, 0]);
    record
}

fn answers(sensor: &Sensor) -> usize {
    sensor.count(|event| matches!(event, StreamEvent::ServerHello { .. }))
}

/// A proxy that wants a password first answers the first CONNECT with 407, and
/// the client asks again on the same connection. If the sensor starts in between,
/// what it sees first is the middle of that answer.
#[test]
fn both_hellos_inside_a_proxy_tunnel_are_read() {
    for (joined, refusal, headless) in [
        (
            false,
            &b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"[..],
            0,
        ),
        (
            true,
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
            0,
        ),
        (true, b"entication Required\r\n\r\n", 1),
    ] {
        let mut connection = Connection::open_to(PROXY, 1_000);
        if joined {
            connection.sensor = Sensor::new();
        } else {
            connection.accept(9_000);
            connection.send(&connect(""));
        }
        connection.answer(refusal);
        connection.send(&connect("Proxy-Authorization: Basic eDp5\r\n"));
        connection.answer(ESTABLISHED);
        let record = hello("hidden.example");
        let (head, tail) = record.split_at(40);
        connection.send(head);
        connection.send(tail);
        assert_eq!(connection.sensor.server_names(), ["hidden.example"]);

        connection.answer(&server_hello());
        assert_eq!(answers(&connection.sensor), 1);
        connection.send(&[0x14, 3, 3, 0, 1, 1]);
        assert_eq!(connection.finish().streams_headless, headless);
    }
}

#[test]
fn a_hello_inside_a_proxy_tunnel_is_read_however_it_is_cut() {
    let record = hello("hidden.example");
    for cut in 1..record.len() {
        let mut connection = Connection::open_to(PROXY, 1_000);
        connection.send(&connect(""));
        connection.send(&record[..cut]);
        connection.send(&record[cut..]);
        let names = connection.sensor.server_names();
        assert_eq!(names, ["hidden.example"], "cut after {cut} bytes");
    }
}

/// With one queue per direction, a capture can hold the answer to a hello before
/// the end of the hello, and some bytes of it before the start.
#[test]
fn an_answer_captured_too_early_does_not_hide_the_hello_it_answers() {
    for (first_answer, too_early) in [
        (&b"HTTP/1.1 200 OK\r\n\r\n"[..], 0),
        (b"the middle of one\n", 0),
        (b"", 20),
    ] {
        let mut connection = Connection::joined();
        connection.server = PROXY;
        let (sent, answered) = (hello("hidden.example"), server_hello());
        let (head, tail) = sent.split_at(40);
        let (start, rest) = answered.split_at(too_early);

        connection.answer(first_answer);
        connection.send(&connect(""));
        connection.answer(start);
        connection.send(head);
        connection.answer(rest);
        connection.send(tail);
        assert_eq!(connection.sensor.server_names(), ["hidden.example"]);
        assert_eq!(answers(&connection.sensor), 1, "{too_early} bytes early");
    }
}

/// The client starts its handshake once it has the answer of the proxy. The capture
/// can hold that answer later, once more, or not at all, and what the server behind
/// the proxy sends in any order.
#[test]
fn an_answer_in_a_tunnel_is_read_once_in_whatever_order_it_is_captured() {
    let answered = server_hello();
    let (head, tail) = answered.split_at(3);
    let parts = [ESTABLISHED, head, tail];
    for order in [
        &[0, 1, 2, 0, 1, 2][..],
        &[0, 2, 1],
        &[1, 0, 2],
        &[2, 0, 1],
        &[2, 1, 0],
        &[1, 2],
    ] {
        let mut connection = Connection::open_to(PROXY, 1_000);
        connection.accept(9_000);
        connection.send(&connect(""));
        let start = connection.server_seq;
        connection.server_seq += len(ESTABLISHED);
        connection.send(&hello("hidden.example"));
        for part in order {
            let before: u32 = parts[..*part].iter().map(|part| len(part)).sum();
            connection.answer_at(start + before, parts[*part]);
        }
        assert_eq!(answers(&connection.sensor), 1, "{order:?}");
        assert_eq!(connection.finish().streams_headless, 0, "{order:?}");
    }
}

/// An earlier connection between the same ports must not read along, whether it
/// carried a plain request or a tunnel of its own. What the tunnel carries after the
/// handshake is nothing that either of them lacks.
#[test]
fn an_answer_in_a_tunnel_is_read_once_on_a_reused_4_tuple() {
    for tunnels in [1, 2] {
        let mut connection = Connection::open_to(PROXY, 1_000);
        connection.accept(9_000);
        if tunnels == 1 {
            connection.send(&get("earlier"));
            connection.answer(b"HTTP/1.1 200 OK\r\n\r\n");
        } else {
            connection.shake_hands_in_a_tunnel();
        }
        connection.open_next(900_000_000);
        connection.accept(500_000_000);
        connection.shake_hands_in_a_tunnel();
        let repeated = server_hello();
        connection.answer_at(connection.server_seq - len(&repeated), &repeated);
        for _ in 0..300 {
            connection.send(&[0x5a; 1_000]);
            connection.answer(&[0x5a; 1_000]);
        }
        assert_eq!(answers(&connection.sensor), tunnels);
        let counters = connection.finish();
        assert_eq!((counters.streams_headless, counters.http_gaps), (0, 0));
        assert_eq!(counters.segments_dropped, 0);
    }
}

#[test]
fn a_forged_syn_does_not_hide_an_answer_in_a_tunnel() {
    let mut connection = Connection::open_to(PROXY, 1_000);
    connection.accept(9_000);
    connection.send(&connect(""));
    connection.answer(ESTABLISHED);
    let forged = segment(PROXY, CLIENT, 3_000_000_000, Flag::SynAck, &[]);
    connection.sensor.feed(SECOND, &forged);
    connection.send(&hello("hidden.example"));
    connection.answer(&server_hello());
    assert_eq!(answers(&connection.sensor), 1);
}

/// A client that is done with one tunnel can open the next connection from the
/// same port. What still comes out of the tunnel is no part of that one.
#[test]
fn the_rest_of_a_tunnel_does_not_disturb_the_next_connection() {
    for isn in [900_000_000, 4_000_000_000] {
        let mut connection = Connection::open_to(PROXY, 1_000);
        connection.send(&connect(""));
        connection.send(&hello("hidden.example"));
        let tunnel = connection.seq;

        connection.open_next(isn);
        connection.send(&get("one"));
        for n in 0..300 {
            connection.send_at(tunnel + n * 1_000, &[0x5a; 1_000]);
        }
        connection.send(&get("two"));
        connection.lose(&vec![0; 2_000_000]);
        connection.send(&get("three"));
        assert_eq!(connection.agents(), ["one", "two", "three"]);
        let counters = connection.finish();
        assert_eq!((counters.http_gaps, counters.segments_dropped), (1, 0));
    }
}

/// A page about HTTP or a whole archive of requests is still an answer, and the
/// server has sent none of the requests in it. They are not where a connection goes
/// on either that was joined in the middle and used the same ports before.
#[test]
fn a_request_in_the_answer_of_a_server_is_not_read() {
    let mut announced = Connection::open();
    announced.accept(9_000);
    let mut second = Connection::joined();
    second.send(b"the end of an upload");
    second.answer(b"the middle of an answer");
    second.open_next(900_000_000);
    second.accept(500_000_000);
    for (mut connection, connections) in [(Connection::open(), 1), (announced, 1), (second, 2)] {
        connection.send(&get("real"));
        connection.answer(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n");
        for _ in 0..900 {
            connection.answer(&DECOY.repeat(30));
        }
        assert_eq!(connection.agents(), ["real"]);
        assert_eq!(connection.finish().flows_created, connections);
    }
}

/// A CONNECT request has no body, whatever it says, so a length in it must not
/// make the sensor look away from what comes through the tunnel.
#[test]
fn a_length_in_a_connect_request_does_not_hide_the_tunnel() {
    let mut connection = Connection::open_to(PROXY, 1_000);
    connection.send(&connect("Content-Length: 100000\r\n"));
    connection.send(&hello("hidden.example"));
    assert_eq!(connection.sensor.server_names(), ["hidden.example"]);
}

#[test]
fn an_upload_the_capture_lost_most_of_costs_no_later_request() {
    let upload = vec![0x5a; 3_000_000];
    let mut connection = Connection::open();
    let bytes = post("one", &upload);
    for (n, part) in bytes.chunks(1_400).enumerate() {
        if n < 2 || n % 3 == 0 {
            connection.send(part);
        } else {
            connection.lose(part);
        }
    }
    connection.send(&get("two"));
    assert_eq!(connection.agents(), ["one", "two"]);
    let counters = connection.sensor.pipeline.counters();
    assert_eq!(counters.segments_dropped, 0, "nobody needed those bytes");
}

/// Reordering is mended by waiting for the missing segment. When it is not in
/// the capture at all, waiting for ever would lose every request after it.
#[test]
fn a_request_missing_from_the_capture_costs_only_itself() {
    let mut connection = Connection::open();
    let mut expected = Vec::new();
    for n in 0..400 {
        let agent = format!("client/{n}");
        if n == 100 {
            connection.lose(&get(&agent));
        } else {
            connection.send(&get(&agent));
            expected.push(agent);
        }
    }
    assert_eq!(connection.agents(), expected);
    connection.sensor.pipeline.finish();
    assert_eq!(connection.sensor.pipeline.counters().http_gaps, 1);
}

/// The server confirms what it has received, also when the capture missed it, so
/// even a connection too short to pile anything up is read on at once.
#[test]
fn what_the_server_confirms_is_not_waited_for() {
    let mut connection = Connection::open();
    for n in 0..5 {
        let request = get(&format!("client/{n}"));
        if n == 2 {
            connection.lose(&request);
        } else {
            connection.send(&request);
        }
        connection.confirm();
    }
    let expected = ["client/0", "client/1", "client/3", "client/4"];
    assert_eq!(connection.agents(), expected);
    let from_client = |event: &FingerprintEvent| event.src == CLIENT.into();
    assert!(connection.sensor.events.iter().all(from_client));
}

#[test]
fn one_confirmation_ends_the_wait_for_everything_before_it() {
    let mut connection = Connection::open();
    for agent in ["one", "lost", "two", "lost as well", "three"] {
        if agent.starts_with("lost") {
            connection.lose(&get(agent));
        } else {
            connection.send(&get(agent));
        }
    }
    connection.confirm();
    assert_eq!(connection.agents(), ["one", "two", "three"]);
}

/// A server that misses a segment as well confirms what came before it once more.
/// Then the client sends the segment again, and the capture still gets it.
#[test]
fn what_the_server_misses_as_well_is_waited_for() {
    let mut connection = Connection::open();
    connection.send(&get("one"));
    let missing = connection.seq;
    connection.lose(&get("two"));
    connection.send(&get("three"));
    let sent = std::mem::replace(&mut connection.seq, missing);
    connection.confirm();
    connection.send(&get("two"));
    connection.seq = sent;
    connection.send(&get("four"));
    assert_eq!(connection.agents(), ["one", "two", "three", "four"]);
    assert_eq!(connection.finish().http_gaps, 0);
}

/// The last bytes of an upload can be fewer than it takes to tell that they are
/// no request.
#[test]
fn the_end_of_a_lost_body_is_not_waited_on() {
    let mut connection = Connection::open();
    connection.send(&get("one"));
    connection.lose(&post("lost", b"the middle of it"));
    connection.send(b"end");
    connection.confirm();
    connection.send(&get("two"));
    assert_eq!(connection.agents(), ["one", "two"]);
}

/// With one queue per direction, a capture can hold the answer to a segment
/// before the segment.
#[test]
fn a_confirmation_captured_too_early_changes_nothing() {
    let request = get("one");
    let (head, tail) = request.split_at(30);
    let mut connection = Connection::open();
    connection.lose(&request);
    connection.confirm();
    connection.send_at(1_001, head);
    connection.confirm();
    connection.send_at(1_001 + len(head), tail);
    assert_eq!(connection.agents(), ["one"]);
}

/// Confirming what has not arrived is easy to forge. It ends the wait for a
/// request but never the one for a handshake.
#[test]
fn a_forged_confirmation_does_not_hide_a_handshake() {
    const CHANGE_CIPHER_SPEC: &[u8] = &[0x14, 3, 3, 0, 1, 1];
    let record = hello("victim.example");
    let (head, tail) = record.split_at(40);
    let mut connection = Connection::open();
    let end = connection.seq + len(&record);
    connection.send_at(connection.seq, head);
    connection.send_at(end, CHANGE_CIPHER_SPEC);
    connection.seq = end;
    connection.confirm();
    connection.send_at(end - len(tail), tail);
    assert_eq!(connection.sensor.server_names(), ["victim.example"]);
}

#[test]
fn a_connection_whose_first_request_is_missing_is_still_read() {
    let mut connection = Connection::open();
    connection.lose(&get("lost"));
    for n in 0..200 {
        connection.send(&get(&format!("client/{n}")));
    }
    assert_eq!(connection.agents().len(), 200);
    connection.sensor.pipeline.finish();
    let counters = connection.sensor.pipeline.counters();
    assert_eq!(counters.streams_headless, 1, "its first bytes are missing");
}

/// A burst of loss can be longer than what the sensor keeps waiting room for. Then
/// the next request is where to go on, and waiting would not tell more. The gap
/// belongs to the newest connection, also when the sensor lost its place on an
/// earlier one.
#[test]
fn a_connection_is_picked_up_after_a_long_gap() {
    let mut second = Connection::open();
    second.send(b"GET without the rest\r\n\r\n");
    second.open_next(900_000_000);
    for mut connection in [Connection::open(), second] {
        connection.send(&get("before"));
        connection.lose(&vec![0; 2_000_000]);
        connection.send(&post("after", DECOY));
        connection.send(&get("last"));
        assert_eq!(connection.agents(), ["before", "after", "last"]);
        let counters = connection.finish();
        assert_eq!((counters.http_gaps, counters.segments_dropped), (1, 0));
    }
}

/// One connection can carry more bytes than there are sequence numbers. What comes
/// after a gap, or on the next connection, must not be taken for something that was
/// sent long ago.
#[test]
fn a_connection_that_sent_gigabytes_does_not_hide_what_follows() {
    const GIGABYTE: u32 = 1 << 30;
    const UPLOADED: u32 = 5;
    let length = u64::from(UPLOADED) * u64::from(GIGABYTE);
    let length = format!("Content-Length: {length}\r\n");
    for (joined, jump) in [
        (false, 2_000_000),
        (true, 2_000_000),
        (true, 2 * GIGABYTE + 500_000_000),
    ] {
        let mut connection = if joined {
            Connection::joined()
        } else {
            Connection::open()
        };
        connection.send(&request("POST", "upload", &length, b""));
        for _ in 0..UPLOADED {
            connection.send_at(connection.seq, b"x");
            connection.seq = connection.seq.wrapping_add(GIGABYTE);
        }
        connection.send(&get("before"));
        connection.seq = connection.seq.wrapping_add(jump);
        connection.send(&get("after"));
        assert_eq!(connection.agents(), ["upload", "before", "after"]);
    }
}

/// A capture of one direction has no confirmations in it, so the sensor waits for
/// the missing segment until the end. In a handshake that is not a gap between
/// requests.
#[test]
fn a_gap_that_never_closes_is_counted() {
    let record = hello("a.example");
    let (one, lost, two) = (get("one"), get("lost"), get("two"));
    for (segments, gaps, unfinished) in [
        ([&one[..], &lost, &two], 1, 0),
        ([&record[..40], &record[40..50], &record[50..]], 0, 1),
    ] {
        let mut connection = Connection::open();
        connection.send(segments[0]);
        connection.lose(segments[1]);
        connection.send(segments[2]);
        let counters = connection.finish();
        assert_eq!(counters.http_gaps, gaps);
        assert_eq!(counters.unfinished_tls_streams, unfinished);
    }
}

/// Segments can still wait for a missing one when the sensor loses its place. From
/// then on nothing says where they belong, so there is nothing to wait for.
#[test]
fn what_waits_for_a_missing_segment_is_read_when_the_sensor_loses_its_place() {
    let head = request("POST", "one", "Transfer-Encoding: chunked\r\n", b"");
    let nonsense = b"not a size\r\n";
    let mut connection = Connection::open();
    connection.send(&head);
    connection.lose(nonsense);
    connection.lose(b"what is never captured");
    connection.send(&get("two"));
    assert_eq!(connection.agents(), ["one"]);
    connection.send_at(1_001 + len(&head), nonsense);
    assert_eq!(connection.agents(), ["one", "two"]);
    connection.send(&get("three"));
    assert_eq!(connection.agents(), ["one", "two", "three"]);
}

/// An earlier connection between the same ports could go on with any request, and
/// must not take one up that this connection only repeats.
#[test]
fn a_request_that_is_sent_again_is_read_once() {
    let mut second = Connection::open();
    second.send(&get("earlier"));
    second.open_next(900_000_000);
    for (mut connection, connections) in [
        (Connection::open(), 1),
        (Connection::joined(), 1),
        (second, 2),
    ] {
        let earlier = connection.agents().len();
        let start = connection.seq;
        let requests = ["one", "two", "three"].map(get);
        for request in &requests {
            connection.send(request);
        }
        connection.send_at(start, &requests[0]);
        connection.send_at(start + len(&requests[0]), &requests[1]);
        connection.send(&get("four"));
        let read = &connection.agents()[earlier..];
        assert_eq!(read, ["one", "two", "three", "four"]);
        let counters = connection.finish();
        assert_eq!(counters.flows_created, connections);
        assert_eq!(counters.http_gaps, 0);
    }
}

/// The sensor starts while the client is in the middle of something, and nothing
/// says where that ends. Every request behind it starts a segment.
#[test]
fn a_connection_joined_in_the_middle_is_read_from_its_next_request_on() {
    for (what, first) in [
        ("the end of an upload", &b"the last bytes of an upload"[..]),
        ("the end of a head", b"kie: session=abcdef\r\n\r\n"),
        ("the end of a first line", b" HTTP/1.1\r\nHost: a\r\n\r\n"),
        ("a byte", b"\0"),
        ("a byte a method can start with", b"G"),
        ("a log of requests", b"GET / HTTP/1.1\" 200 5\nPUT / HTTP"),
        (
            "what looks like a record",
            b"\x16\x03\x03\x02\0\x8e\x17\x55\xa0",
        ),
    ] {
        let mut connection = Connection::joined();
        connection.send(first);
        let (requests, agents): (Vec<_>, Vec<_>) = fifty().into_iter().unzip();
        for request in requests {
            connection.send(&request);
        }
        assert_eq!(connection.agents(), agents, "{what}");
        let counters = connection.finish();
        assert_eq!(counters.streams_headless, 1, "{what}");
        assert_eq!(counters.http_gaps + counters.http_heads_unread, 0, "{what}");
        assert_eq!((counters.flows_created, counters.segments_dropped), (1, 0));
    }
}

/// Without the first bytes nothing says what a stream is, and one letter does not
/// say it either.
#[test]
fn a_stream_that_never_says_what_it_is_lacks_its_beginning_only_without_a_syn() {
    for (mut connection, headless) in [(Connection::open(), 0), (Connection::joined(), 1)] {
        connection.send(b"G");
        assert_eq!(connection.finish().streams_headless, headless);
    }
}

#[test]
fn a_connection_that_lost_its_place_holds_no_memory() {
    let mut connection = Connection::joined();
    for _ in 0..300 {
        connection.send(&[0x5a; 1_000]);
        connection.lose(&[0x5a; 1_000]);
        assert_eq!(connection.sensor.pipeline.buffered_bytes(), 0);
    }
    assert_eq!(connection.finish().segments_dropped, 0);
}

/// An upload can be a log of requests, and then many of its segments start with a
/// method. Only a whole request line shows that the log is over.
#[test]
fn a_log_that_is_uploaded_is_not_taken_for_requests() {
    let mut connection = Connection::joined();
    for n in 0..200 {
        let line = format!("GET /{n} HTTP/1.1\" 200 512 \"-\" \"curl/8\"\n10.0.0.1 \"");
        connection.send(line.as_bytes());
    }
    connection.send(&get("real"));
    assert_eq!(connection.agents(), ["real"]);
    assert_eq!(heads_unread(connection), 0);
}

/// The answers of the server start in the middle of the connection as well, and
/// nothing is missing from them.
#[test]
fn a_connection_joined_between_two_requests_lacks_nothing() {
    let mut connection = Connection::joined();
    for (request, _) in fifty() {
        connection.send(b"\n");
        connection.send(&request);
        connection.answer(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    }
    assert_eq!(connection.agents().len(), 50);
    let counters = connection.finish();
    assert_eq!((counters.streams_headless, counters.http_gaps), (0, 0));
}

/// Nothing says whether the first bytes of a joined connection start something or
/// end it. The rest of a method looks like a method of its own, and so do the last
/// byte of an upload and the method behind it.
#[test]
fn a_joined_connection_tells_a_method_in_two_pieces_from_two_things() {
    let methods = |pieces: [&[u8]; 2]| {
        let mut connection = Connection::joined();
        for piece in pieces {
            connection.send(piece);
        }
        let methods = connection.sensor.events.iter().map(|event| {
            let StreamEvent::HttpRequest { method, .. } = &event.event else {
                panic!("{event} is no request");
            };
            method.clone()
        });
        let methods: Vec<String> = methods.collect();
        (methods, connection.finish().streams_headless)
    };
    for method in ["GET", "POST", "OPTIONS"] {
        let whole = request(method, "a", "", b"");
        for cut in 1..=method.len() {
            let (start, rest) = whole.split_at(cut);
            assert_eq!(methods([start, rest]), (vec![method.into()], 0));
        }
        for last_byte in [b"G", b"P", b"O"] {
            assert_eq!(methods([last_byte, &whole]), (vec![method.into()], 1));
        }
    }
}

/// Clients think, and a full disk or a tired user can hold up an upload for any
/// time. The sensor still has to know then where the upload ends, because what it
/// holds can look like a request.
#[test]
fn a_connection_that_pauses_is_read_on_where_it_stopped() {
    for pause in [59 * SECOND, 61 * SECOND, 5 * HOUR] {
        let mut connection = Connection::open();
        connection.send(&get("before"));
        connection.now += pause;
        let upload = post("upload", &DECOY.repeat(3));
        let (start, rest) = upload.split_at(upload.len() - 2 * DECOY.len());
        connection.send(start);
        connection.now += pause;
        for part in rest.chunks(DECOY.len()) {
            connection.send(part);
        }
        connection.send(&get("after"));
        assert_eq!(connection.agents(), ["before", "upload", "after"]);
        let counters = connection.finish();
        assert_eq!((counters.streams_headless, counters.http_gaps), (0, 0));
        assert_eq!(counters.flows_created, 1);
    }
}

/// Windows asks whether the other side is still there by sending the last byte
/// once more, Linux by sending none.
#[test]
fn a_keep_alive_probe_is_no_part_of_the_next_request() {
    for (probe, joined) in [(&b"\0"[..], false), (b"", false), (b"\0", true)] {
        let mut connection = if joined {
            Connection::joined()
        } else {
            Connection::open()
        };
        if !joined {
            connection.send(&get("before"));
        }
        for _ in 0..3 {
            connection.now += 2 * HOUR;
            connection.send_at(connection.seq - 1, probe);
            connection.confirm();
        }
        connection.send(&get("one"));
        connection.send(&get("two"));
        let seen = connection.agents();
        assert_eq!(seen[seen.len() - 2..], ["one", "two"], "{probe:?}");
        let headless = connection.finish().streams_headless;
        assert_eq!(headless, u64::from(joined), "{probe:?}");
    }
}

#[test]
fn a_head_that_makes_no_sense_does_not_end_the_connection_for_the_sensor() {
    for broken in [
        request("POST", "odd", "Transfer-Encoding: gzip\r\n", b"??"),
        request(
            "POST",
            "odd",
            "Content-Length: 5\r\nContent-Length: 6\r\n",
            b"12345",
        ),
        request(
            "POST",
            "odd",
            "Transfer-Encoding: chunked\r\n",
            b"zz\r\nnot a size\r\n",
        ),
        b"GET without the rest\r\n\r\n".to_vec(),
    ] {
        let mut connection = Connection::open();
        connection.send(&broken);
        connection.send(&get("next"));
        assert_eq!(
            connection.agents().last().copied(),
            Some("next"),
            "after {:?}",
            String::from_utf8_lossy(&broken)
        );
    }
}

/// The frames of a WebSocket follow an ordinary request, and their first bytes
/// can look like a hello from the days of SSL 2.
#[test]
fn what_follows_a_protocol_switch_is_not_taken_for_a_handshake() {
    let upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\n";
    let mut connection = Connection::open();
    connection.send(&request("GET", "chat", upgrade, b""));
    connection.send(&[
        0x82, 0x85, 0x01, 0x03, 0x01, 0x00, 0x09, 0x33, 0x44, 0x55, 0x66,
    ]);
    connection.sensor.pipeline.finish();
    assert_eq!(connection.agents(), ["chat"]);
    let counters = connection.sensor.pipeline.counters();
    assert_eq!(counters.unfinished_tls_streams, 0);
    assert_eq!(counters.http_heads_unread, 0);
}

#[test]
fn forged_syns_do_not_hide_the_next_request() {
    let mut connection = Connection::open();
    connection.send(&get("before"));
    for forged in 1..=5u32 {
        let syn = segment(CLIENT, SERVER, forged * 500_000_000, Flag::Syn, &[]);
        connection.sensor.feed(SECOND, &syn);
    }
    connection.send(&get("after"));
    assert_eq!(connection.agents(), ["before", "after"]);
}

/// A forged connection that stops close before the next request has a place for it
/// as well. The one that goes on right there has to get it, and all of it.
#[test]
fn a_forged_connection_does_not_hide_the_next_request() {
    for distance in [1, 100, 100_000, 500_000] {
        let mut connection = Connection::open_to(SERVER, 1_000_000);
        connection.send(&get("before"));
        let next = connection.seq;
        let forged = get("forged");
        connection.open_next(next - distance - len(&forged) - 1);
        connection.send(&forged);
        connection.seq = next;
        for part in get("after").chunks(2) {
            connection.send(part);
        }
        let agents = connection.agents();
        assert_eq!(agents, ["before", "forged", "after"], "{distance}");
        assert_eq!(connection.finish().http_gaps, 0, "{distance}");
    }
}

#[test]
fn a_forged_request_does_not_hide_one_in_progress() {
    let real = get("real");
    let (head, tail) = real.split_at(30);
    let mut connection = Connection::open();
    connection.send(head);
    for forged in 1..=5 {
        connection.send_at(forged * 500_000_000, &get("forged"));
    }
    connection.send(tail);
    assert_eq!(connection.agents().last(), Some(&"real"));
}

/// The first connection on this 4-tuple is over, but an HTTP connection never
/// looks finished. It must not push out the one that is being read.
#[test]
fn an_earlier_connection_does_not_displace_a_request_in_progress() {
    let second = get("second");
    let (head, tail) = second.split_at(30);
    let mut connection = Connection::open();
    connection.send(&get("first"));

    let syn = |isn| segment(CLIENT, SERVER, isn, Flag::Syn, &[]);
    connection.sensor.feed(SECOND, &syn(900_000_000));
    connection.send_at(900_000_001, head);
    connection.sensor.feed(SECOND, &syn(2_100_000_000));
    connection.send_at(900_000_001 + len(head), tail);
    assert_eq!(connection.agents(), ["first", "second"]);
}

/// Operating systems count their first sequence numbers up with the clock, so the
/// next connection can begin close behind the last one, or a little before its end.
/// Its requests must not be taken for what comes after a gap in that one, not even
/// when one overtakes another or is sent again.
#[test]
fn a_connection_that_begins_close_behind_the_last_one_is_read() {
    for distance in [1, 100, 100_000, 500_000, -20] {
        let mut connection = Connection::open();
        connection.send(&get("first"));
        connection.open_next(connection.seq.wrapping_add_signed(distance));
        connection.send(&get("second"));
        let late = connection.seq;
        connection.lose(&get("third"));
        connection.send(&get("fourth"));
        for _ in 0..2 {
            connection.send_at(late, &get("third"));
        }
        connection.confirm();
        let agents = connection.agents();
        assert_eq!(agents, ["first", "second", "third", "fourth"], "{distance}");
        assert_eq!(connection.finish().http_gaps, 0, "{distance}");
    }
}

/// What follows the handshake in a tunnel looks to the connection before it like
/// something behind a gap. That connection keeps it, and gets nothing else for it.
#[test]
fn a_tunnel_that_begins_close_behind_the_last_connection_is_read_once() {
    let hello = hello("hidden.example");
    for confirmed in [true, false] {
        let mut connection = Connection::open_to(PROXY, 1_000);
        connection.send(&get("first"));
        connection.open_next(connection.seq + 100);
        connection.send(&connect(""));
        let start = connection.seq;
        connection.send(&hello);
        connection.send(&[0x14, 3, 3, 0, 1, 1]);
        connection.send_at(start, &hello);
        if confirmed {
            connection.confirm();
        }
        connection.open_next(connection.seq + 100);
        connection.send(&get("last"));
        assert_eq!(connection.sensor.server_names(), ["hidden.example"]);
        assert_eq!(connection.agents(), ["first", "last"], "{confirmed}");
    }
}

/// The connection that carried the upload was given up, and the next one can begin
/// anywhere, also where the rest of the upload would have been.
#[test]
fn the_rest_of_an_upload_that_was_given_up_does_not_hide_the_next_connection() {
    const SIZE: u32 = 900_000_000;
    let length = format!("Content-Length: {SIZE}\r\n");
    let chunk = format!("{SIZE:x}\r\n");
    for (framing, start) in [
        (length.as_str(), ""),
        ("Transfer-Encoding: chunked\r\n", &chunk),
    ] {
        for distance in [1, 1_000, SIZE / 2, SIZE - 2_000] {
            let mut connection = Connection::open();
            connection.send(&request("PUT", "upload", framing, start.as_bytes()));
            connection.send(&[0x5a; 1_000]);
            connection.open_next(connection.seq + distance);
            for agent in ["one", "two", "three"] {
                connection.send(&get(agent));
            }
            let agents = connection.agents();
            assert_eq!(agents, ["upload", "one", "two", "three"], "{distance}");
            assert_eq!(connection.finish().http_gaps, 0, "{distance}");
        }
    }
}

/// Each segment of this upload starts like a request. On a 4-tuple that carried
/// a connection before, none of them must be handed to that one.
#[test]
fn a_body_on_a_reused_4_tuple_is_not_taken_for_requests() {
    let mut connection = Connection::open();
    connection.send(&get("first"));

    connection.open_next(900_000_000);
    let body = DECOY.repeat(400);
    let upload = post("upload", &body);
    let (head, body) = upload.split_at(upload.len() - body.len());
    connection.send(head);
    for part in body.chunks(DECOY.len()) {
        connection.send(part);
    }
    connection.send(&get("last"));
    assert_eq!(connection.agents(), ["first", "upload", "last"]);
    let counters = connection.sensor.pipeline.counters();
    assert_eq!(counters.segments_dropped, 0);
}

#[test]
fn a_syn_captured_after_the_request_it_announced_is_not_a_new_connection() {
    let mut sensor = Sensor::new();
    let request = get("early");
    sensor.feed(
        SECOND,
        &segment(CLIENT, SERVER, 1_001, Flag::Data, &request),
    );
    for _ in 0..2 {
        sensor.feed(SECOND, &segment(CLIENT, SERVER, 1_000, Flag::Syn, &[]));
    }
    let next = segment(
        CLIENT,
        SERVER,
        1_001 + len(&request),
        Flag::Data,
        &get("next"),
    );
    sensor.feed(SECOND, &next);
    assert_eq!(agents(&sensor), ["early", "next"]);
    assert_eq!(sensor.count(|e| matches!(e, StreamEvent::TcpSyn { .. })), 1);
    assert_eq!(sensor.pipeline.counters().flows_created, 1);
}

#[test]
fn an_open_connection_holds_no_memory_between_requests() {
    let mut connection = Connection::open();
    for n in 0..50 {
        connection.send(&post(&format!("client/{n}"), &[0x5a; 900]));
        assert_eq!(connection.sensor.pipeline.buffered_bytes(), 0);
    }
}

/// Giving up a connection that stands between two requests loses nothing, so a
/// full table does that before it touches any other. One is in the middle of a
/// handshake here, one in an upload whose end is not known yet, and one waits for a
/// segment with a later request at hand. All of them use ports that carried another
/// connection before.
#[test]
fn a_full_table_gives_up_idle_connections_before_one_in_progress() {
    let record = hello("patient.example");
    let chunked = "Transfer-Encoding: chunked\r\n";
    let upload = request("POST", "upload", chunked, b"");
    let chunk = format!("{:x}\r\n", DECOY.len());
    let [one, two, three] = ["one", "two", "three"].map(get);
    let exchange = |sensor: &mut Sensor, at, client, server| {
        for (src, dst, bytes) in [
            (client, server, &get("idle")[..]),
            (server, client, b"HTTP/1.1 200 OK\r\n"),
        ] {
            let frame = segment(src, dst, 900_000_000, Flag::Data, bytes);
            sensor.feed(at, &frame);
        }
    };
    for (parts, order, names, requests) in [
        (
            [&record[..20], &record[20..40], &record[40..]],
            [0, 1, 2],
            &["patient.example"][..],
            &[][..],
        ),
        (
            [&upload, chunk.as_bytes(), DECOY],
            [0, 1, 2],
            &[],
            &["upload"],
        ),
        (
            [&one, &two, &three],
            [0, 2, 1],
            &[],
            &["one", "two", "three"],
        ),
    ] {
        let mut sensor = Sensor::with_config(PipelineConfig {
            max_flows: 8,
            ..PipelineConfig::default()
        });
        let part = |n: usize| {
            let before: u32 = parts[..n].iter().map(|part| len(part)).sum();
            segment(CLIENT, PROXY, 1 + before, Flag::Data, parts[n])
        };
        exchange(&mut sensor, 0, CLIENT, PROXY);
        sensor.feed(0, &part(order[0]));
        sensor.feed(0, &part(order[1]));
        for port in 1..=40 {
            exchange(&mut sensor, u64::from(port), ([10, 0, 0, 6], port), SERVER);
        }
        sensor.feed(100, &part(order[2]));

        assert_eq!(sensor.server_names(), names);
        let mut read = agents(&sensor);
        read.retain(|agent| *agent != "idle");
        assert_eq!(read, requests);
        assert_eq!(sensor.pipeline.counters().flows_evicted_pressure, 0);
    }
}

#[test]
fn bytes_that_are_not_utf_8_do_not_hide_a_request() {
    for (place, bytes) in [
        (
            "header",
            &b"GET / HTTP/1.1\r\nUser-Agent: odd\r\nX: \xff\r\n\r\n"[..],
        ),
        ("path", b"GET /caf\xe9 HTTP/1.1\r\nUser-Agent: odd\r\n\r\n"),
        (
            "name",
            b"GET / HTTP/1.1\r\nUser-Agent: odd\r\n\xffX: 1\r\n\r\n",
        ),
    ] {
        let mut connection = Connection::open();
        connection.send(bytes);
        assert_eq!(connection.agents(), ["odd"], "in the {place}");
    }
}

/// How a request frames its body, and what that body is made of.
fn any_request() -> impl Strategy<Value = (u8, Vec<Vec<u8>>)> {
    let part = prop_oneof![
        prop::collection::vec(any::<u8>(), 1..60),
        Just(DECOY.to_vec()),
    ];
    (0u8..3, prop::collection::vec(part, 0..4))
}

const MAX_CUTS: usize = 40;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    /// Any mix of requests, cut anywhere and delivered in any order, gives
    /// exactly the requests that were sent. It makes no difference that some
    /// segments come twice, or that this connection begins close behind another
    /// one on the same ports.
    #[test]
    fn a_conversation_reads_the_same_however_it_was_cut_and_reordered(
        behind_another in prop::option::of(1u32..500_000),
        requests in prop::collection::vec(any_request(), 1..8),
        cuts in prop::collection::vec(any::<prop::sample::Index>(), 0..MAX_CUTS),
        order in prop::collection::vec(any::<u32>(), MAX_CUTS + 1),
    ) {
        let mut connection = Connection::open();
        let mut stream = Vec::new();
        let mut expected = Vec::new();
        if let Some(distance) = behind_another {
            connection.send(&get("another"));
            connection.open_next(connection.seq + distance);
            expected.push("another".to_owned());
        }
        for (n, (framing, parts)) in requests.iter().enumerate() {
            let agent = format!("client/{n}");
            let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
            stream.extend(match framing {
                0 => get(&agent),
                1 => post(&agent, &parts.concat()),
                _ => post_in_chunks(&agent, &parts),
            });
            expected.push(agent);
        }
        let mut ends: Vec<usize> = cuts.iter().map(|cut| cut.index(stream.len())).collect();
        ends.extend([0, stream.len()]);
        ends.sort_unstable();
        ends.dedup();
        let mut segments: Vec<(u32, &[usize])> = order.into_iter().zip(ends.windows(2)).collect();
        segments.sort_unstable();

        let start = connection.seq;
        let repeated = segments.iter().filter(|(order, _)| order % 2 == 0);
        for (_, ends) in segments.iter().chain(repeated) {
            let seq = start + u32::try_from(ends[0]).unwrap();
            connection.send_at(seq, &stream[ends[0]..ends[1]]);
        }
        connection.seq += len(&stream);
        connection.confirm();
        prop_assert_eq!(connection.agents(), expected);
        prop_assert_eq!(connection.finish().http_gaps, 0);
    }
}
