// ©AngelaMos | 2026
// http.rs
//
// Follows the HTTP/1.x requests one client sends over a connection
//
// A connection rarely carries a single request. Browsers keep theirs open, and
// a reverse proxy sends the requests of all its clients to the server behind it
// over a few connections that last for hours. Finding the next request means
// knowing where the one before it ends. The walk here therefore goes from head
// to head by the lengths the client declares and looks at nothing in between,
// so a body that contains what looks like a request is passed over like any
// other.
//
// Once the first byte of a body or a chunk has arrived, the rest of it can be
// missing from the capture, up to a gigabyte at a time. Anything else that is
// missing or makes no sense loses the walk, until a segment opens with a
// request. TCP does not promise that one ever does, but nearly all requests
// start a segment.
//
// Servers read more than what is well formed, and a sensor that is stricter
// than they are is one a client can hide from. So a line may end in an LF
// without a CR here, any whitespace may stand in front of a request, and its
// method may be any word.
//
// Key exports:
//   Requests - where the walk stands: in a head, a body, a chunk size, or lost
//   Opening - what some bytes are the start of, judged by their first line
//
// Connects to:
//   tls.rs - advances the walk, and lends can_turn_into_a_hello
//   conversation.rs - counts Unreadable and Headless, and turns them into Lost
//   ja4h.rs - reads and fingerprints each head

use crate::ja4h::{HttpRequest, ja4h, parse_http_request};
use crate::pipeline::event::StreamEvent;
use crate::pipeline::tls::can_turn_into_a_hello;

const COMMON_METHODS: [&[u8]; 9] = [
    b"GET", b"POST", b"PUT", b"HEAD", b"DELETE", b"OPTIONS", b"PATCH", b"TRACE", b"CONNECT",
];

const VERSION_PREFIX: &[u8] = b"HTTP/";

const HTTP_2_PREFACE: &[u8] = b"PRI * HTTP/2.0";

const HEAD_CAP: usize = 64 * 1024;

const LINE_CAP: usize = 4 * 1024;

const MAX_STEP: u32 = 1 << 30;

#[must_use]
pub fn leading_whitespace(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        .count()
}

#[must_use]
pub fn holds_no_request(stream: &[u8]) -> bool {
    opens_an_answer(stream) || stream.starts_with(HTTP_2_PREFACE)
}

fn opens_an_answer(stream: &[u8]) -> bool {
    let Some(line) = stream.strip_prefix(VERSION_PREFIX) else {
        return false;
    };
    let status = line.split(|byte| *byte == b' ').nth(1);
    status.is_some_and(|status| status.first().is_some_and(u8::is_ascii_digit))
}

#[must_use]
pub fn starts_a_common_method(bytes: &[u8]) -> bool {
    COMMON_METHODS
        .iter()
        .any(|method| method.starts_with(bytes))
}

#[must_use]
pub fn completes_a_common_method(begun: &[u8], rest: &[u8]) -> bool {
    COMMON_METHODS
        .iter()
        .filter_map(|method| method.strip_prefix(begun))
        .any(|missing| rest.starts_with(missing))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opening {
    Request,
    Senseless,
    Unclear,
    Other,
}

impl Opening {
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        let line = &bytes[leading_whitespace(bytes)..];
        let method = line.iter().take_while(|byte| is_token(**byte)).count();
        let (method, rest) = line.split_at(method);
        let unfinished = if line.len() <= LINE_CAP {
            Self::Unclear
        } else {
            Self::Other
        };
        match rest {
            [] => return unfinished,
            [b' ' | b'\t', ..] if !line.starts_with(HTTP_2_PREFACE) => {}
            _ => return Self::Other,
        }
        let is_common = COMMON_METHODS.contains(&method);
        match rest.iter().position(|byte| *byte == b'\n') {
            Some(end) if ends_in_a_version(&rest[..end]) => Self::Request,
            Some(_) if is_common => Self::Senseless,
            Some(_) => Self::Other,
            None if is_common => Self::Request,
            None => unfinished,
        }
    }
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(byte, b'!' | b'#'..=b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'..=b'`' | b'|' | b'~')
}

fn ends_in_a_version(line: &[u8]) -> bool {
    let mut words = line.trim_ascii_end().rsplit(u8::is_ascii_whitespace);
    let version = words
        .next()
        .and_then(|last| last.strip_prefix(VERSION_PREFIX));
    version.is_some_and(|digits| digits.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'.')))
}

#[derive(Debug)]
pub enum Requests {
    Head { scanned: usize },
    Body { left: u64, chunked: bool },
    ChunkSize,
    Trailer,
    Lost,
    Unreadable,
    Headless,
}

impl Requests {
    pub const START: Self = Self::Head { scanned: 0 };

    #[must_use]
    pub fn between_two(&self) -> bool {
        matches!(self, Self::Head { scanned: 0 })
    }

    pub fn advance(&mut self, stream: &[u8], sink: &mut impl FnMut(StreamEvent)) -> u32 {
        match *self {
            Self::Head { scanned: 0 } if leading_whitespace(stream) > 0 => {
                length(&stream[..leading_whitespace(stream)])
            }
            Self::Head { scanned: 0 } => match Opening::of(stream) {
                Opening::Request | Opening::Senseless => self.head(stream, 0, sink),
                Opening::Unclear => 0,
                Opening::Other if can_turn_into_a_hello(stream) => 0,
                Opening::Other => self.lose_track(stream),
            },
            Self::Head { scanned } => self.head(stream, scanned, sink),
            Self::Body { left, chunked } => {
                let step = u32::try_from(left).unwrap_or(MAX_STEP).min(MAX_STEP);
                *self = match left - u64::from(step) {
                    0 if chunked => Self::ChunkSize,
                    0 => Self::START,
                    left => Self::Body { left, chunked },
                };
                step
            }
            Self::ChunkSize => self.line(stream, |line| {
                if line.is_empty() {
                    return Some(Self::ChunkSize);
                }
                let digits = line.split(|byte| *byte == b';').next()?;
                let digits = std::str::from_utf8(digits).ok()?.trim();
                match i64::from_str_radix(digits, 16).ok()? {
                    0 => Some(Self::Trailer),
                    size => Some(Self::Body {
                        left: u64::try_from(size).ok()?,
                        chunked: true,
                    }),
                }
            }),
            Self::Trailer => self.line(stream, |line| {
                Some(if line.is_empty() {
                    Self::START
                } else {
                    Self::Trailer
                })
            }),
            Self::Lost | Self::Unreadable | Self::Headless => length(stream),
        }
    }

    fn head(&mut self, stream: &[u8], scanned: usize, sink: &mut impl FnMut(StreamEvent)) -> u32 {
        let Some(end) = end_of_head(stream, scanned) else {
            if stream.len() > HEAD_CAP {
                *self = Self::Unreadable;
                return length(stream);
            }
            *self = Self::Head {
                scanned: stream.len(),
            };
            return 0;
        };
        let head = &stream[..end];
        let Some(request) = parse_http_request(head) else {
            *self = Self::Unreadable;
            return length(stream);
        };
        *self = Self::after(&request);
        sink(event(&request));
        length(head)
    }

    fn after(request: &HttpRequest) -> Self {
        let values = |wanted: &'static str| {
            request
                .headers
                .iter()
                .filter(move |(name, _)| name.eq_ignore_ascii_case(wanted))
                .flat_map(|(_, value)| value.split(','))
                .map(str::trim)
        };
        if request.method == "CONNECT" {
            return Self::START;
        }
        if let Some(coding) = values("transfer-encoding").next_back() {
            return if coding.eq_ignore_ascii_case("chunked") {
                Self::ChunkSize
            } else {
                Self::Lost
            };
        }
        let mut lengths = values("content-length").map(str::parse::<u64>);
        match lengths.next() {
            None | Some(Ok(0)) => Self::START,
            Some(Ok(left)) if lengths.all(|other| other == Ok(left)) => Self::Body {
                left,
                chunked: false,
            },
            Some(_) => Self::Lost,
        }
    }

    fn line(&mut self, stream: &[u8], next: impl FnOnce(&[u8]) -> Option<Self>) -> u32 {
        let Some(end) = stream.iter().position(|byte| *byte == b'\n') else {
            return if stream.len() > LINE_CAP {
                self.lose_track(stream)
            } else {
                0
            };
        };
        let Some(next) = next(without_cr(&stream[..end])) else {
            return self.lose_track(stream);
        };
        *self = next;
        length(&stream[..=end])
    }

    fn lose_track(&mut self, stream: &[u8]) -> u32 {
        *self = Self::Lost;
        length(stream)
    }
}

fn event(request: &HttpRequest) -> StreamEvent {
    let header = |wanted: &str| {
        request
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
            .map(|(_, value)| value.clone())
    };
    StreamEvent::HttpRequest {
        ja4h: ja4h(request),
        method: request.method.clone(),
        host: header("host"),
        user_agent: header("user-agent"),
    }
}

fn end_of_head(stream: &[u8], scanned: usize) -> Option<usize> {
    (scanned..stream.len())
        .filter(|&at| stream[at] == b'\n')
        .find(|&at| without_cr(&stream[..at]).ends_with(b"\n"))
        .map(|at| at + 1)
}

fn without_cr(line: &[u8]) -> &[u8] {
    let last = line.iter().rposition(|byte| *byte != b'\r');
    last.map_or(&[], |last| &line[..=last])
}

fn length(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::{HEAD_CAP, LINE_CAP, Opening, Requests};

    #[test]
    fn a_request_shows_in_its_first_line() {
        for (bytes, opening) in [
            ("GET / HTTP/1.1\r\n", Opening::Request),
            ("GET / HTTP/1.1\n", Opening::Request),
            ("\n\r \r\nGET\t/ HTTP/1.0 \r\n", Opening::Request),
            ("PROPFIND / HTTP/1.1\r\nDepth: 1\r\n", Opening::Request),
            ("m-search * HTTP/1.1\r\n", Opening::Request),
            ("POST /a/target/that/goes/o", Opening::Request),
            ("PROPFIND /a/target/that/goes/o", Opening::Unclear),
            ("GE", Opening::Unclear),
            ("\r\n", Opening::Unclear),
            ("GET without the rest\r\n", Opening::Senseless),
            ("GET / HTTP/1.1\" 200 5 \"curl/8\"\n", Opening::Senseless),
            ("GET / HTTP/1.1\"\n", Opening::Senseless),
            ("GET / HTTP/1.1 200 5\n", Opening::Senseless),
            ("10.0.0.1 \"GET / HTTP/1.1\" 200 5\n", Opening::Other),
            ("EHLO mail.example\r\n", Opening::Other),
            ("Upgrade: HTTP/2.0\r\n", Opening::Other),
            ("SSH-2.0-OpenSSH_9.7\r\n", Opening::Other),
            ("HTTP/1.1 200 OK\r\n", Opening::Other),
            ("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", Opening::Other),
            ("\u{17}\u{3}\u{3}\0\u{30}", Opening::Other),
        ] {
            assert_eq!(Opening::of(bytes.as_bytes()), opening, "{bytes:?}");
        }
    }

    fn after(method: &str, headers: &str) -> Requests {
        let mut walk = Requests::START;
        let head = format!("{method} / HTTP/1.1\r\n{headers}\r\n");
        let step = walk.advance(head.as_bytes(), &mut |_| {});
        assert_eq!(step as usize, head.len(), "the head is all there is");
        walk
    }

    #[test]
    fn a_body_ends_where_its_headers_say() {
        for (method, headers, expected) in [
            ("GET", "", "Head { scanned: 0 }"),
            ("GET", "Content-Length: 0\r\n", "Head { scanned: 0 }"),
            (
                "PUT",
                "content-length:  7 \r\n",
                "Body { left: 7, chunked: false }",
            ),
            (
                "PUT",
                "Content-Length: 7, 7\r\nContent-Length: 7\r\n",
                "Body { left: 7, chunked: false }",
            ),
            ("PUT", "Content-Length: 7\r\nContent-Length: 8\r\n", "Lost"),
            ("PUT", "Content-Length: seven\r\n", "Lost"),
            ("PUT", "Content-Length: -7\r\n", "Lost"),
            ("PUT", "Transfer-Encoding: Chunked\r\n", "ChunkSize"),
            (
                "PUT",
                "Transfer-Encoding: gzip, chunked\r\nContent-Length: 7\r\n",
                "ChunkSize",
            ),
            ("PUT", "Transfer-Encoding: chunked, gzip\r\n", "Lost"),
            ("CONNECT", "Content-Length: 7\r\n", "Head { scanned: 0 }"),
        ] {
            let walk = after(method, headers);
            assert_eq!(format!("{walk:?}"), expected, "{method} with {headers:?}");
        }
    }

    #[test]
    fn a_long_body_is_passed_over_in_steps_of_less_than_half_the_sequence_space() {
        const LENGTH: u64 = 5_000_000_000;
        let mut walk = after("PUT", &format!("Content-Length: {LENGTH}\r\n"));
        let mut passed = 0;
        while !walk.between_two() {
            let step = walk.advance(b"x", &mut |_| {});
            assert!((1..1 << 31).contains(&step));
            passed += u64::from(step);
        }
        assert_eq!(passed, LENGTH);
    }

    #[test]
    fn a_chunk_size_that_cannot_be_right_loses_the_walk() {
        for line in ["x", "-1", "fffffffffffffffff", "ffffffffffffffff"] {
            let mut walk = Requests::ChunkSize;
            walk.advance(format!("{line}\r\n").as_bytes(), &mut |_| {});
            assert!(matches!(walk, Requests::Lost), "{line:?} left it {walk:?}");
        }
    }

    #[test]
    fn a_head_ends_at_its_first_empty_line_however_it_arrives() {
        for end in ["\r\n\r\n", "\n\n", "\r\n\n", "\n\r\n", "\r\r\n\r\r\n"] {
            let head = format!("GET / HTTP/1.1{end}");
            let stream = format!("{head}\r\n\r\n");
            let mut walk = Requests::START;
            for arrived in 1..head.len() {
                let used = walk.advance(&stream.as_bytes()[..arrived], &mut |_| {});
                assert_eq!(used, 0, "{end:?} after {arrived} bytes");
            }
            let used = walk.advance(stream.as_bytes(), &mut |_| {});
            assert_eq!(used as usize, head.len(), "{end:?}");
        }
    }

    #[test]
    fn a_head_or_a_line_without_an_end_is_not_collected_for_ever() {
        for (mut walk, start, cap, end) in [
            (Requests::START, "GET /", HEAD_CAP, "Unreadable"),
            (Requests::START, "PROPFIND /", LINE_CAP, "Lost"),
            (Requests::ChunkSize, "", LINE_CAP, "Lost"),
            (Requests::Trailer, "", LINE_CAP, "Lost"),
        ] {
            let endless = format!("{start}{}", "a".repeat(cap + 1)).into_bytes();
            assert_eq!(walk.advance(&endless[..cap], &mut |_| {}), 0);
            let used = walk.advance(&endless[..=cap], &mut |_| {});
            assert_eq!(used as usize, cap + 1);
            assert_eq!(format!("{walk:?}"), end);
        }
    }
}
