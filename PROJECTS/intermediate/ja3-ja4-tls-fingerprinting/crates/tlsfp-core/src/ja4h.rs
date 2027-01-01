// ©AngelaMos | 2026
// ja4h.rs

use crate::fingerprint::Ja4Family;
use crate::hash::{EMPTY_SECTION, section_hash};

/// A parsed HTTP request, holding what JA4H reads.
///
/// JA4H fingerprints an HTTP client from one request: its method, version,
/// whether it carries cookies and a referer, the names of its other headers in
/// the order they were sent, its accept language, and its cookie names and
/// values. A request that omits an accept language and sends no cookies is far
/// more likely to be a script than a person, and JA4H makes that visible in the
/// first few characters.
///
/// This applies to cleartext HTTP only. Over HTTPS the request is encrypted and
/// invisible to a passive observer, and HTTP/2 carries its headers in HPACK,
/// which a passive tool cannot decode without following the whole connection.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
}

/// Parses an HTTP/1.x request from the start of a reassembled byte stream.
///
/// Returns `None` when the first line does not hold a method, a target, and a
/// version. Header names keep their original case because JA4H hashes them as
/// sent.
///
/// Servers read much more than what is well formed, and a request that is left
/// out here for a flaw they forgive is one that a client can hide on purpose:
///
/// - RFC 9112 allows a server to end a line at an LF, with any number of CRs in
///   front of it or none (Section 2.2), to split the first line at any whitespace
///   (Section 3), and to join a line that starts with whitespace to the one before
///   it (Section 5.2).
/// - A line without a colon is no header, but the ones behind it are.
/// - Any byte above 0x7f can turn up in a path or a header value, and old clients
///   send Latin-1 there. What is not UTF-8 is read as U+FFFD.
#[must_use]
pub fn parse_http_request(bytes: &[u8]) -> Option<HttpRequest> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.split('\n').map(|line| line.trim_end_matches('\r'));

    let mut words = lines.next()?.split_ascii_whitespace();
    let method = words.next()?.to_string();
    let _target = words.next()?;
    let version = words.next_back()?.strip_prefix("HTTP/")?.replace('.', "");

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            if let Some((_, value)) = headers.last_mut() {
                if !value.is_empty() {
                    value.push(' ');
                }
                value.push_str(line.trim());
            }
        } else if let Some((name, value)) = line.split_once(':') {
            headers.push((name.to_string(), value.trim_start().to_string()));
        }
    }

    Some(HttpRequest {
        method,
        version,
        headers,
    })
}

/// Computes the JA4H fingerprint for a parsed HTTP request.
#[must_use]
pub fn ja4h(req: &HttpRequest) -> Ja4Family {
    let method = method_code(&req.method);
    let version = version_code(&req.version);
    let cookie_flag = if has_header(req, "cookie") { 'c' } else { 'n' };
    let referer_flag = if has_named_header(req, "referer") {
        'r'
    } else {
        'n'
    };

    let counted: Vec<&str> = req
        .headers
        .iter()
        .map(|(name, _)| name.as_str())
        .filter(|name| is_counted_header(name))
        .collect();
    let header_len = counted.len().min(99);
    let lang = accept_language(req);

    let prefix = format!("{method}{version}{cookie_flag}{referer_flag}{header_len:02}{lang}");
    let header_hash = section_hash(&counted.join(","));

    let cookies = cookie_pairs(req);
    let (cookie_hash, value_hash, raw_cookie_tail) = if let Some(mut pairs) = cookies {
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        let names: Vec<&str> = pairs.iter().map(|p| p.0.as_str()).collect();
        let entries: Vec<&str> = pairs.iter().map(|p| p.1.as_str()).collect();
        let (names, entries) = (names.join(","), entries.join(","));
        let tail = format!("{names}_{entries}");
        (section_hash(&names), section_hash(&entries), tail)
    } else {
        (
            EMPTY_SECTION.to_string(),
            EMPTY_SECTION.to_string(),
            String::new(),
        )
    };

    let hash = format!("{prefix}_{header_hash}_{cookie_hash}_{value_hash}");
    let raw = format!("{prefix}_{}_{raw_cookie_tail}", counted.join(","));
    Ja4Family::new(hash, raw)
}

fn method_code(method: &str) -> String {
    let letters = method.chars().filter(char::is_ascii_alphabetic);
    let code: String = letters.map(|c| c.to_ascii_lowercase()).take(2).collect();
    format!("{code:0<2}")
}

fn version_code(version: &str) -> String {
    match version {
        "2" | "20" => "20".to_string(),
        "3" | "30" => "30".to_string(),
        "10" => "10".to_string(),
        _ => "11".to_string(),
    }
}

fn has_header(req: &HttpRequest, prefix_lower: &str) -> bool {
    req.headers
        .iter()
        .any(|(name, _)| name.to_lowercase().starts_with(prefix_lower))
}

fn has_named_header(req: &HttpRequest, name_lower: &str) -> bool {
    req.headers
        .iter()
        .any(|(name, _)| name.to_lowercase() == name_lower)
}

fn is_counted_header(name: &str) -> bool {
    let lower = name.to_lowercase();
    !name.starts_with(':') && !lower.starts_with("cookie") && lower != "referer" && !name.is_empty()
}

fn accept_language(req: &HttpRequest) -> String {
    let languages = req
        .headers
        .iter()
        .find(|(name, _)| name.to_lowercase() == "accept-language")
        .map_or("", |(_, value)| value);
    let first = languages.split([',', ';']).next().unwrap_or_default();
    let mut code = String::new();
    for byte in first.bytes() {
        match byte {
            b'-' | b' ' | b'\t'..=b'\r' => {}
            b'a'..=b'z' | b'A'..=b'Z' => code.push(char::from(byte.to_ascii_lowercase())),
            _ => code.push_str(&hex::encode([byte])),
        }
    }
    format!("{code:0<4.4}")
}

fn cookie_pairs(req: &HttpRequest) -> Option<Vec<(String, String)>> {
    let (_, value) = req
        .headers
        .iter()
        .find(|(name, _)| name.to_lowercase() == "cookie")?;
    let pairs = value
        .split(';')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| {
            let name = p.split('=').next().unwrap_or(p).trim().to_string();
            (name, p.to_string())
        })
        .collect();
    Some(pairs)
}

#[cfg(test)]
mod tests {
    use super::{parse_http_request, version_code};

    #[test]
    fn parses_request_line_and_headers() {
        let raw = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n";
        let req = parse_http_request(raw).unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.version, "11");
        assert_eq!(req.headers.len(), 2);
        assert_eq!(
            req.headers[0],
            ("Host".to_string(), "example.com".to_string())
        );
    }

    #[test]
    fn a_flaw_in_a_head_changes_nothing_about_the_rest_of_it() {
        for (flaw, head) in [
            ("LF line ends", "GET / HTTP/1.1\nHost: a\nX: b c\n\n"),
            (
                "mixed line ends",
                "GET / HTTP/1.1\nHost: a\r\nX: b c\r\r\n\n",
            ),
            (
                "a line without a colon",
                "GET / HTTP/1.1\r\nHost: a\r\nFoo\r\nX: b c\r\n\r\n",
            ),
            (
                "a folded line",
                "GET / HTTP/1.1\r\nHost: a\r\nX: b\r\n\t c\r\n\r\n",
            ),
            (
                "a value on a line of its own",
                "GET / HTTP/1.1\r\nHost:\r\n a\r\nX: b c\r\n\r\n",
            ),
            (
                "a folded line in front of the headers",
                "GET / HTTP/1.1\r\n Y: z\r\nHost: a\r\nX: b c\r\n\r\n",
            ),
            (
                "two spaces",
                "GET  /  HTTP/1.1\r\nHost: a\r\nX: b c\r\n\r\n",
            ),
            ("tabs", "GET\t/\tHTTP/1.1\r\nHost: a\r\nX: b c\r\n\r\n"),
            (
                "a space behind the version",
                "GET / HTTP/1.1 \r\nHost: a\r\nX: b c\r\n\r\n",
            ),
            (
                "a space in the target",
                "GET /d e HTTP/1.1\r\nHost: a\r\nX: b c\r\n\r\n",
            ),
        ] {
            let req = parse_http_request(head.as_bytes()).unwrap_or_else(|| panic!("{flaw}"));
            let headers: Vec<(&str, &str)> = req
                .headers
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            assert_eq!((req.method.as_str(), req.version.as_str()), ("GET", "11"));
            assert_eq!(headers, [("Host", "a"), ("X", "b c")], "{flaw}");
        }
    }

    #[test]
    fn a_first_line_without_a_method_a_target_and_a_version_is_no_request() {
        for line in ["", "GET", "GET /", "GET HTTP/1.1", "GET / RTSP/1.0"] {
            let head = format!("{line}\r\nHost: a\r\n\r\n");
            assert!(parse_http_request(head.as_bytes()).is_none(), "{line:?}");
        }
    }

    #[test]
    fn version_codes() {
        assert_eq!(version_code("11"), "11");
        assert_eq!(version_code("10"), "10");
        assert_eq!(version_code("2"), "20");
    }
}
