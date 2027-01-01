// ©AngelaMos | 2026
// event.rs
//
// The events that leave the engine
//
// A StreamEvent is one fingerprint with what was read next to it, such as the
// server name of a ClientHello. A FingerprintEvent adds the time and the two
// addresses, and src is always the side that sent the fingerprinted bytes. As
// text it is one line, and nothing a client sends can break out of it. As JSON
// it is what --json prints and what the dashboard reads.
//
// Key exports:
//   StreamEvent - one variant for each kind of fingerprint
//   FingerprintEvent - a StreamEvent with its time, source, and destination
//
// Connects to:
//   tls.rs, http.rs, conversation.rs - make the events of a stream
//   pipeline/mod.rs - makes those of a SYN and wraps all of them
//   matcher.rs, history.rs - look them up and remember them in tlsfp-intel

use std::borrow::Cow;
use std::fmt::{self, Write as _};
use std::net::SocketAddr;

use serde::Serialize;

use crate::fingerprint::{Ja3, Ja4Family};
use crate::ja3::{ja3, ja3_string, ja3s, ja3s_string};
use crate::ja4::{Transport, ja4, ja4s};
use crate::parse::{ClientHello, ServerHello};
use crate::printable::Escaping;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StreamEvent {
    ClientHello {
        ja3: Ja3,
        ja3_raw: String,
        ja4: Ja4Family,
        sni: Option<String>,
        alpn: Option<String>,
    },
    ServerHello {
        ja3s: Ja3,
        ja3s_raw: String,
        ja4s: Ja4Family,
    },
    Certificate {
        ja4x: String,
    },
    HttpRequest {
        ja4h: Ja4Family,
        method: String,
        host: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        user_agent: Option<String>,
    },
    TcpSyn {
        ja4t: String,
    },
    TcpSynAck {
        ja4ts: String,
    },
}

impl StreamEvent {
    #[must_use]
    pub fn client_hello(hello: &ClientHello<'_>, transport: Transport) -> Self {
        Self::ClientHello {
            ja3: ja3(hello),
            ja3_raw: ja3_string(hello),
            ja4: ja4(hello, transport),
            sni: hello.server_name().map(Cow::into_owned),
            alpn: hello
                .alpn_protocols()
                .first()
                .map(|p| String::from_utf8_lossy(p).into_owned()),
        }
    }

    #[must_use]
    pub fn server_hello(hello: &ServerHello<'_>, transport: Transport) -> Self {
        Self::ServerHello {
            ja3s: ja3s(hello),
            ja3s_raw: ja3s_string(hello),
            ja4s: ja4s(hello, transport),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FingerprintEvent {
    pub ts_nanos: u64,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    #[serde(flatten)]
    pub event: StreamEvent,
}

impl fmt::Display for FingerprintEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let f = &mut Escaping(f);
        let secs = self.ts_nanos / 1_000_000_000;
        let millis = self.ts_nanos % 1_000_000_000 / 1_000_000;
        write!(f, "{secs}.{millis:03} {} -> {} ", self.src, self.dst)?;
        match &self.event {
            StreamEvent::ClientHello {
                ja3,
                ja4,
                sni,
                alpn,
                ..
            } => {
                write!(f, "client_hello ja4={} ja3={ja3}", ja4.hash)?;
                if let Some(sni) = sni {
                    write!(f, " sni={sni}")?;
                }
                if let Some(alpn) = alpn {
                    write!(f, " alpn={alpn}")?;
                }
                Ok(())
            }
            StreamEvent::ServerHello { ja3s, ja4s, .. } => {
                write!(f, "server_hello ja4s={} ja3s={ja3s}", ja4s.hash)
            }
            StreamEvent::Certificate { ja4x } => write!(f, "certificate ja4x={ja4x}"),
            StreamEvent::HttpRequest {
                ja4h,
                method,
                host,
                user_agent,
            } => {
                write!(f, "http_request ja4h={} method={method}", ja4h.hash)?;
                if let Some(host) = host {
                    write!(f, " host={host}")?;
                }
                if let Some(user_agent) = user_agent {
                    write!(f, " ua={user_agent}")?;
                }
                Ok(())
            }
            StreamEvent::TcpSyn { ja4t } => write!(f, "tcp_syn ja4t={ja4t}"),
            StreamEvent::TcpSynAck { ja4ts } => write!(f, "tcp_syn_ack ja4ts={ja4ts}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{FingerprintEvent, Ja3, Ja4Family, StreamEvent};

    #[test]
    fn json_shape_is_tagged_and_flat() {
        let event = FingerprintEvent {
            ts_nanos: 1_500_000_000,
            src: "10.0.0.1:40000".parse().unwrap(),
            dst: "10.0.0.2:443".parse().unwrap(),
            event: StreamEvent::Certificate {
                ja4x: "7d5dbb3783b4_ba7ce0880c07_7bf9a7bf7029".into(),
            },
        };
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["kind"], "certificate");
        assert_eq!(json["ja4x"], "7d5dbb3783b4_ba7ce0880c07_7bf9a7bf7029");
        assert_eq!(json["src"], "10.0.0.1:40000");
    }

    #[test]
    fn display_is_one_greppable_line() {
        let event = FingerprintEvent {
            ts_nanos: 1_234_000_000,
            src: "10.0.0.1:40000".parse().unwrap(),
            dst: "10.0.0.2:443".parse().unwrap(),
            event: StreamEvent::TcpSyn {
                ja4t: "64240_2-1-3-1-1-4_1460_8".into(),
            },
        };
        assert_eq!(
            event.to_string(),
            "1.234 10.0.0.1:40000 -> 10.0.0.2:443 tcp_syn ja4t=64240_2-1-3-1-1-4_1460_8"
        );
    }

    #[test]
    fn no_field_can_break_out_of_the_line() {
        const HOSTILE: &str = "\u{1b}[2J\nforged";
        let text = || HOSTILE.to_owned();
        let hash = || Ja4Family::new(text(), String::new());
        for event in [
            StreamEvent::ClientHello {
                ja3: Ja3::from_digest([0; 16]),
                ja3_raw: String::new(),
                ja4: hash(),
                sni: Some(text()),
                alpn: Some(text()),
            },
            StreamEvent::ServerHello {
                ja3s: Ja3::from_digest([0; 16]),
                ja3s_raw: String::new(),
                ja4s: hash(),
            },
            StreamEvent::Certificate { ja4x: text() },
            StreamEvent::HttpRequest {
                ja4h: hash(),
                method: text(),
                host: Some(text()),
                user_agent: Some(text()),
            },
            StreamEvent::TcpSyn { ja4t: text() },
            StreamEvent::TcpSynAck { ja4ts: text() },
        ] {
            let event = FingerprintEvent {
                ts_nanos: 0,
                src: "10.0.0.1:40000".parse().unwrap(),
                dst: "10.0.0.2:443".parse().unwrap(),
                event,
            };
            let line = event.to_string();
            assert!(!line.chars().any(char::is_control), "{line:?}");
            let json = serde_json::to_string(&event).unwrap();
            let sent = serde_json::to_string(HOSTILE).unwrap();
            assert!(json.contains(&sent), "JSON keeps what was sent: {json}");
        }
    }
}
