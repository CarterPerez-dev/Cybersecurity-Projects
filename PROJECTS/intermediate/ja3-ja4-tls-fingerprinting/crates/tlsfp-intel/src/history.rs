// ©AngelaMos | 2026
// history.rs
//
// What detection remembers of the traffic it has seen
//
// The memory is the database, so a rule behaves the same whether it is fed a packet
// capture all at once or a live link one frame at a time, and a long running sensor keeps
// it across restarts. It has two parts. The sightings count how often each distinct
// fingerprint was seen (a JA4H by its first two sections), which says how new and how
// common one is. The observations are what single clients showed and claimed, with the
// connection each of them came over, for the rules that compare one with another.
//
// Observations are looked up within a span of capture time on both sides of an event.
// Captures are not analyzed in the order they were taken, private addresses repeat from
// one network to the next, and inside one capture the packets can be a little out of
// order.
//
// Every table keeps a fixed number of its newest rows. What a client sends decides how
// many there are, and a sensor must not fill the disk because of it. The newest row itself
// has to stay: SQLite gives the next one the highest id plus one, and a dashboard that
// asks for alerts after the last id it saw would miss one that got an old id again.
//
// Key exports:
//   Observation - of() makes one from an event, record() keeps it, the rest ask for others
//   Window - a span of capture time, both ends included
//   count_sighting, all_sightings - count one fingerprint, and add up all of them
//   keep_newest - drops the oldest rows of a table after one was added
//
// Connects to:
//   detect.rs - asks for earlier events with every new one, and then records it
//   signal.rs - tells which requests claim something that a rule can check
//   lib.rs - ja4_parts, for the cipher hash that a program keeps

use std::net::{IpAddr, Ipv4Addr};

use anyhow::Result;
use rusqlite::types::FromSql;
use rusqlite::{Connection, OptionalExtension, Params, Row, params};
use tlsfp_core::{FingerprintEvent, StreamEvent};

use crate::ja4_parts;
use crate::model::FpKind;
use crate::signal::{ua_family, ua_os_class};

const NANOS_PER_SEC: i64 = 1_000_000_000;

const MAX_USER_AGENT: usize = 512;

const MAX_SERVER_NAME: usize = 253;

const COLUMNS: &str =
    "ts, ip, port, peer, peer_port, server, fp_kind, fp_value, identity, client, user_agent";

#[derive(Debug, Clone, Copy)]
pub(crate) struct Window {
    pub from: i64,
    pub to: i64,
}

impl Window {
    pub const ALWAYS: Self = Self {
        from: i64::MIN,
        to: i64::MAX,
    };

    pub fn around(ts: i64, seconds: i64) -> Self {
        let reach = seconds.saturating_mul(NANOS_PER_SEC);
        Self {
            from: ts.saturating_sub(reach),
            to: ts.saturating_add(reach),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Observation {
    pub ts: i64,
    pub ip: String,
    pub port: u16,
    pub peer: String,
    pub peer_port: u16,
    pub server: String,
    pub kind: FpKind,
    pub value: String,
    pub identity: Option<String>,
    pub client: Option<String>,
    pub user_agent: Option<String>,
}

impl Observation {
    pub fn of(event: &FingerprintEvent, ts: i64, tool: Option<&str>) -> Option<Self> {
        let (peer, port) = (event.dst.ip().to_string(), event.src.port());
        let seen = |kind, value: &str, name: Option<&String>| Self {
            ts,
            ip: event.src.ip().to_string(),
            port,
            server: name
                .and_then(|name| server_name(name))
                .unwrap_or(peer.clone()),
            peer: peer.clone(),
            peer_port: event.dst.port(),
            kind,
            value: value.to_owned(),
            identity: None,
            client: None,
            user_agent: None,
        };
        match &event.event {
            StreamEvent::TcpSyn { ja4t } => Some(Self {
                identity: Some(ja4t.clone()),
                ..seen(FpKind::Ja4t, ja4t, None)
            }),
            StreamEvent::ClientHello { ja4, sni, .. } => Some(Self {
                identity: ja4_parts(&ja4.hash).map(|(_, cipher_hash)| cipher_hash),
                client: tool.map(str::to_owned),
                ..seen(FpKind::Ja4, &ja4.hash, sni.as_ref())
            }),
            StreamEvent::HttpRequest {
                ja4h,
                host,
                user_agent,
                ..
            } => {
                let user_agent = user_agent.as_deref()?;
                let user_agent: String = user_agent.chars().take(MAX_USER_AGENT).collect();
                let browser = ua_family(&user_agent).filter(|family| family.is_browser());
                if browser.is_none() && ua_os_class(&user_agent).is_none() {
                    return None;
                }
                Some(Self {
                    client: browser.map(|family| family.as_str().to_owned()),
                    user_agent: Some(user_agent),
                    ..seen(FpKind::Ja4h, &ja4h.hash, host.as_ref())
                })
            }
            StreamEvent::ServerHello { .. }
            | StreamEvent::Certificate { .. }
            | StreamEvent::TcpSynAck { .. } => None,
        }
    }

    fn from_row(row: &Row) -> rusqlite::Result<Self> {
        let kind: String = row.get(6)?;
        Ok(Self {
            ts: row.get(0)?,
            ip: row.get(1)?,
            port: row.get(2)?,
            peer: row.get(3)?,
            peer_port: row.get(4)?,
            server: row.get(5)?,
            kind: FpKind::from_token(&kind).unwrap_or(FpKind::Ja4),
            value: row.get(7)?,
            identity: row.get(8)?,
            client: row.get(9)?,
            user_agent: row.get(10)?,
        })
    }

    pub fn record(&self, conn: &Connection, max_rows: i64) -> Result<()> {
        let added = conn
            .prepare_cached(&format!(
                "INSERT INTO observation ({COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT DO NOTHING"
            ))?
            .execute(params![
                self.ts,
                self.ip,
                self.port,
                self.peer,
                self.peer_port,
                self.server,
                self.kind.as_str(),
                self.value,
                self.identity,
                self.client,
                self.user_agent,
            ])?;
        if added > 0 {
            keep_newest(conn, "observation", max_rows)?;
        }
        Ok(())
    }

    pub fn opening_syn(&self, conn: &Connection, window: Window) -> Result<Option<Self>> {
        let before = Window {
            to: self.ts,
            ..window
        };
        self.on_same_connection(conn, FpKind::Ja4t, before, "DESC")
    }

    pub fn request_without_syn(&self, conn: &Connection, window: Window) -> Result<Option<Self>> {
        let first_syn = self.on_same_connection(conn, FpKind::Ja4t, window, "ASC")?;
        let before = Window {
            to: first_syn.map_or(window.to, |syn| syn.ts - 1),
            ..window
        };
        self.on_same_connection(conn, FpKind::Ja4h, before, "DESC")
    }

    fn on_same_connection(
        &self,
        conn: &Connection,
        kind: FpKind,
        window: Window,
        order: &str,
    ) -> Result<Option<Self>> {
        find(
            conn,
            &format!(
                "ip = ?1 AND port = ?2 AND peer = ?3 AND peer_port = ?4 AND fp_kind = ?5
                 AND ts BETWEEN ?6 AND ?7 ORDER BY ts {order} LIMIT 1"
            ),
            params![
                self.ip,
                self.port,
                self.peer,
                self.peer_port,
                kind.as_str(),
                window.from,
                window.to,
            ],
        )
    }

    pub fn counterpart(
        &self,
        conn: &Connection,
        kind: FpKind,
        window: Window,
    ) -> Result<Option<Self>> {
        let places = if self.server == self.peer {
            vec![("peer", &self.peer)]
        } else {
            vec![("server", &self.server), ("server", &self.peer)]
        };
        for (column, place) in places {
            let found = find(
                conn,
                &format!(
                    "ip = ?1 AND {column} = ?2 AND fp_kind = ?3 AND client IS NOT NULL
                     AND ts BETWEEN ?4 AND ?5 ORDER BY ts DESC LIMIT 1"
                ),
                params![self.ip, place, kind.as_str(), window.from, window.to],
            )?;
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    pub fn identity_is_known(&self, conn: &Connection, window: Window) -> Result<bool> {
        number(
            conn,
            "SELECT EXISTS(SELECT 1 FROM observation
             WHERE ip = ?1 AND fp_kind = ?2 AND identity = ?3 AND ts BETWEEN ?4 AND ?5)",
            params![
                self.ip,
                self.kind.as_str(),
                self.identity,
                window.from,
                window.to
            ],
        )
    }

    pub fn identities(&self, conn: &Connection, window: Window) -> Result<i64> {
        number(
            conn,
            "SELECT count(DISTINCT identity) FROM observation
             WHERE ip = ?1 AND fp_kind = ?2 AND identity IS NOT NULL AND ts BETWEEN ?3 AND ?4",
            params![self.ip, self.kind.as_str(), window.from, window.to],
        )
    }

    pub fn ja4_is_known(&self, conn: &Connection, window: Window) -> Result<bool> {
        number(
            conn,
            "SELECT EXISTS(SELECT 1 FROM observation
             WHERE fp_kind = 'ja4' AND fp_value = ?1 AND ip = ?2 AND ts BETWEEN ?3 AND ?4)",
            params![self.value, self.ip, window.from, window.to],
        )
    }

    pub fn addresses(&self, conn: &Connection, window: Window) -> Result<i64> {
        number(
            conn,
            "SELECT count(DISTINCT ip) FROM observation
             WHERE fp_kind = 'ja4' AND fp_value = ?1 AND ts BETWEEN ?2 AND ?3",
            params![self.value, window.from, window.to],
        )
    }
}

pub(crate) fn count_sighting(
    conn: &Connection,
    kind: FpKind,
    value: &str,
    max_rows: i64,
) -> Result<i64> {
    let counted = match kind {
        FpKind::Ja4h => value
            .match_indices('_')
            .nth(1)
            .map_or(value, |(end, _)| &value[..end]),
        _ => value,
    };
    let seen = number(
        conn,
        "INSERT INTO sighting (fp_kind, fp_value, seen) VALUES (?1, ?2, 1)
         ON CONFLICT DO UPDATE SET seen = seen + 1 RETURNING seen",
        params![kind.as_str(), counted],
    )?;
    if seen == 1 {
        keep_newest(conn, "sighting", max_rows)?;
    }
    Ok(seen)
}

pub(crate) fn all_sightings(conn: &Connection) -> Result<i64> {
    number(conn, "SELECT sum(seen) FROM sighting", [])
}

pub(crate) fn keep_newest(conn: &Connection, table: &str, max_rows: i64) -> Result<()> {
    conn.prepare_cached(&format!("DELETE FROM {table} WHERE id <= ?1"))?
        .execute([conn.last_insert_rowid() - max_rows])?;
    Ok(())
}

fn find(conn: &Connection, condition: &str, params: impl Params) -> Result<Option<Observation>> {
    let sql = format!("SELECT {COLUMNS} FROM observation WHERE {condition}");
    let mut statement = conn.prepare_cached(&sql)?;
    Ok(statement
        .query_row(params, Observation::from_row)
        .optional()?)
}

fn number<T: FromSql>(conn: &Connection, sql: &str, params: impl Params) -> Result<T> {
    Ok(conn
        .prepare_cached(sql)?
        .query_row(params, |row| row.get(0))?)
}

fn server_name(asked_for: &str) -> Option<String> {
    let asked_for = asked_for.trim();
    if asked_for.starts_with('[') || asked_for.parse::<IpAddr>().is_ok() {
        return None;
    }
    let (host, _port) = asked_for.split_once(':').unwrap_or((asked_for, ""));
    if host.parse::<Ipv4Addr>().is_ok() || host.len() > MAX_SERVER_NAME {
        return None;
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    (!host.is_empty()).then(|| host.to_owned())
}

#[cfg(test)]
mod tests {
    use super::server_name;

    #[test]
    fn a_hello_and_a_request_name_a_server_alike() {
        for asked_for in [
            "example.com",
            "Example.COM:8080",
            "www.example.com",
            "example.com.",
            " example.com",
        ] {
            assert_eq!(
                server_name(asked_for).as_deref(),
                Some("example.com"),
                "{asked_for}"
            );
        }
        assert_eq!(
            server_name("api.example.com").as_deref(),
            Some("api.example.com")
        );
    }

    #[test]
    fn an_address_or_nonsense_is_no_name() {
        for asked_for in [
            "198.51.100.7",
            "198.51.100.7:80",
            "2001:db8::7",
            "[2001:db8::7]",
            "[2001:db8::7]:80",
            "",
            ":80",
            ".",
            &"x".repeat(300),
        ] {
            assert_eq!(server_name(asked_for), None, "{asked_for}");
        }
    }
}
