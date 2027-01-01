// ©AngelaMos | 2026
// seed.rs

//! Loading the three vendored feeds into the database.
//!
//! The feeds are compiled into the binary, so seeding needs no network. Each
//! feed has its own column layout, so each gets its own small parser, but they
//! share one write path that computes the JA4 partial match columns. Parsing uses
//! a real CSV reader rather than splitting on commas, because the salesforce
//! application names are quoted and can contain commas, and its licence header is
//! a quoted field that spans several lines.
//!
//! A database that was seeded always holds the feeds of the program that opens it.
//! It outlives the version that filled it, and what an older feed says about an
//! ordinary machine may have been corrected since. The checksum on record for a
//! feed tells whether it is the one in this program.
//!
//! Every malicious feed row is classified by the feed it came from: abuse.ch
//! SSLBL is a blocklist, so its rows are malware, and the salesforce list is a
//! benign application catalogue, so its rows are benign. The curated file
//! carries an explicit category per row. The point of loading both a malicious
//! and a benign feed is that some hashes appear in both, and the matcher needs
//! to see that disagreement to score it.

use std::collections::HashMap;

use anyhow::Result;
use rusqlite::{Connection, params};
use tlsfp_core::hash::sha256_hex12;

use super::model::{Category, FpKind};
use super::{Listing, get_or_create_source, refresh_source_count, write_fingerprint};

/// What marks the bundled feeds among the sources on record.
const BUNDLED: &str = "bundled";

const FEEDS: [Feed; 3] = [SSLBL, SALESFORCE, CURATED];

const SSLBL: Feed = Feed {
    name: "abuse.ch SSLBL",
    url: Some("https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv"),
    license: "CC0-1.0",
    content: include_str!("../seeds/sslbl-ja3.csv"),
    load: load_sslbl,
};

const SALESFORCE: Feed = Feed {
    name: "salesforce/ja3 osx-nix",
    url: Some("https://github.com/salesforce/ja3"),
    license: "BSD-3-Clause",
    content: include_str!("../seeds/salesforce-osx-nix-ja3.csv"),
    load: load_salesforce,
};

const CURATED: Feed = Feed {
    name: "tlsfp curated",
    url: None,
    license: "project",
    content: include_str!("../seeds/curated-c2-intel.csv"),
    load: load_curated,
};

/// A feed that is compiled into this program.
struct Feed {
    name: &'static str,
    url: Option<&'static str>,
    license: &'static str,
    content: &'static str,
    /// Writes every row of the content under a source, and counts them.
    load: fn(&Connection, i64, &str) -> Result<usize>,
}

impl Feed {
    /// Tells a database whether it holds this version of the feed. A change to what
    /// `load` makes of the same content does not show in it.
    fn checksum(&self) -> String {
        sha256_hex12(self.content.as_bytes())
    }

    /// Puts the whole feed on record.
    fn write(&self, conn: &Connection) -> Result<FeedLoad> {
        let source_id =
            get_or_create_source(conn, self.name, self.url, Some(self.license), BUNDLED)?;
        let fingerprints = (self.load)(conn, source_id, self.content)?;
        refresh_source_count(conn, source_id)?;
        conn.execute(
            "UPDATE intel_source SET checksum = ?1 WHERE id = ?2",
            params![self.checksum(), source_id],
        )?;
        Ok(FeedLoad {
            name: self.name.to_owned(),
            fingerprints,
        })
    }
}

/// How many fingerprints one feed contributed on a seed run.
#[derive(Debug, Clone)]
pub struct FeedLoad {
    pub name: String,
    pub fingerprints: usize,
}

/// The result of a full seed run across every feed.
#[derive(Debug, Clone)]
pub struct SeedSummary {
    pub feeds: Vec<FeedLoad>,
}

impl SeedSummary {
    pub fn entries(&self) -> usize {
        self.feeds.iter().map(|feed| feed.fingerprints).sum()
    }
}

/// Loads all three vendored feeds inside a single transaction, in place of the bundled
/// feeds on record.
pub fn load_bundled(conn: &mut Connection) -> Result<SeedSummary> {
    let tx = conn.transaction()?;
    tx.execute("DELETE FROM intel_source WHERE kind = ?1", [BUNDLED])?;
    let feeds = FEEDS
        .iter()
        .map(|feed| feed.write(&tx))
        .collect::<Result<_>>()?;
    tx.commit()?;
    Ok(SeedSummary { feeds })
}

/// Loads the vendored feeds again if those on record are not the ones in this program.
/// A database that was never seeded stays without them.
pub fn refresh_bundled(conn: &mut Connection) -> Result<()> {
    if !is_current(conn)? {
        load_bundled(conn)?;
    }
    Ok(())
}

pub fn is_current(conn: &Connection) -> Result<bool> {
    let on_record: HashMap<String, Option<String>> = conn
        .prepare("SELECT name, checksum FROM intel_source WHERE kind = ?1")?
        .query_map([BUNDLED], |row| row.try_into())?
        .collect::<rusqlite::Result<_>>()?;
    let in_this_program = FEEDS
        .iter()
        .map(|feed| (feed.name.to_owned(), Some(feed.checksum())))
        .collect();
    Ok(on_record.is_empty() || on_record == in_this_program)
}

/// abuse.ch SSLBL: `ja3_md5, Firstseen, Lastseen, Listingreason`, every row a
/// known malicious JA3.
fn load_sslbl(conn: &Connection, source_id: i64, feed: &str) -> Result<usize> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .comment(Some(b'#'))
        .from_reader(feed.as_bytes());

    let mut fingerprints = 0;
    for record in reader.records() {
        let record = record?;
        let value = record.get(0).unwrap_or_default().trim();
        if !is_hex_md5(value) {
            continue;
        }
        let first_seen = record.get(1).map(str::trim).filter(|seen| !seen.is_empty());
        let label = record
            .get(3)
            .map(str::trim)
            .filter(|reason| !reason.is_empty())
            .unwrap_or("unknown");
        let listing = Listing {
            label: label.into(),
            category: Category::Malware,
            reference: None,
            first_seen,
        };
        write_fingerprint(conn, source_id, FpKind::Ja3, value, &[listing])?;
        fingerprints += 1;
    }
    Ok(fingerprints)
}

/// salesforce osx-nix: `ja3_md5, "application name(s)"`, every row a benign app.
/// The quoted multi line licence header is the first record and is dropped by
/// the hex check, since its first field is prose rather than a hash.
fn load_salesforce(conn: &Connection, source_id: i64, feed: &str) -> Result<usize> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(feed.as_bytes());

    let mut fingerprints = 0;
    for record in reader.records() {
        let record = record?;
        let value = record.get(0).unwrap_or_default().trim();
        if !is_hex_md5(value) {
            continue;
        }
        let label = record
            .get(1)
            .map(str::trim)
            .filter(|app| !app.is_empty())
            .unwrap_or("unknown");
        let listing = Listing {
            label: label.into(),
            category: Category::Benign,
            reference: None,
            first_seen: None,
        };
        write_fingerprint(conn, source_id, FpKind::Ja3, value, &[listing])?;
        fingerprints += 1;
    }
    Ok(fingerprints)
}

/// The curated file: `fp_kind, value, label, category, reference`, each row a
/// hand classified entry from a named source.
fn load_curated(conn: &Connection, source_id: i64, feed: &str) -> Result<usize> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .comment(Some(b'#'))
        .from_reader(feed.as_bytes());

    let mut fingerprints = 0;
    for record in reader.records() {
        let record = record?;
        let Some(kind) = record.get(0).map(str::trim).and_then(FpKind::from_token) else {
            continue;
        };
        let value = record.get(1).unwrap_or_default().trim();
        if value.is_empty() {
            continue;
        }
        let label = record
            .get(2)
            .map(str::trim)
            .filter(|label| !label.is_empty())
            .unwrap_or("unknown");
        let category = record
            .get(3)
            .map_or(Category::Unknown, Category::from_token);
        let reference = record.get(4).map(str::trim).filter(|note| !note.is_empty());
        let listing = Listing {
            label: label.into(),
            category,
            reference,
            first_seen: None,
        };
        write_fingerprint(conn, source_id, kind, value, &[listing])?;
        fingerprints += 1;
    }
    Ok(fingerprints)
}

/// Whether a string is a lowercase or uppercase 32 character hex digest, the
/// shape of every JA3 value and the test that skips comment and header rows.
fn is_hex_md5(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{CURATED, FEEDS, SALESFORCE, SSLBL};
    use crate::IntelStore;
    use crate::model::{Category, FpKind};

    fn category_of(store: &IntelStore, value: &str, source: &str) -> Option<String> {
        store
            .conn
            .query_row(
                "SELECT category FROM intel_fingerprint f
                 JOIN intel_source s ON s.id = f.source_id
                 WHERE f.value = ?1 AND s.name = ?2",
                rusqlite::params![value, source],
                |row| row.get(0),
            )
            .ok()
    }

    fn stored(store: &IntelStore) -> usize {
        usize::try_from(store.stats().unwrap().entries()).unwrap()
    }

    #[test]
    fn seeds_every_vendored_row() {
        let mut store = IntelStore::open_in_memory().unwrap();
        let summary = store.seed_bundled().unwrap();
        assert_eq!(summary.entries(), 97 + 157 + 65);
        assert_eq!(stored(&store), summary.entries());
    }

    #[test]
    fn a_fingerprint_in_two_feeds_is_one_fingerprint() {
        const IN_TWO_FEEDS: i64 = 12;
        let mut store = IntelStore::open_in_memory().unwrap();
        store.seed_bundled().unwrap();
        let stats = store.stats().unwrap();
        assert_eq!(stats.total, stats.entries() - IN_TWO_FEEDS);
    }

    #[test]
    fn seeding_twice_leaves_one_copy_of_each_row() {
        let mut store = IntelStore::open_in_memory().unwrap();
        store.seed_bundled().unwrap();
        let second = store.seed_bundled().unwrap();
        assert_eq!(stored(&store), second.entries());
    }

    const IMPORTED: &str = "Application,ja4\nDrive,t13d1412h2_e33ad33b3d25_6b314db333b6";

    /// A database that holds the bundled feeds and one row that was imported.
    fn in_use() -> IntelStore {
        let mut store = IntelStore::open_in_memory().unwrap();
        store.seed_bundled().unwrap();
        store.import_list(IMPORTED).unwrap();
        store
    }

    fn content(store: &IntelStore) -> Vec<Value> {
        let entries = store.search("", None, 1_000).unwrap();
        entries.iter().map(|entry| json!(entry)).collect()
    }

    /// Opens a database the way the next command does.
    fn opened_again(store: IntelStore) -> IntelStore {
        IntelStore::prepare(store.conn).unwrap()
    }

    /// Each of these is a database that another version of the program has seeded.
    #[test]
    fn the_feeds_on_record_are_the_ones_of_the_program_that_opens_the_database() {
        let current = content(&in_use());
        for (what, difference) in [
            (
                "a row in another category",
                "UPDATE intel_source SET checksum = NULL;
                 UPDATE intel_fingerprint SET category = 'c2'
                     WHERE value = 'a0e9f5d64349fb13191bc781f81f42e1';",
            ),
            (
                "a row more",
                "UPDATE intel_source SET checksum = '000000000000' WHERE name = 'tlsfp curated';
                 INSERT INTO intel_fingerprint (fp_kind, value, label, category, source_id)
                     SELECT 'ja3', 'more', 'Slack', 'c2', id
                     FROM intel_source WHERE name = 'tlsfp curated';",
            ),
            (
                "a feed less",
                "DELETE FROM intel_source WHERE name = 'abuse.ch SSLBL';",
            ),
            (
                "a feed more",
                "INSERT INTO intel_source (id, name, kind, imported_at)
                     VALUES (70, 'more', 'bundled', 0);
                 INSERT INTO intel_fingerprint (fp_kind, value, label, category, source_id)
                     VALUES ('ja3', 'more', 'Slack', 'c2', 70);",
            ),
        ] {
            let store = in_use();
            store.conn.execute_batch(difference).unwrap();
            assert_ne!(content(&store), current, "{what}");
            assert_eq!(content(&opened_again(store)), current, "{what}");
        }
    }

    #[test]
    fn opening_a_database_that_is_up_to_date_writes_nothing() {
        let store = in_use();
        let written = store.conn.total_changes();
        assert_eq!(opened_again(store).conn.total_changes(), written);
    }

    #[test]
    fn a_database_that_was_never_seeded_stays_without_the_feeds() {
        let mut store = IntelStore::open_in_memory().unwrap();
        store.import_list(IMPORTED).unwrap();
        assert_eq!(stored(&opened_again(store)), 1);
    }

    #[test]
    fn sslbl_rows_are_malware_salesforce_rows_are_benign() {
        let mut store = IntelStore::open_in_memory().unwrap();
        store.seed_bundled().unwrap();
        assert_eq!(
            category_of(&store, "1aa7bf8b97e540ca5edd75f7b8384bfa", SSLBL.name).as_deref(),
            Some("malware"),
        );
        assert_eq!(
            category_of(&store, "c36fb08942cf19508c08d96af22d4ffc", SALESFORCE.name).as_deref(),
            Some("benign"),
        );
    }

    #[test]
    fn curated_carries_its_own_categories() {
        let mut store = IntelStore::open_in_memory().unwrap();
        store.seed_bundled().unwrap();
        for (value, category) in [
            ("b742b407517bac9536a77a7b0fee28e9", "c2"),
            ("e7d705a3286e19ea42f587b344ee6865", "tool"),
            ("72a589da586844d7f0818ce684948eea", "os"),
        ] {
            assert_eq!(
                category_of(&store, value, CURATED.name).as_deref(),
                Some(category),
            );
        }
    }

    /// Whoever doubts a label looks up its reference, and has to find who said
    /// so in it: a publisher and what they published, or a recording.
    #[test]
    fn every_curated_row_names_its_source() {
        let mut feed = csv::ReaderBuilder::new()
            .comment(Some(b'#'))
            .from_reader(CURATED.content.as_bytes());
        for row in feed.records() {
            let row = row.unwrap();
            let reference = &row[4];
            let published = reference
                .strip_suffix(')')
                .and_then(|reference| reference.rsplit_once(" ("))
                .is_some_and(|(_, sources)| sources.split("; ").all(|one| one.contains(", ")));
            let recorded = reference.ends_with("; recorded for this project");
            assert!(
                published || recorded,
                "{} {}: {reference}",
                &row[2],
                &row[1]
            );
        }
    }

    #[test]
    fn the_provenance_notes_state_the_checksum_of_every_feed() {
        let notes = include_str!("../seeds/PROVENANCE.md");
        for feed in &FEEDS {
            let checksum = feed.checksum();
            let stated = notes.contains(&format!("- sha256: {checksum}"));
            assert!(stated, "{} starts with {checksum}", feed.name);
        }
    }

    #[test]
    fn the_same_hash_can_be_both_malicious_and_benign() {
        let mut store = IntelStore::open_in_memory().unwrap();
        store.seed_bundled().unwrap();
        let collision = "51a7ad14509fd614c7bb3a50c4982b8c";
        assert_eq!(
            category_of(&store, collision, SSLBL.name).as_deref(),
            Some("malware"),
        );
        assert_eq!(
            category_of(&store, collision, SALESFORCE.name).as_deref(),
            Some("benign"),
        );
    }

    #[test]
    fn ja4_rows_get_partial_match_columns() {
        let mut store = IntelStore::open_in_memory().unwrap();
        store.seed_bundled().unwrap();
        let parts: (Option<String>, Option<String>) = store
            .conn
            .query_row(
                "SELECT part_a, part_b FROM intel_fingerprint WHERE fp_kind = 'ja4' AND value = ?1",
                rusqlite::params!["t13d1516h2_8daaf6152771_e5627efa2ab1"],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(parts.0.as_deref(), Some("t13d1516h2"));
        assert_eq!(parts.1.as_deref(), Some("8daaf6152771"));
        let ja3_parts: (Option<String>, Option<String>) = store
            .conn
            .query_row(
                "SELECT part_a, part_b FROM intel_fingerprint WHERE fp_kind = 'ja3' LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(ja3_parts, (None, None));
    }

    #[test]
    fn category_tokens_parse() {
        assert_eq!(Category::from_token("malware"), Category::Malware);
        assert_eq!(Category::from_token(" C2 "), Category::C2);
        assert_eq!(Category::from_token("garbage"), Category::Unknown);
    }

    #[test]
    fn fp_kind_tokens_parse() {
        assert_eq!(FpKind::from_token("ja4"), Some(FpKind::Ja4));
        assert_eq!(FpKind::from_token("zz"), None);
    }
}
