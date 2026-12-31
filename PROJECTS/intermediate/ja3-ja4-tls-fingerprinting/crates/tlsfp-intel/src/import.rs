// ©AngelaMos | 2026
// import.rs
//
// Importing a list of fingerprints that does not come with the tool
//
// The list is FoxIO's ja4plus-mapping.csv, a table of a few dozen programs, devices, operating
// systems, and malware families. It is a download, because the terms for it are FoxIO's and not
// those of this project. JSON records with the field names of ja4db are read as well, which is
// what a dump of that database holds. The names of the fields tell the two apart. People keep
// such lists by hand. A value can be cut short, stand in the wrong column, or share its cell
// with another one. So every value is checked for the shape of its kind before it goes in, and
// whatever is not taken is counted and reported rather than hidden.
//
// Not everything in a malware record is the work of the malware, and no ordinary host may be
// accused of what the two have in common. How a server answered and what the TCP stack of the
// system looks like is left out and counted. A JA4 is the work of a TLS library. If that is the one
// of Windows, the entry is about Windows, as it is in the bundled feeds. If the record names
// another one, the library gets a benign entry next to the malware. A JA4H that names no cookies is
// the work of an HTTP library. Whoever else uses the same one gets a benign entry next to the
// malware. A JA4X is the work of whatever made the certificate. If that is Java's keytool, it gets
// a benign entry next to the malware. A note like NOT Aegir names a harmless program with the same
// fingerprint, which gets a benign entry too.
// Many records list the same fingerprint, because many programs share a TLS library. They become
// one entry per category that names up to five of them, browsers first. Malware therefore never
// disappears behind a harmless program that was listed first, and however often a list repeats
// itself, it has one vote for each category. A name in MALICIOUS_PROGRAMS can raise an alert of
// high severity, so one that ordinary software has as well must not go there.
//
// Key exports:
//   import_list, ImportSummary - stores a list, and counts what became of its values
//   file_ja4db_again - migration four, which files the rows from ja4db by the rules of a new import
//
// Connects to:
//   accusation.rs - says whether a text accuses, by the names in MALICIOUS_PROGRAMS
//   lib.rs, schema.rs - call import_list and file_ja4db_again, and lib.rs has write_fingerprint

use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::iter;
use std::rc::Rc;

use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension};
use serde_json::{Map, Value};
use tlsfp_core::hash::EMPTY_SECTION;

use super::accusation::{accusation_in, malware_in};
use super::model::{Category, FpKind, Severity};
use super::signal::{contains_phrase, label_is_browser};
use super::{Listing, get_or_create_source, ja4_parts, refresh_source_count, write_fingerprint};

pub const LIST_URL: &str =
    "https://raw.githubusercontent.com/FoxIO-LLC/ja4/main/ja4plus-mapping.csv";

struct Source {
    name: &'static str,
    url: &'static str,
    license: &'static str,
    complete: bool,
}

const FOXIO: Source = Source {
    name: "FoxIO ja4plus-mapping",
    url: LIST_URL,
    license: "BSD-3-Clause (JA4), FoxIO License 1.1 (JA4+)",
    complete: true,
};

const JA4DB: Source = Source {
    name: "ja4db.com",
    url: "https://ja4db.com",
    license: "unspecified",
    complete: false,
};

const BYTE_ORDER_MARK: char = '\u{feff}';

const FIELD_OF_JA4DB: &str = "_fingerprint";

const SUBJECTS: [&str; 4] = ["application", "library", "device", "os"];

const REMARKS: [&str; 9] = [
    "notes",
    "classification",
    "comment",
    "tags",
    "category",
    "user_agent_string",
    "certificate_authority",
    "observation_count",
    "verified",
];

const RAW_FORMS: [&str; 4] = ["_r", "_ro", "_raw", "_string"];

const MAX_NAMES: usize = 5;

const MAX_NAME_LENGTH: usize = 200;
const MAX_REFERENCE_LENGTH: usize = 512;

const UNNAMED: &str = "unknown";

const WINDOWS: &str = "Windows TLS socket";

const SAME_HTTP_LIBRARY: &str = "any program with this HTTP library";

const SAME_TLS_LIBRARY: &str = "any program with this TLS library";

const KEYTOOL: &str = "Java keytool";

const KEYTOOL_JA4X: &str = "2166164053c1_2166164053c1_30d204a01551";

const WINDOWS_CIPHERS: [&str; 5] = [
    "76e208dd3e22",
    "d83cc789557e",
    "c50f5591e341",
    "a338a5d3aaf8",
    "2b729b4bf6f3",
];

pub(super) const MALICIOUS_PROGRAMS: &[(&str, Category)] = &[
    ("c2", Category::C2),
    ("cobalt strike", Category::C2),
    ("cobalt strike cat", Category::C2),
    ("cobaltstrike", Category::C2),
    ("havoc", Category::C2),
    ("poshc2", Category::C2),
    ("sliver", Category::C2),
    ("adwind", Category::Malware),
    ("asyncrat", Category::Malware),
    ("bazarloader", Category::Malware),
    ("bitrat", Category::Malware),
    ("darkgate", Category::Malware),
    ("dridex", Category::Malware),
    ("dyre", Category::Malware),
    ("emotet", Category::Malware),
    ("gootkit", Category::Malware),
    ("gozi", Category::Malware),
    ("icedid", Category::Malware),
    ("jbifrost", Category::Malware),
    ("lumma", Category::Malware),
    ("lummac2", Category::Malware),
    ("lummastealer", Category::Malware),
    ("pikabot", Category::Malware),
    ("qakbot", Category::Malware),
    ("quakbot", Category::Malware),
    ("redline stealer", Category::Malware),
    ("redlinestealer", Category::Malware),
    ("remcos", Category::Malware),
    ("remcosrat", Category::Malware),
    ("tofsee", Category::Malware),
    ("torrentlocker", Category::Malware),
    ("trickbot", Category::Malware),
    ("troldesh", Category::Malware),
];

const AMBIGUOUS_NAMES: [&str; 2] = ["c2", "havoc"];

const CLASSIFICATIONS: [&str; 3] = ["classification", "tags", "category"];
const FREE_TEXTS: [&str; 2] = ["notes", "comment"];
const NAMES_OF_MALWARE: [&str; 2] = ["application", "library"];

const NEVER_IN_THE_NOTE_OF_A_HARMLESS_ROW: [&str; 9] = [
    "malware",
    "malicious",
    "trojan",
    "botnet",
    "ransomware",
    "stealer",
    "cobalt strike",
    "backdoor",
    "command and control",
];

const PROTOCOLS: [&str; 3] = ["http", "ssl", "tls"];

const EXCEPTION: &str = "not";
const STARTS_OF_A_REMARK: [&str; 2] = ["seen", "signed"];

const FALSE_POSITIVE: &str = "false positive";
const DENIALS: [&str; 6] = ["benign", "clean", "harmless", "never", "no", "not"];

const ANSWER_TO_A_SYN: &str = "ja4ts";

const NO_COLUMN: &str = "";

const NO_CLOSING_QUOTE: &str = "does not end with one";
const TEXT_BEHIND_THE_QUOTE: &str =
    "goes on behind the closing one; a quote inside of a cell has to be written twice";

const MISSING_PART_OF_A_JA4T: &str = "00";

const DIGIT: &str = "0123456789";
const LETTER_OR_DIGIT: &str = "0123456789abcdefghijklmnopqrstuvwxyz";
const TRANSPORT: &str = "tqd";
const FAMILY_OF_VERSIONS: &str = "0123456789sd";

const START_OF_A_JA4: [&str; 10] = [
    TRANSPORT,
    FAMILY_OF_VERSIONS,
    DIGIT,
    "di",
    DIGIT,
    DIGIT,
    DIGIT,
    DIGIT,
    LETTER_OR_DIGIT,
    LETTER_OR_DIGIT,
];
const START_OF_A_JA4S: [&str; 7] = [
    TRANSPORT,
    FAMILY_OF_VERSIONS,
    DIGIT,
    DIGIT,
    DIGIT,
    LETTER_OR_DIGIT,
    LETTER_OR_DIGIT,
];
const START_OF_A_JA4H: [&str; 12] = [
    LETTER_OR_DIGIT,
    LETTER_OR_DIGIT,
    DIGIT,
    DIGIT,
    "cn",
    "rn",
    DIGIT,
    DIGIT,
    LETTER_OR_DIGIT,
    LETTER_OR_DIGIT,
    LETTER_OR_DIGIT,
    LETTER_OR_DIGIT,
];

#[derive(Debug, Clone, Default)]
pub struct ImportSummary {
    pub source: &'static str,
    pub records: usize,
    pub removed: usize,
    pub imported: usize,
    pub merged: usize,
    pub skipped: usize,
    pub shared: usize,
    pub unsupported: BTreeMap<String, usize>,
    pub unknown: BTreeMap<String, usize>,
}

impl ImportSummary {
    fn count_as_left_out(&mut self, column: &str, cell: &str) {
        if column == NO_COLUMN {
            self.skipped += 1;
        } else if names_a_method(column) {
            let kind = FpKind::from_token(column);
            let is_one = |value: &&str| kind.is_none_or(|kind| valid_fingerprint(kind, value));
            let fingerprints = values_in(cell).filter(is_one).count().max(1);
            *self.unsupported.entry(column.to_owned()).or_default() += fingerprints;
        } else if !has_no_fingerprints(column) {
            *self.unknown.entry(column.to_owned()).or_default() += 1;
        }
    }
}

#[derive(Default)]
struct Entry {
    names: HashMap<Rc<str>, usize>,
    reference: Option<Rc<str>>,
}

impl Entry {
    fn add(&mut self, name: Option<Rc<str>>, reference: Option<Rc<str>>) {
        if let Some(name) = name {
            let position = self.names.len();
            self.names.entry(name).or_insert(position);
        }
        if self.reference.is_none() {
            self.reference = reference;
        }
    }

    fn label(&self) -> String {
        if self.names.is_empty() {
            return UNNAMED.to_owned();
        }
        let mut names: Vec<(&Rc<str>, &usize)> = self.names.iter().collect();
        names.sort_by_cached_key(|(name, position)| (!label_is_browser(name), **position));
        let more = names.len().saturating_sub(MAX_NAMES);
        names.truncate(MAX_NAMES);
        let names: Vec<&str> = names.into_iter().map(|(name, _)| name.as_ref()).collect();
        let names = names.join(", ");
        if more > 0 {
            format!("{names} and {more} more")
        } else {
            names
        }
    }

    fn described(&self, kind: FpKind, value: &str) -> (String, Option<Rc<str>>) {
        if is_sent_by_windows(kind, value) {
            let reference = format!(
                "what Windows sends for any program that uses the system socket; listed for {}",
                self.label()
            );
            return (WINDOWS.to_owned(), Some(reference.into()));
        }
        (self.label(), self.reference.clone())
    }
}

struct Record {
    cells: Vec<(Rc<str>, String)>,
}

impl Record {
    fn new(row: impl Iterator<Item = (Rc<str>, impl AsRef<str>)>) -> Self {
        let cells = row.filter_map(|(column, cell)| {
            let cell = cell.as_ref().trim();
            (!cell.is_empty()).then(|| (column, cell.to_owned()))
        });
        Self {
            cells: cells.collect(),
        }
    }

    fn texts(&self, columns: &[&str]) -> impl Iterator<Item = &str> {
        columns.iter().flat_map(|column| {
            let cells = self.cells.iter().filter(|(name, _)| **name == **column);
            cells.map(|(_, cell)| cell.as_str())
        })
    }

    fn get(&self, column: &str) -> Option<String> {
        let cells: Vec<&str> = self.texts(&[column]).collect();
        (!cells.is_empty()).then(|| cells.join(", "))
    }

    fn kind_of_ja4t(&self) -> FpKind {
        let names_an_answer =
            |note: &str| contains_phrase(&note.to_ascii_lowercase(), ANSWER_TO_A_SYN);
        let is_an_answer = self.get(FpKind::Ja4ts.as_str()).is_none()
            && self.texts(&["notes"]).any(names_an_answer);
        if is_an_answer {
            FpKind::Ja4ts
        } else {
            FpKind::Ja4t
        }
    }

    fn program(&self) -> Option<String> {
        ["application", "library", "device"]
            .iter()
            .find_map(|column| self.get(column))
    }

    fn subject(&self) -> Option<String> {
        match (self.program(), self.get("os")) {
            (Some(name), Some(os)) => Some(format!("{name} ({os})")),
            (name, os) => name.or(os),
        }
    }

    fn category(&self) -> Category {
        let accusation_by = |columns| self.texts(columns).filter_map(accusation_in).max();
        let (named, classified) = (
            accusation_by(&NAMES_OF_MALWARE),
            accusation_by(&CLASSIFICATIONS),
        );
        let is_about_a_system = self.program().is_none() && self.get("os").is_some();
        match (named, classified) {
            (_, Some(Category::Unknown)) => Category::Unknown,
            (Some(category), _) => category,
            (None, Some(_)) => Category::Malware,
            _ if accusation_by(&FREE_TEXTS).is_some() => Category::Unknown,
            _ if is_about_a_system => Category::Os,
            _ => Category::Benign,
        }
    }

    fn add_to_list(&self, listed: &mut Listed, summary: &mut ImportSummary) {
        let claim = LazyCell::new(|| Claim::of(self, self.category()));
        let kind_of_ja4t = LazyCell::new(|| self.kind_of_ja4t());
        for (column, cell) in &self.cells {
            let kind = match kind_of(column) {
                Some(FpKind::Ja4t) => *kind_of_ja4t,
                Some(kind) => kind,
                None => {
                    summary.count_as_left_out(column, cell);
                    continue;
                }
            };
            let (sound, odd): (Vec<String>, Vec<String>) = values_in(cell)
                .map(str::to_ascii_lowercase)
                .partition(|value| valid_fingerprint(kind, value));
            summary.skipped += if sound.is_empty() { 1 } else { odd.len() };
            for value in sound {
                claim.add_to_list(kind, &value, listed, summary);
            }
        }
    }
}

struct Claim {
    category: Category,
    subject: Option<Rc<str>>,
    reference: Option<Rc<str>>,
    libraries: Vec<Rc<str>>,
    excepted: Vec<Rc<str>>,
}

impl Claim {
    fn of(record: &Record, category: Category) -> Self {
        let name = |name: &str| Rc::from(shortened(name, MAX_NAME_LENGTH));
        let applications: BTreeSet<&str> = record.texts(&["application"]).collect();
        let libraries = record.texts(&["library"]).filter(|library| {
            let is_the_subject = applications.is_empty() || applications.contains(library);
            !is_the_subject && malware_in(library).is_empty()
        });
        let reference = record
            .get("user_agent_string")
            .or_else(|| record.get("notes"));
        let exceptions = record.texts(&FREE_TEXTS).filter_map(exception_in);
        let (excepted, others): (Vec<&str>, Vec<&str>) =
            exceptions.partition(|text| is_a_harmless_name(text));
        let may_except_anybody = !others.is_empty();
        let is_taken_back = record.texts(&FREE_TEXTS).any(takes_an_accusation_back);
        let category = match category.severity() {
            Severity::Malicious if may_except_anybody || is_taken_back => Category::Unknown,
            _ => category,
        };
        let browsers_and_a_few_others = |mut names: Vec<&str>| {
            names.sort_by_cached_key(|name| !label_is_browser(name));
            names.into_iter().take(MAX_NAMES).map(name).collect()
        };
        Self {
            category,
            subject: record.subject().as_deref().map(name),
            reference: reference.map(|text| shortened(&text, MAX_REFERENCE_LENGTH).into()),
            libraries: browsers_and_a_few_others(libraries.collect()),
            excepted: browsers_and_a_few_others(excepted),
        }
    }

    fn accuses(&self) -> bool {
        self.category.severity() != Severity::Benign
    }

    fn harmless_twins(&self, kind: FpKind, value: &str) -> impl Iterator<Item = Rc<str>> {
        let libraries = self.libraries.iter().filter(move |_| kind == FpKind::Ja4);
        let is_from_a_library = kind == FpKind::Ja4h && !names_cookies(value);
        let is_from_keytool = kind == FpKind::Ja4x && value == KEYTOOL_JA4X;
        libraries
            .chain(&self.excepted)
            .cloned()
            .chain(is_from_a_library.then(|| SAME_HTTP_LIBRARY.into()))
            .chain(is_from_keytool.then(|| KEYTOOL.into()))
    }

    fn add_to_list(
        &self,
        kind: FpKind,
        value: &str,
        listed: &mut Listed,
        summary: &mut ImportSummary,
    ) {
        let entries = listed.entry((kind, value.to_owned())).or_default();
        if self.accuses() && !describes_the_program(kind) {
            summary.shared += 1;
            return;
        }
        if entries.is_empty() {
            summary.imported += 1;
        } else {
            summary.merged += 1;
        }
        if is_sent_by_windows(kind, value) {
            let entry = entries.entry(Category::Os).or_default();
            entry.add(self.subject.clone(), None);
            return;
        }
        let entry = entries.entry(self.category).or_default();
        entry.add(self.subject.clone(), self.reference.clone());
        if self.accuses() {
            for twin in self.harmless_twins(kind, value) {
                let entry = entries.entry(Category::Benign).or_default();
                entry.add(Some(twin), None);
            }
        }
    }
}

type Listed = BTreeMap<(FpKind, String), BTreeMap<Category, Entry>>;

pub fn import_list(conn: &mut Connection, text: &str) -> Result<ImportSummary> {
    let (source, records) = read(text)?;
    let mut summary = ImportSummary {
        source: source.name,
        ..ImportSummary::default()
    };
    let mut listed = Listed::new();
    for record in records {
        let record = record?;
        summary.records += usize::from(!record.cells.is_empty());
        record.add_to_list(&mut listed, &mut summary);
    }
    ensure!(
        summary.imported > 0,
        "there is nothing in this list that can be imported"
    );

    let tx = conn.transaction()?;
    let source_id = get_or_create_source(
        &tx,
        source.name,
        Some(source.url),
        Some(source.license),
        "fetched",
    )?;
    if source.complete {
        summary.removed = clear(&tx, source_id, &listed)?;
    }
    summary.removed += store(&tx, source_id, &listed)?;
    tx.commit()?;
    Ok(summary)
}

pub(crate) fn file_ja4db_again(conn: &Connection) -> Result<()> {
    let source_id = conn
        .query_row(
            "SELECT id FROM intel_source WHERE name = ?1",
            [JA4DB.name],
            |row| row.get(0),
        )
        .optional()?;
    let Some(source_id) = source_id else {
        return Ok(());
    };
    let (mut listed, mut summary) = (Listed::new(), ImportSummary::default());
    let mut take_out = conn.prepare(
        "DELETE FROM intel_fingerprint WHERE source_id = ?1
         RETURNING fp_kind, value, category, label, reference",
    )?;
    let mut rows = take_out.query([source_id])?;
    while let Some(row) = rows.next()? {
        let (kind, value, category): (String, String, String) =
            (row.get(0)?, row.get(1)?, row.get(2)?);
        let (label, reference): (String, Option<String>) = (row.get(3)?, row.get(4)?);
        let Some(kind) = FpKind::from_token(&kind).filter(|kind| valid_fingerprint(*kind, &value))
        else {
            continue;
        };
        let reference = reference.unwrap_or_default();
        let category = Category::from_token(&category);
        let is_harmless = category.severity() == Severity::Benign;
        let column = if is_harmless && is_a_user_agent(&reference) {
            "user_agent_string"
        } else {
            "notes"
        };
        let cells = [
            ("application".into(), label.as_str()),
            ("library".into(), SAME_TLS_LIBRARY),
            (column.into(), reference.as_str()),
        ];
        let record = Record::new(cells.into_iter());
        let claim = Claim::of(&record, category_of_a_row(&record, category));
        claim.add_to_list(kind, &value, &mut listed, &mut summary);
    }
    store(conn, source_id, &listed)?;
    Ok(())
}

fn category_of_a_row(record: &Record, category: Category) -> Category {
    let is_harmless = category.severity() == Severity::Benign;
    let mentions_malware = |note| !malware_in(note).is_empty();
    match record.texts(&["application"]).find_map(malware_in_label) {
        Some(malware) => malware,
        None if is_harmless && !record.texts(&["notes"]).any(mentions_malware) => category,
        None => Category::Unknown,
    }
}

fn is_a_user_agent(reference: &str) -> bool {
    let lowercase = reference.to_ascii_lowercase();
    let mut words = NEVER_IN_THE_NOTE_OF_A_HARMLESS_ROW.iter();
    words.any(|word| lowercase.contains(word)) || begins_like_a_user_agent(&lowercase)
}

fn begins_like_a_user_agent(reference: &str) -> bool {
    let product = reference.split_whitespace().next();
    let parts = product.and_then(|product| product.split_once('/'));
    parts.is_some_and(|(name, version)| {
        !PROTOCOLS.contains(&name)
            && name.starts_with(char::is_alphabetic)
            && version.starts_with(|c: char| c.is_ascii_digit())
    })
}

fn clear(conn: &Connection, source_id: i64, listed: &Listed) -> Result<usize> {
    let mut delete = conn.prepare(
        "DELETE FROM intel_fingerprint WHERE source_id = ?1 RETURNING fp_kind, value, category",
    )?;
    let mut rows = delete.query([source_id])?;
    let mut missing = 0;
    while let Some(row) = rows.next()? {
        let (kind, value, category): (String, String, String) = row.try_into()?;
        let is_listed = FpKind::from_token(&kind)
            .and_then(|kind| listed.get(&(kind, value)))
            .is_some_and(|entries| entries.contains_key(&Category::from_token(&category)));
        missing += usize::from(!is_listed);
    }
    Ok(missing)
}

fn store(conn: &Connection, source_id: i64, listed: &Listed) -> Result<usize> {
    let mut missing = 0;
    for ((kind, value), entries) in listed {
        let described: Vec<_> = entries
            .iter()
            .map(|(category, entry)| (*category, entry.described(*kind, value)))
            .collect();
        let listings: Vec<Listing> = described
            .iter()
            .map(|(category, (label, reference))| Listing {
                label: label.into(),
                category: *category,
                reference: reference.as_deref(),
                first_seen: None,
            })
            .collect();
        missing += write_fingerprint(conn, source_id, *kind, value, &listings)?;
    }
    refresh_source_count(conn, source_id)?;
    Ok(missing)
}

type Records<'a> = Box<dyn Iterator<Item = Result<Record>> + 'a>;

fn read(text: &str) -> Result<(Source, Records<'_>)> {
    let text = text.strip_prefix(BYTE_ORDER_MARK).unwrap_or(text);
    if text.trim_start().starts_with(['[', '{']) {
        read_json(text)
    } else {
        read_csv(text)
    }
}

fn source_of(fields: &BTreeSet<String>) -> Result<Source> {
    ensure!(
        fields
            .iter()
            .any(|field| kind_of(column_of(field)).is_some()),
        "this is no list with a field for fingerprints that can be imported, such as ja4"
    );
    if fields.iter().any(|field| field.ends_with(FIELD_OF_JA4DB)) {
        return Ok(JA4DB);
    }
    ensure!(
        SUBJECTS.iter().any(|field| fields.contains(*field)),
        "this list has no field named Application, Library, Device, or OS"
    );
    Ok(FOXIO)
}

fn read_json(text: &str) -> Result<(Source, Records<'_>)> {
    let records: Vec<Value> =
        serde_json::from_str(text).context("this is not a JSON array of records")?;
    let names = records
        .iter()
        .filter_map(Value::as_object)
        .flat_map(Map::keys);
    let source = source_of(&names.map(|name| field_name(name)).collect())?;
    let records = records.into_iter().map(|record| {
        let Value::Object(fields) = record else {
            let cell = (NO_COLUMN.into(), record.to_string());
            return Ok(Record::new(iter::once(cell)));
        };
        let cells = fields
            .into_iter()
            .filter(|(_, value)| !value.is_null())
            .map(|(field, value)| (column_of(&field_name(&field)).into(), text_of(value)));
        Ok(Record::new(cells))
    });
    Ok((source, Box::new(records)))
}

fn text_of(value: Value) -> String {
    let lines: Vec<String> = match value {
        Value::String(text) => return text,
        Value::Array(elements) => elements
            .into_iter()
            .filter(|element| !element.is_null())
            .map(text_of)
            .collect(),
        Value::Object(fields) => fields
            .into_iter()
            .map(|(name, value)| format!("{name}: {}", text_of(value)))
            .collect(),
        plain => return plain.to_string(),
    };
    lines.join("\n")
}

fn read_csv(text: &str) -> Result<(Source, Records<'_>)> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(text.as_bytes());
    let fields: Vec<String> = reader.headers()?.iter().map(field_name).collect();
    let source = source_of(&fields.iter().cloned().collect())?;
    if let Some((line, problem)) = misplaced_quote(text) {
        bail!("the cell in line {line} that starts with a quote {problem}");
    }
    let columns: Vec<Rc<str>> = fields.iter().map(|field| column_of(field).into()).collect();
    let no_column: Rc<str> = NO_COLUMN.into();
    let records = reader.into_records().map(move |row| {
        let row = row?;
        let columns = columns.iter().chain(iter::repeat(&no_column)).cloned();
        Ok(Record::new(columns.zip(row.iter())))
    });
    Ok((source, Box::new(records)))
}

fn field_name(name: &str) -> String {
    shortened(name.trim(), MAX_NAME_LENGTH).to_ascii_lowercase()
}

fn values_in(cell: &str) -> impl Iterator<Item = &str> {
    cell.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|value| !value.is_empty())
}

fn shortened(text: &str, length: usize) -> &str {
    let mut starts = text.char_indices();
    starts.nth(length).map_or(text, |(end, _)| &text[..end])
}

fn column_of(field: &str) -> &str {
    field.strip_suffix(FIELD_OF_JA4DB).unwrap_or(field)
}

fn misplaced_quote(text: &str) -> Option<(usize, &'static str)> {
    enum At {
        Start,
        Plain,
        Quoted,
        Quote,
        Closed,
    }
    let (mut at, mut line, mut opened) = (At::Start, 1, 1);
    let mut bytes = text.bytes().peekable();
    while let Some(byte) = bytes.next() {
        at = match (at, byte) {
            (At::Start, b'"') => {
                opened = line;
                At::Quoted
            }
            (At::Quoted, b'"') => At::Quote,
            (At::Quoted, _) | (At::Quote, b'"') => At::Quoted,
            (_, b',' | b'\r' | b'\n') => At::Start,
            (At::Quote | At::Closed, b' ' | b'\t') => At::Closed,
            (At::Quote | At::Closed, _) if line == opened => {
                return Some((opened, TEXT_BEHIND_THE_QUOTE));
            }
            (At::Quote | At::Closed, _) => return Some((opened, NO_CLOSING_QUOTE)),
            (At::Start | At::Plain, _) => At::Plain,
        };
        let ends_a_line = byte == b'\n' || byte == b'\r' && bytes.peek() != Some(&b'\n');
        line += usize::from(ends_a_line);
    }
    matches!(at, At::Quoted).then_some((opened, NO_CLOSING_QUOTE))
}

fn kind_of(column: &str) -> Option<FpKind> {
    FpKind::from_token(column).filter(|kind| !matches!(kind, FpKind::Ja3 | FpKind::Ja3s))
}

fn names_a_method(column: &str) -> bool {
    is_of_the_family(column)
        && column
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn has_no_fingerprints(column: &str) -> bool {
    SUBJECTS.contains(&column)
        || REMARKS.contains(&column)
        || is_of_the_family(column) && RAW_FORMS.iter().any(|end| column.ends_with(end))
}

fn is_of_the_family(column: &str) -> bool {
    ["ja3", "ja4"]
        .iter()
        .any(|family| column.starts_with(family))
}

const fn describes_the_program(kind: FpKind) -> bool {
    matches!(kind, FpKind::Ja4 | FpKind::Ja4h | FpKind::Ja4x)
}

fn is_sent_by_windows(kind: FpKind, value: &str) -> bool {
    kind == FpKind::Ja4
        && ja4_parts(value).is_some_and(|(_, ciphers)| WINDOWS_CIPHERS.contains(&ciphers.as_str()))
}

fn names_cookies(value: &str) -> bool {
    let names = value.split('_').nth(2);
    names.is_some_and(|names| names != EMPTY_SECTION)
}

fn malware_in_label(label: &str) -> Option<Category> {
    let name = label.split(" (").next()?;
    let is_certain = malware_in(name).iter().any(|malware| {
        MALICIOUS_PROGRAMS.contains(malware) && !AMBIGUOUS_NAMES.contains(&malware.0)
    });
    let malware = accusation_in(name).filter(|_| is_certain)?;
    Some(if takes_an_accusation_back(label) {
        Category::Unknown
    } else {
        malware
    })
}

fn takes_an_accusation_back(remark: &str) -> bool {
    let remark = remark.to_ascii_lowercase();
    let mut denials = DENIALS.iter();
    contains_phrase(&remark, FALSE_POSITIVE)
        || denials.any(|denial| contains_phrase(&remark, denial)) && !malware_in(&remark).is_empty()
}

fn exception_in(remark: &str) -> Option<&str> {
    let (first, excepted) = remark.split_once(char::is_whitespace)?;
    let excepted = excepted.trim_start();
    let next = excepted.split_whitespace().next()?;
    let mut starts = STARTS_OF_A_REMARK.iter();
    let is_a_remark = starts.any(|start| next.eq_ignore_ascii_case(start));
    (first.eq_ignore_ascii_case(EXCEPTION) && !is_a_remark).then_some(excepted)
}

fn is_a_harmless_name(text: &str) -> bool {
    let starts_a_name = |c: char| c.is_uppercase() || c.is_ascii_digit();
    let mut words = text.split_whitespace();
    let is_written_like_a_name =
        text.contains(char::is_lowercase) && words.all(|word| word.starts_with(starts_a_name));
    is_written_like_a_name && malware_in(text).is_empty()
}

fn valid_fingerprint(kind: FpKind, value: &str) -> bool {
    let parts: Vec<&str> = value.split('_').collect();
    match (kind, parts.as_slice()) {
        (FpKind::Ja3 | FpKind::Ja3s, [hash]) => is_hex(hash, 32),
        (FpKind::Ja4, [start, ciphers, extensions]) => {
            fits(start, &START_OF_A_JA4) && is_hex(ciphers, 12) && is_hex(extensions, 12)
        }
        (FpKind::Ja4s, [start, cipher, extensions]) => {
            fits(start, &START_OF_A_JA4S) && is_hex(cipher, 4) && is_hex(extensions, 12)
        }
        (FpKind::Ja4x, [_, _, _]) => parts.iter().all(|part| is_hex(part, 12)),
        (FpKind::Ja4h, [start, hashes @ ..]) => {
            (1..=3).contains(&hashes.len())
                && fits(start, &START_OF_A_JA4H)
                && hashes.iter().all(|hash| is_hex(hash, 12))
        }
        (FpKind::Ja4t | FpKind::Ja4ts, [window, options, segment, scale]) => {
            let is_missing = |part: &str| part == MISSING_PART_OF_A_JA4T;
            let is_byte = |part: &str| is_number(part, u8::MAX.into());
            is_number(window, u16::MAX)
                && (options.is_empty() || is_missing(options) || options.split('-').all(is_byte))
                && (is_missing(segment) || is_number(segment, u16::MAX))
                && (is_missing(scale) || is_byte(scale))
        }
        _ => false,
    }
}

fn fits(part: &str, format: &[&str]) -> bool {
    let mut characters = part.chars().zip(format);
    part.len() == format.len() && characters.all(|(c, allowed)| allowed.contains(c))
}

fn is_number(part: &str, highest: u16) -> bool {
    let number = part.parse::<u16>();
    number.is_ok_and(|number| number <= highest && number.to_string() == part)
}

fn is_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::text_of;
    use crate::IntelStore;
    use crate::model::{FpKind, Verdict};

    const SAMPLE: &str = r#"[
      {"application":"Chrome","os":"Windows","ja4_fingerprint":"t13d1516h2_8daaf6152771_e5627efa2ab1","user_agent_string":"Mozilla/5.0"},
      {"application":"curl","library":"OpenSSL","ja4_fingerprint":"t13d1234h1_aaaaaaaaaaaa_bbbbbbbbbbbb"},
      {"application":"Loader","classification":"known malware stealer","ja4_fingerprint":"t12d0808h1_dddddddddddd_eeeeeeeeeeee"},
      {"application":"Dirty","ja4_fingerprint":"GREASE"},
      {"application":"NoFp","ja4_fingerprint":null},
      {"application":"Server","ja4s_fingerprint":"t130200_1301_234ea6891581"}
    ]"#;

    #[test]
    fn imports_valid_rows_and_counts_dirty_ones() {
        let mut store = IntelStore::open_in_memory().unwrap();
        let summary = store.import_list(SAMPLE).unwrap();
        assert_eq!(summary.records, 6);
        assert_eq!(summary.imported, 4);
        assert_eq!(summary.skipped, 1);
    }

    #[test]
    fn re_importing_leaves_one_copy_of_each_fingerprint() {
        let mut store = IntelStore::open_in_memory().unwrap();
        let first = store.import_list(SAMPLE).unwrap();
        let second = store.import_list(SAMPLE).unwrap();
        assert_eq!(second.imported, first.imported);
        assert_eq!(second.skipped, 1);
        assert_eq!(store.stats().unwrap().total, 4);
    }

    #[test]
    fn classification_field_marks_malware() {
        let mut store = IntelStore::open_in_memory().unwrap();
        store.import_list(SAMPLE).unwrap();
        let report = store
            .match_fingerprint(FpKind::Ja4, "t12d0808h1_dddddddddddd_eeeeeeeeeeee")
            .unwrap();
        assert_eq!(report.verdict, Verdict::Malicious);
    }

    #[test]
    fn identified_application_is_benign() {
        let mut store = IntelStore::open_in_memory().unwrap();
        store.import_list(SAMPLE).unwrap();
        let report = store
            .match_fingerprint(FpKind::Ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1")
            .unwrap();
        assert_eq!(report.verdict, Verdict::Benign);
        assert!(
            report
                .hits
                .iter()
                .any(|hit| hit.label == "Chrome (Windows)")
        );
    }

    #[test]
    fn the_text_of_nested_fields_is_no_longer_than_their_json() {
        let fields = (0..1_000).map(|number| (number.to_string(), json!(["a", {"b": 1}])));
        let fields: Value = fields.collect();
        let nested = json!({"malware ".repeat(1_000): [fields, {"family": {"name": "Emotet"}}]});
        let length = nested.to_string().len();
        let text = text_of(nested);
        assert!(text.ends_with("family: name: Emotet"), "{text}");
        assert!(text.len() <= length, "{} for {length}", text.len());
    }

    #[test]
    fn a_non_array_payload_is_an_error() {
        let mut store = IntelStore::open_in_memory().unwrap();
        assert!(store.import_list("{}").is_err());
        assert!(store.import_list("not json").is_err());
    }

    #[test]
    fn validators_reject_placeholders() {
        use super::valid_fingerprint;
        assert!(valid_fingerprint(
            FpKind::Ja4,
            "t13d1516h2_8daaf6152771_e5627efa2ab1"
        ));
        assert!(!valid_fingerprint(FpKind::Ja4, "GREASE"));
        assert!(!valid_fingerprint(
            FpKind::Ja4,
            "t13d1516h2_short_e5627efa2ab1"
        ));
        assert!(!valid_fingerprint(FpKind::Ja4, ""));
        assert!(valid_fingerprint(
            FpKind::Ja3,
            "1aa7bf8b97e540ca5edd75f7b8384bfa"
        ));
        assert!(!valid_fingerprint(FpKind::Ja3, "N/A"));
    }
}
