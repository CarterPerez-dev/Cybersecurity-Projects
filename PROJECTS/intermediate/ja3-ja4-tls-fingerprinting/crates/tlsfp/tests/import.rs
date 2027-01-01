// ©AngelaMos | 2026
// import.rs

//! Importing a list from the command line.
//!
//! The rows are in the form of FoxIO's ja4plus-mapping.csv. What becomes of each
//! kind of row is tested in `tlsfp-intel`. Here it is about what the user reads.

mod common;

use std::fs;
use std::io::Write as _;
use std::process::{Command, Output, Stdio};

use common::{json, path_str, project_file, run, text};
use tempfile::TempDir;
use tlsfp_intel::LIST_URL;

const LIST: &str = "\
Application,Library,Device,OS,ja4,ja4s,ja4h,ja4x,ja4t,ja4tscan,Notes
,GoLang,,,t13d190900_9dc949149365_97f8aa674fd9,,,,,,
Sliver Agent,GoLang,,,t13d190900_9dc949149365_97f8aa674fd9,t130200_1301_a56c5b993250,,,,,
Chromium Browser,,,,t13d1516h2_8daaf6152771_02713d6af862,,,,,,
Chromium Browser,,,,t13d1516h2_8daaf6152771_02713d6af862,,,,,,
Cobalt Strike beacon,,,,,,ge11cn060000_4e59edc1297a_4da5efaf0cb,,,,
,,Cisco RV32x,,,,,fba10053814e_fba10053814e_795797892f9c,,5792_2-4-8-1-3_1460_4_3-6-12-24,
";

const DUMP: &str = r#"[
  {"application": "Chrome", "os": "Windows", "ja4_fingerprint": "t13d1516h2_8daaf6152771_02713d6af862"},
  {"application": "Sliver Agent", "ja4x_fingerprint": "000000000000_4f24da86fad6_bf0f0589fc03"}
]"#;

const SIGN_IN: &str = "<!doctype html>\n<title>ja4db</title>\n<body>Sign in, please</body>\n";

/// Runs the import with a text on its standard input.
fn import_from_stdin(input: &str, db: &str) -> Output {
    let mut import = Command::new(env!("CARGO_BIN_EXE_tlsfp"))
        .args(["intel", "import", "-", "--db", db])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = import.stdin.take().unwrap();
    stdin.write_all(input.as_bytes()).unwrap();
    drop(stdin);
    import.wait_with_output().unwrap()
}

#[test]
fn an_import_says_what_it_took_and_what_it_left_out() {
    const REPORT: &str = "\
imported 3 fingerprints from the 6 records of FoxIO ja4plus-mapping
  merged            2  repeat one of them
  invalid           1  do not have the shape of their kind, or stand in no column
  shared            1  belong to ordinary hosts as much as to malware
  unsupported       1  are of a kind that is not imported: ja4tscan
";
    let dir = TempDir::new().unwrap();
    let path = |name: &str| path_str(&dir.path().join(name)).to_owned();
    let (named_otherwise, db) = (path("download.json"), path("intel.db"));
    fs::write(&named_otherwise, LIST).unwrap();
    assert_eq!(
        text(&["intel", "import", &named_otherwise, "--db", &db]),
        REPORT
    );
    let from_stdin = import_from_stdin(LIST, &db);
    assert_eq!(String::from_utf8(from_stdin.stdout).unwrap(), REPORT);

    let dump = import_from_stdin(DUMP, &db);
    assert_eq!(
        String::from_utf8(dump.stdout).unwrap(),
        "imported 2 fingerprints from the 2 records of ja4db.com\n"
    );
}

/// The names of the columns are somebody else's text, like the labels in the list, and
/// there can be any number of them.
#[test]
fn an_import_names_a_few_of_the_columns_it_does_not_know() {
    let dir = TempDir::new().unwrap();
    let db = path_str(&dir.path().join("intel.db")).to_owned();
    let long = "z".repeat(100);
    let header = format!("Application,ja4,JARM,a\u{1b}[2J,b,c,d,e,{long}");
    let row = "Chrome,t13d1516h2_8daaf6152771_02713d6af862,1,2,3,4,5,6,7";
    let import = import_from_stdin(&format!("{header}\n{row}"), &db);
    assert_eq!(
        String::from_utf8(import.stdout).unwrap(),
        "imported 1 fingerprints from the 1 records of FoxIO ja4plus-mapping\n  \
         unknown           7  stand in columns this import does not know: \
         a\\u{1b}[2j, b, c, d, e, and 2 more\n"
    );

    let row = "Chrome,t13d1516h2_8daaf6152771_02713d6af862,1";
    let import = import_from_stdin(&format!("Application,ja4,{long}\n{row}"), &db);
    let report = String::from_utf8(import.stdout).unwrap();
    assert!(
        report.ends_with(&format!(" know: {}\n", "z".repeat(40))),
        "{report}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_list_the_installer_lets_through_is_imported_in_little_memory() {
    const LARGEST_LIST: usize = 1 << 20;
    const MEMORY_IN_KIB: &str = "1048576";
    const IN_LITTLE_MEMORY: &str = r#"ulimit -c 0 && ulimit -v "$0" && exec "$@""#;
    let long = "n".repeat(LARGEST_LIST / 2);
    let values: Vec<String> = (0..10_000).map(|n| format!("{n}_2_1460_8")).collect();
    let values = values.join(",");
    let known = "Chromium,t13d1516h2_8daaf6152771_02713d6af862";
    let short_rows = "x\n".repeat(LARGEST_LIST / 4 - 100);
    for (what, list, imported) in [
        (
            "a long column name and very many rows",
            format!("{long},Application,ja4\n,{known}\n{short_rows}"),
            1,
        ),
        (
            "a long name and many fingerprints",
            format!("Application,ja4t\n{long},\"{values}\""),
            10_000,
        ),
        (
            "a long note and many fingerprints",
            format!("Application,ja4t,Notes\nA,\"{values}\",{long}"),
            10_000,
        ),
    ] {
        assert!(list.len() <= LARGEST_LIST, "{what}: {}", list.len());
        let dir = TempDir::new().unwrap();
        let path = |name: &str| path_str(&dir.path().join(name)).to_owned();
        let (file, db) = (path("list.csv"), path("intel.db"));
        fs::write(&file, list).unwrap();
        let import = Command::new("sh")
            .args(["-c", IN_LITTLE_MEMORY, MEMORY_IN_KIB])
            .args([env!("CARGO_BIN_EXE_tlsfp"), "intel", "import", &file])
            .args(["--db", &db])
            .output()
            .unwrap();
        let error = String::from_utf8(import.stderr).unwrap();
        assert!(import.status.success(), "{what}: {error}");
        let report = String::from_utf8(import.stdout).unwrap();
        let brought = format!("imported {imported} fingerprints ");
        assert!(report.starts_with(&brought), "{what}: {report}");
        let size = fs::metadata(&db).unwrap().len();
        assert!(size < 20 * 1024 * 1024, "{what}: {size} bytes on disk");
    }
}

/// The first rows of a list are a list as well, and so is one part of a dump. Nothing
/// but the number tells the user that a download broke off, or that another part said
/// something else about the same fingerprint.
#[test]
fn an_import_says_how_much_of_what_was_on_record_is_gone() {
    const AFTER_THE_FIRST_ROWS: &str = "\
imported 1 fingerprints from the 2 records of FoxIO ja4plus-mapping
  removed           2  entries on record that are not in this list
  merged            1  repeat one of them
  shared            1  belong to ordinary hosts as much as to malware
";
    const PART: &str = r#"[
  {"application": "Loader", "notes": "malware", "ja4_fingerprint": "t13d1516h2_8daaf6152771_02713d6af862"}
]"#;
    const AFTER_THE_PART: &str = "\
imported 1 fingerprints from the 1 records of ja4db.com
  removed           1  entries on record that are not in this list
";
    let first_rows: Vec<&str> = LIST.lines().take(3).collect();
    for (before, after, report) in [
        (LIST, first_rows.join("\n"), AFTER_THE_FIRST_ROWS),
        (DUMP, PART.to_owned(), AFTER_THE_PART),
    ] {
        let dir = TempDir::new().unwrap();
        let db = path_str(&dir.path().join("intel.db")).to_owned();
        assert!(import_from_stdin(before, &db).status.success());
        let import = import_from_stdin(&after, &db);
        assert_eq!(String::from_utf8(import.stdout).unwrap(), report);
    }
}

/// The terms of a list are the ones of whoever publishes it, so they are shown
/// with everything that is shown about it.
#[test]
fn the_database_names_the_list_and_its_license() {
    let dir = TempDir::new().unwrap();
    let db = path_str(&dir.path().join("intel.db")).to_owned();
    text(&["intel", "seed", "--db", &db]);
    assert!(import_from_stdin(LIST, &db).status.success());

    let sources = json(&["intel", "stats", "--json", "--db", &db])["sources"].clone();
    let source = sources
        .as_array()
        .unwrap()
        .iter()
        .find(|source| source["name"] == "FoxIO ja4plus-mapping")
        .unwrap_or_else(|| panic!("{sources}"));
    assert_eq!(
        source["license"],
        "BSD-3-Clause (JA4), FoxIO License 1.1 (JA4+)"
    );
    assert_eq!(source["records"], 4);

    let stats = text(&["intel", "stats", "--db", &db]);
    for feed in [
        "  FoxIO ja4plus-mapping    fetched       4  BSD-3-Clause (JA4), FoxIO License 1.1 (JA4+)\n",
        "  abuse.ch SSLBL           bundled      97  CC0-1.0\n",
        "  salesforce/ja3 osx-nix   bundled     157  BSD-3-Clause\n",
    ] {
        assert!(stats.contains(feed), "{stats}");
    }
}

#[test]
fn a_page_that_asks_to_sign_in_is_not_taken_for_a_list() {
    let dir = TempDir::new().unwrap();
    let path = |name: &str| path_str(&dir.path().join(name)).to_owned();
    let (page, db) = (path("ja4plus-mapping.csv"), path("intel.db"));
    fs::write(&page, SIGN_IN).unwrap();
    let from_a_file = run(&["intel", "import", &page, "--db", &db]);
    for output in [from_a_file, import_from_stdin(SIGN_IN, &db)] {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains("this is no list"), "{error}");
    }
}

/// Whoever follows any of these ends up with the list the database will name. An
/// import replaces the copy on record, so it must not follow a download that failed.
#[test]
fn everything_that_tells_how_to_get_the_list_gives_the_same_command() {
    let command = format!(
        "curl -fsSLo ja4plus-mapping.csv {LIST_URL} && tlsfp intel import ja4plus-mapping.csv"
    );
    let document = |file| fs::read_to_string(project_file(file)).unwrap();
    for (what, content) in [
        ("the help", text(&["intel", "import", "--help"])),
        ("README.md", document("README.md")),
        ("learn/02", document("learn/02-ARCHITECTURE.md")),
    ] {
        let words = content.split_whitespace().filter(|word| *word != "\\");
        let on_one_line = words.collect::<Vec<_>>().join(" ");
        assert!(on_one_line.contains(&command), "{what}");
    }
    assert!(document("install.sh").contains(LIST_URL));
}
