// ©AngelaMos | 2026
// checks.rs

use std::path::Path;

use anyhow::{Context, Result, ensure};
use tlsfp_core::FingerprintEvent;
use tlsfp_intel::{Alert, IntelReader, IntelStore, MatchReport};

const LOOKUP: &str = "intelligence lookup";
const DETECTION: &str = "detection";

pub fn open_to_write(path: &Path) -> Result<IntelStore> {
    IntelStore::open(path).with_context(|| opening(path))
}

pub fn open_to_read(path: &Path) -> Result<IntelReader> {
    let reader = IntelReader::open(path).with_context(|| opening(path))?;
    if let Some(reason) = reader.outdated() {
        tracing::warn!(
            "the feeds in {} are those of another version of tlsfp and could not be updated: {reason:#}",
            path.display()
        );
    }
    Ok(reader)
}

fn opening(path: &Path) -> String {
    format!("opening intelligence database {}", path.display())
}

enum Store {
    ToRead(IntelReader),
    ToWrite(IntelStore),
}

#[derive(Default)]
pub struct Checks {
    store: Option<Store>,
    matches: bool,
    failed_lookups: u64,
    failed_detections: u64,
}

impl Checks {
    pub fn matching(reader: IntelReader) -> Self {
        Self {
            store: Some(Store::ToRead(reader)),
            matches: true,
            ..Self::default()
        }
    }

    pub fn detecting(store: IntelStore, matches: bool) -> Self {
        Self {
            store: Some(Store::ToWrite(store)),
            matches,
            ..Self::default()
        }
    }

    pub fn ask<T>(&mut self, question: impl Fn(&IntelStore) -> Result<T>) -> Result<Option<T>> {
        match &mut self.store {
            Some(Store::ToRead(reader)) => reader.ask(question).map(Some),
            Some(Store::ToWrite(store)) => store.ask(question).map(Some),
            None => Ok(None),
        }
    }

    pub fn detects(&self) -> bool {
        matches!(self.store, Some(Store::ToWrite(_)))
    }

    pub fn failed_lookups(&self) -> u64 {
        self.failed_lookups
    }

    pub fn failed_detections(&self) -> u64 {
        self.failed_detections
    }

    pub fn run(&mut self, event: &FingerprintEvent) -> (Vec<MatchReport>, Option<Vec<Alert>>) {
        let found = if self.matches {
            self.ask(|store| store.match_event(event))
        } else {
            Ok(None)
        };
        let reports = unless_it_failed(found, LOOKUP, &mut self.failed_lookups).flatten();
        let alerts = match &mut self.store {
            Some(Store::ToWrite(store)) => {
                unless_it_failed(store.detect(event), DETECTION, &mut self.failed_detections)
            }
            _ => None,
        };
        (reports.unwrap_or_default(), alerts)
    }

    pub fn conclude(&self) -> Result<()> {
        let (lookups, detections) = (self.failed_lookups, self.failed_detections);
        ensure!(
            lookups + detections == 0,
            "failed lookups: {lookups}, failed detections: {detections}; the warnings in the log say why"
        );
        Ok(())
    }
}

fn unless_it_failed<T>(outcome: Result<T>, what: &str, failures: &mut u64) -> Option<T> {
    let outcome = outcome.inspect_err(|error| {
        *failures += 1;
        tracing::warn!("{what} failed for an event: {error:#}");
    });
    outcome.ok()
}

#[cfg(test)]
mod tests {
    use std::fs::{OpenOptions, Permissions};
    use std::os::unix::fs::PermissionsExt as _;

    use tempfile::TempDir;
    use tlsfp_core::{FingerprintEvent, StreamEvent};
    use tlsfp_intel::{IntelReader, IntelStore};

    use super::Checks;

    #[test]
    fn a_long_run_notices_a_list_that_somebody_else_imports_meanwhile() {
        const LIST: &str = "Device,ja4t\nLight bulb,5744_2_1436_00";
        let bulb = FingerprintEvent {
            ts_nanos: 1_000_000_000,
            src: "10.0.0.7:40000".parse().unwrap(),
            dst: "203.0.113.9:443".parse().unwrap(),
            event: StreamEvent::TcpSyn {
                ja4t: "5744_2_1436_00".into(),
            },
        };
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("intel.db");
        let set_mode = |mode| std::fs::set_permissions(&file, Permissions::from_mode(mode));
        drop(IntelStore::open(&file).unwrap());
        set_mode(0o444).unwrap();
        if OpenOptions::new().write(true).open(&file).is_ok() {
            return;
        }

        let mut checks = Checks::matching(IntelReader::open(&file).unwrap());
        assert!(checks.run(&bulb).0.is_empty());
        set_mode(0o644).unwrap();
        let mut owner = IntelStore::open(&file).unwrap();
        owner.import_list(LIST).unwrap();
        assert_eq!(checks.run(&bulb).0.len(), 1);
        checks.conclude().unwrap();
    }
}
