// ©AngelaMos | 2026
// reader.rs
//
// Answers questions from a database that this process may not be allowed to write to
//
// IntelReader::open brings the tables and the bundled feeds up to date if it can. If it
// cannot, because the file is write-protected or locked for example, the reader answers
// from what is there, and outdated() says why if that is of another version. ask() is the
// only way to read. It puts a question into one transaction, and asks again if somebody
// wrote to a file that was read without locks, because such an answer can mix old rows
// with new ones. A question can therefore run more than once, and it ends in an error if
// this goes on for more than five seconds.
//
// Connects to:
//   resting.rs - opens a write-protected file, and tells if somebody wrote to it since
//   lib.rs - IntelStore, which answers the question
//   checks.rs - open_to_read() opens a reader for the commands and the dashboard

use std::path::{Path, PathBuf};
use std::thread;
use std::time::Instant;

use anyhow::{Context, Error, Result, anyhow, ensure};

use super::resting::{RestingFile, connect_to_read};
use super::{
    BUSY_TIMEOUT, IntelStore, RETRY_INTERVAL, WRITE_PROTECTED, connect, is_read_only,
    name_write_protection,
};

const OVERTAKEN: &str = "somebody wrote to the database every time it was read";

pub struct IntelReader {
    path: PathBuf,
    view: Option<View>,
    outdated: Option<Error>,
}

struct View {
    store: IntelStore,
    resting: Option<RestingFile>,
}

impl View {
    fn of_a_protected_file(path: &Path) -> Result<Self> {
        let (conn, resting) = connect_to_read(path)?;
        let store = IntelStore::over(conn)?;
        Ok(Self { store, resting })
    }
}

impl IntelReader {
    pub fn open(path: &Path) -> Result<Self> {
        let mut store = IntelStore::over(connect(path)?)?;
        if store.is_write_protected()? {
            let view = View::of_a_protected_file(path).map_err(name_write_protection)?;
            return Self::with(path, view).left_as_it_is(anyhow!(WRITE_PROTECTED));
        }
        let update = store.bring_up_to_date();
        let resting = None;
        let reader = Self::with(path, View { store, resting });
        match update {
            Ok(()) => Ok(reader),
            Err(reason) => reader.left_as_it_is(name_write_protection(reason)),
        }
    }

    fn with(path: &Path, view: View) -> Self {
        Self {
            path: path.to_owned(),
            view: Some(view),
            outdated: None,
        }
    }

    fn left_as_it_is(mut self, reason: Error) -> Result<Self> {
        let is_current = self.ask(IntelStore::is_current);
        if !is_current.with_context(|| format!("{reason:#}"))? {
            self.outdated = Some(reason);
        }
        Ok(self)
    }

    #[must_use]
    pub fn outdated(&self) -> Option<&Error> {
        self.outdated.as_ref()
    }

    pub fn ask<T>(&mut self, question: impl Fn(&IntelStore) -> Result<T>) -> Result<T> {
        let deadline = Instant::now() + BUSY_TIMEOUT;
        loop {
            let is_last_try = Instant::now() >= deadline;
            let view = match self.view.take() {
                Some(view) => view,
                None => View::of_a_protected_file(&self.path)?,
            };
            let answer = view.store.ask(&question);
            match &view.resting {
                Some(file) if !file.is_unchanged()? => ensure!(!is_last_try, OVERTAKEN),
                None if !is_last_try && answer.as_ref().is_err_and(is_read_only) => {
                    self.view = Some(view);
                    thread::sleep(RETRY_INTERVAL);
                }
                _ => {
                    self.view = Some(view);
                    return answer;
                }
            }
        }
    }
}
