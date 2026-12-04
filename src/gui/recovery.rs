use super::session::{self, Session, SessionPreview, journal};
use anyhow::{Context as _, Result, ensure};
use eframe::egui::Context;
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant, SystemTime},
};
use xddis::analysis::{CheckpointSnapshot, Progress};

#[derive(Clone)]
pub struct RecoveryStore {
    root: PathBuf,
}

impl RecoveryStore {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn directory(&self) -> PathBuf {
        self.root.join("recovery")
    }

    pub fn target(&self, saved: Option<&SavedRecovery>) -> RecoveryTarget {
        RecoveryTarget {
            store: self.clone(),
            path: saved.map(|saved| saved.path.clone()),
            expected: saved.cloned(),
            writer: saved.map_or_else(journal::Writer::default, |saved| saved.writer.clone()),
        }
    }

    pub fn relink(&self, saved: &SavedRecovery, binary: &Path) -> Result<RecoveryEntry> {
        let mut selected = saved.clone();
        let mut session = selected.read()?;
        let binary = std::path::absolute(binary)?;
        let file = fs::File::open(&binary).context("Could not open the selected binary")?;
        let fingerprint = blake3::Hasher::new()
            .update_reader(file)
            .context("Could not read the selected binary")?
            .finalize();
        ensure!(
            fingerprint.as_bytes() == &session.fingerprint,
            "The selected file differs from the original binary"
        );
        session.binary = binary;
        let mut saved = self.target(Some(&selected)).write(&session)?;
        saved.writer = journal::Writer::default();
        Ok(RecoveryEntry {
            saved,
            preview: Some(session.preview()),
            issue: RecoveryIssue::check_binary(&session.binary),
        })
    }

    pub fn list(&self) -> RecoveryCatalog {
        let mut catalog = RecoveryCatalog::default();
        let legacy = self.root.join("paused-analysis.xddis");
        match legacy.try_exists() {
            Ok(true) => catalog.add(legacy),
            Err(error) => catalog
                .errors
                .push(format!("{} · {error}", legacy.display())),
            Ok(false) => {}
        }
        match fs::read_dir(self.directory()) {
            Ok(files) => {
                for file in files {
                    match file {
                        Ok(file) if session::is_workspace(&file.path()) => catalog.add(file.path()),
                        Ok(_) => {}
                        Err(error) => catalog.errors.push(error.to_string()),
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => catalog.errors.push(error.to_string()),
        }
        catalog.sort();
        catalog
    }
}

#[derive(Default)]
pub struct RecoveryCatalog {
    pub entries: Vec<RecoveryEntry>,
    pub errors: Vec<String>,
}

impl RecoveryCatalog {
    fn sort(&mut self) {
        self.entries.sort_by(|left, right| {
            right
                .saved
                .stamp
                .0
                .cmp(&left.saved.stamp.0)
                .then_with(|| left.saved.path.cmp(&right.saved.path))
        });
    }

    pub fn replace(&mut self, updated: RecoveryEntry) {
        self.entries
            .retain(|entry| entry.saved.path() != updated.saved.path());
        self.entries.push(updated);
        self.sort();
    }

    fn add(&mut self, path: PathBuf) {
        let mut saved = match SavedRecovery::new(path.clone()) {
            Ok(saved) => saved,
            Err(error) => {
                self.errors.push(format!("{} · {error:#}", path.display()));
                return;
            }
        };
        let inspection = Session::read_for_inspection(&path).and_then(|session| {
            if saved.verify().is_ok() {
                return Ok(session);
            }
            // Opening SQLite can roll back an interrupted write and change the file stamp.
            saved = SavedRecovery::new(path.clone())?;
            let session = Session::read_for_inspection(&path)?;
            saved.verify()?;
            Ok(session)
        });
        let (preview, issue) = match inspection {
            Ok(session) => {
                let issue = match session.validate_recovery() {
                    Ok(()) => RecoveryIssue::check_binary(&session.binary),
                    Err(error) => Some(RecoveryIssue::InvalidBackup(format!("{error:#}"))),
                };
                (Some(session.preview()), issue)
            }
            Err(error) => (
                None,
                Some(RecoveryIssue::InvalidBackup(format!("{error:#}"))),
            ),
        };
        self.entries.push(RecoveryEntry {
            saved,
            preview,
            issue,
        });
    }

    pub fn set_issue(&mut self, saved: &SavedRecovery, issue: RecoveryIssue) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| &entry.saved == saved) {
            entry.issue = Some(issue);
        }
    }
}

pub struct RecoveryEntry {
    pub saved: SavedRecovery,
    pub preview: Option<SessionPreview>,
    pub issue: Option<RecoveryIssue>,
}

impl RecoveryEntry {
    pub fn display_path(&self) -> &Path {
        self.preview
            .as_ref()
            .map_or_else(|| self.saved.path(), |preview| preview.binary.as_path())
    }
}

pub enum RecoveryIssue {
    MissingBinary,
    UnavailableBinary(String),
    ChangedBinary,
    InvalidBackup(String),
}

impl RecoveryIssue {
    pub fn check_binary(path: &Path) -> Option<Self> {
        match fs::metadata(path) {
            Ok(metadata) if metadata.is_file() => None,
            Ok(_) => Some(Self::UnavailableBinary(
                "The saved path is not a file.".into(),
            )),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Some(Self::MissingBinary),
            Err(error) => Some(Self::UnavailableBinary(error.to_string())),
        }
    }

    pub fn message(&self) -> (&'static str, &str) {
        match self {
            Self::MissingBinary => (
                "Binary moved or missing",
                "Choose the original binary at its current location.",
            ),
            Self::UnavailableBinary(error) => ("Binary unavailable", error),
            Self::ChangedBinary => (
                "Binary contents changed",
                "Choose a file that matches the original binary.",
            ),
            Self::InvalidBackup(error) => ("Invalid backup", error),
        }
    }

    pub fn can_locate(&self) -> bool {
        !matches!(self, Self::InvalidBackup(_))
    }
}

pub struct RecoveryTarget {
    store: RecoveryStore,
    path: Option<PathBuf>,
    expected: Option<SavedRecovery>,
    writer: journal::Writer,
}

impl RecoveryTarget {
    pub fn write(&mut self, session: &Session) -> Result<SavedRecovery> {
        ensure!(
            session.checkpoint.is_some(),
            "The workspace has no analysis to recover"
        );
        if self.path.is_none() {
            let directory = self.store.directory();
            fs::create_dir_all(&directory)?;
            // Reserve a fresh name without exposing a half-written .xddis file.
            let reservation = tempfile::Builder::new()
                .prefix("analysis-")
                .rand_bytes(16)
                .tempfile_in(directory)?;
            self.path = Some(reservation.path().with_extension(session::EXTENSION));
        }
        let path = self.path.clone().unwrap();
        fs::create_dir_all(
            path.parent()
                .context("The saved analysis path has no parent directory")?,
        )?;
        self.writer.write(&path, session, || {
            if let Some(expected) = &self.expected {
                expected.verify()?;
            }
            Ok(())
        })?;
        let mut saved = SavedRecovery::new(path)?;
        saved.writer = self.writer.clone();
        self.expected = Some(saved.clone());
        Ok(saved)
    }
}

#[derive(Clone)]
pub struct SavedRecovery {
    path: PathBuf,
    stamp: (SystemTime, u64),
    writer: journal::Writer,
}

impl PartialEq for SavedRecovery {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path && self.stamp == other.stamp
    }
}

impl SavedRecovery {
    fn new(path: PathBuf) -> std::io::Result<Self> {
        Ok(Self {
            stamp: Self::stamp(&path)?,
            path,
            writer: journal::Writer::default(),
        })
    }

    fn stamp(path: &Path) -> std::io::Result<(SystemTime, u64)> {
        let metadata = fs::metadata(path)?;
        Ok((metadata.modified()?, metadata.len()))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn saved_at(&self) -> String {
        let Ok(timestamp) = jiff::Timestamp::try_from(self.stamp.0) else {
            return "Save date unavailable".into();
        };
        timestamp.strftime("%Y-%m-%d %H:%M:%S UTC").to_string()
    }

    fn verify(&self) -> Result<()> {
        ensure!(
            Self::stamp(&self.path)? == self.stamp,
            "The saved analysis changed"
        );
        Ok(())
    }

    pub fn read(&mut self) -> Result<Session> {
        self.verify()?;
        let (session, writer) = if journal::is_journal(&self.path)? {
            journal::read_with_writer(&self.path)?
        } else {
            (Session::read(&self.path)?, journal::Writer::default())
        };
        self.verify()?;
        session.validate_recovery()?;
        self.writer = writer;
        Ok(session)
    }

    pub fn delete(self) -> Result<()> {
        self.verify()?;
        fs::remove_file(self.path).context("Could not remove the recovery file")
    }

    pub fn clear(self) -> std::io::Result<()> {
        match Self::stamp(&self.path) {
            Ok(stamp) if stamp == self.stamp => fs::remove_file(self.path),
            Ok(_) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}

#[derive(Default)]
pub struct RecoveryStatus {
    pub saved: Option<SavedRecovery>,
    pub error: Option<String>,
}

pub struct Recovery {
    pub target: RecoveryTarget,
    pub session: Option<Session>,
    pub status: Arc<Mutex<RecoveryStatus>>,
}

impl Recovery {
    pub fn record(
        self,
        mut identity: Session,
        entry: Option<u64>,
    ) -> impl FnMut(Progress, CheckpointSnapshot<'_>) {
        let Self {
            mut target,
            session,
            status,
        } = self;
        let mut session = if let Some(mut session) = session {
            session.binary = identity.binary;
            session.fingerprint = identity.fingerprint;
            session.mode = identity.mode;
            session.symbols = identity.symbols;
            session.instruction_limit = identity.instruction_limit;
            session.checkpoint = None;
            session
        } else {
            identity.active = entry;
            identity
        };
        let mut last_attempt: Option<Instant> = None;
        move |progress, capture| {
            if progress.attempts < 512
                || last_attempt.is_some_and(|last| last.elapsed() < Duration::from_secs(5))
            {
                return;
            }
            session.checkpoint = Some(Arc::new(capture()));
            let result = target.write(&session);
            session.checkpoint = None;
            last_attempt = Some(Instant::now());
            let mut status = status.lock().unwrap();
            match result {
                Ok(saved) => {
                    status.saved = Some(saved);
                    status.error = None;
                }
                Err(error) => status.error = Some(format!("{error:#}")),
            }
        }
    }
}

pub struct RecoveryJob<T>(mpsc::Receiver<Result<T>>);

impl<T: Send + 'static> RecoveryJob<T> {
    pub fn start(
        context: &Context,
        job: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<Self> {
        let context = context.clone();
        let (sender, receiver) = mpsc::channel();
        std::thread::Builder::new()
            .name("xddis-recovery".into())
            .spawn(move || {
                let _ = sender.send(job());
                context.request_repaint();
            })
            .context("Could not start the analysis recovery task")?;
        Ok(Self(receiver))
    }

    pub fn poll(&self) -> Option<Result<T>> {
        match self.0.try_recv() {
            Ok(result) => Some(result),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(Err(anyhow::anyhow!(
                "The analysis recovery task was interrupted"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletion_rejects_a_recovery_that_changed_after_selection() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("analysis.xddis");
        fs::write(&path, "original revision").unwrap();
        let selected = SavedRecovery::new(path.clone()).unwrap();

        fs::write(&path, "a newer revision with more data").unwrap();

        assert!(selected.delete().is_err());
        assert_eq!(
            fs::read_to_string(path).unwrap(),
            "a newer revision with more data"
        );
    }
}
