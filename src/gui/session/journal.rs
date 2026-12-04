use super::Session;
use anyhow::{Context, Result, ensure};
use flate2::{Compression, bufread::GzDecoder, write::GzEncoder};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs::File,
    io::{self, BufReader, BufWriter, Cursor, Read},
    path::{Path, PathBuf},
    sync::Arc,
};
use xddis::analysis::{Checkpoint, CheckpointDelta};

#[cfg(test)]
mod benchmark;

const MAGIC: &[u8; 16] = b"SQLite format 3\0";
const APPLICATION_ID: i32 = 0x58444453;
const VERSION: i32 = 1;
const MAX_PARTS: usize = 32;
const CHECKPOINT_COMPRESSION_LEVEL: u32 = 2;
const JSON_IO_BUFFER: usize = 64 * 1024;
const MAX_BUFFERED_JSON: usize = 64 * 1024 * 1024;

pub fn is_journal(path: &Path) -> io::Result<bool> {
    let mut file = File::open(path)?;
    let mut header = [0; MAGIC.len()];
    match file.read_exact(&mut header) {
        Ok(()) => Ok(&header == MAGIC),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error),
    }
}

fn open(path: &Path, flags: OpenFlags) -> Result<Connection> {
    let connection = Connection::open_with_flags(path, flags)?;
    connection.pragma_update(None, "trusted_schema", false)?;
    Ok(connection)
}

fn validate_format(connection: &Connection) -> Result<()> {
    let app: i32 = connection.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let version: i32 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    ensure!(
        app == APPLICATION_ID && version == VERSION,
        "Unsupported analysis recovery database"
    );
    Ok(())
}

fn pack(value: &impl Serialize) -> Result<Vec<u8>> {
    let encoder = GzEncoder::new(Vec::new(), Compression::new(CHECKPOINT_COMPRESSION_LEVEL));
    // JSON's serializer writes small tokens. Feed the compressor whole buffers.
    let mut output = BufWriter::with_capacity(JSON_IO_BUFFER, encoder);
    serde_json::to_writer(&mut output, value)?;
    let encoder = output.into_inner().map_err(|error| error.into_error())?;
    Ok(encoder.finish()?)
}

fn unpack<T: DeserializeOwned>(data: &[u8], scratch: &mut Vec<u8>, limit: usize) -> Result<T> {
    let mut decoder = GzDecoder::new(data);
    scratch.clear();
    (&mut decoder)
        .take(limit as u64)
        .read_to_end(scratch)
        .context("Invalid compressed checkpoint")?;
    let value = if scratch.len() < limit {
        serde_json::from_slice(scratch)
    } else {
        // Keep memory bounded for oversized records while still reading the gzip trailer.
        let reader = Cursor::new(scratch.as_slice()).chain(decoder);
        serde_json::from_reader(BufReader::with_capacity(JSON_IO_BUFFER, reader))
    };
    value.context("Invalid compressed checkpoint")
}

struct Head {
    revision: i64,
    parts: usize,
    session: Session,
    attempts: usize,
    decoded: usize,
}

impl Head {
    fn read(connection: &Connection) -> Result<Option<Self>> {
        let row: Option<(i64, usize, Vec<u8>, usize, usize)> = connection
            .query_row(
                "SELECT revision, parts, workspace, attempts, decoded FROM recovery WHERE id = 1",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((revision, parts, data, attempts, decoded)) = row else {
            return Ok(None);
        };
        let session: Session = serde_json::from_slice(&data)?;
        session.validate_version()?;
        ensure!(
            session.checkpoint.is_none()
                && revision > 0
                && (1..=MAX_PARTS).contains(&parts)
                && decoded <= attempts
                && attempts <= session.instruction_limit,
            "Invalid analysis recovery metadata"
        );
        Ok(Some(Self {
            revision,
            parts,
            session,
            attempts,
            decoded,
        }))
    }

    fn checkpoint(&self, connection: &Connection) -> Result<Checkpoint> {
        let mut statement =
            connection.prepare("SELECT ordinal, data FROM checkpoint_parts ORDER BY ordinal")?;
        let mut rows = statement.query([])?;
        let base = rows.next()?.context("The base checkpoint is missing")?;
        ensure!(
            base.get::<_, usize>(0)? == 0,
            "Invalid base checkpoint position"
        );
        let mut scratch = Vec::new();
        let mut checkpoint: Checkpoint =
            unpack(base.get_ref(1)?.as_blob()?, &mut scratch, MAX_BUFFERED_JSON)?;
        for expected in 1..self.parts {
            let row = rows.next()?.context("A checkpoint delta is missing")?;
            ensure!(
                row.get::<_, usize>(0)? == expected,
                "Invalid checkpoint delta position"
            );
            unpack::<CheckpointDelta>(row.get_ref(1)?.as_blob()?, &mut scratch, MAX_BUFFERED_JSON)?
                .apply(&mut checkpoint)?;
        }
        ensure!(
            rows.next()?.is_none()
                && checkpoint.attempts() == self.attempts
                && checkpoint.instruction_count() == self.decoded,
            "Checkpoint data does not match the saved progress"
        );
        Ok(checkpoint)
    }
}

pub fn read(path: &Path) -> Result<Session> {
    read_with_writer(path).map(|(session, _)| session)
}

pub fn read_with_writer(path: &Path) -> Result<(Session, Writer)> {
    let path = std::path::absolute(path)?;
    // Opening read-write lets SQLite roll back a hot journal after a crash.
    let mut connection = open(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .or_else(|_| open(&path, OpenFlags::SQLITE_OPEN_READ_ONLY))?;
    validate_format(&connection)?;
    let transaction = connection.transaction()?;
    let mut head = Head::read(&transaction)?.context("The recovery database is empty")?;
    let checkpoint = Arc::new(head.checkpoint(&transaction)?);
    head.session.checkpoint = Some(Arc::clone(&checkpoint));
    head.session.validate_recovery()?;
    let writer = Writer {
        cached: Some(SavedCheckpoint {
            path,
            revision: head.revision,
            checkpoint,
        }),
    };
    Ok((head.session, writer))
}

#[derive(Clone)]
struct SavedCheckpoint {
    path: PathBuf,
    revision: i64,
    checkpoint: Arc<Checkpoint>,
}

#[derive(Clone, Default)]
pub struct Writer {
    cached: Option<SavedCheckpoint>,
}

impl Writer {
    pub fn write(
        &mut self,
        path: &Path,
        session: &Session,
        verify: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        session.validate_recovery()?;
        let path = session.output_path(path)?;
        match is_journal(&path) {
            Ok(true) => {
                let mut connection = open(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
                validate_format(&connection)?;
                self.commit(&mut connection, &path, session, verify)?;
            }
            Ok(false) => self.initialize(&path, session, verify)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.initialize(&path, session, verify)?
            }
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    fn initialize(
        &mut self,
        path: &Path,
        session: &Session,
        verify: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let directory = path
            .parent()
            .context("The saved analysis path has no parent directory")?;
        let temporary = tempfile::NamedTempFile::new_in(directory)?;
        let mut writer = Self::default();
        {
            let mut connection = open(temporary.path(), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            connection.execute_batch(
                "PRAGMA journal_mode = DELETE;
                 PRAGMA auto_vacuum = FULL;
                 CREATE TABLE recovery (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    revision INTEGER NOT NULL,
                    parts INTEGER NOT NULL,
                    workspace BLOB NOT NULL,
                    attempts INTEGER NOT NULL,
                    decoded INTEGER NOT NULL
                 );
                 CREATE TABLE checkpoint_parts (ordinal INTEGER PRIMARY KEY, data BLOB NOT NULL);",
            )?;
            connection.pragma_update(None, "application_id", APPLICATION_ID)?;
            connection.pragma_update(None, "user_version", VERSION)?;
            writer.commit(&mut connection, path, session, || Ok(()))?;
        }
        temporary.as_file().sync_all()?;
        verify()?;
        temporary
            .persist(path)
            .context("Could not publish the recovery database")?;
        #[cfg(unix)]
        File::open(directory)?.sync_all()?;
        *self = writer;
        Ok(())
    }

    fn commit(
        &mut self,
        connection: &mut Connection,
        path: &Path,
        session: &Session,
        verify: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        connection.pragma_update(None, "synchronous", "FULL")?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify()?;
        let checkpoint = session
            .checkpoint
            .as_ref()
            .context("No checkpoint to save")?;
        let head = Head::read(&transaction)?;
        let revision = head.as_ref().map_or(0, |head| head.revision);
        let mut parts = head.as_ref().map_or(0, |head| head.parts);
        let cached = self.cached.as_ref().filter(|cached| cached.path == path);
        let previous = match (cached, head.as_ref()) {
            (Some(cached), _) => {
                ensure!(cached.revision == revision, "The saved analysis changed");
                Some(Arc::clone(&cached.checkpoint))
            }
            (None, Some(head)) => Some(Arc::new(head.checkpoint(&transaction)?)),
            (None, None) => None,
        };
        if !previous
            .as_ref()
            .is_some_and(|previous| Arc::ptr_eq(previous, checkpoint) || previous == checkpoint)
        {
            let delta = previous
                .as_deref()
                .filter(|_| {
                    parts < MAX_PARTS
                        && head
                            .as_ref()
                            .is_some_and(|head| head.session.fingerprint == session.fingerprint)
                })
                .and_then(|previous| CheckpointDelta::between(previous, checkpoint));
            let data = match delta {
                Some(delta) => pack(&delta)?,
                None => {
                    transaction.execute("DELETE FROM checkpoint_parts", [])?;
                    parts = 0;
                    pack(checkpoint)?
                }
            };
            transaction.execute(
                "INSERT INTO checkpoint_parts (ordinal, data) VALUES (?1, ?2)",
                params![parts, data],
            )?;
            parts += 1;
        }
        let next_revision = revision
            .checked_add(1)
            .context("Recovery revision overflow")?;
        let mut metadata = session.clone();
        metadata.checkpoint = None;
        transaction.execute(
            "INSERT OR REPLACE INTO recovery (id, revision, parts, workspace, attempts, decoded)
             VALUES (1, ?1, ?2, ?3, ?4, ?5)",
            params![
                next_revision,
                parts,
                serde_json::to_vec(&metadata)?,
                checkpoint.attempts(),
                checkpoint.instruction_count(),
            ],
        )?;
        transaction.commit()?;
        self.cached = Some(SavedCheckpoint {
            path: path.to_path_buf(),
            revision: next_revision,
            checkpoint: Arc::clone(checkpoint),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf, process::Command, time::Instant};
    use xddis::{
        analysis::{AnalysisStart, Control, Options, analyze_with_checkpoints},
        image::{Image, Mode},
    };

    fn snapshots(points: &[usize]) -> Vec<Arc<Checkpoint>> {
        let mut bytes = vec![0x90; points.last().unwrap() + 1];
        bytes.push(0xc3);
        let image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
        let mut checkpoints = Vec::new();
        analyze_with_checkpoints(
            &image,
            &[],
            Options::default(),
            AnalysisStart::Fresh,
            |progress, capture| {
                if points.get(checkpoints.len()) == Some(&progress.attempts) {
                    if let Some(capture) = capture {
                        checkpoints.push(Arc::new(capture()));
                    }
                }
                Ok(Control::Continue)
            },
        )
        .unwrap();
        assert_eq!(checkpoints.len(), points.len());
        checkpoints
    }

    fn session(checkpoint: Arc<Checkpoint>) -> Session {
        let mut session =
            Session::for_binary("fixture.bin".into(), [1; 32], Mode::X64, None, 250_000);
        session.checkpoint = Some(checkpoint);
        session
    }

    #[test]
    fn buffered_checkpoint_io_supports_old_records_and_checks_the_gzip_trailer() {
        let original = vec!["call sub_140001000".repeat(1_000), "ret".to_owned()];
        let mut old = GzEncoder::new(Vec::new(), Compression::fast());
        serde_json::to_writer(&mut old, &original).unwrap();
        let old = old.finish().unwrap();
        let new = pack(&original).unwrap();
        let mut scratch = Vec::new();
        for data in [&old, &new] {
            assert_eq!(
                unpack::<Vec<String>>(data, &mut scratch, MAX_BUFFERED_JSON).unwrap(),
                original
            );
            assert_eq!(
                unpack::<Vec<String>>(data, &mut scratch, 97).unwrap(),
                original
            );
        }
        let mut corrupt = new;
        let crc = corrupt.len() - 8;
        corrupt[crc] ^= 1;
        assert!(unpack::<Vec<String>>(&corrupt, &mut scratch, MAX_BUFFERED_JSON).is_err());
        assert!(unpack::<Vec<String>>(&corrupt, &mut scratch, 97).is_err());
    }

    #[test]
    fn incremental_saves_are_compact_and_migrate_a_legacy_checkpoint() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("analysis.xddis");
        let legacy = temp.path().join("legacy.xddis");
        let checkpoints = snapshots(&[16_384, 16_896, 17_408]);
        let mut current = session(Arc::clone(&checkpoints[0]));
        current.write(&path).unwrap();
        assert!(!is_journal(&path).unwrap());
        assert_eq!(Session::read(&path).unwrap().checkpoint, current.checkpoint);

        let mut writer = Writer::default();
        writer.write(&path, &current, || Ok(())).unwrap();
        assert!(is_journal(&path).unwrap());
        current.checkpoint = Some(Arc::clone(&checkpoints[1]));
        let (_, mut reopened) = read_with_writer(&path).unwrap();
        let start = Instant::now();
        reopened.write(&path, &current, || Ok(())).unwrap();
        let incremental_time = start.elapsed();
        // A writer that read the earlier revision cannot overwrite this update.
        assert!(writer.write(&path, &current, || Ok(())).is_err());
        let start = Instant::now();
        current.write(&legacy).unwrap();
        let legacy_time = start.elapsed();
        let db_bytes = fs::metadata(&path).unwrap().len();
        let legacy_bytes = fs::metadata(&legacy).unwrap().len();
        eprintln!(
            "16,896 decoded instructions: incremental {incremental_time:?}, {db_bytes} bytes; legacy {legacy_time:?}, {legacy_bytes} bytes"
        );
        assert!(db_bytes < legacy_bytes);
        let connection = open(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let delta_size: usize = connection
            .query_row(
                "SELECT length(data) FROM checkpoint_parts WHERE ordinal = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(delta_size < pack(&checkpoints[1]).unwrap().len() / 4);
        drop(connection);
        assert_eq!(Session::read(&path).unwrap().checkpoint, current.checkpoint);

        current.checkpoint = Some(Arc::clone(&checkpoints[2]));
        Writer::default().write(&path, &current, || Ok(())).unwrap();
        assert_eq!(Session::read(&path).unwrap().checkpoint, current.checkpoint);
    }

    #[test]
    fn a_reopened_writer_uses_the_base_from_its_own_archive() {
        let temp = tempfile::tempdir().unwrap();
        let first = temp.path().join("first.xddis");
        let second = temp.path().join("second.xddis");
        let checkpoints = snapshots(&[512, 1_024, 1_536]);
        Writer::default()
            .write(&first, &session(Arc::clone(&checkpoints[0])), || Ok(()))
            .unwrap();
        Writer::default()
            .write(&second, &session(Arc::clone(&checkpoints[1])), || Ok(()))
            .unwrap();

        let (_, mut writer) = read_with_writer(&first).unwrap();
        writer
            .write(&second, &session(Arc::clone(&checkpoints[2])), || Ok(()))
            .unwrap();
        assert_eq!(
            read(&first).unwrap().checkpoint.as_ref(),
            Some(&checkpoints[0])
        );
        assert_eq!(
            read(&second).unwrap().checkpoint.as_ref(),
            Some(&checkpoints[2])
        );
    }

    #[test]
    fn an_interrupted_write_keeps_the_last_committed_checkpoint() {
        let temp = tempfile::tempdir().unwrap();
        let store = crate::recovery::RecoveryStore::new(temp.path().to_path_buf());
        let path = temp.path().join("paused-analysis.xddis");
        let checkpoint = Arc::clone(&snapshots(&[512])[0]);
        let session = session(Arc::clone(&checkpoint));
        Writer::default().write(&path, &session, || Ok(())).unwrap();

        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "session::journal::tests::abandon_recovery_transaction",
            ])
            .env("XDDIS_TEST_INTERRUPTED_RECOVERY", &path)
            .output()
            .unwrap();
        assert_eq!(status.status.code(), Some(73), "{status:?}");
        assert!(path.with_extension("xddis-journal").is_file());
        let mut catalog = store.list();
        let entry = &mut catalog.entries[0];
        assert!(entry.preview.is_some());
        let result = entry.saved.read().unwrap();
        assert_eq!(result.checkpoint.as_deref(), Some(checkpoint.as_ref()));
        store.target(Some(&entry.saved)).write(&result).unwrap();
    }

    #[test]
    fn a_long_delta_chain_compacts_to_a_new_base() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("compacted.xddis");
        let mut checkpoint = serde_json::to_value(&snapshots(&[0])[0]).unwrap();
        let mut writer = Writer::default();
        for attempts in 0..=MAX_PARTS {
            checkpoint["attempts"] = attempts.into();
            let current = session(Arc::new(
                serde_json::from_value(checkpoint.clone()).unwrap(),
            ));
            writer.write(&path, &current, || Ok(())).unwrap();
        }
        let connection = open(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        assert_eq!(Head::read(&connection).unwrap().unwrap().parts, 1);
        assert_eq!(
            read(&path).unwrap().checkpoint.unwrap().attempts(),
            MAX_PARTS
        );
    }

    #[test]
    fn abandon_recovery_transaction() {
        let Some(path) = std::env::var_os("XDDIS_TEST_INTERRUPTED_RECOVERY").map(PathBuf::from)
        else {
            return;
        };
        let mut connection = open(&path, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
        connection
            .execute_batch("PRAGMA cache_size = 1; PRAGMA synchronous = FULL;")
            .unwrap();
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        transaction
            .execute(
                "UPDATE recovery SET attempts = 9, workspace = ?1",
                [vec![0u8; 131_072]],
            )
            .unwrap();
        transaction
            .execute("DELETE FROM checkpoint_parts", [])
            .unwrap();
        // Do not run destructors, simulating a process interrupted before commit.
        std::process::exit(73);
    }
}
