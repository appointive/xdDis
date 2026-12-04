use super::{Session, Writer, read_with_writer};
use crate::model::{LoadCheckpoint, LoadRequest, Workspace};
use std::{
    env, fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use xddis::analysis::{Control, FunctionSource};

const SAVE_BUDGETS: [usize; 4] = [150_000, 175_000, 200_000, 225_000];
const RESUME_BUDGET: usize = 250_000;
const REPETITIONS: usize = 3;

#[derive(Clone, Copy)]
enum Format {
    Json,
    Incremental,
}

impl Format {
    fn label(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Incremental => "incremental",
        }
    }

    fn save(self, writer: &mut Writer, path: &Path, session: &Session) {
        match self {
            Self::Json => session.write(path),
            Self::Incremental => writer.write(path, session, || Ok(())),
        }
        .unwrap();
    }
}

struct Sample {
    bytes: u64,
    initial_save: Duration,
    update: Duration,
    read: Duration,
    resume: Duration,
    reopened_update: Option<[Duration; 2]>,
}

fn input(name: &str) -> PathBuf {
    let path =
        env::var_os(name).unwrap_or_else(|| panic!("Set {name} before running the benchmark"));
    fs::canonicalize(PathBuf::from(path)).unwrap()
}

fn prepare(binary: &Path, symbols: Option<&Path>) -> (Vec<Session>, usize) {
    let mut checkpoints: Vec<Session> = Vec::new();
    let mut named_functions = 0;
    for instruction_limit in SAVE_BUDGETS {
        let previous = checkpoints.last();
        let workspace = Workspace::load(
            LoadRequest {
                path: binary.to_path_buf(),
                symbols: symbols.map(Path::to_path_buf),
                mode: previous.map(|session| session.mode),
                expected: previous.map(|session| session.fingerprint),
                instruction_limit,
                checkpoint: previous
                    .and_then(|session| session.checkpoint.clone())
                    .map(LoadCheckpoint::Recover),
            },
            None,
            |_| Ok(Control::Continue),
        )
        .unwrap();
        assert_eq!(workspace.debug_symbols.is_some(), symbols.is_some());
        assert!(workspace.report.instruction_limit_reached);
        assert_eq!(
            workspace.checkpoint.as_ref().unwrap().attempts(),
            instruction_limit
        );
        named_functions = workspace
            .report
            .functions
            .values()
            .filter(|function| function.sources.contains(&FunctionSource::Symbol))
            .count();
        checkpoints.push(Session::new(&workspace));
    }
    (checkpoints, named_functions)
}

fn resume(session: Session) -> Workspace {
    Workspace::load(
        LoadRequest {
            path: session.binary,
            symbols: session.symbols,
            mode: Some(session.mode),
            expected: Some(session.fingerprint),
            instruction_limit: RESUME_BUDGET,
            checkpoint: session.checkpoint.map(LoadCheckpoint::Recover),
        },
        None,
        |_| Ok(Control::Continue),
    )
    .unwrap()
}

fn sample(
    directory: &Path,
    checkpoints: &[Session],
    format: Format,
    repetition: usize,
    with_symbols: bool,
) -> (Sample, Workspace) {
    let path = directory.join(format!(
        "{}-{repetition}-{with_symbols}.xddis",
        format.label()
    ));
    let mut writer = Writer::default();
    let start = Instant::now();
    format.save(&mut writer, &path, &checkpoints[0]);
    let initial_save = start.elapsed();
    for checkpoint in &checkpoints[1..checkpoints.len() - 1] {
        format.save(&mut writer, &path, checkpoint);
    }
    let start = Instant::now();
    format.save(&mut writer, &path, checkpoints.last().unwrap());
    let update = start.elapsed();
    let bytes = fs::metadata(&path).unwrap().len();

    let start = Instant::now();
    let stored = Session::read(&path).unwrap();
    let read = start.elapsed();
    assert_eq!(stored.checkpoint, checkpoints.last().unwrap().checkpoint);
    assert_eq!(stored.fingerprint, checkpoints.last().unwrap().fingerprint);
    assert_eq!(stored.symbols, checkpoints.last().unwrap().symbols);

    let start = Instant::now();
    let resumed = resume(Session::read(&path).unwrap());
    let resume_time = start.elapsed();
    assert_eq!(resumed.debug_symbols.is_some(), with_symbols);
    assert_eq!(
        resumed.checkpoint.as_ref().unwrap().attempts(),
        RESUME_BUDGET
    );
    let reopened_update = matches!(format, Format::Incremental).then(|| {
        let session = Session::new(&resumed);
        let mut timings = [Duration::ZERO; 2];
        for offset in 0..timings.len() {
            let policy = (offset + repetition) % timings.len();
            let copy = path.with_file_name(format!(
                "reopened-{policy}-{repetition}-{with_symbols}.xddis"
            ));
            fs::copy(&path, &copy).unwrap();
            let (_, restored_writer) = read_with_writer(&copy).unwrap();
            let mut writer = if policy == 0 {
                Writer::default()
            } else {
                restored_writer
            };
            let start = Instant::now();
            format.save(&mut writer, &copy, &session);
            timings[policy] = start.elapsed();
            assert_eq!(Session::read(&copy).unwrap().checkpoint, session.checkpoint);
        }
        timings
    });
    (
        Sample {
            bytes,
            initial_save,
            update,
            read,
            resume: resume_time,
            reopened_update,
        },
        resumed,
    )
}

fn print_medians(format: Format, samples: &[Sample]) {
    fn median(samples: &[Sample], field: impl Fn(&Sample) -> Duration) -> f64 {
        let mut values: Vec<_> = samples.iter().map(field).collect();
        values.sort_unstable();
        values[values.len() / 2].as_secs_f64() * 1_000.0
    }
    assert!(
        samples
            .iter()
            .all(|sample| sample.bytes == samples[0].bytes)
    );
    eprintln!(
        "{},{},{:.2},{:.2},{:.2},{:.2}",
        format.label(),
        samples[0].bytes,
        median(samples, |sample| sample.initial_save),
        median(samples, |sample| sample.update),
        median(samples, |sample| sample.read),
        median(samples, |sample| sample.resume),
    );
    if matches!(format, Format::Incremental) {
        eprintln!(
            "reopened_update_ms,replay={:.2},reuse={:.2}",
            median(samples, |sample| sample.reopened_update.unwrap()[0]),
            median(samples, |sample| sample.reopened_update.unwrap()[1]),
        );
    }
}

#[test]
#[ignore = "requires XDDIS_BENCH_EXE and XDDIS_BENCH_PDB for a matching Windows PE/PDB pair"]
fn checkpoint_formats_on_large_binaries() {
    let original = input("XDDIS_BENCH_EXE");
    let pdb = input("XDDIS_BENCH_PDB");
    let temp = tempfile::tempdir().unwrap();
    let binary = temp.path().join(original.file_name().unwrap());
    fs::copy(&original, &binary).unwrap();
    eprintln!(
        "executable={}, bytes={}, pdb_bytes={}",
        original.display(),
        fs::metadata(&binary).unwrap().len(),
        fs::metadata(&pdb).unwrap().len(),
    );

    for symbols in [None, Some(pdb.as_path())] {
        let (checkpoints, named_functions) = prepare(&binary, symbols);
        let latest = checkpoints.last().unwrap();
        let checkpoint = latest.checkpoint.as_ref().unwrap();
        eprintln!(
            "pdb={}, fingerprint={}, decoded={}, symbol_functions={named_functions}",
            symbols.is_some(),
            blake3::Hash::from(latest.fingerprint).to_hex(),
            checkpoint.instruction_count(),
        );
        let mut json = Vec::new();
        let mut incremental = Vec::new();
        for repetition in 0..REPETITIONS {
            let order = if repetition % 2 == 0 {
                [Format::Json, Format::Incremental]
            } else {
                [Format::Incremental, Format::Json]
            };
            let [first, second] = order.map(|format| {
                let (sample, resumed) = sample(
                    temp.path(),
                    &checkpoints,
                    format,
                    repetition,
                    symbols.is_some(),
                );
                match format {
                    Format::Json => json.push(sample),
                    Format::Incremental => incremental.push(sample),
                }
                resumed
            });
            assert_eq!(first.checkpoint, second.checkpoint);
        }
        eprintln!("format,bytes,initial_save_ms,last_update_ms,read_ms,resume_ms");
        print_medians(Format::Json, &json);
        print_medians(Format::Incremental, &incremental);
    }
}
