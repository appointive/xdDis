use std::{
    env,
    ffi::OsString,
    io::{self, BufRead, BufReader, IsTerminal, Read, Write},
    path::Path,
    process::{self, Command, ExitStatus, Stdio},
    sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    thread,
    time::Duration,
};

mod files;

const DEFAULT_OPTIONS: &[&str] = &["--locked", "--release", "--features", "gui", "--bins"];
const USAGE: &str = "Usage: cargo build-xddis [--plain] [--files] [-- <cargo build options>]";
const CLEAR_LINE: &[u8] = b"\r                                        \r";
const FRAMES: &[(&str, &str)] = &[("o.o", "36"), ("^.^", "35"), ("-.-", "34"), ("o.o", "32")];

fn main() {
    let mut args = env::args_os().skip(1);
    let mut plain = false;
    let mut show_files = false;
    let options: Vec<_> = loop {
        match args.next() {
            None => break DEFAULT_OPTIONS.iter().map(OsString::from).collect(),
            Some(arg) if arg == "--" => break args.collect(),
            Some(arg) if arg == "--plain" => plain = true,
            Some(arg) if arg == "--files" => show_files = true,
            Some(arg) if arg == "--help" || arg == "-h" => {
                println!(
                    "{USAGE}\n  --files   Show Cargo's project source files and target status"
                );
                return;
            }
            Some(arg) => {
                eprintln!(
                    "Unexpected option {:?}. Pass Cargo options after --.\n{USAGE}",
                    arg
                );
                process::exit(2);
            }
        }
    };

    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives inside the workspace");
    let mut cargo = Command::new(env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo")));
    cargo.current_dir(root).arg("build").args(options);
    let files = show_files.then(|| {
        cargo.arg("--message-format=json-render-diagnostics");
        files::SourceReport::new(root)
    });
    let interactive = !plain
        && io::stdout().is_terminal()
        && io::stderr().is_terminal()
        && env::var_os("CI").is_none()
        && env::var_os("NO_COLOR").is_none()
        && env::var("TERM").as_deref() != Ok("dumb");
    let result = if interactive || show_files {
        run_reported(&mut cargo, interactive, files)
    } else {
        cargo.status()
    };
    match result {
        Ok(status) => process::exit(exit_code(status)),
        Err(error) => {
            eprintln!("xdDis build: {error}");
            process::exit(1);
        }
    }
}

fn exit_code(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    status.code().unwrap_or(1)
}

enum Output {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
}

fn forward(pipe: impl Read, output: fn(Vec<u8>) -> Output, send: SyncSender<io::Result<Output>>) {
    let mut reader = BufReader::new(pipe);
    loop {
        let mut line = Vec::new();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) => return,
            Ok(_) => {
                if send.send(Ok(output(line))).is_err() {
                    return;
                }
            }
            Err(error) => {
                let _ = send.send(Err(error));
                return;
            }
        }
    }
}

fn run_reported(
    cargo: &mut Command,
    animated: bool,
    mut files: Option<files::SourceReport<'_>>,
) -> io::Result<ExitStatus> {
    if animated && env::var_os("CARGO_TERM_COLOR").is_none() {
        cargo.env("CARGO_TERM_COLOR", "always");
    }
    let mut child = cargo
        .env("CARGO_TERM_PROGRESS_WHEN", "never")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().expect("piped Cargo stdout");
    let stderr = child.stderr.take().expect("piped Cargo stderr");
    let (send, receive) = mpsc::sync_channel(64);
    let result = thread::scope(|scope| {
        let out_send = send.clone();
        scope.spawn(move || forward(stdout, Output::Stdout, out_send));
        scope.spawn(move || forward(stderr, Output::Stderr, send));
        let result = draw(receive, animated, files.as_mut());
        if result.is_err() {
            let _ = child.kill();
        }
        result
    });
    let status = child.wait();
    result?;
    let status = status?;
    if let Some(files) = files {
        files.write(&mut anstream::stdout().lock())?;
    }
    if animated && status.success() {
        writeln!(
            anstream::stderr(),
            " \x1b[32m/\\_/\\  ( ^.^ )  > ^ <\x1b[0m  xdDis build complete"
        )?;
    }
    Ok(status)
}

fn draw(
    receive: Receiver<io::Result<Output>>,
    animated: bool,
    mut files: Option<&mut files::SourceReport<'_>>,
) -> io::Result<()> {
    let mut stdout = anstream::stdout().lock();
    let mut stderr = anstream::stderr().lock();
    let mut frame = 0;
    let mut visible = false;
    loop {
        let output = if animated {
            receive.recv_timeout(Duration::from_millis(120))
        } else {
            receive.recv().map_err(|_| RecvTimeoutError::Disconnected)
        };
        match output {
            Ok(output) => {
                if visible {
                    stderr.write_all(CLEAR_LINE)?;
                    stderr.flush()?;
                    visible = false;
                }
                match output? {
                    Output::Stdout(line) => {
                        if let Some(files) = files.as_deref_mut() {
                            files.receive(&line, &mut stdout, &mut stderr)?;
                        } else {
                            stdout.write_all(&line)?;
                        }
                        stdout.flush()?;
                    }
                    Output::Stderr(line) => {
                        stderr.write_all(&line)?;
                        stderr.flush()?;
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                let (eyes, color) = FRAMES[frame];
                write!(
                    stderr,
                    "\r \x1b[{color}m/\\_/\\  ( {eyes} )  > ^ <\x1b[0m  Compiling xdDis"
                )?;
                stderr.flush()?;
                frame = (frame + 1) % FRAMES.len();
                visible = true;
            }
            Err(RecvTimeoutError::Disconnected) => {
                if visible {
                    stderr.write_all(CLEAR_LINE)?;
                    stderr.flush()?;
                }
                return Ok(());
            }
        }
    }
}
