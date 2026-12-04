use anyhow::{Context, Result};
use serde::Serialize;
use std::{
    env,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
};

pub fn data_directory() -> Option<PathBuf> {
    #[cfg(windows)]
    let base = env::var_os("LOCALAPPDATA").map(PathBuf::from)?;
    #[cfg(target_os = "macos")]
    let base = PathBuf::from(env::var_os("HOME")?).join("Library/Application Support");
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let base = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))?;
    Some(base.join("xdDis"))
}

pub fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let directory = path.parent().context("The path has no parent directory")?;
    let mut temporary = tempfile::NamedTempFile::new_in(directory)
        .context("Could not create a temporary file in this directory")?;
    let mut output = BufWriter::new(temporary.as_file_mut());
    serde_json::to_writer_pretty(&mut output, value)?;
    output.write_all(b"\n")?;
    output.flush()?;
    drop(output);
    temporary.as_file().sync_all()?;
    temporary
        .persist(path)
        .context("Could not replace the file")?;
    Ok(())
}
