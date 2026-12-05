use serde::Deserialize;
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Write},
    path::{Component, Path, PathBuf},
};

pub(super) struct SourceReport<'a> {
    root: &'a Path,
    manifest: PathBuf,
    artifacts: Vec<Artifact>,
}

#[derive(Deserialize)]
#[serde(tag = "reason", rename_all = "kebab-case")]
enum CargoMessage {
    CompilerArtifact(Artifact),
    CompilerMessage {
        message: Diagnostic,
    },
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
struct Diagnostic {
    rendered: Option<String>,
}

#[derive(Deserialize)]
struct Artifact {
    manifest_path: PathBuf,
    target: Target,
    filenames: Vec<PathBuf>,
    fresh: bool,
}

#[derive(Deserialize)]
struct Target {
    src_path: PathBuf,
    kind: Vec<String>,
}

impl<'a> SourceReport<'a> {
    pub(super) fn new(root: &'a Path) -> Self {
        Self {
            root,
            manifest: root.join("Cargo.toml"),
            artifacts: Vec::new(),
        }
    }

    pub(super) fn receive(
        &mut self,
        line: &[u8],
        stdout: &mut impl Write,
        stderr: &mut impl Write,
    ) -> io::Result<()> {
        match serde_json::from_slice(line) {
            Ok(CargoMessage::CompilerArtifact(artifact)) => {
                if artifact.manifest_path == self.manifest {
                    if self.artifacts.is_empty() {
                        writeln!(stdout, "\nCargo compilation targets")?;
                    }
                    let source = artifact
                        .target
                        .src_path
                        .strip_prefix(self.root)
                        .unwrap_or(&artifact.target.src_path);
                    let status = if artifact.fresh { "Cached" } else { "Compiled" };
                    writeln!(
                        stdout,
                        "  {status:8}  {} ({})",
                        source.display(),
                        artifact.target.kind.join(", ")
                    )?;
                    self.artifacts.push(artifact);
                }
            }
            Ok(CargoMessage::CompilerMessage { message }) => {
                if let Some(rendered) = message.rendered {
                    stderr.write_all(rendered.as_bytes())?;
                    stderr.flush()?;
                }
            }
            Ok(CargoMessage::Other) => {}
            Err(_) => stdout.write_all(line)?,
        }
        Ok(())
    }

    pub(super) fn write(self, output: &mut impl Write) -> io::Result<()> {
        if self.artifacts.is_empty() {
            return Ok(());
        }
        let mut sources = BTreeSet::new();
        let mut complete = true;
        for artifact in self.artifacts {
            let source = artifact
                .target
                .src_path
                .strip_prefix(self.root)
                .unwrap_or(&artifact.target.src_path);
            if let Some(file) = project_source(self.root, &artifact.target.src_path) {
                sources.insert(file);
            }
            let dependencies = artifact.filenames.iter().find_map(|file| {
                let info = read_dep_info(file)?;
                let (_, inputs) = info.lines().next()?.split_once(": ")?;
                let files: Vec<_> = dep_paths(inputs)
                    .into_iter()
                    .filter_map(|input| project_source(self.root, Path::new(&input)))
                    .collect();
                files.iter().any(|file| file == source).then_some(files)
            });
            if let Some(dependencies) = dependencies {
                sources.extend(dependencies);
            } else {
                complete = false;
            }
        }
        let qualifier = if complete { "" } else { " identified" };
        writeln!(
            output,
            "\n{}{qualifier} project Rust source files",
            sources.len()
        )?;
        for source in sources {
            writeln!(output, "  {}", source.display())?;
        }
        if !complete {
            writeln!(
                output,
                "Dependency information was unavailable for some targets."
            )?;
        }
        Ok(())
    }
}

fn read_dep_info(artifact: &Path) -> Option<String> {
    let direct = artifact.with_extension("d");
    // rustc names library dep-info files after the crate, without the lib prefix.
    let stem = artifact.file_stem()?.to_str()?;
    if let Some(crate_stem) = stem.strip_prefix("lib") {
        let dep_info = artifact.with_file_name(format!("{crate_stem}.d"));
        if let Ok(info) = fs::read_to_string(dep_info) {
            return Some(info);
        }
    }
    fs::read_to_string(direct).ok()
}

fn project_source(root: &Path, path: &Path) -> Option<PathBuf> {
    let absolute = root.join(path);
    let relative = absolute.strip_prefix(root).ok()?;
    (relative.extension().is_some_and(|ext| ext == "rs")
        && relative
            .components()
            .all(|part| matches!(part, Component::Normal(_))))
    .then(|| relative.to_owned())
}

fn dep_paths(inputs: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let mut input = inputs.chars().peekable();
    let mut path = String::new();
    while let Some(character) = input.next() {
        match character {
            '\\' if input.peek() == Some(&' ') => {
                input.next();
                path.push(' ');
            }
            ' ' | '\t' if !path.is_empty() => paths.push(std::mem::take(&mut path)),
            ' ' | '\t' => {}
            _ => path.push(character),
        }
    }
    if !path.is_empty() {
        paths.push(path);
    }
    paths
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dep_info_keeps_escaped_spaces_and_windows_separators() {
        assert_eq!(
            dep_paths(r"C:\work\xdDis\src\main.rs  C:\work\two\ words\lib.rs src/module\ name.rs"),
            [
                r"C:\work\xdDis\src\main.rs",
                r"C:\work\two words\lib.rs",
                "src/module name.rs"
            ]
        );
    }
}
