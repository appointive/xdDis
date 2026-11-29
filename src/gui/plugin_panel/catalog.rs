use anyhow::{Context, Result, ensure};
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
};
use xddis::plugins::Plugin;

const MAX_INSTALLED: usize = 24;
const STORAGE_EXTENSION: &str = "xddis-plugin";

pub(super) struct Entry {
    pub plugin: Plugin,
    pub stored: Option<PathBuf>,
}

pub(super) struct Catalog {
    pub entries: Vec<Entry>,
    pub warning: Option<String>,
    folder: Option<PathBuf>,
}

impl Catalog {
    pub fn open() -> Self {
        let mut catalog = Self {
            entries: Vec::new(),
            warning: None,
            folder: directory(),
        };
        catalog.refresh();
        catalog
    }

    pub fn can_install(&self) -> bool {
        self.folder.is_some()
    }

    pub fn refresh(&mut self) {
        self.entries.clear();
        self.warning = None;
        match Plugin::builtin() {
            Ok(plugin) => self.entries.push(Entry {
                plugin,
                stored: None,
            }),
            Err(error) => {
                self.warning = Some(format!("Could not load the bundled plugin. {error:#}"))
            }
        }
        let Some(folder) = &self.folder else {
            self.warning = Some(
                "Plugin storage is unavailable. Set XDDIS_PLUGIN_DIR to a writable folder.".into(),
            );
            return;
        };
        let entries = match fs::read_dir(folder) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                self.warning = Some(format!("Could not read the plugin folder. {error}"));
                return;
            }
        };
        let mut paths: Vec<_> = entries
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry.file_type().is_ok_and(|file_type| file_type.is_file())
                    && entry
                        .path()
                        .extension()
                        .is_some_and(|extension| extension == STORAGE_EXTENSION)
            })
            .map(|entry| entry.path())
            .collect();
        paths.sort_unstable();
        if paths.len() > MAX_INSTALLED {
            self.warning = Some(format!(
                "Only the first {MAX_INSTALLED} installed plugins are loaded."
            ));
        }
        for path in paths.into_iter().take(MAX_INSTALLED) {
            match Plugin::load(&path) {
                Ok(plugin)
                    if filename(&plugin.manifest.id) == path.file_name().unwrap_or_default()
                        && !self
                            .entries
                            .iter()
                            .any(|entry| entry.plugin.manifest.id == plugin.manifest.id) =>
                {
                    self.entries.push(Entry {
                        plugin,
                        stored: Some(path),
                    });
                }
                Ok(_) => {
                    self.warning.get_or_insert_with(|| {
                        format!("Unexpected plugin ID or filename in {}.", path.display())
                    });
                }
                Err(error) => {
                    self.warning.get_or_insert_with(|| format!("{error:#}"));
                }
            }
        }
    }

    pub fn install(&mut self, source: &Path) -> Result<String> {
        let folder = self
            .folder
            .as_ref()
            .context("Plugin storage is unavailable.")?;
        ensure!(
            self.entries
                .iter()
                .filter(|entry| entry.stored.is_some())
                .count()
                < MAX_INSTALLED,
            "The catalog supports up to {MAX_INSTALLED} installed plugins."
        );
        let (plugin, bytes) = Plugin::read(source)?;
        let id = plugin.manifest.id.clone();
        ensure!(
            !self
                .entries
                .iter()
                .any(|entry| entry.plugin.manifest.id == id),
            "A plugin with ID {id} is already in the catalog."
        );
        fs::create_dir_all(folder).context("Could not create the plugin folder")?;
        let path = folder.join(filename(&id));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .context("Could not create the installed plugin file")?;
        if let Err(error) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(error).context("Could not save the plugin");
        }
        self.entries.push(Entry {
            plugin,
            stored: Some(path),
        });
        Ok(id)
    }

    pub fn remove(&mut self, id: &str) -> Result<()> {
        let index = self
            .entries
            .iter()
            .position(|entry| entry.plugin.manifest.id == id)
            .context("Choose an installed plugin.")?;
        let path = self.entries[index]
            .stored
            .as_ref()
            .context("Bundled plugins are part of xdDis.")?;
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("Could not remove the installed file"),
        }
        self.entries.remove(index);
        Ok(())
    }
}

fn filename(id: &str) -> std::ffi::OsString {
    format!("plugin-{id}.{STORAGE_EXTENSION}").into()
}

fn directory() -> Option<PathBuf> {
    if let Some(path) = env::var_os("XDDIS_PLUGIN_DIR").filter(|path| !path.is_empty()) {
        return Some(path.into());
    }
    #[cfg(windows)]
    let base = env::var_os("LOCALAPPDATA").map(PathBuf::from)?;
    #[cfg(target_os = "macos")]
    let base = PathBuf::from(env::var_os("HOME")?).join("Library/Application Support");
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let base = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))?;
    Some(base.join("xdDis").join("plugins"))
}
