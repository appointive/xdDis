use super::{
    annotations::Annotations,
    app::{Pane, Sidebar},
    favorites::Favorite,
    graph::GraphViewport,
    model::Location,
    views::{Direction, Scope},
};
use anyhow::{Context as _, Result, ensure};
use eframe::egui::{Context, Id, Pos2, Rect, containers::panel::PanelState, vec2};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
};
use xddis::image::Mode;

pub const EXTENSION: &str = "xddis";
pub const EXPLORER_PANEL: &str = "functions";
pub const SEARCH_PANEL: &str = "binary-search";
const VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
pub struct Session {
    version: u32,
    pub binary: PathBuf,
    pub fingerprint: [u8; 32],
    pub mode: Mode,
    pub symbols: Option<PathBuf>,
    pub tabs: Vec<SavedTab>,
    pub active: Option<u64>,
    pub sidebar: Sidebar,
    pub explorer_width: Option<f32>,
    pub search_width: Option<f32>,
    #[serde(default)]
    pub annotations: Annotations,
    #[serde(default)]
    pub favorites: Vec<Favorite>,
    #[serde(default)]
    pub favorites_width: Option<f32>,
    #[serde(default)]
    pub graph_views: BTreeMap<u64, GraphViewport>,
}

impl Session {
    pub fn new(workspace: &super::model::Workspace) -> Self {
        Self {
            version: VERSION,
            binary: workspace.path.clone(),
            fingerprint: workspace.fingerprint,
            mode: workspace.mode,
            symbols: workspace.symbol_path.clone(),
            tabs: Vec::new(),
            active: None,
            sidebar: Sidebar::default(),
            explorer_width: None,
            search_width: None,
            annotations: Annotations::default(),
            favorites: Vec::new(),
            favorites_width: None,
            graph_views: BTreeMap::new(),
        }
    }

    pub fn read(path: &Path) -> Result<Self> {
        let contents = std::fs::read(path).context("Could not read the workspace file")?;
        let session: Self =
            serde_json::from_slice(&contents).context("Invalid xdDis workspace file")?;
        ensure!(
            session.version == VERSION,
            "Unsupported workspace version {}.",
            session.version
        );
        Ok(session)
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        ensure!(
            is_workspace(path),
            "Choose a file with the .xddis extension."
        );
        let path = std::path::absolute(path)?;
        ensure!(
            path != self.binary && self.symbols.as_ref() != Some(&path),
            "Choose a workspace file separate from the binary and symbols."
        );
        let directory = path
            .parent()
            .context("The workspace path has no parent directory")?;
        let mut temporary = tempfile::NamedTempFile::new_in(directory)
            .context("Could not create a workspace file in this directory")?;
        serde_json::to_writer_pretty(&mut temporary, self)
            .context("Could not write the workspace")?;
        temporary.write_all(b"\n")?;
        temporary
            .as_file()
            .sync_all()
            .context("Could not flush the workspace to disk")?;
        temporary
            .persist(&path)
            .context("Could not save the workspace file")?;
        Ok(())
    }
}

pub fn is_workspace(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case(EXTENSION))
}

#[derive(Serialize, Deserialize)]
pub struct SavedTab {
    pub location: Location,
    pub pane: Pane,
    pub scope: Scope,
    pub direction: Direction,
    pub panels: EditorLayout,
}

#[derive(Clone, Copy)]
pub struct EditorPanels {
    pub split: Id,
    pub stacked: Id,
    pub variables: Id,
}

impl EditorPanels {
    pub fn new(revision: u64, function: u64) -> Self {
        Self {
            split: Id::new(("split-disassembly", revision, function)),
            stacked: Id::new(("stacked-disassembly", revision, function)),
            variables: Id::new(("pseudocode-variables", revision, function)),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct EditorLayout {
    split_width: Option<f32>,
    stacked_height: Option<f32>,
    variables_width: Option<f32>,
}

impl EditorLayout {
    pub fn capture(context: &Context, panels: EditorPanels) -> Self {
        Self {
            split_width: panel_width(context, panels.split),
            stacked_height: PanelState::load(context, panels.stacked).map(|state| state.size().y),
            variables_width: panel_width(context, panels.variables),
        }
    }

    pub fn restore(&self, context: &Context, panels: EditorPanels) {
        restore_width(context, panels.split, self.split_width);
        restore_width(context, panels.variables, self.variables_width);
        restore_panel(context, panels.stacked, self.stacked_height, false);
    }
}

pub fn panel_width(context: &Context, id: Id) -> Option<f32> {
    PanelState::load(context, id).map(|state| state.size().x)
}

pub fn restore_width(context: &Context, id: Id, size: Option<f32>) {
    restore_panel(context, id, size, true);
}

fn restore_panel(context: &Context, id: Id, size: Option<f32>, horizontal: bool) {
    let Some(size) = size.filter(|size| size.is_finite() && *size > 0.0) else {
        context.data_mut(|data| data.remove::<PanelState>(id));
        return;
    };
    let size = if horizontal {
        vec2(size, 0.0)
    } else {
        vec2(0.0, size)
    };
    let rect = Rect::from_min_size(Pos2::ZERO, size);
    context.data_mut(|data| data.insert_persisted(id, PanelState { rect }));
}
