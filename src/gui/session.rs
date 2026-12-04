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
    fs::File,
    io::BufReader,
    path::{Path, PathBuf},
    sync::Arc,
};
use xddis::{
    analysis::{Checkpoint, DEFAULT_INSTRUCTION_LIMIT, Options},
    image::Mode,
};

pub(super) mod journal;

pub const EXTENSION: &str = "xddis";
pub const EXPLORER_PANEL: &str = "functions";
pub const SEARCH_PANEL: &str = "binary-search";
const VERSION: u32 = 1;

fn default_instruction_limit() -> usize {
    DEFAULT_INSTRUCTION_LIMIT
}

pub struct SessionPreview {
    pub binary: PathBuf,
    pub mode: Mode,
    pub instruction_limit: usize,
    pub checkpoint: Option<CheckpointPreview>,
}

pub struct CheckpointPreview {
    pub attempts: usize,
    pub instructions: usize,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    version: u32,
    pub binary: PathBuf,
    pub fingerprint: [u8; 32],
    pub mode: Mode,
    pub symbols: Option<PathBuf>,
    #[serde(default = "default_instruction_limit")]
    pub instruction_limit: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<Arc<Checkpoint>>,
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
        let mut session = Self::for_binary(
            workspace.path.clone(),
            workspace.fingerprint,
            workspace.mode,
            workspace.symbol_path.clone(),
            workspace.instruction_limit,
        );
        session.checkpoint = workspace.checkpoint.clone();
        session
    }

    pub fn for_binary(
        binary: PathBuf,
        fingerprint: [u8; 32],
        mode: Mode,
        symbols: Option<PathBuf>,
        instruction_limit: usize,
    ) -> Self {
        Self {
            version: VERSION,
            binary,
            fingerprint,
            mode,
            symbols,
            instruction_limit,
            checkpoint: None,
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
        if journal::is_journal(path)? {
            return journal::read(path);
        }
        let contents = std::fs::read(path).context("Could not read the workspace file")?;
        let session: Self =
            serde_json::from_slice(&contents).context("Invalid xdDis workspace file")?;
        session.validate_version()?;
        Ok(session)
    }

    pub fn read_for_inspection(path: &Path) -> Result<Self> {
        if journal::is_journal(path)? {
            return journal::read(path);
        }
        let file = File::open(path).context("Could not read the saved analysis")?;
        serde_json::from_reader(BufReader::new(file)).context("Invalid xdDis workspace file")
    }

    fn validate_version(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported workspace version {}.",
            self.version
        );
        Ok(())
    }

    pub fn validate_recovery(&self) -> Result<()> {
        self.validate_version()?;
        self.checkpoint
            .as_ref()
            .context("The file has no saved analysis")?
            .validate_metadata(
                self.mode,
                Options {
                    max_instructions: self.instruction_limit,
                    ..Options::default()
                },
            )
    }

    pub fn preview(&self) -> SessionPreview {
        SessionPreview {
            binary: self.binary.clone(),
            mode: self.mode,
            instruction_limit: self.instruction_limit,
            checkpoint: self
                .checkpoint
                .as_ref()
                .map(|checkpoint| CheckpointPreview {
                    attempts: checkpoint.attempts(),
                    instructions: checkpoint.instruction_count(),
                }),
        }
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        let path = self.output_path(path)?;
        super::settings::write_json(&path, self).context("Could not save the workspace file")
    }

    fn output_path(&self, path: &Path) -> Result<PathBuf> {
        ensure!(
            is_workspace(path),
            "Choose a file with the .xddis extension."
        );
        let path = std::path::absolute(path)?;
        ensure!(
            path != self.binary && self.symbols.as_ref() != Some(&path),
            "Choose a workspace file separate from the binary and symbols."
        );
        Ok(path)
    }
}

pub fn is_workspace(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case(EXTENSION))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SavedTab {
    #[serde(default)]
    pub pinned: bool,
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

#[derive(Clone, Serialize, Deserialize)]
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
