use super::{
    annotation_dialog::{self, EditDialog},
    annotations::Target,
    discord::{BinaryContext, Discord, FunctionContext, Presence},
    explorer::Explorer,
    favorites::{self, Favorite},
    graph::{self, Graph, GraphViewport},
    listing::{self, AssemblyAction, AssemblySettings, CListing, CodeAction, IrListing},
    load::{Load, ViewLoad, ViewStatus},
    model::{
        BinaryMismatch, FunctionView, LoadCheckpoint, LoadProgress, LoadRequest, Location,
        Workspace,
    },
    palette::{self, Action, Outcome, Palette},
    plugin_panel::{self, PluginPanel},
    recovery::{
        RecoveryCatalog, RecoveryEntry, RecoveryIssue, RecoveryJob, RecoveryStore, RecoveryTarget,
        SavedRecovery,
    },
    search_panel::SearchPanel,
    session::{self, EditorLayout, EditorPanels, SavedTab, Session},
    theme::*,
    views::{self, Direction, Scope},
    workbench::{self, file_name},
};
use anyhow::Context as _;
use eframe::egui::{
    self, Align, CentralPanel, ComboBox, Context, FontId, Id, Key, Label, Layout, Modal, Modifiers,
    Rect, RichText, ScrollArea, Sense, SidePanel, TextEdit, TopBottomPanel, Ui, UiBuilder,
    ViewportCommand, pos2, vec2,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
};
use xddis::{
    analysis::{DEFAULT_INSTRUCTION_LIMIT, Phase},
    decompile::{Abi, decompile_with_debug, lift_ir},
    image::{Format, Mode},
};

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Pane {
    #[default]
    Assembly,
    Pseudocode,
    Ir,
    Split,
    Graph,
    References,
}

impl Pane {
    pub(super) const ALL: [Self; 6] = [
        Self::Assembly,
        Self::Pseudocode,
        Self::Ir,
        Self::Split,
        Self::Graph,
        Self::References,
    ];

    pub(super) fn label(self) -> (&'static str, Icon) {
        match self {
            Self::Assembly => ("Disassembly", Icon::Code),
            Self::Pseudocode => ("C Pseudocode", Icon::Braces),
            Self::Ir => ("IR", Icon::Code),
            Self::Split => ("Split View", Icon::Split),
            Self::Graph => ("Graph", Icon::Graph),
            Self::References => ("Cross-References", Icon::References),
        }
    }
}

struct PendingLoad {
    task: Load,
    resume: Option<(Location, Pane)>,
    session: Option<SessionOpen>,
    reanalyze: bool,
}

struct SessionOpen {
    session: Session,
    recovery: Option<SavedRecovery>,
}

struct RecoveryDeletion {
    saved: SavedRecovery,
    display_path: PathBuf,
    mode: Option<Mode>,
}

enum RecoveryAction {
    Resume(SavedRecovery, usize),
    Locate(SavedRecovery),
    Delete(RecoveryDeletion),
}

#[derive(Default, PartialEq, Eq)]
enum CloseState {
    #[default]
    Idle,
    Waiting,
    SaveFailed,
    Ready,
}

enum WorkspaceDialog {
    Open,
    Save,
    Locate,
    LocateRecovery(SavedRecovery),
}

enum TabAction {
    Open(u64),
    Close(usize),
    TogglePin(usize),
    CloseUnpinned,
    Favorite(u64),
    Reorder { address: u64, slot: usize },
}

#[derive(Clone, Copy)]
struct TabDrag {
    address: u64,
    pinned: bool,
}

struct GapVisit {
    source: Location,
    target: Location,
}

#[derive(Clone, Copy)]
struct FunctionTab {
    pinned: bool,
    location: Location,
    pane: Pane,
    scope: Scope,
    direction: Direction,
    reveal_instruction: Option<u64>,
    reveal_pseudocode: Option<u64>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Sidebar {
    Hidden,
    #[default]
    Explorer,
    Search,
    Favorites,
}

#[derive(Default)]
pub struct App {
    workspace: Option<Arc<Workspace>>,
    loading: Option<PendingLoad>,
    workspace_dialog: Option<WorkspaceDialog>,
    locate_session: Option<SessionOpen>,
    recovery_store: Option<RecoveryStore>,
    recovery_read: Option<RecoveryJob<RecoveryCatalog>>,
    recovery_catalog: RecoveryCatalog,
    recovery_open: Option<RecoveryJob<SessionOpen>>,
    recovery_relink: Option<RecoveryJob<RecoveryEntry>>,
    recovery_query: String,
    recovery_mode: Option<Mode>,
    recovery_deletion: Option<RecoveryDeletion>,
    workspace_recovery: Option<SavedRecovery>,
    close_state: CloseState,
    close_save: Option<RecoveryJob<SavedRecovery>>,
    annotation_editor: Option<EditDialog>,
    favorite_editor: Option<favorites::Editor>,
    discord: Discord,
    discord_focus_function: bool,
    favorites: Vec<Favorite>,
    choose_symbols: bool,
    choose_plugin: bool,
    error: Option<String>,
    sidebar: Sidebar,
    explorer: Explorer,
    search: SearchPanel,
    plugins: PluginPanel,
    show_plugins: bool,
    palette: Option<Palette>,
    reveal_instruction: Option<u64>,
    reveal_pseudocode: Option<u64>,
    gap_visit: Option<GapVisit>,
    function: Option<Arc<FunctionView>>,
    location: Option<Location>,
    function_tabs: Vec<FunctionTab>,
    reveal_tab: bool,
    workspace_revision: u64,
    back: Vec<Location>,
    forward: Vec<Location>,
    pane: Pane,
    assembly: AssemblySettings,
    pseudocode: ViewLoad<CListing>,
    ir_listing: ViewLoad<IrListing>,
    graph: ViewLoad<Graph>,
    graph_views: BTreeMap<u64, GraphViewport>,
    scope: Scope,
    direction: Direction,
}

impl App {
    pub fn new(creation: &eframe::CreationContext<'_>, initial_file: Option<PathBuf>) -> Self {
        install(creation);
        let mut app = Self {
            discord: Discord::load(),
            recovery_store: super::settings::data_directory().map(RecoveryStore::new),
            ..Self::default()
        };
        if let Some(path) = initial_file {
            app.load(path, &creation.egui_ctx);
        } else {
            app.list_saved_analyses(&creation.egui_ctx);
        }
        app
    }

    fn load(&mut self, path: PathBuf, context: &Context) {
        if self.loading.is_some()
            || self.recovery_open.is_some()
            || self.recovery_relink.is_some()
            || self.recovery_deletion.is_some()
        {
            return;
        }
        self.locate_session = None;
        if session::is_workspace(&path) {
            self.open_session_file(&path, context);
        } else {
            self.load_image(path, None, None, context);
        }
    }

    fn open_session_file(&mut self, path: &Path, context: &Context) {
        match Session::read(path) {
            Ok(session) => self.open_session(
                SessionOpen {
                    session,
                    recovery: None,
                },
                context,
            ),
            Err(error) => self.error = Some(format!("{} · {error:#}", path.display())),
        }
    }

    fn open_session(&mut self, request: SessionOpen, context: &Context) {
        let binary = request.session.binary.clone();
        if let Some(saved) = &request.recovery {
            if let Some(issue) = RecoveryIssue::check_binary(&binary) {
                self.recovery_catalog.set_issue(saved, issue);
                return;
            }
            self.restore_session(binary, request, context);
            return;
        }
        if matches!(binary.try_exists(), Ok(false)) {
            self.error = None;
            self.locate_session = Some(request);
            self.workspace_dialog = Some(WorkspaceDialog::Locate);
        } else {
            self.restore_session(binary, request, context);
        }
    }

    fn list_saved_analyses(&mut self, context: &Context) {
        let Some(store) = self.recovery_store.clone() else {
            return;
        };
        match RecoveryJob::start(context, move || Ok(store.list())) {
            Ok(job) => self.recovery_read = Some(job),
            Err(error) => self.error = Some(format!("Could not list saved analyses. {error:#}")),
        }
    }

    fn poll_recovery(&mut self, context: &Context) {
        if let Some(result) = self.recovery_read.as_ref().and_then(RecoveryJob::poll) {
            self.recovery_read = None;
            match result {
                Ok(catalog) => self.recovery_catalog = catalog,
                Err(error) => {
                    self.error = Some(format!("Could not list saved analyses. {error:#}"))
                }
            }
        }
        if let Some(result) = self.recovery_open.as_ref().and_then(RecoveryJob::poll) {
            self.recovery_open = None;
            match result {
                Ok(request) => self.open_session(request, context),
                Err(error) => {
                    self.error = Some(format!("Could not open the saved analysis. {error:#}"));
                    self.list_saved_analyses(context);
                }
            }
        }
        if let Some(result) = self.recovery_relink.as_ref().and_then(RecoveryJob::poll) {
            self.recovery_relink = None;
            match result {
                Ok(entry) => self.recovery_catalog.replace(entry),
                Err(error) => self.error = Some(format!("Could not locate the binary. {error:#}")),
            }
        }
    }

    fn relink_saved_analysis(&mut self, context: &Context, saved: SavedRecovery, binary: PathBuf) {
        let Some(store) = self.recovery_store.clone() else {
            return;
        };
        match RecoveryJob::start(context, move || store.relink(&saved, &binary)) {
            Ok(job) => {
                self.error = None;
                self.recovery_relink = Some(job);
            }
            Err(error) => self.error = Some(format!("Could not locate the binary. {error:#}")),
        }
    }

    fn resume_saved_analysis(&mut self, context: &Context, mut saved: SavedRecovery, limit: usize) {
        match RecoveryJob::start(context, move || {
            let mut session = saved.read()?;
            session.instruction_limit = limit;
            Ok(SessionOpen {
                session,
                recovery: Some(saved),
            })
        }) {
            Ok(job) => {
                self.error = None;
                self.recovery_open = Some(job);
            }
            Err(error) => {
                self.error = Some(format!("Could not open the saved analysis. {error:#}"))
            }
        }
    }

    fn recovery_target(&self, saved: Option<&SavedRecovery>) -> Option<RecoveryTarget> {
        self.recovery_store
            .as_ref()
            .map(|store| store.target(saved))
    }

    fn load_image(
        &mut self,
        path: PathBuf,
        symbols: Option<PathBuf>,
        mode: Option<Mode>,
        context: &Context,
    ) {
        if self.loading.is_some() || self.recovery_open.is_some() || self.recovery_relink.is_some()
        {
            return;
        }
        self.error = None;
        let resume = symbols
            .as_ref()
            .and(self.location.map(|location| (location, self.pane)));
        let limit = if symbols.is_some() {
            self.workspace
                .as_ref()
                .map_or(DEFAULT_INSTRUCTION_LIMIT, |workspace| {
                    workspace.instruction_limit
                })
        } else {
            DEFAULT_INSTRUCTION_LIMIT
        };
        let session = symbols
            .is_some()
            .then(|| self.session_snapshot(context))
            .flatten();
        match Load::start(
            LoadRequest {
                path,
                symbols,
                mode,
                expected: None,
                instruction_limit: limit,
                checkpoint: None,
            },
            self.recovery_target(None),
            session,
            context,
        ) {
            Ok(task) => {
                self.loading = Some(PendingLoad {
                    task,
                    resume,
                    session: None,
                    reanalyze: false,
                })
            }
            Err(error) => self.error = Some(error.to_string()),
        }
    }

    fn restore_session(&mut self, binary: PathBuf, request: SessionOpen, context: &Context) {
        let session = &request.session;
        let symbols = session
            .symbols
            .clone()
            .filter(|path| !matches!(path.try_exists(), Ok(false)));
        self.error = None;
        match Load::start(
            LoadRequest {
                path: binary,
                symbols,
                mode: Some(session.mode),
                expected: Some(session.fingerprint),
                instruction_limit: session.instruction_limit,
                checkpoint: session.checkpoint.clone().map(|checkpoint| {
                    if request.recovery.is_some() {
                        LoadCheckpoint::Recover(checkpoint)
                    } else {
                        LoadCheckpoint::Restore(checkpoint)
                    }
                }),
            },
            self.recovery_target(request.recovery.as_ref()),
            Some(session.clone()),
            context,
        ) {
            Ok(task) => {
                self.loading = Some(PendingLoad {
                    task,
                    resume: None,
                    session: Some(request),
                    reanalyze: false,
                })
            }
            Err(error) => {
                self.locate_session = Some(request);
                self.error = Some(error.to_string());
            }
        }
    }

    fn resume_analysis(&mut self, limit: usize, context: &Context) {
        let Some(workspace) = self
            .workspace
            .as_ref()
            .filter(|workspace| self.loading.is_none() && workspace.report.is_partial())
        else {
            return;
        };
        self.error = None;
        let request = LoadRequest {
            path: workspace.path.clone(),
            symbols: workspace.symbol_path.clone(),
            mode: Some(workspace.mode),
            expected: Some(workspace.fingerprint),
            instruction_limit: limit,
            checkpoint: workspace.checkpoint.clone().map(LoadCheckpoint::Resume),
        };
        let session = self.session_snapshot(context);
        match Load::start(
            request,
            self.recovery_target(self.workspace_recovery.as_ref()),
            session,
            context,
        ) {
            Ok(task) => {
                self.loading = Some(PendingLoad {
                    task,
                    resume: None,
                    session: None,
                    reanalyze: true,
                })
            }
            Err(error) => self.error = Some(error.to_string()),
        }
    }

    fn session_snapshot(&mut self, context: &Context) -> Option<Session> {
        self.remember_function_tab();
        let workspace = self.workspace.as_ref()?;
        let mut session = Session::new(workspace);
        session.active = self.location.map(|location| location.function);
        session.sidebar = self.sidebar;
        session.annotations = workspace.annotations.read().unwrap().data.clone();
        session.favorites = self.favorites.clone();
        session.graph_views = self.graph_views.clone();
        session.favorites_width = session::panel_width(context, Id::new(favorites::PANEL));
        session.explorer_width = session::panel_width(context, Id::new(session::EXPLORER_PANEL));
        session.search_width = session::panel_width(context, Id::new(session::SEARCH_PANEL));
        session.tabs = self
            .function_tabs
            .iter()
            .map(|tab| SavedTab {
                pinned: tab.pinned,
                location: tab.location,
                pane: tab.pane,
                scope: tab.scope,
                direction: tab.direction,
                panels: EditorLayout::capture(
                    context,
                    EditorPanels::new(self.workspace_revision, tab.location.function),
                ),
            })
            .collect();
        Some(session)
    }

    fn save_session(&mut self, path: &Path, context: &Context) {
        if let Some(session) = self.session_snapshot(context) {
            self.error = session
                .write(path)
                .err()
                .map(|error| format!("{} · {error:#}", path.display()));
        }
    }

    fn autosave_analysis(&mut self, context: &Context) -> anyhow::Result<()> {
        let mut target = self
            .recovery_target(self.workspace_recovery.as_ref())
            .context("No xdDis data directory is available")?;
        let session = self
            .session_snapshot(context)
            .context("No workspace is available to save")?;
        self.workspace_recovery = Some(target.write(&session)?);
        Ok(())
    }

    fn request_close(&mut self, context: &Context) -> bool {
        match self.close_state {
            CloseState::Waiting => true,
            CloseState::SaveFailed => {
                self.save_before_close(context);
                true
            }
            CloseState::Ready => false,
            CloseState::Idle => {
                let Some(load) = self
                    .loading
                    .as_ref()
                    .filter(|load| load.task.can_pause() && !load.task.is_cancelled())
                else {
                    return false;
                };
                load.task.pause();
                self.close_state = CloseState::Waiting;
                true
            }
        }
    }

    fn save_before_close(&mut self, context: &Context) {
        let job = (|| {
            let mut target = self
                .recovery_target(self.workspace_recovery.as_ref())
                .context("No xdDis data directory is available")?;
            let session = self
                .session_snapshot(context)
                .context("No workspace is available to save")?;
            RecoveryJob::start(context, move || target.write(&session))
        })();
        match job {
            Ok(job) => {
                self.close_state = CloseState::Waiting;
                self.error = None;
                self.close_save = Some(job);
            }
            Err(error) => self.close_save_failed(error),
        }
    }

    fn close_save_failed(&mut self, error: anyhow::Error) {
        self.close_state = CloseState::SaveFailed;
        self.error = Some(format!("Could not save the analysis. {error:#}"));
    }

    fn finish_close(&mut self, context: &Context) {
        self.close_state = CloseState::Ready;
        context.send_viewport_cmd(ViewportCommand::Close);
    }

    fn poll_close_save(&mut self, context: &Context) {
        if let Some(result) = self.close_save.as_ref().and_then(RecoveryJob::poll) {
            self.close_save = None;
            match result {
                Ok(saved) => self.workspace_recovery = Some(saved),
                Err(error) => self.close_save_failed(error),
            }
        }
        if self.close_state == CloseState::Waiting
            && self.loading.is_none()
            && self.close_save.is_none()
        {
            self.finish_close(context);
        }
    }

    fn apply_session(&mut self, session: Session, context: &Context, initial: Option<u64>) {
        let workspace = self.workspace.as_ref().unwrap();
        workspace
            .annotations
            .write()
            .unwrap()
            .restore(session.annotations);
        self.sidebar = session.sidebar;
        self.favorites = session
            .favorites
            .into_iter()
            .filter(|favorite| favorite.is_valid(workspace))
            .collect();
        self.graph_views = session
            .graph_views
            .into_iter()
            .filter(|(function, viewport)| {
                workspace.report.functions.contains_key(function) && viewport.is_valid()
            })
            .collect();
        session::restore_width(context, Id::new(favorites::PANEL), session.favorites_width);
        session::restore_width(
            context,
            Id::new(session::EXPLORER_PANEL),
            session.explorer_width,
        );
        session::restore_width(
            context,
            Id::new(session::SEARCH_PANEL),
            session.search_width,
        );
        let mut seen = BTreeSet::new();
        for tab in session.tabs {
            let mut location = tab.location;
            if !workspace.report.functions.contains_key(&location.function)
                || !seen.insert(location.function)
            {
                continue;
            }
            if !workspace
                .report
                .instructions
                .contains_key(&location.address)
            {
                location.address = location.function;
            }
            tab.panels.restore(
                context,
                EditorPanels::new(self.workspace_revision, location.function),
            );
            self.function_tabs.push(FunctionTab {
                pinned: tab.pinned,
                location,
                pane: tab.pane,
                scope: tab.scope,
                direction: tab.direction,
                reveal_instruction: Some(location.address),
                reveal_pseudocode: Some(location.address),
            });
        }
        self.function_tabs.sort_by_key(|tab| !tab.pinned);
        let active = session
            .active
            .and_then(|entry| {
                self.function_tabs
                    .iter()
                    .find(|tab| tab.location.function == entry)
            })
            .or_else(|| self.function_tabs.first())
            .map(|tab| tab.location);
        if let Some(location) = active {
            self.switch_function(location);
        } else if let Some(entry) = initial.filter(|_| session.active.is_some()) {
            self.set_location(Location {
                function: entry,
                address: entry,
            });
        }
    }

    fn poll_load(&mut self, context: &Context) {
        let Some(result) = self.loading.as_ref().and_then(|load| load.task.poll()) else {
            return;
        };
        let load = self.loading.take().unwrap();
        let checkpoint = load.task.take_recovery();
        if load.task.is_cancelled() {
            if load
                .session
                .as_ref()
                .is_some_and(|request| request.recovery.is_some())
            {
                if self.workspace.is_none() {
                    self.list_saved_analyses(context);
                }
            } else if let Some(checkpoint) = checkpoint {
                if load.reanalyze && self.workspace_recovery.is_some() {
                    self.workspace_recovery = Some(checkpoint);
                } else if let Err(error) = checkpoint.clear() {
                    self.error = Some(format!("Could not clear the cancelled analysis. {error}"));
                }
            }
            return;
        }
        match result {
            Ok(workspace) => {
                let initial = workspace.initial_function();
                let requested = if load.reanalyze {
                    self.location.map(|location| (location, self.pane))
                } else {
                    load.resume
                };
                let resume = requested.filter(|(location, _)| {
                    workspace.report.functions.contains_key(&location.function)
                });
                if !load.reanalyze && load.resume.is_none() {
                    // A fresh binary can open at its entry point automatically.
                    self.discord_focus_function = load
                        .session
                        .as_ref()
                        .is_some_and(|request| request.session.active.is_some());
                }
                self.explorer.reset(&workspace);
                self.search = SearchPanel::default();
                self.plugins.clear_workspace();
                self.annotation_editor = None;
                self.favorite_editor = None;
                let previous = self.workspace.as_ref().filter(|previous| {
                    load.session.is_none()
                        && (load.reanalyze || workspace.symbol_path.is_some())
                        && previous.fingerprint == workspace.fingerprint
                        && previous.mode == workspace.mode
                });
                if let Some(previous) = previous {
                    std::mem::swap(
                        &mut *previous.annotations.write().unwrap(),
                        &mut *workspace.annotations.write().unwrap(),
                    );
                } else {
                    self.favorites.clear();
                    self.graph_views.clear();
                }
                if self.sidebar == Sidebar::Search {
                    self.search.focus();
                }
                self.workspace = Some(Arc::new(workspace));
                self.locate_session = None;
                if resume.is_some() || load.reanalyze {
                    self.remember_function_tab();
                    let workspace = self.workspace.as_ref().unwrap();
                    self.function_tabs.retain_mut(|tab| {
                        if !workspace
                            .report
                            .functions
                            .contains_key(&tab.location.function)
                        {
                            return false;
                        }
                        if !workspace
                            .report
                            .instructions
                            .contains_key(&tab.location.address)
                        {
                            tab.location.address = tab.location.function;
                        }
                        true
                    });
                } else {
                    self.function_tabs.clear();
                    self.workspace_revision += 1;
                }
                self.function = None;
                self.location = None;
                self.graph.clear();
                self.pseudocode.clear();
                self.ir_listing.clear();
                self.gap_visit = None;
                self.pane = resume.map_or(Pane::Assembly, |(_, pane)| pane);
                self.scope = Scope::Function;
                self.direction = Direction::Outgoing;
                if load.reanalyze {
                    let workspace = self.workspace.as_ref().unwrap();
                    let valid = |location: &Location| {
                        workspace.report.functions.contains_key(&location.function)
                            && (location.address == location.function
                                || workspace
                                    .report
                                    .instructions
                                    .contains_key(&location.address))
                    };
                    self.back.retain(valid);
                    self.forward.retain(valid);
                } else {
                    self.back.clear();
                    self.forward.clear();
                }
                let mut recovery = if load.reanalyze {
                    self.workspace_recovery.take()
                } else {
                    None
                };
                if let Some(request) = load.session {
                    recovery = request.recovery;
                    self.show_plugins = false;
                    self.apply_session(request.session, context, initial);
                } else if let Some((location, _)) = resume {
                    let address = if self
                        .workspace
                        .as_ref()
                        .unwrap()
                        .report
                        .instructions
                        .contains_key(&location.address)
                    {
                        location.address
                    } else {
                        location.function
                    };
                    self.set_location(Location {
                        address,
                        ..location
                    });
                } else if let Some(address) =
                    initial.filter(|_| !load.reanalyze || requested.is_some())
                {
                    self.set_location(Location {
                        function: address,
                        address,
                    });
                }
                self.recovery_read = None;
                self.recovery_catalog = RecoveryCatalog::default();
                self.workspace_recovery = checkpoint.or(recovery);
                let workspace = self.workspace.as_ref().unwrap();
                if self.close_state == CloseState::Waiting && workspace.checkpoint.is_some() {
                    self.save_before_close(context);
                } else if workspace.checkpoint.is_some() {
                    if load.task.can_pause()
                        && (self.recovery_store.is_some() || load.task.is_pausing())
                    {
                        if let Err(error) = self.autosave_analysis(context) {
                            self.error = Some(format!("Could not save the analysis. {error:#}"));
                        }
                    }
                } else if let Some(recovery) = self.workspace_recovery.take() {
                    if let Err(error) = recovery.clear() {
                        self.error = Some(format!(
                            "Could not clear the analysis recovery file. {error}"
                        ));
                    }
                }
            }
            Err(error) => {
                if self.close_state == CloseState::Waiting {
                    self.close_state = CloseState::Idle;
                }
                if self.workspace.is_none() && checkpoint.is_some() {
                    self.list_saved_analyses(context);
                }
                if load.reanalyze && checkpoint.is_some() {
                    self.workspace_recovery = checkpoint;
                }
                if let Some(request) = load.session {
                    if let Some(saved) = &request.recovery {
                        let issue = if error.is::<BinaryMismatch>() {
                            Some(RecoveryIssue::ChangedBinary)
                        } else if error.is::<xddis::analysis::InvalidCheckpoint>() {
                            Some(RecoveryIssue::InvalidBackup(format!("{error:#}")))
                        } else {
                            RecoveryIssue::check_binary(&request.session.binary)
                        };
                        if let Some(issue) = issue {
                            self.recovery_catalog.set_issue(saved, issue);
                        }
                    } else {
                        self.locate_session = Some(request);
                    }
                }
                self.error = Some(format!("{} · {error:#}", load.task.name));
            }
        }
    }

    fn toggle_explorer(&mut self) {
        self.sidebar = if self.sidebar == Sidebar::Explorer {
            Sidebar::Hidden
        } else {
            Sidebar::Explorer
        };
    }

    fn show_search(&mut self) {
        self.sidebar = Sidebar::Search;
        self.search.focus();
    }

    fn toggle_favorites(&mut self) {
        self.sidebar = if self.sidebar == Sidebar::Favorites {
            Sidebar::Hidden
        } else {
            Sidebar::Favorites
        };
    }

    fn add_function_favorite(&mut self, entry: u64) {
        if let Some(name) = self
            .workspace
            .as_ref()
            .and_then(|workspace| workspace.function_name(entry))
        {
            self.favorite_editor = Some(favorites::Editor::add(
                favorites::Target::Function { entry },
                name.into_owned(),
            ));
        }
    }

    fn open_favorite(&mut self, target: favorites::Target) {
        self.show_plugins = false;
        match target {
            favorites::Target::Function { entry } => {
                self.navigate(
                    Location {
                        function: entry,
                        address: entry,
                    },
                    false,
                );
            }
            favorites::Target::Block {
                function,
                address,
                viewport,
            } => {
                self.graph_views.insert(function, viewport);
                self.navigate(Location { function, address }, false);
                self.select_pane(Pane::Graph);
            }
        }
    }

    fn select_pane(&mut self, pane: Pane) {
        self.discord_focus_function = self.location.is_some();
        if self.pane != pane {
            self.reveal_instruction = self.location.map(|location| location.address);
            self.reveal_pseudocode = self.reveal_instruction;
        }
        self.pane = pane;
        self.show_plugins = false;
    }

    fn set_location(&mut self, location: Location) {
        if self.switch_function(location) {
            self.location = Some(location);
            self.reveal_instruction = Some(location.address);
            self.reveal_pseudocode = Some(location.address);
        }
    }

    fn remember_function_tab(&mut self) {
        let Some(location) = self.location else {
            return;
        };
        let Some(tab) = self
            .function_tabs
            .iter_mut()
            .find(|tab| tab.location.function == location.function)
        else {
            return;
        };
        *tab = FunctionTab {
            pinned: tab.pinned,
            location,
            pane: self.pane,
            scope: self.scope,
            direction: self.direction,
            reveal_instruction: self.reveal_instruction,
            reveal_pseudocode: self.reveal_pseudocode,
        };
    }

    fn switch_function(&mut self, location: Location) -> bool {
        let Some(workspace) = &self.workspace else {
            return false;
        };
        if self
            .function
            .as_ref()
            .is_some_and(|view| view.entry == location.function)
        {
            return true;
        }
        let view = Arc::new(FunctionView::new(workspace, location.function));
        self.remember_function_tab();
        let tab = self
            .function_tabs
            .iter()
            .find(|tab| tab.location.function == location.function)
            .copied()
            .unwrap_or_else(|| {
                let tab = FunctionTab {
                    pinned: false,
                    location,
                    pane: self.pane,
                    scope: Scope::Function,
                    direction: Direction::Outgoing,
                    reveal_instruction: Some(location.address),
                    reveal_pseudocode: Some(location.address),
                };
                self.function_tabs.push(tab);
                tab
            });
        self.function = Some(view);
        self.location = Some(tab.location);
        self.pane = tab.pane;
        self.scope = tab.scope;
        self.direction = tab.direction;
        self.reveal_instruction = tab.reveal_instruction;
        self.reveal_pseudocode = tab.reveal_pseudocode;
        self.reveal_tab = true;
        self.explorer.reveal();
        true
    }

    fn open_function(&mut self, address: u64) {
        self.discord_focus_function = true;
        if self
            .location
            .is_some_and(|location| location.function == address)
        {
            return;
        }
        if let Some(current) = self.location {
            self.back.push(current);
        }
        self.forward.clear();
        self.show_plugins = false;
        self.switch_function(Location {
            function: address,
            address,
        });
    }

    fn close_function_tab(&mut self, index: usize) {
        if self.location.map(|location| location.function)
            == Some(self.function_tabs[index].location.function)
        {
            let neighbor = index
                .checked_sub(1)
                .or_else(|| (self.function_tabs.len() > 1).then_some(1));
            if let Some(neighbor) = neighbor {
                self.switch_function(self.function_tabs[neighbor].location);
            } else {
                self.clear_active_function();
            }
        }
        self.function_tabs.remove(index);
    }

    fn clear_active_function(&mut self) {
        self.discord_focus_function = false;
        self.function = None;
        self.location = None;
        self.reveal_instruction = None;
        self.reveal_pseudocode = None;
        self.pane = Pane::Assembly;
    }

    fn toggle_tab_pin(&mut self, index: usize) {
        let mut tab = self.function_tabs.remove(index);
        tab.pinned = !tab.pinned;
        let boundary = self.function_tabs.partition_point(|tab| tab.pinned);
        self.function_tabs.insert(boundary, tab);
        self.reveal_tab = true;
    }

    fn reorder_function_tab(&mut self, address: u64, slot: usize) {
        let Some(index) = self
            .function_tabs
            .iter()
            .position(|tab| tab.location.function == address)
        else {
            return;
        };
        let boundary = self.function_tabs.partition_point(|tab| tab.pinned);
        let allowed = if self.function_tabs[index].pinned {
            0..=boundary
        } else {
            boundary..=self.function_tabs.len()
        };
        if allowed.contains(&slot) {
            let destination = slot - usize::from(index < slot);
            if destination != index {
                let tab = self.function_tabs.remove(index);
                self.function_tabs.insert(destination, tab);
            }
        }
    }

    fn close_unpinned_tabs(&mut self) {
        let active = self.location.map(|location| location.function);
        self.function_tabs.retain(|tab| tab.pinned);
        if self
            .function_tabs
            .iter()
            .any(|tab| Some(tab.location.function) == active)
        {
            return;
        }
        if let Some(tab) = self.function_tabs.last() {
            self.switch_function(tab.location);
        } else {
            self.clear_active_function();
        }
    }

    fn function_tab_shortcuts(&mut self, context: &Context) {
        let Some(index) = self.location.and_then(|location| {
            self.function_tabs
                .iter()
                .position(|tab| tab.location.function == location.function)
        }) else {
            return;
        };
        let (close, previous, next) = context.input_mut(|input| {
            (
                input.consume_key(Modifiers::COMMAND, Key::W),
                input.consume_key(Modifiers::CTRL.plus(Modifiers::SHIFT), Key::Tab),
                input.consume_key(Modifiers::CTRL, Key::Tab),
            )
        });
        if close {
            self.close_function_tab(index);
        } else if previous || next {
            let count = self.function_tabs.len();
            let step = if previous { count - 1 } else { 1 };
            self.open_function(self.function_tabs[(index + step) % count].location.function);
        }
    }

    fn navigate(&mut self, location: Location, reveal_assembly: bool) {
        self.discord_focus_function = true;
        if self.location != Some(location) {
            if let Some(current) = self.location {
                self.back.push(current);
            }
            self.forward.clear();
            self.set_location(location);
        } else if reveal_assembly {
            self.reveal_instruction = Some(location.address);
        }
        if reveal_assembly {
            self.show_plugins = false;
            if self.pane != Pane::Split {
                self.pane = Pane::Assembly;
            }
        }
    }

    fn follow_code_action(&mut self, action: CodeAction, location: Location) {
        match action {
            CodeAction::Assembly(address) => self.navigate(
                Location {
                    address,
                    ..location
                },
                true,
            ),
            CodeAction::Resume { source, target } => {
                let target = self
                    .workspace
                    .as_ref()
                    .and_then(|workspace| workspace.location(target, self.function.as_deref()));
                if let Some(target) = target {
                    self.gap_visit = Some(GapVisit {
                        target,
                        source: Location {
                            address: source,
                            ..location
                        },
                    });
                    self.navigate(target, false);
                    self.reveal_instruction = Some(target.address);
                    self.reveal_pseudocode = Some(target.address);
                }
            }
            CodeAction::ReturnToGap(source) => self.navigate(source, false),
            CodeAction::Comment(address) => self.edit_comment(address),
            CodeAction::EditBindings(editor) => self.annotation_editor = Some(*editor),
        }
    }

    fn edit_comment(&mut self, address: u64) {
        if let Some(workspace) = &self.workspace {
            self.annotation_editor = Some(EditDialog::single(
                Target::Comment(address),
                String::new(),
                workspace,
            ));
        }
    }

    fn annotation_menu(&mut self, ui: &mut Ui) {
        let (Some(workspace), Some(location)) = (&self.workspace, self.location) else {
            return;
        };
        ui.menu_button("Annotations", |ui| {
            if ui.button("Rename Function…").clicked() {
                self.annotation_editor = Some(EditDialog::single(
                    Target::Function(location.function),
                    workspace.report.functions[&location.function].name.clone(),
                    workspace,
                ));
                ui.close_menu();
            }
            if ui.button("Edit Comment…").clicked() {
                self.annotation_editor = Some(EditDialog::single(
                    Target::Comment(location.address),
                    String::new(),
                    workspace,
                ));
                ui.close_menu();
            }
            let can_undo = workspace.annotations.read().unwrap().can_undo();
            if ui
                .add_enabled(can_undo, egui::Button::new("Undo Annotation Edit"))
                .clicked()
            {
                workspace.annotations.write().unwrap().undo();
                self.explorer.refresh_filter(workspace);
                ui.close_menu();
            }
        });
    }

    fn gap_return_targets<'a>(
        visit: Option<&'a GapVisit>,
        workspace: &Workspace,
        view: &'a FunctionView,
        location: Location,
    ) -> &'a [Location] {
        let Some((&start, block)) = workspace
            .report
            .blocks
            .range(..=location.address)
            .next_back()
        else {
            return &[];
        };
        if !view.blocks.contains(&start) || location.address >= block.end {
            return &[];
        }
        if let Some(visit) = visit {
            if visit.target.function == location.function
                && (start..block.end).contains(&visit.target.address)
            {
                return std::slice::from_ref(&visit.source);
            }
        }
        view.resume_sources.get(&start).map_or(&[], Vec::as_slice)
    }

    fn history(&mut self, backwards: bool) {
        let (source, destination) = if backwards {
            (&mut self.back, &mut self.forward)
        } else {
            (&mut self.forward, &mut self.back)
        };
        if let Some(previous) = source.pop() {
            self.discord_focus_function = true;
            if let Some(current) = self.location {
                destination.push(current);
            }
            self.set_location(previous);
        }
    }

    fn toolbar(&mut self, context: &Context) -> bool {
        let mut open = false;
        let mut change_architecture = None;
        TopBottomPanel::top("toolbar")
            .frame(panel(HEADER, 9, 4))
            .show(context, |ui| {
                let (bar, _) =
                    ui.allocate_exact_size(vec2(ui.available_width(), 36.0), Sense::hover());
                workbench::title_drag(ui, bar);
                let width = (bar.width() * 0.40).clamp(268.0, 564.0);
                let quick = Rect::from_center_size(bar.center(), vec2(width, 29.0));
                let left = Rect::from_min_max(bar.min, pos2(quick.left() - 9.0, bar.bottom()));
                ui.scope_builder(
                    UiBuilder::new()
                        .max_rect(left)
                        .layout(Layout::left_to_right(Align::Center)),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        let (rect, _) = ui.allocate_exact_size(vec2(25.0, 31.0), Sense::hover());
                        Icon::Brand.paint(ui.painter(), rect.center(), 19.0, ACCENT);
                        ui.label(RichText::new("xdDis").size(15.0).strong());
                        ui.add_space(8.0);
                        ui.menu_button("File", |ui| {
                            let idle = self.loading.is_none()
                                && self.recovery_open.is_none()
                                && self.recovery_relink.is_none();
                            if ui
                                .add_enabled(idle, egui::Button::new("Open Binary…"))
                                .clicked()
                            {
                                open = true;
                                ui.close_menu();
                            }
                            for (label, dialog, enabled) in [
                                ("Open Workspace…", WorkspaceDialog::Open, idle),
                                (
                                    "Save Workspace…",
                                    WorkspaceDialog::Save,
                                    idle && self.workspace.is_some(),
                                ),
                                (
                                    "Locate Workspace Binary…",
                                    WorkspaceDialog::Locate,
                                    idle && self.locate_session.is_some(),
                                ),
                            ] {
                                if ui.add_enabled(enabled, egui::Button::new(label)).clicked() {
                                    self.workspace_dialog = Some(dialog);
                                    ui.close_menu();
                                }
                            }
                            if ui
                                .add_enabled(
                                    self.loading.is_none() && self.workspace.is_some(),
                                    egui::Button::new("Load Symbols…"),
                                )
                                .clicked()
                            {
                                self.choose_symbols = true;
                                ui.close_menu();
                            }
                            if let Some(workspace) = self
                                .workspace
                                .as_ref()
                                .filter(|workspace| workspace.universal_modes.len() > 1)
                            {
                                ui.add_enabled_ui(self.loading.is_none(), |ui| {
                                    ui.menu_button("Architecture", |ui| {
                                        for &mode in &workspace.universal_modes {
                                            if ui
                                                .selectable_label(
                                                    mode == workspace.mode,
                                                    mode.label(),
                                                )
                                                .clicked()
                                            {
                                                if mode != workspace.mode {
                                                    change_architecture =
                                                        Some((workspace.path.clone(), mode));
                                                }
                                                ui.close_menu();
                                            }
                                        }
                                    });
                                });
                            }
                        });
                        ui.menu_button("View", |ui| {
                            if ui
                                .button(if self.sidebar == Sidebar::Explorer {
                                    "Hide Explorer"
                                } else {
                                    "Show Explorer"
                                })
                                .clicked()
                            {
                                self.toggle_explorer();
                                ui.close_menu();
                            }
                            if ui.button("Search Binary…").clicked() {
                                self.show_search();
                                ui.close_menu();
                            }
                            if ui.button("Toggle Favorites").clicked() {
                                self.toggle_favorites();
                                ui.close_menu();
                            }
                            if ui.button("Discord Rich Presence…").clicked() {
                                self.discord.open_settings();
                                ui.close_menu();
                            }
                            if ui.button("Plugins").clicked() {
                                self.show_plugins = true;
                                ui.close_menu();
                            }
                            ui.separator();
                            if ui
                                .add_enabled(
                                    self.function_tabs.iter().any(|tab| !tab.pinned),
                                    egui::Button::new("Close Unpinned Tabs"),
                                )
                                .clicked()
                            {
                                self.close_unpinned_tabs();
                                ui.close_menu();
                            }
                            for pane in Pane::ALL {
                                if ui
                                    .add_enabled(
                                        self.location.is_some(),
                                        egui::Button::new(pane.label().0),
                                    )
                                    .clicked()
                                {
                                    self.select_pane(pane);
                                    ui.close_menu();
                                }
                            }
                        });
                        ui.add_space(4.0);
                        let previous = ui
                            .add_enabled_ui(!self.back.is_empty(), |ui| {
                                icon_button(ui, Icon::Left, "Previous Location · Alt+←").clicked()
                            })
                            .inner;
                        let next = ui
                            .add_enabled_ui(!self.forward.is_empty(), |ui| {
                                icon_button(ui, Icon::Right, "Next Location · Alt+→").clicked()
                            })
                            .inner;
                        if previous || next {
                            self.history(previous);
                        }
                    },
                );

                let text = if let Some(load) = &self.loading {
                    format!("Analyzing {}…", load.task.name)
                } else if let Some(workspace) = &self.workspace {
                    format!("Go to Function in {}", file_name(&workspace.path))
                } else {
                    "Go to Function".to_owned()
                };
                if workbench::search_box(ui, quick, &text).clicked() {
                    self.palette = Some(Palette::new(palette::Mode::Functions));
                }

                let controls_width = if cfg!(windows) { 108.0 } else { 0.0 };
                let trailing = Rect::from_min_max(
                    pos2(quick.right() + 8.0, bar.top()),
                    pos2(bar.right() - controls_width, bar.bottom()),
                );
                ui.scope_builder(
                    UiBuilder::new()
                        .max_rect(trailing)
                        .layout(Layout::right_to_left(Align::Center)),
                    |ui| {
                        if icon_button(ui, Icon::Commands, "Command Palette").clicked() {
                            self.palette = Some(Palette::new(palette::Mode::Commands));
                        }
                    },
                );
                let controls =
                    Rect::from_min_max(pos2(bar.right() - controls_width, bar.top()), bar.max);
                if workbench::window_buttons(ui, controls) && !self.request_close(context) {
                    context.send_viewport_cmd(ViewportCommand::Close);
                }
            });
        if let Some((path, mode)) = change_architecture {
            self.load_image(path, None, Some(mode), context);
        }
        open
    }

    fn activity_bar(&mut self, context: &Context) -> bool {
        let mut open = false;
        SidePanel::left("activity-bar")
            .exact_width(46.0)
            .resizable(false)
            .frame(panel(RAIL, 0, 4))
            .show(context, |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                if workbench::activity(
                    ui,
                    Icon::Folder,
                    "Toggle Explorer",
                    self.sidebar == Sidebar::Explorer,
                )
                .clicked()
                {
                    self.toggle_explorer();
                }
                if workbench::activity(
                    ui,
                    Icon::Search,
                    "Search Binary · Ctrl+Shift+F",
                    self.sidebar == Sidebar::Search,
                )
                .clicked()
                {
                    if self.sidebar == Sidebar::Search {
                        self.sidebar = Sidebar::Hidden;
                    } else {
                        self.show_search();
                    }
                }
                if workbench::activity(
                    ui,
                    Icon::Bookmark,
                    "Toggle Favorites",
                    self.sidebar == Sidebar::Favorites,
                )
                .clicked()
                {
                    self.toggle_favorites();
                }
                ui.add_space(8.0);
                ui.add_enabled_ui(self.location.is_some(), |ui| {
                    for pane in [Pane::Graph, Pane::References] {
                        let (label, icon) = pane.label();
                        if workbench::activity(
                            ui,
                            icon,
                            label,
                            !self.show_plugins && self.pane == pane,
                        )
                        .clicked()
                        {
                            self.select_pane(pane);
                        }
                    }
                });
                ui.add_space(8.0);
                if workbench::activity(
                    ui,
                    Icon::Plugin,
                    "Plugins · Ctrl+Shift+X",
                    self.show_plugins,
                )
                .clicked()
                {
                    self.show_plugins = !self.show_plugins;
                }
                ui.with_layout(Layout::bottom_up(Align::Center), |ui| {
                    if workbench::activity(ui, Icon::Commands, "Command Palette", false).clicked() {
                        self.palette = Some(Palette::new(palette::Mode::Commands));
                    }
                    open = ui
                        .add_enabled_ui(self.loading.is_none(), |ui| {
                            workbench::activity(ui, Icon::File, "Open Binary", false).clicked()
                        })
                        .inner;
                });
            });
        open
    }

    fn analysis_progress(&self, context: &Context) {
        let Some(load) = &self.loading else {
            return;
        };
        TopBottomPanel::top("analysis-progress")
            .frame(panel(HEADER, 12, 4))
            .show(context, |ui| {
                let cancelled = load.task.is_cancelled();
                let pausing = load.task.is_pausing();
                let progress = load.task.progress();
                ui.horizontal(|ui| {
                    ui.spinner();
                    if cancelled {
                        ui.label(muted("Cancelling analysis…"));
                    } else if pausing {
                        ui.label(muted("Pausing analysis…"));
                    } else {
                        match progress {
                            LoadProgress::ReadingBinary => {
                                ui.label(muted("Reading binary…"));
                            }
                            LoadProgress::LoadingSymbols => {
                                ui.label(muted("Loading symbols…"));
                            }
                            LoadProgress::Indexing => {
                                ui.label(muted("Indexing the workspace…"));
                            }
                            LoadProgress::Analyzing(progress) => {
                                let phase = match progress.phase {
                                    Phase::Decoding => "Decoding instructions",
                                    Phase::BuildingBlocks => "Building basic blocks",
                                    Phase::RecoveringJumpTables => "Resolving jump tables",
                                    Phase::RecoveringIndirectCalls => "Resolving indirect calls",
                                    Phase::Finalizing => "Finalizing references",
                                };
                                ui.label(muted(format!("{phase} · {} decoded", progress.decoded)));
                                if progress.phase == Phase::Decoding {
                                    ui.add(
                                        egui::ProgressBar::new(
                                            progress.attempts as f32 / progress.limit as f32,
                                        )
                                        .desired_width(130.0)
                                        .text(format!(
                                            "{} / {}",
                                            progress.attempts, progress.limit
                                        )),
                                    )
                                    .on_hover_text(
                                        "Decode attempts used out of the analysis budget.",
                                    );
                                }
                            }
                        }
                    }
                    match load.task.recovery_status() {
                        Ok(true) => {
                            ui.label(muted("Recovery point saved")).on_hover_text(
                                "Resume Saved Analysis restores this point after reopening xdDis.",
                            );
                        }
                        Err(error) => {
                            ui.label(RichText::new("Recovery save failed").color(AMBER))
                                .on_hover_text(error);
                        }
                        Ok(false) => {}
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add_enabled(!cancelled, egui::Button::new("Cancel Analysis"))
                            .clicked()
                        {
                            load.task.cancel();
                        }
                        let can_pause = load.task.can_pause()
                            && !cancelled
                            && !pausing
                            && !matches!(
                                progress,
                                LoadProgress::Indexing
                                    | LoadProgress::Analyzing(xddis::analysis::Progress {
                                        phase: Phase::Finalizing,
                                        ..
                                    })
                            );
                        if load.task.can_pause()
                            && ui
                                .add_enabled(can_pause, egui::Button::new("Pause Analysis"))
                                .clicked()
                        {
                            load.task.pause();
                        }
                    });
                });
            });
    }

    fn status(&mut self, context: &Context) {
        let mut resume_limit = None;
        TopBottomPanel::bottom("status")
            .frame(panel(HEADER, 12, 3))
            .show(context, |ui| {
                ui.horizontal(|ui| {
                    if let Some(workspace) = &self.workspace {
                        let report = &workspace.report;
                        let functions = report.functions.len();
                        let instructions = report.instructions.len();
                        let references = report.references.len();
                        let plural = |count| if count == 1 { "" } else { "s" };
                        ui.label(
                            muted(format!(
                                "{functions} function{}     ·     {instructions} instruction{}     ·     {references} reference{}",
                                plural(functions), plural(instructions), plural(references)
                            ))
                            .size(12.0),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let format = format_label(workspace.format);
                            let mode = workspace.mode.label();
                            ui.label(mono(format!("{format}  /  {mode}"), MUTED).size(12.0));
                            ui.separator();
                            if let Some(symbols) = &workspace.debug_symbols {
                                ui.label(mono(symbols.format.to_string(), ACCENT).size(12.0))
                                    .on_hover_text(symbols.path.display().to_string());
                            }
                            if report.paused {
                                ui.label(RichText::new("Analysis paused").color(AMBER).size(12.0))
                                    .on_hover_text("Save the workspace to keep this point for the next launch.");
                                if ui.add_enabled(self.loading.is_none(), egui::Button::new("Resume Analysis").small()).clicked() {
                                    resume_limit = Some(workspace.instruction_limit);
                                }
                            } else if report.instruction_limit_reached {
                                ui.label(RichText::new("Partial analysis").color(AMBER).size(12.0))
                                    .on_hover_text(format!("Analysis used its budget of {} decode attempts.", workspace.instruction_limit));
                                if let Some(next) = workspace.instruction_limit.checked_mul(2) {
                                    if ui.add_enabled(self.loading.is_none(), egui::Button::new("Increase Limit").small())
                                        .on_hover_text(format!("Continue analysis with a budget of {next} decode attempts."))
                                        .clicked()
                                    {
                                        resume_limit = Some(next);
                                    }
                                }
                            }
                            if !workspace.warnings.is_empty() {
                                ui.label(
                                    RichText::new(format!(
                                        "{} load warnings",
                                        workspace.warnings.len()
                                    ))
                                    .color(AMBER)
                                    .size(12.0),
                                )
                                .on_hover_text(workspace.warnings.join("\n"));
                            }
                            if !report.issues.is_empty() {
                                let count = report.issues.len();
                                let noun = if count == 1 { "issue" } else { "issues" };
                                ui.label(
                                    RichText::new(format!("{count} decoding {noun}"))
                                    .color(AMBER)
                                    .size(12.0),
                                );
                            }
                            if let Some(location) = self.location {
                                ui.label(
                                    mono(format!("{:#x}", location.address), MUTED).size(12.0),
                                );
                            }
                        });
                    } else {
                        ui.label(muted("No binary open").size(12.0));
                    }
                });
            });
        if let Some(limit) = resume_limit {
            self.resume_analysis(limit, context);
        }
    }

    fn workspace(&mut self, ui: &mut Ui) -> bool {
        if self.show_plugins {
            let workspace = self.workspace.as_deref();
            let entry = self.location.map(|location| location.function);
            match self.plugins.show(ui, workspace, entry) {
                plugin_panel::Action::None => {}
                plugin_panel::Action::Back => self.show_plugins = false,
                plugin_panel::Action::Install => self.choose_plugin = true,
                plugin_panel::Action::Go(location) => {
                    self.select_pane(Pane::Assembly);
                    self.navigate(location, true);
                }
            }
            return false;
        }
        if self.workspace.is_none() {
            if self.loading.is_none() {
                self.saved_analyses(ui);
            }
            return match workbench::welcome(
                ui,
                self.loading.is_some()
                    || self.recovery_open.is_some()
                    || self.recovery_relink.is_some(),
            ) {
                workbench::WelcomeAction::None => false,
                workbench::WelcomeAction::Open => true,
                workbench::WelcomeAction::Plugins => {
                    self.show_plugins = true;
                    false
                }
            };
        }
        if !self.function_tabs.is_empty() {
            self.function_tab_bar(ui);
        }
        if self.location.is_none() {
            if self
                .workspace
                .as_ref()
                .is_some_and(|workspace| workspace.report.functions.is_empty())
            {
                centered_text(
                    ui,
                    "No functions available",
                    "Analysis found no functions in this binary.",
                );
            } else {
                centered_text(
                    ui,
                    "No function open",
                    "Select a function in the Explorer or use Go to Function.",
                );
            }
            return false;
        }
        ui.push_id(self.workspace_revision, |ui| self.function_workspace(ui))
            .inner
    }

    fn saved_analyses(&mut self, ui: &mut Ui) {
        let opening = self.recovery_open.is_some();
        let relinking = self.recovery_relink.is_some();
        let busy = self.recovery_read.is_some() || opening || relinking;
        if busy {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(muted(if relinking {
                    "Checking selected binary…"
                } else if opening {
                    "Opening saved analysis…"
                } else {
                    "Reading saved analyses…"
                }));
            });
        }
        let catalog = &self.recovery_catalog;
        if catalog.entries.is_empty() && catalog.errors.is_empty() {
            return;
        }
        let mut action = None;
        let mut dismiss = false;
        ui.add_space(12.0);
        let list_height = (ui.available_height() * 0.55).clamp(110.0, 360.0);
        panel(SURFACE, 12, 8).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Saved analyses").strong());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    dismiss = ui
                        .add_enabled(!opening && !relinking, egui::Button::new("Not Now"))
                        .clicked();
                });
            });
            if !catalog.errors.is_empty() {
                ui.label(RichText::new("Some recovery files could not be read").color(AMBER))
                    .on_hover_text(catalog.errors.join("\n"));
            }
            if catalog.entries.is_empty() {
                return;
            }
            let architectures: BTreeMap<_, _> = catalog
                .entries
                .iter()
                .filter_map(|entry| {
                    entry
                        .preview
                        .as_ref()
                        .map(|preview| (preview.mode.label(), preview.mode))
                })
                .collect();
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    TextEdit::singleline(&mut self.recovery_query)
                        .hint_text("Search by binary name")
                        .desired_width(225.0),
                );
                ComboBox::from_id_salt("saved-analysis-architecture")
                    .width(150.0)
                    .selected_text(self.recovery_mode.map_or("All architectures", Mode::label))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.recovery_mode, None, "All architectures");
                        for (label, mode) in architectures {
                            ui.selectable_value(&mut self.recovery_mode, Some(mode), label);
                        }
                    });
                if ui
                    .add_enabled(
                        !self.recovery_query.is_empty() || self.recovery_mode.is_some(),
                        egui::Button::new("Clear Filters"),
                    )
                    .clicked()
                {
                    self.recovery_query.clear();
                    self.recovery_mode = None;
                }
            });
            let query = self.recovery_query.trim().to_lowercase();
            let mut matching = catalog
                .entries
                .iter()
                .filter(|entry| {
                    self.recovery_mode.is_none_or(|mode| {
                        entry
                            .preview
                            .as_ref()
                            .is_some_and(|preview| preview.mode == mode)
                    }) && (query.is_empty()
                        || file_name(entry.display_path())
                            .to_lowercase()
                            .contains(&query))
                })
                .peekable();
            if matching.peek().is_none() {
                ui.label(muted("No saved analyses match your filters."));
                return;
            }
            ScrollArea::vertical()
                .id_salt("saved-analyses")
                .max_height(list_height)
                .show(ui, |ui| {
                    for entry in matching {
                        ui.separator();
                        let row = ui.push_id(entry.saved.path(), |ui| {
                            Self::saved_analysis_row(ui, entry, busy)
                        });
                        if row.inner.is_some() {
                            action = row.inner;
                        }
                    }
                });
        });
        match action {
            Some(RecoveryAction::Resume(saved, limit)) => {
                self.resume_saved_analysis(ui.ctx(), saved, limit)
            }
            Some(RecoveryAction::Locate(saved)) => {
                self.workspace_dialog = Some(WorkspaceDialog::LocateRecovery(saved))
            }
            Some(RecoveryAction::Delete(deletion)) => self.recovery_deletion = Some(deletion),
            None if dismiss => {
                self.recovery_read = None;
                self.recovery_catalog = RecoveryCatalog::default();
            }
            None => {}
        }
    }

    fn saved_analysis_row(
        ui: &mut Ui,
        entry: &RecoveryEntry,
        busy: bool,
    ) -> Option<RecoveryAction> {
        let path = entry.display_path();
        let mode = entry.preview.as_ref().map(|preview| preview.mode);
        ui.add(Label::new(RichText::new(file_name(path)).strong()).truncate())
            .on_hover_text(path.display().to_string());
        ui.label(muted(recovery_date(&entry.saved, mode)));
        if let Some(issue) = &entry.issue {
            let (label, detail) = issue.message();
            let color = if issue.can_locate() { AMBER } else { REJECT };
            ui.label(RichText::new(label).color(color))
                .on_hover_text(detail);
        }
        let progress = entry
            .preview
            .as_ref()
            .and_then(|preview| {
                preview.checkpoint.as_ref().map(|checkpoint| {
                    (
                        checkpoint.attempts,
                        checkpoint.instructions,
                        preview.instruction_limit,
                    )
                })
            })
            .filter(|_| entry.issue.as_ref().is_none_or(RecoveryIssue::can_locate));
        if let Some((attempts, decoded, limit)) = progress {
            ui.label(muted(format!(
                "{decoded} instructions decoded · {attempts} / {limit} decode attempts"
            )));
            ui.add(
                egui::ProgressBar::new(attempts as f32 / limit as f32)
                    .desired_width(250.0)
                    .show_percentage(),
            )
            .on_hover_text("Saved progress against the decode budget.");
        }
        ui.horizontal_wrapped(|ui| {
            if let Some(issue) = &entry.issue {
                if issue.can_locate()
                    && ui
                        .add_enabled(!busy, egui::Button::new("Locate Binary…"))
                        .clicked()
                {
                    return Some(RecoveryAction::Locate(entry.saved.clone()));
                }
            } else if let Some((attempts, _, limit)) = progress {
                if ui
                    .add_enabled_ui(!busy && attempts < limit, |ui| {
                        button(ui, "Resume Saved Analysis", Icon::Play, true).clicked()
                    })
                    .inner
                {
                    return Some(RecoveryAction::Resume(entry.saved.clone(), limit));
                }
                if let Some(higher) = limit.checked_mul(2).filter(|higher| *higher > attempts) {
                    if ui
                        .add_enabled(!busy, egui::Button::new("Resume with Higher Limit"))
                        .clicked()
                    {
                        return Some(RecoveryAction::Resume(entry.saved.clone(), higher));
                    }
                }
            }
            ui.add_enabled(!busy, egui::Button::new("Delete Backup…"))
                .clicked()
                .then(|| {
                    RecoveryAction::Delete(RecoveryDeletion {
                        saved: entry.saved.clone(),
                        display_path: path.to_path_buf(),
                        mode,
                    })
                })
        })
        .inner
    }

    fn recovery_deletion_dialog(&mut self, context: &Context) {
        let Some(deletion) = &self.recovery_deletion else {
            return;
        };
        let result = Modal::new(Id::new("delete-recovery")).show(context, |ui| {
            ui.set_width(360.0);
            ui.heading("Delete saved analysis?");
            ui.add(
                Label::new(RichText::new(file_name(&deletion.display_path)).strong()).truncate(),
            )
            .on_hover_text(deletion.display_path.display().to_string());
            ui.label(muted(recovery_date(&deletion.saved, deletion.mode)));
            ui.label("This permanently removes the selected recovery point.");
            ui.add_space(8.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let delete = ui
                    .button(RichText::new("Delete Backup").color(REJECT))
                    .clicked();
                let cancel = ui.button("Cancel").clicked();
                (delete, cancel)
            })
            .inner
        });
        if result.inner.0 {
            let saved = self.recovery_deletion.take().unwrap().saved;
            let path = saved.path().to_path_buf();
            match saved.delete() {
                Ok(()) => {
                    self.error = None;
                    self.recovery_catalog
                        .entries
                        .retain(|entry| entry.saved.path() != path);
                }
                Err(error) => {
                    self.error = Some(format!("Could not delete the saved analysis. {error:#}"));
                    self.list_saved_analyses(context);
                }
            }
        } else if result.inner.1 || result.should_close() {
            self.recovery_deletion = None;
        }
    }

    fn function_tab_bar(&mut self, ui: &mut Ui) {
        let selected = self.location.map(|location| location.function);
        let reveal = std::mem::take(&mut self.reveal_tab);
        let boundary = self.function_tabs.partition_point(|tab| tab.pinned);
        let count = self.function_tabs.len();
        let mut action = None;
        ui.horizontal(|ui| {
            if boundary > 0 {
                let width = if boundary < count {
                    ui.available_width() * 0.5
                } else {
                    ui.available_width()
                };
                ScrollArea::horizontal()
                    .id_salt(("pinned-function-tabs", self.workspace_revision))
                    .drag_to_scroll(false)
                    .max_width(width)
                    .auto_shrink([true, true])
                    .show(ui, |ui| {
                        self.tab_group(ui, 0..boundary, selected, reveal, &mut action)
                    });
                if boundary < count {
                    ui.separator();
                }
            }
            if boundary < count {
                ScrollArea::horizontal()
                    .id_salt(("function-tabs", self.workspace_revision))
                    .drag_to_scroll(false)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        self.tab_group(ui, boundary..count, selected, reveal, &mut action)
                    });
            }
        });
        match action {
            Some(TabAction::Open(address)) => self.open_function(address),
            Some(TabAction::Close(index)) => self.close_function_tab(index),
            Some(TabAction::TogglePin(index)) => self.toggle_tab_pin(index),
            Some(TabAction::CloseUnpinned) => self.close_unpinned_tabs(),
            Some(TabAction::Favorite(address)) => self.add_function_favorite(address),
            Some(TabAction::Reorder { address, slot }) => self.reorder_function_tab(address, slot),
            None => {}
        }
    }

    fn tab_group(
        &self,
        ui: &mut Ui,
        indices: std::ops::Range<usize>,
        selected: Option<u64>,
        reveal: bool,
        action: &mut Option<TabAction>,
    ) {
        let workspace = self.workspace.as_ref().unwrap();
        let has_unpinned = self.function_tabs.last().is_some_and(|tab| !tab.pinned);
        let row = ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 5.0;
            let mut cards = Vec::with_capacity(indices.len());
            for index in indices.clone() {
                let tab = &self.function_tabs[index];
                let address = tab.location.function;
                let name = workspace.function_name(address).unwrap();
                let active = selected == Some(address);
                ui.push_id(address, |ui| {
                    let (response, close, card) =
                        function_tab(ui, &name, address, tab.pinned, active, reveal);
                    cards.push(card);
                    if response.clicked() {
                        *action = Some(TabAction::Open(address));
                    }
                    response.context_menu(|ui| {
                        if ui
                            .button(if tab.pinned { "Unpin Tab" } else { "Pin Tab" })
                            .clicked()
                        {
                            *action = Some(TabAction::TogglePin(index));
                            ui.close_menu();
                        }
                        if ui
                            .add_enabled(has_unpinned, egui::Button::new("Close Unpinned Tabs"))
                            .clicked()
                        {
                            *action = Some(TabAction::CloseUnpinned);
                            ui.close_menu();
                        }
                        if ui.button("Close Tab").clicked() {
                            *action = Some(TabAction::Close(index));
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button("Add Function Favorite…").clicked() {
                            *action = Some(TabAction::Favorite(address));
                            ui.close_menu();
                        }
                    });
                    if close || response.middle_clicked() {
                        *action = Some(TabAction::Close(index));
                    }
                });
            }
            cards
        });
        if let Some(first) = self.function_tabs.get(indices.start) {
            tab_drop_target(ui, &row.inner, indices.start, first.pinned, action);
        }
    }

    fn function_workspace(&mut self, ui: &mut Ui) -> bool {
        panel(SIDEBAR, 0, 0).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 1.0;
                for pane in Pane::ALL {
                    if tab(ui, pane, self.pane == pane).clicked() {
                        self.select_pane(pane);
                    }
                }
                self.annotation_menu(ui);
            });
        });
        let (workspace, view, location) = (
            self.workspace.as_ref().unwrap(),
            self.function.as_ref().unwrap(),
            self.location.unwrap(),
        );
        let editor_panels = EditorPanels::new(self.workspace_revision, location.function);
        let original = &workspace.report.functions[&view.entry].name;
        let name = workspace.function_name(view.entry).unwrap();
        ui.separator();
        ui.horizontal(|ui| {
            let title_width = (ui.available_width() - 152.0).max(190.0);
            ui.allocate_ui_with_layout(
                vec2(title_width, 24.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    let (file, _) = ui.allocate_exact_size(vec2(15.0, 23.0), Sense::hover());
                    Icon::File.paint(ui.painter(), file.center(), 13.0, BLUE);
                    ui.add(Label::new(muted(file_name(&workspace.path)).size(13.0)).truncate())
                        .on_hover_text(workspace.path.display().to_string());
                    ui.label(muted("›"));
                    let (symbol, _) = ui.allocate_exact_size(vec2(12.0, 23.0), Sense::hover());
                    Icon::Symbol.paint(ui.painter(), symbol.center(), 11.0, ACCENT);
                    let tooltip = if name.as_ref() == original {
                        name.to_string()
                    } else {
                        format!("{name}\nUser name · Original: {original}")
                    };
                    ui.add(Label::new(RichText::new(name.as_ref()).size(14.0)).truncate())
                        .on_hover_text(tooltip);
                },
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let blocks = view.blocks.len();
                let instructions = view.rows.len() - blocks;
                let block_label = if blocks == 1 { "block" } else { "blocks" };
                let instruction_label = if instructions == 1 {
                    "instruction"
                } else {
                    "instructions"
                };
                ui.label(
                    muted(format!(
                        "{blocks} {block_label} · {instructions} {instruction_label}"
                    ))
                    .size(12.0),
                );
            });
        });
        ui.separator();
        ui.add_space(4.0);
        let assembly_action = match self.pane {
            Pane::Assembly => listing::assembly(
                ui,
                workspace,
                view,
                location,
                self.reveal_instruction.take(),
                &mut self.assembly,
            ),
            Pane::Pseudocode | Pane::Split => {
                if !workspace.mode.supports_pseudocode() {
                    centered_text(
                        ui,
                        "C pseudocode for x86, x86-64, AArch64 and RISC-V",
                        "Use Disassembly or Graph to inspect this function.",
                    );
                    return false;
                }
                let split = self.pane == Pane::Split;
                let reveal_instruction = split.then(|| self.reveal_instruction.take()).flatten();
                let gap_sources =
                    Self::gap_return_targets(self.gap_visit.as_ref(), workspace, view, location);
                let state = if view.blocks.is_empty() {
                    ViewStatus::Unavailable
                } else {
                    self.pseudocode
                        .update(workspace, view.entry, ui.ctx(), |workspace, entry| {
                            decompile_with_debug(
                                &workspace.report,
                                workspace.mode,
                                entry,
                                Abi::for_image(workspace.format, workspace.mode),
                                workspace.debug_symbols.as_ref(),
                            )
                            .map(CListing::new)
                        })
                };
                let show_code = |ui: &mut Ui| {
                    match state {
                        ViewStatus::Ready(code) => {
                            return code.show(
                                ui,
                                workspace,
                                editor_panels.variables,
                                location,
                                self.reveal_pseudocode.take(),
                                gap_sources,
                            );
                        }
                        ViewStatus::Waiting => loading_view(ui, "Decompiling function…"),
                        ViewStatus::Unavailable => centered_text(
                            ui,
                            "Pseudocode unavailable",
                            "xdDis could not generate C for this function.",
                        ),
                        ViewStatus::Failed(error) => {
                            centered_text(ui, "Pseudocode unavailable", error)
                        }
                    }
                    None
                };
                let (action, jump) = if split {
                    workbench::split(
                        ui,
                        editor_panels,
                        |ui| {
                            listing::compact_assembly(
                                ui,
                                workspace,
                                view,
                                location,
                                reveal_instruction,
                            )
                        },
                        |ui| {
                            ui.label(RichText::new("C Pseudocode").strong());
                            ui.add_space(4.0);
                            show_code(ui)
                        },
                    )
                } else {
                    (None, show_code(ui))
                };
                if let Some(action) = jump {
                    self.follow_code_action(action, location);
                }
                action
            }
            Pane::Ir => {
                let state = if view.blocks.is_empty() {
                    ViewStatus::Unavailable
                } else {
                    self.ir_listing
                        .update(workspace, view.entry, ui.ctx(), |workspace, entry| {
                            lift_ir(
                                &workspace.report,
                                workspace.mode,
                                entry,
                                Abi::for_image(workspace.format, workspace.mode),
                                workspace.debug_symbols.as_ref(),
                            )
                            .map(IrListing::new)
                        })
                };
                match state {
                    ViewStatus::Ready(ir) => {
                        let reveal = self.reveal_instruction.take();
                        let gap_sources = Self::gap_return_targets(
                            self.gap_visit.as_ref(),
                            workspace,
                            view,
                            location,
                        );
                        if let Some(action) = ir.show(ui, location, reveal, gap_sources) {
                            self.follow_code_action(action, location);
                        }
                    }
                    ViewStatus::Waiting => {
                        loading_view(ui, "Building intermediate representation…")
                    }
                    ViewStatus::Unavailable => {
                        centered_text(ui, "IR unavailable", "This function has no decoded blocks.");
                    }
                    ViewStatus::Failed(error) => centered_text(ui, "IR unavailable", error),
                }
                None
            }
            Pane::Graph => {
                let selected_block = view.blocks.range(..=location.address).next_back().copied();
                let function = Arc::clone(view);
                let state =
                    self.graph
                        .update(workspace, view.entry, ui.ctx(), move |workspace, _| {
                            Some(Graph::new(workspace, &function))
                        });
                match state {
                    ViewStatus::Ready(graph) => {
                        if let Some(&viewport) = self.graph_views.get(&view.entry) {
                            graph.restore_viewport(viewport);
                        }
                        let action = graph.show(ui, workspace, view.entry, selected_block);
                        let viewport = graph.viewport();
                        if let Some(viewport) = viewport {
                            self.graph_views.insert(view.entry, viewport);
                        }
                        match action {
                            Some(graph::Action::Select {
                                address,
                                open_assembly,
                            }) => {
                                if let Some(target) = workspace.location(address, Some(view)) {
                                    self.navigate(target, open_assembly);
                                }
                            }
                            Some(graph::Action::AddFavorite(address)) => {
                                if let Some(viewport) = viewport {
                                    self.favorite_editor = Some(favorites::Editor::add(
                                        favorites::Target::Block {
                                            function: view.entry,
                                            address,
                                            viewport,
                                        },
                                        format!("Block {address:#x}"),
                                    ));
                                }
                            }
                            Some(graph::Action::ShowCallTargets(address)) => {
                                self.location = Some(Location {
                                    address,
                                    ..location
                                });
                                self.select_pane(Pane::References);
                                self.scope = Scope::Instruction;
                                self.direction = Direction::Outgoing;
                            }
                            None => {}
                        }
                    }
                    ViewStatus::Waiting => loading_view(ui, "Laying out control-flow graph…"),
                    ViewStatus::Unavailable => {
                        centered_text(
                            ui,
                            "Graph unavailable",
                            "This function has no decoded blocks.",
                        );
                    }
                    ViewStatus::Failed(error) => centered_text(ui, "Graph unavailable", error),
                }
                None
            }
            Pane::References => {
                if let Some(target) = views::references(
                    ui,
                    workspace,
                    view,
                    location,
                    &mut self.scope,
                    &mut self.direction,
                ) {
                    self.navigate(target, true);
                }
                None
            }
        };
        match assembly_action {
            Some(AssemblyAction::Select(address)) => {
                self.location = Some(Location {
                    address,
                    ..location
                });
                self.reveal_pseudocode = Some(address);
            }
            Some(AssemblyAction::Follow(target)) => self.navigate(target, true),
            Some(AssemblyAction::Comment(address)) => self.edit_comment(address),
            Some(AssemblyAction::References(address)) => {
                self.location = Some(Location {
                    address,
                    ..location
                });
                self.select_pane(Pane::References);
                self.scope = Scope::Instruction;
            }
            None => {}
        }
        false
    }
}

impl App {
    fn render(&mut self, context: &Context) -> bool {
        if context.input(|input| input.viewport().close_requested()) && self.request_close(context)
        {
            context.send_viewport_cmd(ViewportCommand::CancelClose);
        }
        self.poll_load(context);
        self.poll_close_save(context);
        self.poll_recovery(context);
        if self.close_state != CloseState::Idle {
            self.closing_view(context);
            return false;
        }
        if self.recovery_deletion.is_none()
            && context.input_mut(|input| {
                input.consume_key(Modifiers::COMMAND.plus(Modifiers::SHIFT), Key::X)
            })
        {
            self.show_plugins = !self.show_plugins;
        }
        let (shortcut, binary_search, filter, previous, next, command_palette, go_to_function) =
            context.input_mut(|input| {
                (
                    input.consume_key(Modifiers::COMMAND, Key::O),
                    input.consume_key(Modifiers::COMMAND.plus(Modifiers::SHIFT), Key::F),
                    input.consume_key(Modifiers::COMMAND, Key::F),
                    input.consume_key(Modifiers::ALT, Key::ArrowLeft),
                    input.consume_key(Modifiers::ALT, Key::ArrowRight),
                    input.consume_key(Modifiers::COMMAND.plus(Modifiers::SHIFT), Key::P),
                    input.consume_key(Modifiers::COMMAND, Key::P),
                )
            });
        let editing = self.annotation_editor.is_some()
            || self.favorite_editor.is_some()
            || self.recovery_deletion.is_some()
            || self.discord.editing();
        if !editing && (command_palette || go_to_function) {
            self.palette = Some(Palette::new(if command_palette {
                palette::Mode::Commands
            } else {
                palette::Mode::Functions
            }));
        }
        if !editing && self.palette.is_none() && !self.show_plugins {
            self.function_tab_shortcuts(context);
        }
        if self.recovery_deletion.is_none() {
            if binary_search {
                self.show_search();
            } else if filter {
                self.sidebar = Sidebar::Explorer;
                self.explorer.focus_filter();
            }
            if previous || next {
                self.history(previous);
            }
        }
        if let Some(path) = context.input(|input| {
            input
                .raw
                .dropped_files
                .iter()
                .find_map(|file| file.path.clone())
        }) {
            self.load(path, context);
        }

        let mut open = self.toolbar(context) || shortcut;
        if self.close_state != CloseState::Idle {
            self.closing_view(context);
            return false;
        }
        if let Some(error) = &self.error {
            let dismissed = TopBottomPanel::top("error")
                .frame(panel(SURFACE, 18, 8))
                .show(context, |ui| {
                    ui.horizontal(|ui| {
                        let closed = ui.button("Close").clicked();
                        ui.label(RichText::new(error).color(REJECT));
                        closed
                    })
                    .inner
                })
                .inner;
            if dismissed {
                self.error = None;
            }
        }
        self.analysis_progress(context);
        self.status(context);
        open |= self.activity_bar(context);
        match self.sidebar {
            Sidebar::Hidden => {}
            Sidebar::Explorer => {
                if let Some(address) = self.explorer.show(
                    context,
                    self.workspace.as_deref(),
                    self.location.map(|location| location.function),
                ) {
                    self.open_function(address);
                }
            }
            Sidebar::Search => {
                if let Some(location) =
                    self.search
                        .show(context, self.workspace.as_ref(), self.function.as_deref())
                {
                    self.navigate(location, true);
                }
            }
            Sidebar::Favorites => {
                let active = self.location.map(|location| location.function);
                match favorites::show(context, &self.favorites, active) {
                    Some(favorites::Action::AddFunction) => {
                        if let Some(entry) = active {
                            self.add_function_favorite(entry);
                        }
                    }
                    Some(favorites::Action::Open(target)) => self.open_favorite(target),
                    Some(favorites::Action::Rename(index)) => {
                        self.favorite_editor = Some(favorites::Editor::rename(
                            index,
                            self.favorites[index].clone(),
                        ));
                    }
                    Some(favorites::Action::Remove(index)) => {
                        self.favorites.remove(index);
                    }
                    None => {}
                }
            }
        }
        let clicked = CentralPanel::default()
            .frame(panel(BACKGROUND, 9, 0))
            .show(context, |ui| self.workspace(ui))
            .inner;
        open |= clicked;
        if self.recovery_deletion.is_some() {
            self.recovery_deletion_dialog(context);
        } else if self.discord.editing() {
            self.discord.show(context);
        } else if let (Some(editor), Some(workspace)) =
            (&mut self.annotation_editor, &self.workspace)
        {
            match editor.show(context, workspace) {
                annotation_dialog::Result::Pending => {}
                annotation_dialog::Result::Cancel => self.annotation_editor = None,
                annotation_dialog::Result::Save(target, value) => {
                    let rename_function = matches!(target, Target::Function(_));
                    let changed = workspace.annotations.write().unwrap().edit(target, value);
                    if changed && rename_function {
                        self.explorer.refresh_filter(workspace);
                    }
                    self.annotation_editor = None;
                }
            }
        } else if let Some(editor) = &mut self.favorite_editor {
            match editor.show(context) {
                favorites::EditOutcome::Pending => {}
                favorites::EditOutcome::Cancel => self.favorite_editor = None,
                favorites::EditOutcome::Save(index, favorite) => {
                    if let Some(index) = index {
                        self.favorites[index] = favorite;
                    } else {
                        self.favorites.push(favorite);
                    }
                    self.sidebar = Sidebar::Favorites;
                    self.favorite_editor = None;
                }
            }
        } else if let Some(palette) = &mut self.palette {
            match palette.show(
                context,
                self.workspace.as_deref(),
                self.function.as_deref(),
                self.loading.is_some(),
            ) {
                Outcome::Pending => {}
                Outcome::Dismissed => self.palette = None,
                Outcome::Run(action) => {
                    self.palette = None;
                    match action {
                        Action::Go(location) => {
                            self.show_plugins = false;
                            if location.address == location.function {
                                self.open_function(location.function);
                            } else {
                                self.navigate(location, true);
                            }
                        }
                        Action::Open => open = true,
                        Action::Symbols => self.choose_symbols = true,
                        Action::ToggleExplorer => self.toggle_explorer(),
                        Action::Search => self.show_search(),
                        Action::Plugins => self.show_plugins = true,
                        Action::View(pane) => self.select_pane(pane),
                    }
                }
            }
        } else {
            workbench::resize(context);
        }
        open && self.loading.is_none()
            && self.recovery_open.is_none()
            && self.recovery_relink.is_none()
            && self.recovery_deletion.is_none()
    }

    fn closing_view(&mut self, context: &Context) {
        if self.close_state == CloseState::Ready {
            return;
        }
        CentralPanel::default()
            .frame(panel(BACKGROUND, 24, 16))
            .show(context, |ui| {
                if self.close_state == CloseState::Waiting {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(RichText::new("Saving analysis before closing…").strong());
                    });
                } else {
                    if let Some(error) = &self.error {
                        ui.label(RichText::new(error).color(REJECT));
                    }
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Retry Save").clicked() {
                            self.save_before_close(context);
                        }
                        if ui.button("Keep Window Open").clicked() {
                            self.close_state = CloseState::Idle;
                        }
                        if ui.button("Close Without Saving").clicked() {
                            self.finish_close(context);
                        }
                    });
                }
            });
    }

    fn discord_presence(&self) -> Presence {
        let details = if let Some(load) = &self.loading {
            if load.reanalyze {
                "Extending binary analysis"
            } else if load.session.is_some() {
                "Reopening an analysis workspace"
            } else if load.resume.is_some() {
                "Loading debug symbols"
            } else {
                "Analyzing a binary"
            }
        } else if self.show_plugins {
            "Browsing analysis plugins"
        } else if self.sidebar == Sidebar::Search && self.search.is_running() {
            "Searching the binary"
        } else if self.location.is_none() {
            if self.workspace.is_some() {
                "Browsing an analysis workspace"
            } else {
                Presence::IDLE.details
            }
        } else {
            match self.pane {
                Pane::Assembly => "Disassembling a function",
                Pane::Pseudocode => "Inspecting decompiled C",
                Pane::Ir => "Inspecting lifted IR",
                Pane::Split => "Comparing assembly and C pseudocode",
                Pane::Graph => "Tracing a function’s control flow",
                Pane::References => "Following cross-references",
            }
        };
        let opening_binary = self
            .loading
            .as_ref()
            .filter(|load| !load.reanalyze && load.resume.is_none());
        let function = if opening_binary.is_none() && !self.show_plugins {
            self.discord_function()
        } else {
            None
        };
        Presence {
            details,
            binary: if let Some(load) = opening_binary {
                Some(BinaryContext {
                    name: load.task.name.clone(),
                    platform: None,
                })
            } else {
                self.workspace.as_ref().and_then(|workspace| {
                    Some(BinaryContext {
                        name: workspace.path.file_name()?.to_string_lossy().into_owned(),
                        platform: Some((format_label(workspace.format), workspace.mode.label())),
                    })
                })
            },
            focus_function: function.is_some() && self.discord_focus_function,
            function,
        }
    }

    fn discord_function(&self) -> Option<FunctionContext> {
        let address = self.location?.function;
        let name = self
            .workspace
            .as_ref()?
            .function_name(address)?
            .into_owned();
        Some(FunctionContext { address, name })
    }
}

impl eframe::App for App {
    fn update(&mut self, context: &Context, frame: &mut eframe::Frame) {
        let open = self.render(context);
        if self.close_state != CloseState::Idle || self.recovery_deletion.is_some() {
            return;
        }
        if let Some(dialog) = self.workspace_dialog.take() {
            let picker = rfd::FileDialog::new().set_parent(frame);
            match dialog {
                WorkspaceDialog::Open => {
                    if let Some(path) = picker
                        .set_title("Open an xdDis Workspace")
                        .add_filter("xdDis workspace", &[session::EXTENSION])
                        .pick_file()
                    {
                        self.load(path, context);
                    }
                }
                WorkspaceDialog::Save => {
                    if let Some(workspace) = &self.workspace {
                        let name = format!("{}.{}", file_name(&workspace.path), session::EXTENSION);
                        if let Some(path) = picker
                            .set_title("Save xdDis Workspace")
                            .add_filter("xdDis workspace", &[session::EXTENSION])
                            .set_file_name(name)
                            .save_file()
                        {
                            self.save_session(&path, context);
                        }
                    }
                }
                WorkspaceDialog::Locate => {
                    if let Some(request) = self.locate_session.as_ref() {
                        let title = format!("Locate {}", file_name(&request.session.binary));
                        if let Some(path) = picker.set_title(title).pick_file() {
                            let session = self.locate_session.take().unwrap();
                            self.restore_session(path, session, context);
                        }
                    }
                }
                WorkspaceDialog::LocateRecovery(saved) => {
                    let title = self
                        .recovery_catalog
                        .entries
                        .iter()
                        .find(|entry| entry.saved == saved)
                        .map_or_else(
                            || "Locate Binary".into(),
                            |entry| format!("Locate {}", file_name(entry.display_path())),
                        );
                    if let Some(binary) = picker.set_title(title).pick_file() {
                        self.relink_saved_analysis(context, saved, binary);
                    }
                }
            }
        } else if std::mem::take(&mut self.choose_plugin) {
            if let Some(path) = rfd::FileDialog::new()
                .set_title("Install an xdDis Plugin")
                .add_filter("WebAssembly plugins", &["wasm", "wat"])
                .set_parent(frame)
                .pick_file()
            {
                self.plugins.install(&path);
            }
        } else if std::mem::take(&mut self.choose_symbols) {
            if let Some((binary, mode)) = self
                .workspace
                .as_ref()
                .map(|workspace| (workspace.path.clone(), workspace.mode))
            {
                if let Some(path) = rfd::FileDialog::new()
                    .set_title("Load Debug Symbols")
                    .set_parent(frame)
                    .pick_file()
                {
                    self.load_image(binary, Some(path), Some(mode), context);
                }
            }
        } else if open {
            if let Some(path) = rfd::FileDialog::new()
                .set_title("Open a Binary in xdDis")
                .set_parent(frame)
                .pick_file()
            {
                self.load(path, context);
            }
        }
        // A native picker can start loading a binary after this frame was rendered.
        let presence = self.discord_presence();
        self.discord.update(presence, context);
    }
}

fn recovery_date(saved: &SavedRecovery, mode: Option<Mode>) -> String {
    let date = saved.saved_at();
    mode.map_or_else(
        || format!("Saved {date}"),
        |mode| format!("{} · Saved {date}", mode.label()),
    )
}

fn format_label(format: Format) -> &'static str {
    match format {
        Format::Pe => "PE",
        Format::Elf => "ELF",
        Format::MachO => "Mach-O",
        Format::Raw => "Raw",
    }
}

fn function_tab(
    ui: &mut Ui,
    name: &str,
    address: u64,
    pinned: bool,
    active: bool,
    reveal: bool,
) -> (egui::Response, bool, Rect) {
    let color = if active { TEXT } else { MUTED };
    let font = FontId::proportional(14.0);
    let full_width = ui
        .painter()
        .layout_no_wrap(name.to_owned(), font.clone(), color)
        .size()
        .x;
    let leading = if pinned { 28.0 } else { 10.0 };
    let trailing = if pinned { 10.0 } else { 29.0 };
    let width = (full_width + leading + trailing).clamp(78.0, 226.0);
    let (id, rect) = ui.allocate_space(vec2(width, 30.0));
    let label_hit = if pinned {
        rect
    } else {
        Rect::from_min_max(rect.min, pos2(rect.right() - trailing, rect.bottom()))
    };
    let label = ui.interact(label_hit, id, Sense::click_and_drag());
    if label.drag_started_by(egui::PointerButton::Primary) {
        egui::DragAndDrop::set_payload(ui.ctx(), TabDrag { address, pinned });
    }
    let close = (!pinned).then(|| {
        let hit = Rect::from_min_max(pos2(label_hit.right(), rect.top()), rect.max);
        ui.interact(hit, id.with("close"), Sense::click())
    });
    let hovered = label.hovered() || close.as_ref().is_some_and(egui::Response::hovered);
    let fill = if label.dragged() {
        HOVER
    } else if active {
        SELECTED
    } else if hovered {
        HOVER
    } else {
        SURFACE
    };
    ui.painter().rect_filled(rect, 5, fill);
    control_outline(ui, rect, &label, BORDER);
    if pinned {
        Icon::Pin.paint(
            ui.painter(),
            rect.left_center() + vec2(14.0, 0.0),
            13.0,
            ACCENT,
        );
    }

    let text = egui::WidgetText::from(RichText::new(name).color(color).size(14.0));
    let galley = text.into_galley(
        ui,
        Some(egui::TextWrapMode::Truncate),
        width - leading - trailing,
        font,
    );
    ui.painter().galley(
        rect.left_center() + vec2(leading, -galley.size().y * 0.5),
        galley,
        color,
    );
    label.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::SelectableLabel, true, name));
    if active && reveal {
        ui.scroll_to_rect(rect, Some(Align::Center));
    }

    let closed = close.is_some_and(|close| {
        let button = close.rect.shrink2(vec2(4.0, 4.0));
        if close.hovered() || close.has_focus() {
            ui.painter().rect_filled(
                button,
                4,
                if close.is_pointer_button_down_on() {
                    SELECTED
                } else {
                    HOVER
                },
            );
        }
        if close.has_focus() {
            control_outline(ui, button, &close, BORDER);
        }
        Icon::Close.paint(
            ui.painter(),
            button.center(),
            12.0,
            if close.hovered() { TEXT } else { MUTED },
        );
        let title = format!("Close {name}");
        close.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &title));
        close
            .on_hover_text(title)
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .clicked()
    });
    (
        label
            .on_hover_text(format!("{name}\n{address:#x}"))
            .on_hover_cursor(egui::CursorIcon::Grab),
        closed,
        rect,
    )
}

fn tab_drop_target(
    ui: &Ui,
    cards: &[Rect],
    start: usize,
    pinned: bool,
    action: &mut Option<TabAction>,
) {
    let Some(drag) =
        egui::DragAndDrop::payload::<TabDrag>(ui.ctx()).filter(|drag| drag.pinned == pinned)
    else {
        return;
    };
    let (Some(first), Some(last)) = (cards.first(), cards.last()) else {
        return;
    };
    let clip = ui.clip_rect();
    if clip.width() <= 2.0 {
        return;
    }
    let strip = Rect::from_min_max(
        pos2(clip.left(), first.top()),
        pos2(clip.right(), first.bottom()),
    );
    let (pointer, released, elapsed) = ui.input(|input| {
        (
            input.pointer.hover_pos(),
            input.pointer.button_released(egui::PointerButton::Primary),
            input.unstable_dt.min(0.05),
        )
    });
    let Some(pointer) = pointer.filter(|&point| strip.contains(point)) else {
        return;
    };
    let index = cards.partition_point(|card| card.center().x < pointer.x);
    let x = cards
        .get(index)
        .map_or(last.right() + 2.0, |card| card.left() - 2.0)
        .clamp(strip.left() + 1.0, strip.right() - 1.0);
    ui.painter().line_segment(
        [pos2(x, strip.top() + 3.0), pos2(x, strip.bottom() - 3.0)],
        egui::Stroke::new(2.0_f32, ACCENT),
    );
    if released {
        *action = Some(TabAction::Reorder {
            address: drag.address,
            slot: start + index,
        });
        egui::DragAndDrop::clear_payload(ui.ctx());
    } else {
        let speed = if pointer.x < strip.left() + 20.0 && first.left() < strip.left() {
            300.0
        } else if pointer.x > strip.right() - 20.0 && last.right() > strip.right() {
            -300.0
        } else {
            0.0
        };
        if speed != 0.0 {
            ui.scroll_with_delta_animation(
                vec2(speed * elapsed, 0.0),
                egui::style::ScrollAnimation::none(),
            );
            ui.ctx().request_repaint();
        }
    }
}

fn tab(ui: &mut Ui, pane: Pane, active: bool) -> egui::Response {
    let (label, icon) = pane.label();
    let color = if active { TEXT } else { MUTED };
    let icon_color = if active { ACCENT } else { MUTED };
    let galley = ui
        .painter()
        .layout_no_wrap(label.into(), FontId::proportional(14.0), color);
    let (rect, response) =
        ui.allocate_exact_size(vec2(galley.size().x + 42.0, 35.0), Sense::click());
    let pill = rect.shrink2(vec2(1.0, 3.0));
    if active || response.hovered() || response.has_focus() {
        let fill = if response.is_pointer_button_down_on() || active {
            SELECTED
        } else {
            SURFACE
        };
        ui.painter().rect_filled(pill, 6, fill);
        control_outline(ui, pill, &response, BORDER);
    }
    if active {
        let indicator =
            Rect::from_center_size(pos2(pill.center().x, pill.bottom() - 1.0), vec2(24.0, 2.0));
        ui.painter().rect_filled(indicator, 1, ACCENT);
    }
    icon.paint(
        ui.painter(),
        pos2(rect.left() + 16.0, rect.center().y),
        14.0,
        icon_color,
    );
    ui.painter().galley(
        pos2(rect.left() + 30.0, rect.center().y - galley.size().y * 0.5),
        galley,
        color,
    );
    response
        .widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::SelectableLabel, true, label));
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn loading_view(ui: &mut Ui, label: &str) {
    ui.centered_and_justified(|ui| {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(muted(label));
        });
    });
}

#[cfg(test)]
mod tests;
