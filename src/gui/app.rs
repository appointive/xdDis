use super::{
    annotation_dialog::{self, EditDialog},
    annotations::Target,
    explorer::Explorer,
    favorites::{self, Favorite},
    graph::{self, Graph, GraphViewport},
    listing::{self, AssemblyAction, AssemblySettings, CListing, CodeAction, IrListing},
    load::{Load, ViewLoad, ViewStatus},
    model::{FunctionView, Location, Workspace},
    palette::{self, Action, Outcome, Palette},
    plugin_panel::{self, PluginPanel},
    search_panel::SearchPanel,
    session::{self, EditorLayout, EditorPanels, SavedTab, Session},
    theme::*,
    views::{self, Direction, Scope},
    workbench::{self, file_name},
};
use eframe::egui::{
    self, Align, CentralPanel, Context, FontId, Id, Key, Label, Layout, Modifiers, Rect, RichText,
    ScrollArea, Sense, SidePanel, TopBottomPanel, Ui, UiBuilder, pos2, vec2,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
};
use xddis::{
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
    session: Option<Session>,
}

enum WorkspaceDialog {
    Open,
    Save,
    Locate,
}

struct GapVisit {
    source: Location,
    target: Location,
}

#[derive(Clone, Copy)]
struct FunctionTab {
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
    locate_session: Option<Session>,
    annotation_editor: Option<EditDialog>,
    favorite_editor: Option<favorites::Editor>,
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
        let mut app = Self::default();
        if let Some(path) = initial_file {
            app.load(path, &creation.egui_ctx);
        }
        app
    }

    fn load(&mut self, path: PathBuf, context: &Context) {
        if self.loading.is_some() {
            return;
        }
        self.locate_session = None;
        if session::is_workspace(&path) {
            match Session::read(&path) {
                Ok(session) if matches!(session.binary.try_exists(), Ok(false)) => {
                    self.error = None;
                    self.locate_session = Some(session);
                    self.workspace_dialog = Some(WorkspaceDialog::Locate);
                }
                Ok(session) => self.restore_session(session.binary.clone(), session, context),
                Err(error) => self.error = Some(format!("{} · {error:#}", path.display())),
            }
        } else {
            self.load_image(path, None, None, context);
        }
    }

    fn load_image(
        &mut self,
        path: PathBuf,
        symbols: Option<PathBuf>,
        mode: Option<Mode>,
        context: &Context,
    ) {
        if self.loading.is_some() {
            return;
        }
        self.error = None;
        let resume = symbols
            .as_ref()
            .and(self.location.map(|location| (location, self.pane)));
        match Load::start(path, symbols, mode, None, context) {
            Ok(task) => {
                self.loading = Some(PendingLoad {
                    task,
                    resume,
                    session: None,
                })
            }
            Err(error) => self.error = Some(error.to_string()),
        }
    }

    fn restore_session(&mut self, binary: PathBuf, session: Session, context: &Context) {
        let symbols = session
            .symbols
            .clone()
            .filter(|path| !matches!(path.try_exists(), Ok(false)));
        self.error = None;
        match Load::start(
            binary,
            symbols,
            Some(session.mode),
            Some(session.fingerprint),
            context,
        ) {
            Ok(task) => {
                self.loading = Some(PendingLoad {
                    task,
                    resume: None,
                    session: Some(session),
                })
            }
            Err(error) => {
                self.locate_session = Some(session);
                self.error = Some(error.to_string());
            }
        }
    }

    fn save_session(&mut self, path: &Path, context: &Context) {
        self.remember_function_tab();
        let Some(workspace) = &self.workspace else {
            return;
        };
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
        self.error = session
            .write(path)
            .err()
            .map(|error| format!("{} · {error:#}", path.display()));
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
                location,
                pane: tab.pane,
                scope: tab.scope,
                direction: tab.direction,
                reveal_instruction: Some(location.address),
                reveal_pseudocode: Some(location.address),
            });
        }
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
        match result {
            Ok(workspace) => {
                let initial = workspace.initial_function();
                let resume = load.resume.filter(|(location, _)| {
                    workspace.report.functions.contains_key(&location.function)
                });
                self.explorer.reset(&workspace);
                self.search = SearchPanel::default();
                self.plugins.clear_workspace();
                self.annotation_editor = None;
                self.favorite_editor = None;
                let previous = self.workspace.as_ref().filter(|previous| {
                    load.session.is_none()
                        && workspace.symbol_path.is_some()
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
                if resume.is_some() {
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
                self.back.clear();
                self.forward.clear();
                if let Some(session) = load.session {
                    self.show_plugins = false;
                    self.apply_session(session, context, initial);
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
                } else if let Some(address) = initial {
                    self.set_location(Location {
                        function: address,
                        address,
                    });
                }
            }
            Err(error) => {
                self.locate_session = load.session;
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
                self.function = None;
                self.location = None;
                self.reveal_instruction = None;
                self.reveal_pseudocode = None;
                self.pane = Pane::Assembly;
            }
        }
        self.function_tabs.remove(index);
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
                            if ui
                                .add_enabled(
                                    self.loading.is_none(),
                                    egui::Button::new("Open Binary…"),
                                )
                                .clicked()
                            {
                                open = true;
                                ui.close_menu();
                            }
                            let idle = self.loading.is_none();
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
                            if ui.button("Plugins").clicked() {
                                self.show_plugins = true;
                                ui.close_menu();
                            }
                            ui.separator();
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
                workbench::window_buttons(ui, controls);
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

    fn status(&self, context: &Context) {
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
                            let format = match workspace.format {
                                Format::Pe => "PE",
                                Format::Elf => "ELF",
                                Format::MachO => "Mach-O",
                                Format::Raw => "Raw",
                            };
                            let mode = workspace.mode.label();
                            ui.label(mono(format!("{format}  /  {mode}"), MUTED).size(12.0));
                            ui.separator();
                            if let Some(symbols) = &workspace.debug_symbols {
                                ui.label(mono(symbols.format.to_string(), ACCENT).size(12.0))
                                    .on_hover_text(symbols.path.display().to_string());
                            }
                            if report.instruction_limit_reached {
                                ui.label(RichText::new("Partial analysis").color(AMBER).size(12.0))
                                    .on_hover_text("The analysis reached its instruction limit.");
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
            return match workbench::welcome(ui, self.loading.is_some()) {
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

    fn function_tab_bar(&mut self, ui: &mut Ui) {
        let workspace = self.workspace.as_ref().unwrap();
        let selected = self.location.map(|location| location.function);
        let reveal = std::mem::take(&mut self.reveal_tab);
        let mut open = None;
        let mut close = None;
        let mut favorite = None;
        ScrollArea::horizontal()
            .id_salt(("function-tabs", self.workspace_revision))
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    for (index, tab) in self.function_tabs.iter().enumerate() {
                        let address = tab.location.function;
                        let name = workspace.function_name(address).unwrap();
                        let active = selected == Some(address);
                        ui.push_id(address, |ui| {
                            let text = RichText::new(name.as_ref()).color(if active {
                                TEXT
                            } else {
                                MUTED
                            });
                            let width = ui
                                .painter()
                                .layout_no_wrap(name.to_string(), FontId::proportional(14.0), TEXT)
                                .size()
                                .x;
                            let response = ui
                                .add_sized(
                                    vec2((width + 20.0).clamp(64.0, 192.0), 25.0),
                                    egui::Button::new(text).selected(active).truncate(),
                                )
                                .on_hover_text(format!("{name}\n{address:#x}"));
                            if response.clicked() {
                                open = Some(address);
                            }
                            response.context_menu(|ui| {
                                if ui.button("Add Function Favorite…").clicked() {
                                    favorite = Some(address);
                                    ui.close_menu();
                                }
                            });
                            let close_button = icon_button(ui, Icon::Close, "Close Function Tab");
                            if close_button.clicked() || response.middle_clicked() {
                                close = Some(index);
                            }
                            if active && reveal {
                                close_button.scroll_to_me(Some(Align::Center));
                            }
                        });
                    }
                });
            });
        if let Some(index) = close {
            self.close_function_tab(index);
        } else if let Some(address) = favorite {
            self.add_function_favorite(address);
        } else if let Some(address) = open {
            self.open_function(address);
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
                if !workspace.mode.is_x86() {
                    centered_text(
                        ui,
                        "C pseudocode for x86 and x86-64",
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
        self.poll_load(context);
        if context
            .input_mut(|input| input.consume_key(Modifiers::COMMAND.plus(Modifiers::SHIFT), Key::X))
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
        let editing = self.annotation_editor.is_some() || self.favorite_editor.is_some();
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
        if binary_search {
            self.show_search();
        } else if filter {
            self.sidebar = Sidebar::Explorer;
            self.explorer.focus_filter();
        }
        if previous || next {
            self.history(previous);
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
        if let (Some(editor), Some(workspace)) = (&mut self.annotation_editor, &self.workspace) {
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
    }
}

impl eframe::App for App {
    fn update(&mut self, context: &Context, frame: &mut eframe::Frame) {
        let open = self.render(context);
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
                    if let Some(session) = self.locate_session.as_ref() {
                        let title = format!("Locate {}", file_name(&session.binary));
                        if let Some(path) = picker.set_title(title).pick_file() {
                            let session = self.locate_session.take().unwrap();
                            self.restore_session(path, session, context);
                        }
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
