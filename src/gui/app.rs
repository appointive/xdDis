use super::{
    explorer::Explorer,
    graph::Graph,
    listing::{self, AssemblyAction, AssemblySettings, CListing, CodeAction, IrListing},
    load::{Load, ViewLoad, ViewStatus},
    model::{FunctionView, Location, Workspace},
    palette::{self, Action, Outcome, Palette},
    plugin_panel::{self, PluginPanel},
    search_panel::SearchPanel,
    theme::*,
    views::{self, Direction, Scope},
    workbench::{self, file_name},
};
use eframe::egui::{
    self, Align, CentralPanel, Context, FontId, Key, Label, Layout, Modifiers, Rect, RichText,
    Sense, SidePanel, TopBottomPanel, Ui, UiBuilder, pos2, vec2,
};
use std::{path::PathBuf, sync::Arc};
use xddis::{
    decompile::{Abi, decompile_with_debug, lift_ir},
    image::{Format, Mode},
};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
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
}

struct GapVisit {
    source: Location,
    target: Location,
}

#[derive(Default, PartialEq, Eq)]
enum Sidebar {
    Hidden,
    #[default]
    Explorer,
    Search,
}

#[derive(Default)]
pub struct App {
    workspace: Option<Arc<Workspace>>,
    loading: Option<PendingLoad>,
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
    back: Vec<Location>,
    forward: Vec<Location>,
    pane: Pane,
    assembly: AssemblySettings,
    pseudocode: ViewLoad<CListing>,
    ir_listing: ViewLoad<IrListing>,
    graph: ViewLoad<Graph>,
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
        self.load_image(path, None, None, context);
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
        match Load::start(path, symbols, mode, context) {
            Ok(task) => self.loading = Some(PendingLoad { task, resume }),
            Err(error) => self.error = Some(error.to_string()),
        }
    }

    fn poll_load(&mut self) {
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
                if self.sidebar == Sidebar::Search {
                    self.search.focus();
                }
                self.workspace = Some(Arc::new(workspace));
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
                if let Some((location, _)) = resume {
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
            Err(error) => self.error = Some(format!("{} · {error:#}", load.task.name)),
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

    fn select_pane(&mut self, pane: Pane) {
        if self.pane != pane {
            self.reveal_instruction = self.location.map(|location| location.address);
            self.reveal_pseudocode = self.reveal_instruction;
        }
        self.pane = pane;
        self.show_plugins = false;
    }

    fn set_location(&mut self, location: Location) {
        if let Some(workspace) = &self.workspace {
            if self.function.as_ref().map(|view| view.entry) != Some(location.function) {
                self.function = Some(Arc::new(FunctionView::new(workspace, location.function)));
                self.explorer.reveal();
            }
            self.location = Some(location);
            self.reveal_instruction = Some(location.address);
            self.reveal_pseudocode = Some(location.address);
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
        }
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
        if self.function.is_none() || self.location.is_none() {
            centered_text(
                ui,
                "No functions available",
                "Analysis found no functions in this binary.",
            );
            return false;
        }
        panel(SIDEBAR, 0, 0).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 1.0;
                for pane in Pane::ALL {
                    if tab(ui, pane, self.pane == pane).clicked() {
                        self.select_pane(pane);
                    }
                }
            });
        });
        let (workspace, view, location) = (
            self.workspace.as_ref().unwrap(),
            self.function.as_ref().unwrap(),
            self.location.unwrap(),
        );
        let function = &workspace.report.functions[&view.entry];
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
                    ui.add(Label::new(RichText::new(&function.name).size(14.0)).truncate())
                        .on_hover_text(&function.name);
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
                        let target = graph
                            .show(ui, workspace, view.entry, selected_block)
                            .and_then(|(address, reveal)| {
                                workspace
                                    .location(address, Some(view))
                                    .map(|target| (target, reveal))
                            });
                        if let Some((target, reveal)) = target {
                            self.navigate(target, reveal);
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
        self.poll_load();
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
        if command_palette || go_to_function {
            self.palette = Some(Palette::new(if command_palette {
                palette::Mode::Commands
            } else {
                palette::Mode::Functions
            }));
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
                    self.navigate(
                        Location {
                            function: address,
                            address,
                        },
                        false,
                    );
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
        }
        let clicked = CentralPanel::default()
            .frame(panel(BACKGROUND, 9, 0))
            .show(context, |ui| self.workspace(ui))
            .inner;
        open |= clicked;
        if let Some(palette) = &mut self.palette {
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
                            self.navigate(location, location.address != location.function)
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
        if std::mem::take(&mut self.choose_plugin) {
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
