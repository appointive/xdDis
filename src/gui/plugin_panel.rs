use super::{
    model::{Location, Workspace},
    theme::*,
    views,
};
use eframe::egui::{
    self, Align, Label, Layout, RichText, ScrollArea, Sense, SidePanel, Stroke, Ui, pos2, vec2,
};
use std::{
    path::Path,
    sync::mpsc::{self, Receiver, TryRecvError},
};
use xddis::plugins::{Plugin, PluginInput, PluginOutput, Severity};

mod catalog;
use catalog::Catalog;

#[derive(Default)]
pub enum Action {
    #[default]
    None,
    Back,
    Install,
    Go(Location),
}

#[derive(Default)]
pub struct PluginPanel {
    catalog: Option<Catalog>,
    selected: Option<String>,
    notice: Option<String>,
    task: Option<(Run, Receiver<anyhow::Result<PluginOutput>>)>,
    result: Option<(Run, PluginOutput)>,
}

struct Run {
    plugin: String,
    entry: u64,
    function: String,
}

impl PluginPanel {
    pub fn clear_workspace(&mut self) {
        self.task = None;
        self.result = None;
    }

    pub fn install(&mut self, path: &Path) {
        let catalog = self.catalog.get_or_insert_with(Catalog::open);
        match catalog.install(path) {
            Ok(id) => {
                self.selected = Some(id);
                self.notice = None;
            }
            Err(error) => self.notice = Some(format!("{error:#}")),
        }
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        workspace: Option<&Workspace>,
        entry: Option<u64>,
    ) -> Action {
        self.poll();
        let catalog = self.catalog.get_or_insert_with(Catalog::open);
        let mut action = Action::None;
        ui.add_space(18.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Plugins").size(27.0).strong());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Back to Analysis").clicked() {
                    action = Action::Back;
                }
                if ui
                    .add_enabled_ui(catalog.can_install(), |ui| {
                        button(ui, "Install Plugin", Icon::Plus, true)
                    })
                    .inner
                    .clicked()
                {
                    action = Action::Install;
                }
            });
        });
        ui.label(muted("Run local WebAssembly tools on the selected function.").size(13.0));
        ui.add_space(14.0);
        selection_context(ui, workspace, entry);
        ui.add_space(12.0);
        if let Some(notice) = self.notice.as_ref().or(catalog.warning.as_ref()) {
            ui.label(RichText::new(notice).color(AMBER).size(13.0));
        }

        let current = self.selected.as_deref();
        let width = (ui.available_width() * 0.27).clamp(175.0, 258.0);
        let (selection, refresh) = SidePanel::left("plugin-catalog")
            .exact_width(width)
            .resizable(false)
            .frame(panel(SIDEBAR, 8, 8))
            .show_inside(ui, |ui| catalog_list(ui, catalog, current))
            .inner;
        if refresh {
            catalog.refresh();
            self.notice = None;
        }
        if let Some(selection) = selection {
            self.selected = Some(selection);
        }
        let selected = self
            .selected
            .as_deref()
            .and_then(|id| {
                catalog
                    .entries
                    .iter()
                    .find(|entry| entry.plugin.manifest.id == id)
            })
            .or_else(|| catalog.entries.first());
        let Some(selected) = selected else {
            centered_text(
                ui,
                "No plugins available",
                "Install a WebAssembly module to get started.",
            );
            return action;
        };
        let plugin = selected.plugin.clone();
        let running = self.task.is_some();
        let available = entry
            .zip(workspace)
            .is_some_and(|(entry, workspace)| workspace.report.blocks.contains_key(&entry));
        let (run, remove, destination) = panel(BACKGROUND, 15, 4)
            .show(ui, |ui| {
                let manifest = &plugin.manifest;
                ui.label(RichText::new(&manifest.name).size(22.0).strong());
                ui.label(
                    mono(
                        format!(
                            "{}  ·  API {}  ·  v{}",
                            manifest.id, manifest.api_version, manifest.version
                        ),
                        DIM,
                    )
                    .size(12.0),
                );
                ui.add_space(6.0);
                ui.label(muted(&manifest.description));
                ui.add_space(9.0);
                let (run, remove) = ui
                    .horizontal_wrapped(|ui| {
                        let run = ui
                            .add_enabled_ui(available && !running, |ui| {
                                button(ui, "Run on Function", Icon::Play, true)
                            })
                            .inner
                            .on_disabled_hover_text(if running {
                                "A plugin is running."
                            } else {
                                "Select a function with decoded instructions."
                            })
                            .clicked();
                        let remove = selected.stored.is_some()
                            && ui
                                .add_enabled(!running, egui::Button::new("Uninstall"))
                                .on_hover_text("Remove this copy from the plugin catalog")
                                .clicked();
                        if running {
                            ui.spinner();
                        }
                        (run, remove)
                    })
                    .inner;
                ui.add_space(11.0);
                ui.separator();
                let destination = if let Some((run, output)) = self
                    .result
                    .as_ref()
                    .filter(|(run, _)| run.plugin == manifest.id)
                {
                    results(ui, run, output)
                } else {
                    ui.add_space(8.0);
                    ui.label(
                        muted(if running {
                            "Running plugin…"
                        } else {
                            "Run the plugin to see its findings."
                        })
                        .size(13.0),
                    );
                    None
                };
                (run, remove, destination)
            })
            .inner;
        if remove {
            match catalog.remove(&plugin.manifest.id) {
                Ok(()) => {
                    self.selected = None;
                    self.notice = None;
                    if self
                        .result
                        .as_ref()
                        .is_some_and(|(run, _)| run.plugin == plugin.manifest.id)
                    {
                        self.result = None;
                    }
                }
                Err(error) => self.notice = Some(format!("{error:#}")),
            }
        }
        if run {
            if let (Some(workspace), Some(entry)) = (workspace, entry) {
                self.start(ui.ctx(), plugin, workspace, entry);
            }
        }
        destination.map_or(action, Action::Go)
    }

    fn start(&mut self, ctx: &egui::Context, plugin: Plugin, workspace: &Workspace, entry: u64) {
        let input = match PluginInput::for_function(&workspace.report, workspace.mode, entry) {
            Ok(input) => input,
            Err(error) => {
                self.notice = Some(format!("{error:#}"));
                return;
            }
        };
        let run = Run {
            plugin: plugin.manifest.id.clone(),
            entry,
            function: workspace.report.functions[&entry].name.clone(),
        };
        let (sender, receiver) = mpsc::channel();
        let ctx = ctx.clone();
        match std::thread::Builder::new()
            .name("xddis-plugin".into())
            .spawn(move || {
                let _ = sender.send(plugin.run(input));
                ctx.request_repaint();
            }) {
            Ok(_) => {
                self.task = Some((run, receiver));
                self.result = None;
                self.notice = None;
            }
            Err(error) => self.notice = Some(format!("Could not start the plugin. {error}")),
        }
    }

    fn poll(&mut self) {
        let Some((_, receiver)) = &self.task else {
            return;
        };
        let result = receiver.try_recv();
        if matches!(result, Err(TryRecvError::Empty)) {
            return;
        }
        let (run, _) = self.task.take().unwrap();
        match result {
            Ok(Ok(output)) => self.result = Some((run, output)),
            Ok(Err(error)) => self.notice = Some(format!("{error:#}")),
            Err(_) => self.notice = Some("Plugin execution was interrupted.".into()),
        }
    }
}

fn selection_context(ui: &mut Ui, workspace: Option<&Workspace>, entry: Option<u64>) {
    panel(HEADER, 13, 9)
        .corner_radius(6)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(vec2(30.0, 30.0), Sense::hover());
                ui.painter().rect_filled(rect, 6, SELECTED);
                Icon::Symbol.paint(ui.painter(), rect.center(), 14.0, ACCENT);
                if let Some((workspace, entry)) = workspace.zip(entry) {
                    if let Some(function) = workspace.report.functions.get(&entry) {
                        ui.vertical(|ui| {
                            ui.add(Label::new(RichText::new(&function.name).strong()).truncate())
                                .on_hover_text(&function.name);
                            ui.label(
                                mono(format!("{entry:#x}  ·  {}", workspace.mode.label()), DIM)
                                    .size(12.0),
                            );
                        });
                        return;
                    }
                }
                ui.label(muted(
                    "Open a binary and select a function to run a plugin.",
                ));
            });
        });
}

fn catalog_list(ui: &mut Ui, catalog: &Catalog, current: Option<&str>) -> (Option<String>, bool) {
    let refresh = ui
        .horizontal(|ui| {
            ui.label(muted("CATALOG").size(11.0));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.small_button("Refresh").clicked()
            })
            .inner
        })
        .inner;
    ui.add_space(6.0);
    let active = current
        .filter(|id| {
            catalog
                .entries
                .iter()
                .any(|entry| entry.plugin.manifest.id == *id)
        })
        .or_else(|| {
            catalog
                .entries
                .first()
                .map(|entry| entry.plugin.manifest.id.as_str())
        });
    let mut selected = None;
    ScrollArea::vertical()
        .id_salt("plugin-list")
        .show(ui, |ui| {
            for entry in &catalog.entries {
                let manifest = &entry.plugin.manifest;
                let (rect, response) =
                    ui.allocate_exact_size(vec2(ui.available_width(), 52.0), Sense::click());
                let is_selected = active == Some(manifest.id.as_str());
                if is_selected || response.hovered() || response.has_focus() {
                    ui.painter()
                        .rect_filled(rect, 6, if is_selected { SELECTED } else { HOVER });
                }
                let icon = egui::Rect::from_center_size(
                    pos2(rect.left() + 21.0, rect.center().y),
                    vec2(28.0, 28.0),
                );
                ui.painter()
                    .rect_filled(icon, 5, if is_selected { HOVER } else { SURFACE });
                Icon::Plugin.paint(
                    ui.painter(),
                    icon.center(),
                    15.0,
                    if is_selected { ACCENT } else { MUTED },
                );
                let mut title = rect;
                title.max.y = rect.top() + 28.0;
                let mut detail = rect;
                detail.min.y = rect.top() + 22.0;
                detail.max.y -= 4.0;
                views::cell(
                    ui,
                    title,
                    42.0,
                    rect.width() - 47.0,
                    &manifest.name,
                    TEXT,
                    false,
                );
                let origin = if entry.stored.is_some() {
                    "Installed"
                } else {
                    "Built-in"
                };
                views::cell(
                    ui,
                    detail,
                    42.0,
                    rect.width() - 47.0,
                    &format!("{origin} · v{}", manifest.version),
                    DIM,
                    false,
                );
                response.widget_info(|| {
                    egui::WidgetInfo::labeled(
                        egui::WidgetType::SelectableLabel,
                        true,
                        &manifest.name,
                    )
                });
                if response
                    .on_hover_text(&manifest.description)
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .clicked()
                {
                    selected = Some(manifest.id.clone());
                }
            }
        });
    (selected, refresh)
}

fn results(ui: &mut Ui, run: &Run, output: &PluginOutput) -> Option<Location> {
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new("Findings").strong());
        ui.label(mono(output.findings.len().to_string(), ACCENT).size(12.0));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if icon_button(ui, Icon::Copy, "Copy Findings as JSON").clicked() {
                if let Ok(json) = serde_json::to_string_pretty(output) {
                    ui.ctx().copy_text(json);
                }
            }
        });
    });
    ui.add(
        Label::new(muted(format!("{}  ·  {:#x}", run.function, run.entry)).size(12.0)).truncate(),
    );
    if output.truncated {
        ui.label(
            RichText::new("The plugin reached its findings limit.")
                .color(AMBER)
                .size(12.0),
        );
    }
    if output.findings.is_empty() {
        ui.label(muted("The plugin completed with no findings."));
    }
    let mut target = None;
    ScrollArea::vertical()
        .id_salt(("plugin-findings", &run.plugin, run.entry))
        .show(ui, |ui| {
            for finding in &output.findings {
                panel(SIDEBAR, 9, 5).corner_radius(4).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let (label, color) = match finding.severity {
                            Severity::Info => ("Info", BLUE),
                            Severity::Warning => ("Warning", AMBER),
                            Severity::Error => ("Error", REJECT),
                        };
                        ui.label(mono(label, color).size(12.0));
                        if let Some(address) = finding.address {
                            if ui
                                .link(mono(format!("{address:#x}"), ACCENT).size(12.0))
                                .on_hover_text("Open in Disassembly")
                                .clicked()
                            {
                                target = Some(Location {
                                    function: run.entry,
                                    address,
                                });
                            }
                        }
                        ui.add(Label::new(&finding.message).truncate())
                            .on_hover_text(&finding.message);
                    });
                });
            }
        });
    target
}
