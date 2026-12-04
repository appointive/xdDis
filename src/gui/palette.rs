use super::{
    app::Pane,
    model::{FunctionView, Location, Workspace},
    theme::*,
    views,
};
use eframe::egui::{
    self, Align, Align2, Color32, Context, Id, Key, Layout, Modal, Modifiers, ScrollArea, Sense,
    Stroke, TextEdit, pos2, vec2,
};

#[derive(Clone, Copy)]
pub enum Mode {
    Functions,
    Commands,
}

#[derive(Clone, Copy)]
pub enum Action {
    Go(Location),
    Open,
    Symbols,
    ToggleExplorer,
    Search,
    Plugins,
    View(Pane),
}

pub enum Outcome {
    Pending,
    Dismissed,
    Run(Action),
}

pub struct Palette {
    mode: Mode,
    query: String,
    selected: usize,
    focus: bool,
}

impl Palette {
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            query: String::new(),
            selected: 0,
            focus: true,
        }
    }

    pub fn show(
        &mut self,
        context: &Context,
        workspace: Option<&Workspace>,
        current: Option<&FunctionView>,
        loading: bool,
    ) -> Outcome {
        let id = Id::new("command-palette");
        let width = (context.screen_rect().width() - 38.0).clamp(280.0, 620.0);
        let modal = Modal::new(id)
            .area(Modal::default_area(id).anchor(Align2::CENTER_TOP, vec2(0.0, 56.0)))
            .backdrop_color(Color32::from_black_alpha(72))
            .frame(
                panel(HEADER, 9, 8)
                    .corner_radius(9)
                    .stroke(Stroke::new(1.0_f32, BORDER)),
            );
        let result = modal.show(context, |ui| {
            ui.set_width(width);
            let (up, down, enter) = ui.input_mut(|input| {
                (
                    input.consume_key(Modifiers::NONE, Key::ArrowUp),
                    input.consume_key(Modifiers::NONE, Key::ArrowDown),
                    input.consume_key(Modifiers::NONE, Key::Enter),
                )
            });
            let prompt = match self.mode {
                Mode::Functions => "Go to function by name or address",
                Mode::Commands => "Type a command",
            };
            let search = panel(SURFACE, 10, 3)
                .corner_radius(5)
                .stroke(Stroke::new(1.0_f32, ACCENT))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let (icon, _) = ui.allocate_exact_size(vec2(16.0, 29.0), Sense::hover());
                        let marker = match self.mode {
                            Mode::Functions => Icon::Search,
                            Mode::Commands => Icon::Commands,
                        };
                        marker.paint(ui.painter(), icon.center(), 15.0, ACCENT);
                        ui.add(
                            TextEdit::singleline(&mut self.query)
                                .frame(false)
                                .desired_width(f32::INFINITY)
                                .hint_text(prompt),
                        )
                    })
                    .inner
                })
                .inner;
            if std::mem::take(&mut self.focus) {
                search.request_focus();
            }
            if search.changed() {
                self.selected = 0;
            }

            let choices = match self.mode {
                Mode::Functions => functions(workspace, current, &self.query),
                Mode::Commands => {
                    commands(workspace.is_some(), current.is_some(), loading, &self.query)
                }
            };
            if choices.is_empty() {
                ui.add_space(6.0);
                ui.label(muted(
                    if workspace.is_none() && matches!(self.mode, Mode::Functions) {
                        "Open a binary to search its functions."
                    } else {
                        "No matches"
                    },
                ));
            }
            self.selected = self.selected.min(choices.len().saturating_sub(1));
            if up {
                self.selected = self.selected.saturating_sub(1);
            } else if down && self.selected + 1 < choices.len() {
                self.selected += 1;
            }
            let mut picked = if enter {
                choices.get(self.selected).map(|entry| entry.action)
            } else {
                None
            };
            ui.scope(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ScrollArea::vertical()
                    .max_height(288.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for (index, choice) in choices.iter().enumerate() {
                            let (rect, response) = ui.allocate_exact_size(
                                vec2(ui.available_width(), 31.0),
                                Sense::click(),
                            );
                            let active = index == self.selected;
                            if active || response.hovered() {
                                ui.painter().rect_filled(
                                    rect,
                                    5,
                                    if active { SELECTED } else { HOVER },
                                );
                            }
                            choice.icon.paint(
                                ui.painter(),
                                pos2(rect.left() + 16.0, rect.center().y),
                                13.0,
                                if active { ACCENT } else { DIM },
                            );
                            let detail_width = if choice.detail.is_empty() { 0.0 } else { 164.0 };
                            views::cell(
                                ui,
                                rect,
                                33.0,
                                rect.width() - detail_width - 38.0,
                                &choice.label,
                                TEXT,
                                false,
                            );
                            if detail_width != 0.0 {
                                views::cell(
                                    ui,
                                    rect,
                                    rect.width() - detail_width,
                                    detail_width - 6.0,
                                    &choice.detail,
                                    MUTED,
                                    true,
                                );
                            }
                            response.widget_info(|| {
                                egui::WidgetInfo::labeled(
                                    egui::WidgetType::Button,
                                    true,
                                    &choice.label,
                                )
                            });
                            if active && (up || down || search.changed()) {
                                response.scroll_to_me(Some(Align::Center));
                            }
                            if response.clicked() {
                                picked = Some(choice.action);
                            }
                        }
                    });
            });
            ui.separator();
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(muted("↑ ↓ Navigate     Enter Select     Esc Close").size(11.0));
            });
            picked
        });
        if let Some(action) = result.inner {
            Outcome::Run(action)
        } else if result.should_close() {
            Outcome::Dismissed
        } else {
            Outcome::Pending
        }
    }
}

struct Choice {
    action: Action,
    icon: Icon,
    label: String,
    detail: String,
}

fn functions(
    workspace: Option<&Workspace>,
    current: Option<&FunctionView>,
    query: &str,
) -> Vec<Choice> {
    let Some(workspace) = workspace else {
        return Vec::new();
    };
    let query = query.trim();
    let direct = query
        .strip_prefix("0x")
        .or_else(|| query.strip_prefix("0X"))
        .map_or_else(
            || query.parse::<u64>().ok(),
            |hex| u64::from_str_radix(hex, 16).ok(),
        )
        .and_then(|address| workspace.location(address, current));
    let mut results = Vec::new();
    if let Some(location) = direct {
        let name = workspace.function_name(location.function).unwrap();
        results.push(Choice {
            action: Action::Go(location),
            icon: Icon::Symbol,
            label: if location.address == location.function {
                name.into_owned()
            } else {
                format!("Instruction in {name}")
            },
            detail: format!("{:#018x}", location.address),
        });
    }
    for address in workspace.matching_functions(query, 36) {
        if direct.is_some_and(|location| location.address == address) {
            continue;
        }
        results.push(Choice {
            action: Action::Go(Location {
                function: address,
                address,
            }),
            icon: Icon::Symbol,
            label: workspace.function_name(address).unwrap().into_owned(),
            detail: format!("{address:#018x}"),
        });
    }
    results
}

fn commands(has_binary: bool, has_function: bool, loading: bool, query: &str) -> Vec<Choice> {
    let filter = query.trim().to_lowercase();
    let mut results = Vec::new();
    let mut add = |action, icon, label: &str, detail: &str| {
        if label.to_lowercase().contains(&filter) {
            results.push(Choice {
                action,
                icon,
                label: label.into(),
                detail: detail.into(),
            });
        }
    };
    if !loading {
        add(
            Action::Open,
            Icon::Folder,
            "Open Binary…",
            if cfg!(target_os = "macos") {
                "⌘ O"
            } else {
                "Ctrl+O"
            },
        );
        if has_binary {
            add(Action::Symbols, Icon::Symbol, "Load Debug Symbols…", "");
        }
    }
    add(Action::ToggleExplorer, Icon::Sidebar, "Toggle Explorer", "");
    add(
        Action::Plugins,
        Icon::Plugin,
        "Show Plugins",
        "Ctrl+Shift+X",
    );
    add(
        Action::Search,
        Icon::Search,
        "Search Binary…",
        "Ctrl+Shift+F",
    );
    if has_function {
        for pane in Pane::ALL {
            let (label, icon) = pane.label();
            add(Action::View(pane), icon, &format!("Show {label}"), "");
        }
    }
    results
}
