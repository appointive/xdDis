use super::{graph::GraphViewport, model::Workspace, theme::*, views};
use eframe::egui::{
    self, Context, Id, Modal, RichText, ScrollArea, Sense, SidePanel, TextEdit, pos2, vec2,
};
use serde::{Deserialize, Serialize};

pub const PANEL: &str = "favorites";
const NAME_LIMIT: usize = 120;

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    Function {
        entry: u64,
    },
    Block {
        function: u64,
        address: u64,
        viewport: GraphViewport,
    },
}

impl Target {
    fn label(self) -> String {
        match self {
            Self::Function { entry } => format!("Function · {entry:#x}"),
            Self::Block { address, .. } => format!("Block · {address:#x}"),
        }
    }

    fn icon(self) -> Icon {
        match self {
            Self::Function { .. } => Icon::Symbol,
            Self::Block { .. } => Icon::Graph,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Favorite {
    pub name: String,
    pub target: Target,
}

impl Favorite {
    pub fn is_valid(&self, workspace: &Workspace) -> bool {
        if self.name.trim().is_empty() {
            return false;
        }
        match self.target {
            Target::Function { entry } => workspace.report.functions.contains_key(&entry),
            Target::Block {
                function,
                address,
                viewport,
            } => {
                workspace.report.functions.contains_key(&function)
                    && workspace.report.blocks.contains_key(&address)
                    && viewport.is_valid()
            }
        }
    }
}

pub enum Action {
    AddFunction,
    Open(Target),
    Rename(usize),
    Remove(usize),
}

pub fn show(
    context: &Context,
    favorites: &[Favorite],
    active_function: Option<u64>,
) -> Option<Action> {
    SidePanel::left(PANEL)
        .resizable(true)
        .default_width(255.0)
        .width_range(198.0..=396.0)
        .frame(panel(SIDEBAR, 9, 11))
        .show(context, |ui| {
            let mut action = None;
            ui.horizontal(|ui| {
                ui.label(RichText::new("FAVORITES").size(12.0).color(MUTED));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled_ui(active_function.is_some(), |ui| {
                            icon_button(ui, Icon::Plus, "Add Function Favorite").clicked()
                        })
                        .inner
                    {
                        action = Some(Action::AddFunction);
                    }
                });
            });
            ui.add_space(7.0);
            if favorites.is_empty() {
                ui.label(muted("No favorites yet."));
            }
            ScrollArea::vertical()
                .auto_shrink([false, false])
                .show_rows(ui, 44.0, favorites.len(), |ui, range| {
                    for index in range {
                        let favorite = &favorites[index];
                        let label = favorite.target.label();
                        let (rect, response) = ui
                            .allocate_exact_size(vec2(ui.available_width(), 44.0), Sense::click());
                        if response.hovered() || response.has_focus() {
                            ui.painter().rect_filled(rect, 5, HOVER);
                        }
                        favorite.target.icon().paint(
                            ui.painter(),
                            rect.left_center() + vec2(15.0, 0.0),
                            13.0,
                            ACCENT,
                        );
                        let title = egui::Rect::from_min_max(
                            rect.min,
                            pos2(rect.right(), rect.center().y + 3.0),
                        );
                        let detail = egui::Rect::from_min_max(
                            pos2(rect.left(), rect.center().y - 2.0),
                            rect.max,
                        );
                        views::cell(
                            ui,
                            title,
                            30.0,
                            rect.width() - 34.0,
                            &favorite.name,
                            TEXT,
                            false,
                        );
                        views::cell(ui, detail, 30.0, rect.width() - 34.0, &label, MUTED, true);
                        response.widget_info(|| {
                            egui::WidgetInfo::labeled(
                                egui::WidgetType::Button,
                                true,
                                format!("{} · {label}", favorite.name),
                            )
                        });
                        let response =
                            response.on_hover_text(format!("{}\n{label}", favorite.name));
                        if response.clicked() {
                            action = Some(Action::Open(favorite.target));
                        }
                        response.context_menu(|ui| {
                            if ui.button("Rename Favorite…").clicked() {
                                action = Some(Action::Rename(index));
                                ui.close_menu();
                            }
                            if ui.button("Remove Favorite").clicked() {
                                action = Some(Action::Remove(index));
                                ui.close_menu();
                            }
                        });
                    }
                });
            action
        })
        .inner
}

pub struct Editor {
    index: Option<usize>,
    favorite: Favorite,
    focus: bool,
}

pub enum EditOutcome {
    Pending,
    Cancel,
    Save(Option<usize>, Favorite),
}

impl Editor {
    pub fn add(target: Target, name: String) -> Self {
        let name = name.chars().take(NAME_LIMIT).collect();
        Self {
            index: None,
            favorite: Favorite { name, target },
            focus: true,
        }
    }

    pub fn rename(index: usize, favorite: Favorite) -> Self {
        Self {
            index: Some(index),
            favorite,
            focus: true,
        }
    }

    pub fn show(&mut self, context: &Context) -> EditOutcome {
        let result = Modal::new(Id::new("edit-favorite")).show(context, |ui| {
            ui.set_min_width(320.0);
            ui.heading(if self.index.is_none() {
                "Add Favorite"
            } else {
                "Rename Favorite"
            });
            ui.label(muted(self.favorite.target.label()));
            let input = ui.add(
                TextEdit::singleline(&mut self.favorite.name)
                    .hint_text("Favorite name")
                    .desired_width(320.0)
                    .char_limit(NAME_LIMIT),
            );
            if std::mem::take(&mut self.focus) {
                input.request_focus();
            }
            let name = self.favorite.name.trim();
            let valid = !name.is_empty() && !name.chars().any(char::is_control);
            let enter = input.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
            ui.horizontal(|ui| {
                let save = ui.add_enabled(valid, egui::Button::new("Save")).clicked();
                if valid && (save || enter) {
                    EditOutcome::Save(
                        self.index,
                        Favorite {
                            name: name.to_owned(),
                            target: self.favorite.target,
                        },
                    )
                } else if ui.button("Cancel").clicked() {
                    EditOutcome::Cancel
                } else {
                    EditOutcome::Pending
                }
            })
            .inner
        });
        if matches!(result.inner, EditOutcome::Pending) && result.should_close() {
            EditOutcome::Cancel
        } else {
            result.inner
        }
    }
}
