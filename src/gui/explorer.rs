use super::{model::Workspace, theme::*, views, workbench::file_name};
use eframe::egui::{
    self, Align, Context, Key, Layout, RichText, ScrollArea, Sense, SidePanel, TextEdit, pos2, vec2,
};

#[derive(Default)]
pub struct Explorer {
    filter: String,
    filtered: Vec<u64>,
    focus_filter: bool,
    collapsed: bool,
    reveal: bool,
}

impl Explorer {
    pub fn reset(&mut self, workspace: &Workspace) {
        *self = Self::default();
        self.refresh_filter(workspace);
    }

    pub fn refresh_filter(&mut self, workspace: &Workspace) {
        self.filtered = workspace.filtered_functions(&self.filter);
        self.reveal();
    }

    pub fn focus_filter(&mut self) {
        self.focus_filter = true;
        self.collapsed = false;
    }

    pub fn reveal(&mut self) {
        self.reveal = true;
    }

    pub fn show(
        &mut self,
        context: &Context,
        workspace: Option<&Workspace>,
        active: Option<u64>,
    ) -> Option<u64> {
        let mut selection = None;
        SidePanel::left(super::session::EXPLORER_PANEL)
            .resizable(true)
            .default_width(240.0)
            .width_range(198.0..=396.0)
            .frame(panel(SIDEBAR, 9, 11))
            .show(context, |ui| {
                ui.label(RichText::new("EXPLORER").size(12.0).color(MUTED));
                ui.add_space(7.0);
                let Some(workspace) = workspace else {
                    ui.label(muted("No binary open").size(13.0));
                    return;
                };
                let (root, response) =
                    ui.allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::click());
                ui.painter()
                    .rect_filled(root, 4, if response.hovered() { HOVER } else { HEADER });
                let arrow = if self.collapsed {
                    Icon::Right
                } else {
                    Icon::ChevronDown
                };
                arrow.paint(
                    ui.painter(),
                    pos2(root.left() + 10.0, root.center().y),
                    12.0,
                    MUTED,
                );
                Icon::File.paint(
                    ui.painter(),
                    pos2(root.left() + 27.0, root.center().y),
                    13.0,
                    BLUE,
                );
                let label = file_name(&workspace.path);
                views::cell(ui, root, 40.0, root.width() - 47.0, &label, TEXT, false);
                response.widget_info(|| {
                    egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &label)
                });
                if response
                    .on_hover_text(workspace.path.display().to_string())
                    .clicked()
                {
                    self.collapsed = !self.collapsed;
                }
                if self.collapsed {
                    return;
                }

                ui.add_space(5.0);
                ui.horizontal(|ui| {
                    ui.add_space(6.0);
                    ui.label(RichText::new("Functions").size(13.0).color(MUTED));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let total = workspace.report.functions.len();
                        let count = if self.filtered.len() == total {
                            total.to_string()
                        } else {
                            format!("{}/{}", self.filtered.len(), total)
                        };
                        ui.label(mono(count, DIM).size(12.0));
                    });
                });
                let search = ui.add(
                    TextEdit::singleline(&mut self.filter)
                        .desired_width(f32::INFINITY)
                        .hint_text("Filter by name or address"),
                );
                if std::mem::take(&mut self.focus_filter) {
                    search.request_focus();
                }
                if search.changed() {
                    self.refresh_filter(workspace);
                }
                if (search.has_focus() || search.lost_focus())
                    && ui.input(|input| input.key_pressed(Key::Enter))
                {
                    selection = self.filtered.first().copied();
                }
                ui.add_space(4.0);
                if self.filtered.is_empty() {
                    let label = if workspace.report.functions.is_empty() {
                        "No functions found"
                    } else {
                        "No matches"
                    };
                    ui.label(muted(label).size(13.0));
                    return;
                }
                let mut area = ScrollArea::vertical()
                    .id_salt("function-list")
                    .auto_shrink([false, false]);
                const HEIGHT: f32 = 25.0;
                if std::mem::take(&mut self.reveal) {
                    let first = active
                        .and_then(|address| self.filtered.binary_search(&address).ok())
                        .unwrap_or(0);
                    area = area.vertical_scroll_offset(first.saturating_sub(3) as f32 * HEIGHT);
                }
                ui.spacing_mut().item_spacing.y = 0.0;
                area.show_rows(ui, HEIGHT, self.filtered.len(), |ui, visible| {
                    for index in visible {
                        let address = self.filtered[index];
                        let name = workspace.function_name(address).unwrap();
                        let (rect, response) = ui.allocate_exact_size(
                            vec2(ui.available_width(), HEIGHT),
                            Sense::click(),
                        );
                        let highlighted = active == Some(address);
                        if highlighted || response.hovered() || response.has_focus() {
                            ui.painter().rect_filled(
                                rect,
                                4,
                                if highlighted { SELECTED } else { HOVER },
                            );
                        }
                        let has_debug = workspace
                            .debug_symbols
                            .as_ref()
                            .is_some_and(|symbols| symbols.function(address).is_some());
                        let icon = if highlighted {
                            ACCENT
                        } else if has_debug {
                            GREEN
                        } else {
                            DIM
                        };
                        Icon::Symbol.paint(
                            ui.painter(),
                            pos2(rect.left() + 23.0, rect.center().y),
                            11.0,
                            icon,
                        );
                        views::cell(
                            ui,
                            rect,
                            37.0,
                            rect.width() - 46.0,
                            &name,
                            if highlighted { TEXT } else { MUTED },
                            false,
                        );
                        let description = format!("{name}\n{address:#018x}");
                        response.widget_info(|| {
                            egui::WidgetInfo::labeled(
                                egui::WidgetType::SelectableLabel,
                                true,
                                &description,
                            )
                        });
                        if response
                            .on_hover_text(description)
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            selection = Some(address);
                        }
                    }
                });
            });
        selection
    }
}
