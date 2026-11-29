use super::{
    model::{FunctionView, Location, Workspace},
    theme::*,
    views,
};
use eframe::egui::{
    self, ComboBox, Context, Key, Label, RichText, ScrollArea, Sense, SidePanel, TextEdit, Ui, vec2,
};
use xddis::search::{Hit, Kind, Results};

const RESULT_LIMIT: usize = 500;
const ROW_HEIGHT: f32 = 43.0;

#[derive(Default)]
pub struct SearchPanel {
    query: String,
    kind: Option<Kind>,
    results: Results,
    submitted: bool,
    selected: Option<usize>,
    focus: bool,
    reset_scroll: bool,
}

impl SearchPanel {
    pub fn focus(&mut self) {
        self.focus = true;
    }

    pub fn show(
        &mut self,
        context: &Context,
        workspace: Option<&Workspace>,
        current: Option<&FunctionView>,
    ) -> Option<Location> {
        SidePanel::left("binary-search")
            .resizable(true)
            .default_width(310.0)
            .width_range(270.0..=460.0)
            .frame(panel(SIDEBAR, 9, 11))
            .show(context, |ui| {
                ui.label(muted("BINARY SEARCH").size(12.0));
                let Some(workspace) = workspace else {
                    ui.label(muted("Open a binary to search its contents.").size(13.0));
                    return None;
                };
                self.contents(ui, workspace, current)
            })
            .inner
    }

    fn contents(
        &mut self,
        ui: &mut Ui,
        workspace: &Workspace,
        current: Option<&FunctionView>,
    ) -> Option<Location> {
        ui.add_space(7.0);
        let search = ui.add(
            TextEdit::singleline(&mut self.query)
                .desired_width(f32::INFINITY)
                .hint_text("Search binary contents"),
        );
        if std::mem::take(&mut self.focus) {
            search.request_focus();
        }
        let enter = (search.has_focus() || search.lost_focus())
            && ui.input(|input| input.key_pressed(Key::Enter));
        let previous_kind = self.kind;
        let clicked = ui
            .horizontal(|ui| {
                ComboBox::from_id_salt("search-category")
                    .width(130.0)
                    .selected_text(category(self.kind))
                    .show_ui(ui, |ui| {
                        for kind in [
                            None,
                            Some(Kind::String),
                            Some(Kind::Import),
                            Some(Kind::Export),
                            Some(Kind::Instruction),
                        ] {
                            ui.selectable_value(&mut self.kind, kind, category(kind));
                        }
                    });
                ui.add_enabled(!self.query.trim().is_empty(), egui::Button::new("Search"))
                    .clicked()
            })
            .inner;
        if enter || clicked || previous_kind != self.kind {
            self.submitted = !self.query.trim().is_empty();
            self.results =
                workspace
                    .search
                    .find(&workspace.report, &self.query, self.kind, RESULT_LIMIT);
            self.selected = None;
            self.reset_scroll = true;
        } else if search.changed() {
            self.submitted = false;
            self.selected = None;
        }
        if !self.submitted {
            ui.label(muted("Enter text to search the binary.").size(13.0));
            return None;
        }
        if self.results.hits.is_empty() {
            ui.label(muted("No matches").size(13.0));
            return None;
        }
        let count = self.results.hits.len();
        let label = if self.results.has_more {
            format!("First {count} matches")
        } else if count == 1 {
            "1 match".to_owned()
        } else {
            format!("{count} matches")
        };
        ui.label(muted(label).size(12.0));
        let destination = self.result_list(ui, workspace, current);
        if let Some(hit) = self.selected.map(|index| &self.results.hits[index]) {
            ui.separator();
            let reference = details(ui, workspace, current, hit);
            return destination.or(reference);
        }
        destination
    }

    fn result_list(
        &mut self,
        ui: &mut Ui,
        workspace: &Workspace,
        current: Option<&FunctionView>,
    ) -> Option<Location> {
        let mut target = None;
        let mut area = ScrollArea::vertical()
            .id_salt("binary-search-results")
            .auto_shrink([false, true])
            .max_height((ui.available_height() - 180.0).max(ROW_HEIGHT));
        if std::mem::take(&mut self.reset_scroll) {
            area = area.vertical_scroll_offset(0.0);
        }
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            area.show_rows(ui, ROW_HEIGHT, self.results.hits.len(), |ui, range| {
                for index in range {
                    let hit = &self.results.hits[index];
                    let destination = hit
                        .address
                        .and_then(|address| workspace.location(address, current));
                    let (rect, response) = ui.allocate_exact_size(
                        vec2(ui.available_width(), ROW_HEIGHT),
                        Sense::click(),
                    );
                    let selected = self.selected == Some(index);
                    if selected || response.hovered() || response.has_focus() {
                        ui.painter()
                            .rect_filled(rect, 4, if selected { SELECTED } else { HOVER });
                    }
                    let mut title = rect;
                    title.max.y = rect.top() + 25.0;
                    let mut subtitle = rect;
                    subtitle.min.y = rect.top() + 22.0;
                    subtitle.max.y -= 3.0;
                    views::cell(ui, title, 8.0, rect.width() - 16.0, &hit.text, TEXT, true);
                    let description = description(workspace, hit, destination);
                    views::cell(
                        ui,
                        subtitle,
                        8.0,
                        rect.width() - 16.0,
                        &description,
                        DIM,
                        false,
                    );
                    response.widget_info(|| {
                        egui::WidgetInfo::labeled(
                            egui::WidgetType::SelectableLabel,
                            true,
                            &hit.text,
                        )
                    });
                    if response
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(format!("{}\n{description}", hit.text))
                        .clicked()
                    {
                        self.selected = Some(index);
                        target = destination;
                    }
                }
            });
        });
        target
    }
}

fn category(kind: Option<Kind>) -> &'static str {
    match kind {
        None => "All categories",
        Some(Kind::String) => "Strings",
        Some(Kind::Import) => "Imports",
        Some(Kind::Export) => "Exports",
        Some(Kind::Instruction) => "Instructions",
    }
}

fn description(workspace: &Workspace, hit: &Hit, destination: Option<Location>) -> String {
    let mut label = match hit.kind {
        Kind::String => "String",
        Kind::Import => "Import",
        Kind::Export => "Export",
        Kind::Instruction => "Instruction",
    }
    .to_owned();
    if let Some(address) = hit.address {
        label.push_str(&format!(" · {address:#x}"));
    }
    if let Some(location) = destination {
        label.push_str(" · ");
        label.push_str(&workspace.report.functions[&location.function].name);
    } else if let Some(library) = &hit.library {
        label.push_str(" · ");
        label.push_str(library);
    }
    label
}

fn details(
    ui: &mut Ui,
    workspace: &Workspace,
    current: Option<&FunctionView>,
    hit: &Hit,
) -> Option<Location> {
    ui.horizontal(|ui| {
        if ui.button("Copy Text").clicked() {
            ui.ctx().copy_text(hit.text.clone());
        }
        if let Some(address) = hit.address {
            if ui.button("Copy Address").clicked() {
                ui.ctx().copy_text(format!("{address:#x}"));
            }
        }
    });
    let Some(address) = hit.address else {
        ui.label(muted("No address is available for this import.").size(12.0));
        return None;
    };
    let incoming = workspace.report.references_to(address);
    ui.label(muted(format!("Incoming references ({})", incoming.len())).size(12.0));
    let mut target = None;
    ScrollArea::vertical()
        .id_salt(("binary-search-references", address))
        .max_height(ui.available_height().max(0.0))
        .show_rows(ui, 24.0, incoming.len(), |ui, range| {
            for index in range {
                let source = incoming[index].source;
                let instruction = &workspace.report.instructions[&source];
                let response = ui.add(
                    Label::new(
                        RichText::new(format!("{source:#x}  {}", instruction.text))
                            .monospace()
                            .color(ACCENT)
                            .size(12.0),
                    )
                    .truncate()
                    .sense(Sense::click()),
                );
                if response
                    .on_hover_text(&instruction.text)
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .clicked()
                {
                    target = workspace.location(source, current);
                }
            }
        });
    target
}
