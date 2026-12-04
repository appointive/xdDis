use super::{
    model::{FunctionView, Location, Workspace},
    theme::*,
    views,
};
use eframe::egui::{
    self, ComboBox, Context, Key, Label, RichText, ScrollArea, Sense, SidePanel, TextEdit, Ui, vec2,
};
use std::sync::{Arc, mpsc};
use xddis::search::{Hit, Kind, Results};

const RESULT_LIMIT: usize = 500;
const ROW_HEIGHT: f32 = 43.0;

#[cfg(test)]
mod tests {
    use super::*;
    use xddis::image::{Image, Mode};

    #[test]
    fn a_new_search_supersedes_a_running_request() {
        let image = Image::raw(&[0x90, 0xc3], Mode::X64, 0x1000).unwrap();
        let workspace = Arc::new(Workspace::from_image("fixture.bin".into(), image).unwrap());
        let context = Context::default();
        let request = |query: &str| Request {
            query: query.to_owned(),
            kind: Some(Kind::Instruction),
        };
        let (sender, result) = mpsc::channel();
        let mut panel = SearchPanel {
            job: Some(SearchJob {
                request: request("nop"),
                result,
            }),
            ..SearchPanel::default()
        };
        panel.set_request(Some(request("ret")));
        panel.update_search(&context, &workspace);
        assert!(
            panel
                .job
                .as_ref()
                .is_some_and(|job| job.request == request("nop"))
        );
        sender
            .send(workspace.search.find(&workspace.report, "nop", None, 1))
            .unwrap();
        panel.update_search(&context, &workspace);
        assert!(panel.results.hits.is_empty());
        let job = panel.job.take().unwrap();
        assert!(job.request == request("ret"));
        let results = job
            .result
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();
        assert_eq!(results.hits.len(), 1);
        assert_eq!(results.hits[0].address, Some(0x1001));
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Request {
    query: String,
    kind: Option<Kind>,
}

struct SearchJob {
    request: Request,
    result: mpsc::Receiver<Results>,
}

#[derive(Default)]
pub struct SearchPanel {
    query: String,
    kind: Option<Kind>,
    results: Results,
    submitted: bool,
    selected: Option<usize>,
    focus: bool,
    reset_scroll: bool,
    pending: Option<Request>,
    job: Option<SearchJob>,
    error: Option<String>,
}

impl SearchPanel {
    pub fn is_running(&self) -> bool {
        self.pending.is_some() || self.job.is_some()
    }

    pub fn focus(&mut self) {
        self.focus = true;
    }

    pub fn show(
        &mut self,
        context: &Context,
        workspace: Option<&Arc<Workspace>>,
        current: Option<&FunctionView>,
    ) -> Option<Location> {
        SidePanel::left(super::session::SEARCH_PANEL)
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
        workspace: &Arc<Workspace>,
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
            let query = self.query.trim();
            self.set_request((!query.is_empty()).then(|| Request {
                query: query.to_owned(),
                kind: self.kind,
            }));
        } else if search.changed() {
            self.set_request(None);
        }
        self.update_search(ui.ctx(), workspace);
        if !self.submitted {
            ui.label(muted("Enter text to search the binary.").size(13.0));
            return None;
        }
        if self.pending.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(muted("Searching binary…").size(13.0));
            });
            return None;
        }
        if let Some(error) = &self.error {
            ui.label(muted(error).size(13.0));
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

    fn set_request(&mut self, request: Option<Request>) {
        self.submitted = request.is_some();
        self.pending = request;
        self.results = Results::default();
        self.selected = None;
        self.reset_scroll = true;
        self.error = None;
    }

    fn update_search(&mut self, context: &Context, workspace: &Arc<Workspace>) {
        if let Some(job) = &self.job {
            let finished = match job.result.try_recv() {
                Ok(results) => Ok(results),
                Err(mpsc::TryRecvError::Disconnected) => Err("Search was interrupted.".to_owned()),
                Err(mpsc::TryRecvError::Empty) => return,
            };
            // A new submission replaces any queued search while the worker is busy.
            if self.pending.as_ref() == Some(&job.request) {
                self.finish(finished);
            }
            self.job = None;
        }
        let Some(request) = self.pending.clone() else {
            return;
        };
        let (sender, result) = mpsc::channel();
        let workspace = Arc::clone(workspace);
        let context = context.clone();
        let criteria = request.clone();
        match std::thread::Builder::new()
            .name("xddis-search".into())
            .spawn(move || {
                let results = workspace.search.find(
                    &workspace.report,
                    &criteria.query,
                    criteria.kind,
                    RESULT_LIMIT,
                );
                if sender.send(results).is_ok() {
                    context.request_repaint();
                }
            }) {
            Ok(_) => self.job = Some(SearchJob { request, result }),
            Err(error) => self.finish(Err(format!("Could not start search. {error}"))),
        }
    }

    fn finish(&mut self, outcome: Result<Results, String>) {
        self.pending = None;
        match outcome {
            Ok(results) => self.results = results,
            Err(error) => self.error = Some(error),
        }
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
        if let Some(name) = workspace.function_name(location.function) {
            label.push_str(&name);
        }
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
