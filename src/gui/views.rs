use super::{
    model::{FunctionView, Location, Workspace},
    theme::*,
};
use eframe::egui::{
    self, Color32, FontId, Rect, Response, ScrollArea, Sense, Stroke, Ui, pos2, vec2,
};
use serde::{Deserialize, Serialize};
use xddis::analysis::{Reference, ReferenceKind};

const ROW_HEIGHT: f32 = 29.0;

#[derive(Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    #[default]
    Function,
    Instruction,
}

#[derive(Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Incoming,
    #[default]
    Outgoing,
}

pub fn references(
    ui: &mut Ui,
    workspace: &Workspace,
    view: &FunctionView,
    location: Location,
    scope: &mut Scope,
    direction: &mut Direction,
) -> Option<Location> {
    ui.horizontal(|ui| {
        ui.label(muted("Scope"));
        ui.selectable_value(scope, Scope::Function, "Function");
        ui.selectable_value(scope, Scope::Instruction, "Instruction");
        let address = match scope {
            Scope::Function => location.function,
            Scope::Instruction => location.address,
        };
        ui.label(mono(format!("{address:#x}"), ACCENT).size(13.0));
    });
    let (target, outgoing) = match scope {
        Scope::Function => (location.function, view.outgoing.as_slice()),
        Scope::Instruction => (
            location.address,
            workspace.references_from_instruction(location.address),
        ),
    };
    let incoming = workspace.report.references_to(target);
    ui.horizontal(|ui| {
        ui.selectable_value(
            direction,
            Direction::Incoming,
            format!("Incoming  {}", incoming.len()),
        );
        ui.selectable_value(
            direction,
            Direction::Outgoing,
            format!("Outgoing  {}", outgoing.len()),
        );
    });
    ui.add_space(5.0);
    let count = match direction {
        Direction::Incoming => incoming.len(),
        Direction::Outgoing => outgoing.len(),
    };
    if count == 0 {
        let detail = match direction {
            Direction::Incoming => {
                "No analyzed calls, jumps, or memory accesses target this address."
            }
            Direction::Outgoing => {
                "No analyzed calls, jumps, or memory accesses originate from this selection."
            }
        };
        centered_text(ui, "No references", detail);
        return None;
    }
    table_header(
        ui,
        &[
            (14.0, "Source"),
            (166.0, "Type"),
            (258.0, "Target"),
            (414.0, "Source Instruction"),
        ],
    );
    let mut selection = None;
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .id_salt((
                "refs",
                view.entry,
                target,
                *scope == Scope::Instruction,
                *direction == Direction::Incoming,
            ))
            .show_rows(ui, ROW_HEIGHT, count, |ui, range| {
                for index in range {
                    let reference = match direction {
                        Direction::Incoming => &incoming[index],
                        Direction::Outgoing => workspace.reference(outgoing[index]),
                    };
                    selection = reference_row(ui, workspace, view, index, reference).or(selection);
                }
            });
    });
    selection
}

fn reference_row(
    ui: &mut Ui,
    workspace: &Workspace,
    view: &FunctionView,
    index: usize,
    reference: &Reference,
) -> Option<Location> {
    let (rect, response) = row(ui, Sense::hover());
    row_fill(ui, rect, &response, index, false);
    let (kind, color) = match reference.kind {
        ReferenceKind::Call => ("Call", ACCENT),
        ReferenceKind::Branch => ("Branch", BLUE),
        ReferenceKind::Memory => ("Memory", AMBER),
        ReferenceKind::Import => ("Import", ACCENT),
        ReferenceKind::Callback => ("Callback", ACCENT),
        ReferenceKind::CallCandidate => ("Candidate", ACCENT),
    };
    cell(ui, rect, 166.0, 89.0, kind, color, false);
    let text = &workspace.report.instructions[&reference.source].text;
    cell(ui, rect, 414.0, rect.width() - 424.0, text, TEXT, true);
    response.on_hover_text(text);
    let source = address_link(
        ui,
        rect,
        (index, false),
        14.0,
        reference.source,
        workspace,
        view,
    );
    let target = address_link(
        ui,
        rect,
        (index, true),
        258.0,
        reference.target,
        workspace,
        view,
    );
    source.or(target)
}

fn address_link(
    ui: &mut Ui,
    row: Rect,
    key: (usize, bool),
    x: f32,
    address: u64,
    workspace: &Workspace,
    view: &FunctionView,
) -> Option<Location> {
    let destination = workspace.location(address, Some(view));
    let label = format!("{address:#018x}");
    let hitbox = Rect::from_min_size(row.left_top() + vec2(x, 0.0), vec2(140.0, row.height()));
    let response = ui.interact(hitbox, ui.id().with(key), Sense::click());
    let color = match (destination, response.hovered()) {
        (Some(_), true) => TEXT,
        (Some(_), false) => ACCENT,
        (None, _) => MUTED,
    };
    cell(ui, row, x, 144.0, &label, color, true);
    response.context_menu(|ui| {
        if ui.button("Copy Address").clicked() {
            ui.ctx().copy_text(format!("{address:#x}"));
            ui.close_menu();
        }
    });
    if let Some(destination) = destination {
        response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &label));
        let response = response
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text("Show this address");
        return response.clicked().then_some(destination);
    }
    response.on_hover_text("Address outside analyzed code");
    None
}

fn table_header(ui: &mut Ui, columns: &[(f32, &str)]) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 31.0), Sense::hover());
    ui.painter().rect_filled(rect, 5, SURFACE);
    for &(x, label) in columns {
        cell(ui, rect, x, rect.width() - x - 8.0, label, MUTED, false);
    }
    ui.add_space(4.0);
}

fn row(ui: &mut Ui, sense: Sense) -> (Rect, Response) {
    ui.allocate_exact_size(vec2(ui.available_width(), ROW_HEIGHT), sense)
}

fn row_fill(ui: &Ui, rect: Rect, response: &Response, index: usize, selected: bool) {
    let fill = if selected {
        SELECTED
    } else if response.hovered() {
        HOVER
    } else if index % 2 == 0 {
        SIDEBAR
    } else {
        BACKGROUND
    };
    ui.painter().rect_filled(rect, 3, fill);
    if selected {
        ui.painter().line_segment(
            [
                rect.left_top() + vec2(1.0, 4.0),
                rect.left_bottom() + vec2(1.0, -4.0),
            ],
            Stroke::new(2.0_f32, ACCENT),
        );
    }
}

pub fn cell(ui: &Ui, row: Rect, x: f32, width: f32, text: &str, color: Color32, monospace: bool) {
    if width <= 0.0 {
        return;
    }
    let rect = Rect::from_min_size(pos2(row.left() + x, row.top()), vec2(width, row.height()));
    let font = if monospace {
        FontId::monospace(14.0)
    } else {
        FontId::proportional(14.0)
    };
    let painter = ui.painter().with_clip_rect(rect);
    let galley = painter.layout(text.to_owned(), font, color, f32::INFINITY);
    painter.galley(
        pos2(rect.left(), rect.center().y - galley.size().y / 2.0),
        galley,
        color,
    );
}
