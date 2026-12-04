use super::{session::EditorPanels, theme::*, views};
use eframe::egui::{
    self, Align, Color32, Context, CursorIcon, Layout, Rect, Response, Sense, SidePanel, Stroke,
    StrokeKind, TopBottomPanel, Ui, ViewportCommand, pos2, vec2,
};

pub fn search_box(ui: &mut Ui, rect: Rect, text: &str) -> Response {
    let response = ui.interact(rect, ui.id().with("quick-open"), Sense::click());
    let painter = ui.painter();
    painter.rect_filled(rect, 6, if response.hovered() { HOVER } else { SURFACE });
    painter.rect_stroke(rect, 6, Stroke::new(1.0_f32, BORDER), StrokeKind::Inside);
    Icon::Search.paint(
        painter,
        pos2(rect.left() + 16.0, rect.center().y),
        13.0,
        MUTED,
    );
    views::cell(ui, rect, 31.0, rect.width() - 104.0, text, TEXT, false);

    let keys = Rect::from_center_size(pos2(rect.right() - 37.0, rect.center().y), vec2(59.0, 19.0));
    painter.rect_filled(keys, 4, HEADER);
    let shortcut = if cfg!(target_os = "macos") {
        "⌘ P"
    } else {
        "Ctrl+P"
    };
    painter.text(
        keys.center(),
        egui::Align2::CENTER_CENTER,
        shortcut,
        egui::FontId::monospace(11.0),
        MUTED,
    );
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Go to Function")
    });
    response
        .on_hover_text("Go to Function")
        .on_hover_cursor(CursorIcon::PointingHand)
}

pub fn activity(ui: &mut Ui, icon: Icon, label: &str, active: bool) -> Response {
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 43.0), Sense::click());
    let icon_rect = Rect::from_center_size(rect.center(), vec2(33.0, 33.0));
    if active || response.hovered() || response.has_focus() {
        ui.painter()
            .rect_filled(icon_rect, 6, if active { SELECTED } else { HOVER });
    }
    if active {
        let selection =
            Rect::from_center_size(pos2(rect.left() + 1.5, rect.center().y), vec2(2.0, 19.0));
        ui.painter().rect_filled(selection, 1, ACCENT);
    }
    let color = if active {
        ACCENT
    } else if ui.is_enabled() {
        MUTED
    } else {
        DIM.gamma_multiply(0.6)
    };
    icon.paint(ui.painter(), rect.center(), 18.0, color);
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), label)
    });
    response
        .on_hover_text(label)
        .on_hover_cursor(CursorIcon::PointingHand)
}

pub fn title_drag(ui: &mut Ui, rect: Rect) {
    if !cfg!(windows) {
        return;
    }
    let response = ui.interact(rect, ui.id().with("window-drag"), Sense::click_and_drag());
    if response.drag_started_by(egui::PointerButton::Primary) {
        ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag);
    } else if response.clicked() && repeated_click(&response) {
        let maximized = ui.input(|input| input.viewport().maximized.unwrap_or(false));
        ui.ctx()
            .send_viewport_cmd(ViewportCommand::Maximized(!maximized));
    }
}

pub fn window_buttons(ui: &mut Ui, rect: Rect) -> bool {
    if !cfg!(windows) {
        return false;
    }
    let mut close = false;
    ui.scope_builder(
        egui::UiBuilder::new()
            .max_rect(rect)
            .layout(Layout::right_to_left(Align::Center)),
        |ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            let maximized = ui.input(|input| input.viewport().maximized.unwrap_or(false));
            let (icon, label) = if maximized {
                (Icon::Restore, "Restore Window")
            } else {
                (Icon::Maximize, "Maximize Window")
            };
            for (icon, label, command) in [
                (Icon::Close, "Close Window", ViewportCommand::Close),
                (icon, label, ViewportCommand::Maximized(!maximized)),
                (
                    Icon::Minus,
                    "Minimize Window",
                    ViewportCommand::Minimized(true),
                ),
            ] {
                let (button, response) = ui.allocate_exact_size(vec2(36.0, 29.0), Sense::click());
                if response.hovered() || response.has_focus() {
                    let fill = if matches!(command, ViewportCommand::Close) {
                        Color32::from_rgb(129, 46, 56)
                    } else {
                        HOVER
                    };
                    ui.painter().rect_filled(button, 4, fill);
                }
                icon.paint(ui.painter(), button.center(), 14.0, MUTED);
                response.widget_info(|| {
                    egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label)
                });
                if response.on_hover_text(label).clicked() {
                    if matches!(command, ViewportCommand::Close) {
                        close = true;
                    } else {
                        ui.ctx().send_viewport_cmd(command);
                    }
                }
            }
        },
    );
    close
}

pub fn resize(context: &Context) {
    if !cfg!(windows) {
        return;
    }
    use egui::ResizeDirection::*;
    let (pointer, pressed, maximized) = context.input(|input| {
        (
            input.pointer.hover_pos(),
            input.pointer.primary_pressed(),
            input.viewport().maximized.unwrap_or(false),
        )
    });
    let Some(pointer) = pointer.filter(|_| !maximized) else {
        return;
    };
    let screen = context.screen_rect();
    const EDGE: f32 = 5.0;
    let x = if pointer.x < screen.left() + EDGE {
        -1
    } else if pointer.x >= screen.right() - EDGE {
        1
    } else {
        0
    };
    let y = if pointer.y < screen.top() + EDGE {
        -1
    } else if pointer.y >= screen.bottom() - EDGE {
        1
    } else {
        0
    };
    let (direction, cursor) = match (x, y) {
        (-1, -1) => (NorthWest, CursorIcon::ResizeNwSe),
        (1, 1) => (SouthEast, CursorIcon::ResizeNwSe),
        (1, -1) => (NorthEast, CursorIcon::ResizeNeSw),
        (-1, 1) => (SouthWest, CursorIcon::ResizeNeSw),
        (0, -1) => (North, CursorIcon::ResizeVertical),
        (0, 1) => (South, CursorIcon::ResizeVertical),
        (-1, 0) => (West, CursorIcon::ResizeHorizontal),
        (1, 0) => (East, CursorIcon::ResizeHorizontal),
        _ => return,
    };
    context.set_cursor_icon(cursor);
    if pressed {
        context.send_viewport_cmd(ViewportCommand::BeginResize(direction));
    }
}
pub fn file_name(path: &std::path::Path) -> String {
    path.file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy()
        .into_owned()
}

pub fn split<L, R>(
    ui: &mut Ui,
    panels: EditorPanels,
    disassembly: impl FnOnce(&mut Ui) -> L,
    pseudocode: impl FnOnce(&mut Ui) -> R,
) -> (L, R) {
    let width = ui.available_width();
    let left = if width >= 620.0 {
        SidePanel::left(panels.split)
            .resizable(true)
            .default_width(width * 0.50)
            .width_range(276.0..=(width - 300.0))
            .frame(panel(HEADER, 8, 6))
            .show_inside(ui, disassembly)
            .inner
    } else {
        let height = ui.available_height();
        TopBottomPanel::top(panels.stacked)
            .resizable(true)
            .default_height(height * 0.48)
            .height_range(115.0..=(height - 135.0).max(115.0))
            .frame(panel(HEADER, 8, 6))
            .show_inside(ui, disassembly)
            .inner
    };
    let right = panel(BACKGROUND, 8, 6).show(ui, pseudocode).inner;
    (left, right)
}

#[derive(Default)]
pub enum WelcomeAction {
    #[default]
    None,
    Open,
    Plugins,
}

pub fn welcome(ui: &mut Ui, loading: bool) -> WelcomeAction {
    if loading {
        ui.add_space((ui.available_height() * 0.32).clamp(16.0, 155.0));
        ui.vertical_centered(|ui| {
            ui.spinner();
            ui.heading("Analyzing binary…");
            ui.label(muted("The workspace will open when analysis is ready."));
        });
        return WelcomeAction::None;
    }
    let mut action = WelcomeAction::None;
    ui.add_space((ui.available_height() * 0.20).clamp(16.0, 115.0));
    ui.vertical_centered(|ui| {
        let width = ui.available_width().min(570.0);
        ui.allocate_ui_with_layout(vec2(width, 0.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(width);
            panel(HEADER, 22, 19)
                .corner_radius(10)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let (rect, _) = ui.allocate_exact_size(vec2(49.0, 49.0), Sense::hover());
                    ui.painter().rect_filled(rect, 10, SELECTED);
                    Icon::Brand.paint(ui.painter(), rect.center(), 28.0, ACCENT);
                    ui.add_space(9.0);
                    ui.heading(eframe::egui::RichText::new("Binary Analysis").size(31.0));
                    ui.label(muted(
                        "Open or drop a PE, ELF, or Mach-O binary to inspect its code.",
                    ));
                    ui.add_space(12.0);
                    ui.horizontal_wrapped(|ui| {
                        if button(ui, "Open Binary", Icon::Folder, true).clicked() {
                            action = WelcomeAction::Open;
                        }
                        if button(ui, "Browse Plugins", Icon::Plugin, false).clicked() {
                            action = WelcomeAction::Plugins;
                        }
                    });
                    ui.add_space(9.0);
                    ui.label(mono("x86  /  x86-64  /  AArch64  /  RISC-V 32 & 64", DIM).size(12.0));
                });
            ui.add_space(10.0);
            for (name, shortcut) in [
                ("Go to Function", "Ctrl+P"),
                ("Search Binary", "Ctrl+Shift+F"),
                ("Command Palette", "Ctrl+Shift+P"),
            ] {
                ui.horizontal(|ui| {
                    ui.label(muted(name).size(13.0));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(mono(shortcut, DIM).size(12.0));
                    });
                });
            }
        });
    });
    action
}
