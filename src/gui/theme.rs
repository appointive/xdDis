use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Frame, Margin, Painter, Pos2, Rect, Response,
    RichText, Sense, Shape, Stroke, StrokeKind, Ui, pos2, vec2,
};

pub const BACKGROUND: Color32 = Color32::from_rgb(24, 24, 25);

pub fn brand_icon() -> egui::IconData {
    eframe::icon_data::from_png_bytes(include_bytes!("../../assets/xddis-icon.png"))
        .expect("embedded xdDis icon is a valid PNG")
}

fn brand_texture(context: &egui::Context) -> egui::TextureHandle {
    let key = egui::Id::new("xddis-brand-texture");
    if let Some(texture) = context.data(|data| data.get_temp(key)) {
        return texture;
    }
    let icon = brand_icon();
    let image = egui::ColorImage::from_rgba_unmultiplied(
        [icon.width as usize, icon.height as usize],
        &icon.rgba,
    );
    let texture = context.load_texture("xdDis logo", image, egui::TextureOptions::LINEAR);
    context.data_mut(|data| data.insert_temp(key, texture.clone()));
    texture
}
pub const HEADER: Color32 = Color32::from_rgb(29, 29, 31);
pub const SIDEBAR: Color32 = Color32::from_rgb(27, 27, 29);
pub const RAIL: Color32 = Color32::from_rgb(21, 21, 23);
pub const SURFACE: Color32 = Color32::from_rgb(37, 37, 40);
pub const HOVER: Color32 = Color32::from_rgb(46, 46, 50);
pub const SELECTED: Color32 = Color32::from_rgb(49, 45, 63);
pub const BORDER: Color32 = Color32::from_rgb(50, 50, 54);
pub const GRID: Color32 = Color32::from_rgb(49, 49, 54);
pub const TEXT: Color32 = Color32::from_rgb(231, 230, 233);
pub const MUTED: Color32 = Color32::from_rgb(177, 175, 183);
pub const DIM: Color32 = Color32::from_rgb(140, 139, 149);
pub const ACCENT: Color32 = Color32::from_rgb(202, 185, 244);
pub const BLUE: Color32 = Color32::from_rgb(144, 181, 239);
pub const GREEN: Color32 = Color32::from_rgb(147, 216, 176);
pub const LAVENDER: Color32 = Color32::from_rgb(200, 174, 237);
pub const AMBER: Color32 = Color32::from_rgb(235, 189, 136);
pub const REJECT: Color32 = Color32::from_rgb(249, 158, 163);

pub fn install(context: &eframe::CreationContext<'_>) {
    let mut fonts = egui::FontDefinitions::default();
    if let Some(windows) = std::env::var_os("WINDIR") {
        let directory = std::path::PathBuf::from(windows).join("Fonts");
        for (name, file, family) in [
            ("System UI", "segoeui.ttf", egui::FontFamily::Proportional),
            ("System Mono", "consola.ttf", egui::FontFamily::Monospace),
        ] {
            if let Ok(bytes) = std::fs::read(directory.join(file)) {
                fonts
                    .font_data
                    .insert(name.into(), egui::FontData::from_owned(bytes).into());
                fonts
                    .families
                    .entry(family)
                    .or_default()
                    .insert(0, name.into());
            }
        }
    }
    context.egui_ctx.set_fonts(fonts);

    let mut style = (*context.egui_ctx.style()).clone();
    style.spacing.item_spacing = vec2(8.0, 6.0);
    style.spacing.button_padding = vec2(10.0, 5.0);
    style.spacing.interact_size.y = 27.0;
    style.spacing.scroll.bar_width = 6.0;
    style
        .text_styles
        .insert(egui::TextStyle::Body, FontId::proportional(14.0));
    style
        .text_styles
        .insert(egui::TextStyle::Button, FontId::proportional(14.0));
    style
        .text_styles
        .insert(egui::TextStyle::Monospace, FontId::monospace(14.0));

    let mut visuals = egui::Visuals::dark();
    visuals.override_text_color = Some(TEXT);
    visuals.panel_fill = BACKGROUND;
    visuals.window_fill = HEADER;
    visuals.extreme_bg_color = BACKGROUND;
    visuals.faint_bg_color = SIDEBAR;
    visuals.selection.bg_fill = SELECTED;
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.noninteractive.bg_fill = SURFACE;
    visuals.widgets.inactive.bg_fill = SURFACE;
    visuals.widgets.inactive.weak_bg_fill = SURFACE;
    visuals.widgets.hovered.weak_bg_fill = HOVER;
    visuals.widgets.hovered.bg_fill = HOVER;
    visuals.widgets.active.weak_bg_fill = SELECTED;
    visuals.widgets.active.bg_fill = SELECTED;
    style.visuals = visuals;
    context.egui_ctx.set_style(style);
}

pub fn panel(fill: Color32, x: i8, y: i8) -> Frame {
    Frame::new()
        .fill(fill)
        .inner_margin(Margin::symmetric(x, y))
}

pub fn mono(text: impl Into<String>, color: Color32) -> RichText {
    RichText::new(text).monospace().color(color)
}

pub fn muted(text: impl Into<String>) -> RichText {
    RichText::new(text).color(MUTED)
}

#[derive(Clone, Copy)]
pub enum Icon {
    Brand,
    Sidebar,
    File,
    Symbol,
    ChevronDown,
    Commands,
    Folder,
    Bookmark,
    Pin,
    Search,
    Code,
    Braces,
    Copy,
    Graph,
    References,
    Split,
    Plugin,
    Play,
    Left,
    Right,
    Minus,
    Plus,
    Fit,
    Maximize,
    Restore,
    Close,
    Check,
}

impl Icon {
    pub fn paint(self, painter: &Painter, center: Pos2, size: f32, color: Color32) {
        let point = |x: f32, y: f32| center + vec2(x * size, y * size);
        let stroke = Stroke::new((size / 10.0).clamp(1.25, 2.6), color);
        let line = |points: &[(f32, f32)]| {
            painter.add(Shape::line(
                points.iter().map(|&(x, y)| point(x, y)).collect(),
                stroke,
            ));
        };
        match self {
            Self::Brand => {
                painter.image(
                    brand_texture(painter.ctx()).id(),
                    Rect::from_center_size(center, vec2(size, size)),
                    Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
                    Color32::WHITE,
                );
            }
            Self::Folder => {
                line(&[
                    (-0.45, 0.31),
                    (-0.45, -0.32),
                    (-0.11, -0.32),
                    (0.0, -0.18),
                    (0.41, -0.18),
                    (0.41, 0.31),
                    (-0.45, 0.31),
                ]);
                line(&[(-0.43, 0.02), (0.36, 0.02)]);
            }
            Self::File => {
                line(&[
                    (-0.34, -0.45),
                    (0.08, -0.45),
                    (0.34, -0.19),
                    (0.34, 0.45),
                    (-0.34, 0.45),
                    (-0.34, -0.45),
                ]);
                line(&[(0.08, -0.45), (0.08, -0.19), (0.34, -0.19)]);
            }
            Self::Symbol => {
                line(&[
                    (-0.42, 0.0),
                    (0.0, -0.42),
                    (0.42, 0.0),
                    (0.0, 0.42),
                    (-0.42, 0.0),
                ]);
                painter.circle_filled(center, (size * 0.085).max(1.0), color);
            }
            Self::ChevronDown => line(&[(-0.30, -0.14), (0.0, 0.17), (0.30, -0.14)]),
            Self::Commands => {
                line(&[(-0.36, -0.23), (-0.10, 0.0), (-0.36, 0.23)]);
                line(&[(0.07, 0.24), (0.38, 0.24)]);
            }
            Self::Sidebar => {
                painter.rect_stroke(
                    Rect::from_min_max(point(-0.46, -0.35), point(0.46, 0.35)),
                    2,
                    stroke,
                    StrokeKind::Inside,
                );
                line(&[(-0.14, -0.33), (-0.14, 0.33)]);
            }
            Self::Search => {
                painter.circle_stroke(point(-0.1, -0.1), size * 0.29, stroke);
                line(&[(0.13, 0.13), (0.39, 0.39)]);
            }
            Self::Code => {
                line(&[(-0.22, -0.28), (-0.46, 0.0), (-0.22, 0.28)]);
                line(&[(0.22, -0.28), (0.46, 0.0), (0.22, 0.28)]);
                line(&[(0.10, -0.35), (-0.10, 0.35)]);
            }
            Self::Braces => {
                for side in [-1.0, 1.0] {
                    line(&[
                        (0.20 * side, -0.43),
                        (0.33 * side, -0.43),
                        (0.33 * side, -0.12),
                        (0.46 * side, 0.0),
                        (0.33 * side, 0.12),
                        (0.33 * side, 0.43),
                        (0.20 * side, 0.43),
                    ]);
                }
            }
            Self::Copy => {
                painter.rect_stroke(
                    Rect::from_center_size(point(0.08, 0.09), vec2(size * 0.63, size * 0.66)),
                    2,
                    stroke,
                    StrokeKind::Inside,
                );
                line(&[(-0.39, 0.19), (-0.39, -0.39), (0.19, -0.39)]);
            }
            Self::Graph => {
                line(&[(0.0, -0.14), (0.0, 0.06), (-0.30, 0.06), (-0.30, 0.20)]);
                line(&[(0.0, 0.06), (0.30, 0.06), (0.30, 0.20)]);
                for (x, y) in [(0.0, -0.29), (-0.3, 0.33), (0.3, 0.33)] {
                    painter.rect_stroke(
                        Rect::from_center_size(point(x, y), vec2(size * 0.33, size * 0.24)),
                        CornerRadius::same(2),
                        stroke,
                        StrokeKind::Inside,
                    );
                }
            }
            Self::References => {
                line(&[(-0.46, -0.17), (0.45, -0.17), (0.23, -0.39)]);
                line(&[(0.46, 0.17), (-0.45, 0.17), (-0.23, 0.39)]);
            }
            Self::Split => {
                painter.rect_stroke(
                    Rect::from_center_size(center, vec2(size * 0.9, size * 0.73)),
                    2,
                    stroke,
                    StrokeKind::Inside,
                );
                line(&[(0.0, -0.32), (0.0, 0.32)]);
            }
            Self::Plugin => {
                line(&[
                    (-0.31, -0.03),
                    (-0.31, 0.12),
                    (-0.17, 0.26),
                    (0.17, 0.26),
                    (0.31, 0.12),
                    (0.31, -0.03),
                    (-0.38, -0.03),
                ]);
                line(&[(-0.15, -0.05), (-0.15, -0.34)]);
                line(&[(0.15, -0.05), (0.15, -0.34)]);
                line(&[(0.0, 0.27), (0.0, 0.45)]);
            }
            Self::Play => line(&[(-0.23, -0.32), (0.32, 0.0), (-0.23, 0.32), (-0.23, -0.32)]),
            Self::Left => line(&[(0.18, -0.35), (-0.19, 0.0), (0.18, 0.35)]),
            Self::Right => line(&[(-0.18, -0.35), (0.19, 0.0), (-0.18, 0.35)]),
            Self::Minus => line(&[(-0.34, 0.0), (0.34, 0.0)]),
            Self::Plus => {
                line(&[(-0.34, 0.0), (0.34, 0.0)]);
                line(&[(0.0, -0.34), (0.0, 0.34)]);
            }
            Self::Fit => {
                for (x, y) in [(-1.0, -1.0), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
                    line(&[
                        (0.19 * x, 0.42 * y),
                        (0.42 * x, 0.42 * y),
                        (0.42 * x, 0.19 * y),
                    ]);
                }
            }
            Self::Maximize => {
                painter.rect_stroke(
                    Rect::from_center_size(center, vec2(size * 0.70, size * 0.70)),
                    1,
                    stroke,
                    StrokeKind::Inside,
                );
            }
            Self::Restore => {
                line(&[(-0.10, -0.34), (0.35, -0.34), (0.35, 0.10)]);
                painter.rect_stroke(
                    Rect::from_min_max(point(-0.34, -0.10), point(0.10, 0.34)),
                    1,
                    stroke,
                    StrokeKind::Inside,
                );
            }
            Self::Close => {
                line(&[(-0.30, -0.30), (0.30, 0.30)]);
                line(&[(-0.30, 0.30), (0.30, -0.30)]);
            }
            Self::Check => line(&[(-0.38, 0.02), (-0.10, 0.29), (0.38, -0.32)]),
            Self::Bookmark => line(&[
                (-0.30, 0.38),
                (-0.30, -0.38),
                (0.30, -0.38),
                (0.30, 0.38),
                (0.0, 0.13),
                (-0.30, 0.38),
            ]),
            Self::Pin => {
                line(&[(-0.25, -0.36), (0.25, -0.36)]);
                line(&[
                    (-0.16, -0.36),
                    (-0.16, -0.04),
                    (-0.29, 0.13),
                    (0.29, 0.13),
                    (0.16, -0.04),
                    (0.16, -0.36),
                ]);
                line(&[(0.0, 0.13), (0.0, 0.40)]);
            }
        }
    }
}

pub fn button(ui: &mut Ui, label: &str, icon: Icon, primary: bool) -> Response {
    labeled_button(ui, label, icon, primary, 34.0, 14.0)
}

pub fn compact_button(ui: &mut Ui, label: &str, icon: Icon) -> Response {
    labeled_button(ui, label, icon, false, 26.0, 12.0)
}

fn labeled_button(
    ui: &mut Ui,
    label: &str,
    icon: Icon,
    primary: bool,
    height: f32,
    font_size: f32,
) -> Response {
    let visual = if !ui.is_enabled() {
        DIM
    } else if primary {
        BACKGROUND
    } else {
        TEXT
    };
    let galley =
        ui.painter()
            .layout_no_wrap(label.to_owned(), FontId::proportional(font_size), visual);
    let (rect, response) =
        ui.allocate_exact_size(vec2(galley.size().x + 40.0, height), Sense::click());
    let fill = match (
        primary,
        response.is_pointer_button_down_on(),
        response.hovered(),
    ) {
        (true, true, _) => Color32::from_rgb(184, 165, 235),
        (true, false, true) => Color32::from_rgb(224, 210, 255),
        (true, false, false) => ACCENT,
        (false, true, _) => SELECTED,
        (false, false, true) => HOVER,
        (false, false, false) => SURFACE,
    };
    ui.painter()
        .rect_filled(rect, 6, if ui.is_enabled() { fill } else { HEADER });
    control_outline(ui, rect, &response, if primary { fill } else { BORDER });
    icon.paint(
        ui.painter(),
        pos2(rect.left() + 15.0, rect.center().y),
        font_size,
        visual,
    );
    ui.painter().galley(
        pos2(rect.left() + 27.0, rect.center().y - galley.size().y / 2.0),
        galley,
        visual,
    );
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), label)
    });
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub fn icon_button(ui: &mut Ui, icon: Icon, label: &str) -> Response {
    let (rect, response) = ui.allocate_exact_size(vec2(30.0, 30.0), Sense::click());
    let color = if ui.is_enabled() { TEXT } else { DIM };
    if response.is_pointer_button_down_on() {
        ui.painter().rect_filled(rect, 6, SELECTED);
    } else if response.hovered() || response.has_focus() {
        ui.painter().rect_filled(rect, 6, HOVER);
    }
    if response.has_focus() {
        control_outline(ui, rect, &response, BORDER);
    }
    icon.paint(ui.painter(), rect.center(), 13.0, color);
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), label)
    });
    response
        .on_hover_text(label)
        .on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub fn control_outline(ui: &Ui, rect: Rect, response: &Response, border: Color32) {
    let color = if response.has_focus() { ACCENT } else { border };
    ui.painter()
        .rect_stroke(rect, 6, Stroke::new(1.0_f32, color), StrokeKind::Inside);
}

pub fn repeated_click(response: &Response) -> bool {
    let Some(position) = response.interact_pointer_pos() else {
        return false;
    };
    let key = egui::Id::new("xddis-navigation-click");
    let previous = response.ctx.data_mut(|data| {
        let previous = data.get_temp::<(egui::Id, Pos2)>(key);
        data.insert_temp(key, (response.id, position));
        previous
    });
    // egui counts clicks across widgets. A navigation gesture belongs to one
    // row or block even immediately after switching tabs or selecting a widget.
    previous.is_some_and(|(id, point)| id == response.id && point.distance(position) <= 6.0)
        && (response.double_clicked() || response.triple_clicked())
}

pub fn centered_text(ui: &mut Ui, title: &str, detail: &str) {
    let center = ui.available_rect_before_wrap().center();
    ui.allocate_space(ui.available_size());
    ui.painter().text(
        center - vec2(0.0, 12.0),
        Align2::CENTER_CENTER,
        title,
        FontId::proportional(18.0),
        TEXT,
    );
    ui.painter().text(
        center + vec2(0.0, 18.0),
        Align2::CENTER_CENTER,
        detail,
        FontId::proportional(14.0),
        MUTED,
    );
}
