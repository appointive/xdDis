use super::{
    model::{FunctionView, Workspace},
    theme::*,
};
use eframe::egui::{
    self, Align, Align2, Color32, FontId, Layout, Painter, Pos2, Rect, Sense, Shape, Stroke,
    StrokeKind, Ui, Vec2, epaint::CubicBezierShape, pos2, vec2,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque, btree_map::Entry};
use xddis::analysis::EdgeKind;

const NODE_WIDTH: f32 = 292.0;
const NODE_HEIGHT: f32 = 112.0;
const COLUMN: f32 = NODE_WIDTH + 52.0;
const LAYER: f32 = NODE_HEIGHT + 66.0;
const MIN_ZOOM: f32 = 0.008;
const MAX_ZOOM: f32 = 2.4;

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct GraphViewport {
    pub zoom: f32,
    /// Pan relative to the center of the canvas, in egui points.
    pub offset: [f32; 2],
}

impl GraphViewport {
    pub fn is_valid(self) -> bool {
        (MIN_ZOOM..=MAX_ZOOM).contains(&self.zoom)
            && self
                .offset
                .into_iter()
                .all(|coordinate| coordinate.abs() <= 1.0e9)
    }
}

pub enum Action {
    Select { address: u64, open_assembly: bool },
    AddFavorite(u64),
    ShowCallTargets(u64),
}

struct Node {
    address: u64,
    rect: Rect,
    internal: bool,
}

struct Connection {
    source: usize,
    target: usize,
    kind: EdgeKind,
}

pub struct Graph {
    nodes: Vec<Node>,
    connections: Vec<Connection>,
    bounds: Rect,
    zoom: f32,
    offset: Vec2,
    needs_fit: bool,
}

impl Graph {
    pub fn new(workspace: &Workspace, view: &FunctionView) -> Self {
        let mut nodes = Vec::new();
        let mut connections = Vec::new();
        let mut bounds = Rect::NOTHING;
        if view.blocks.contains(&view.entry) {
            let mut rows = BTreeMap::<usize, Vec<u64>>::new();
            let mut depths = BTreeMap::new();
            let mut queue = VecDeque::new();
            for root in std::iter::once(view.entry).chain(view.blocks.iter().copied()) {
                let Entry::Vacant(entry) = depths.entry(root) else {
                    continue;
                };
                let depth = rows.last_key_value().map_or(0, |(&last, _)| last + 2);
                entry.insert(depth);
                queue.push_back((root, depth));
                while let Some((address, depth)) = queue.pop_front() {
                    rows.entry(depth).or_default().push(address);
                    if !view.blocks.contains(&address) {
                        continue;
                    }
                    for edge in workspace.report.blocks[&address].successors.iter().rev() {
                        if let Entry::Vacant(entry) = depths.entry(edge.target) {
                            entry.insert(depth + 1);
                            queue.push_back((edge.target, depth + 1));
                        }
                    }
                }
            }
            let mut indices = BTreeMap::new();
            for (depth, row) in rows {
                let midpoint = (row.len() - 1) as f32 / 2.0;
                for (column, address) in row.into_iter().enumerate() {
                    let internal = view.blocks.contains(&address);
                    let size = if internal {
                        vec2(NODE_WIDTH, NODE_HEIGHT)
                    } else {
                        vec2(216.0, 58.0)
                    };
                    let center = pos2((column as f32 - midpoint) * COLUMN, depth as f32 * LAYER);
                    let rect = Rect::from_center_size(center, size);
                    bounds = bounds.union(rect);
                    indices.insert(address, nodes.len());
                    nodes.push(Node {
                        address,
                        rect,
                        internal,
                    });
                }
            }
            for &source in &view.blocks {
                for edge in &workspace.report.blocks[&source].successors {
                    connections.push(Connection {
                        source: indices[&source],
                        target: indices[&edge.target],
                        kind: edge.kind,
                    });
                }
            }
        }
        Self {
            nodes,
            connections,
            bounds: bounds.expand(36.0),
            zoom: 1.0,
            offset: Vec2::ZERO,
            needs_fit: true,
        }
    }

    pub fn viewport(&self) -> Option<GraphViewport> {
        (!self.needs_fit && !self.nodes.is_empty()).then_some(GraphViewport {
            zoom: self.zoom,
            offset: self.offset.into(),
        })
    }

    pub fn restore_viewport(&mut self, viewport: GraphViewport) {
        if viewport.is_valid() {
            self.zoom = viewport.zoom;
            self.offset = viewport.offset.into();
            self.needs_fit = false;
        }
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        workspace: &Workspace,
        root: u64,
        selected_block: Option<u64>,
    ) -> Option<Action> {
        if self.nodes.is_empty() {
            centered_text(
                ui,
                "Graph unavailable",
                "This function has no decoded blocks.",
            );
            return None;
        }
        let mut zoom_step = 1.0;
        ui.horizontal(|ui| {
            legend(ui, GREEN, "Taken Branch");
            legend(ui, AMBER, "Not-Taken Branch");
            legend(ui, BLUE, "Jump or Fallthrough");
            if self
                .connections
                .iter()
                .any(|edge| edge.kind == EdgeKind::Case)
            {
                legend(ui, ACCENT, "Switch Case");
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if icon_button(ui, Icon::Fit, "Fit Graph to Window").clicked() {
                    self.needs_fit = true;
                }
                if icon_button(ui, Icon::Plus, "Zoom In").clicked() {
                    zoom_step = 1.25;
                }
                if icon_button(ui, Icon::Minus, "Zoom Out").clicked() {
                    zoom_step = 0.8;
                }
                ui.label(mono(format!("{:.0} %", self.zoom * 100.0), MUTED).size(12.0));
            });
        });
        ui.add_space(8.0);

        let (response, painter) = ui.allocate_painter(ui.available_size(), Sense::drag());
        let canvas = response.rect;
        let painter = painter.with_clip_rect(canvas);
        let minimap = (self.nodes.len() > 1 && canvas.width() >= 360.0 && canvas.height() >= 240.0)
            .then(|| {
                Rect::from_min_size(
                    canvas.right_bottom() - vec2(165.0, 115.0),
                    vec2(152.0, 102.0),
                )
            });
        if self.needs_fit {
            self.zoom = ((canvas.width() - 40.0) / self.bounds.width())
                .min((canvas.height() - 40.0) / self.bounds.height())
                .clamp(MIN_ZOOM, 1.12);
            self.offset = -(self.bounds.center().to_vec2() * self.zoom);
            self.needs_fit = false;
        }
        if response.dragged() {
            self.offset += response.drag_delta();
        }
        if zoom_step != 1.0 {
            self.zoom_at(zoom_step, Vec2::ZERO);
        }
        let (pointer, wheel) =
            ui.input(|input| (input.pointer.hover_pos(), input.raw_scroll_delta.y));
        if let Some(pointer) = pointer.filter(|&pointer| wheel != 0.0 && canvas.contains(pointer)) {
            self.zoom_at((wheel * 0.002).exp(), pointer - canvas.center());
        }
        let cursor = if response.dragged() {
            egui::CursorIcon::Grabbing
        } else {
            egui::CursorIcon::Grab
        };
        let response = response.on_hover_cursor(cursor);

        painter.rect_filled(canvas, 8, SIDEBAR);
        let origin = canvas.center() + self.offset;
        paint_grid(&painter, canvas, origin);
        let screen = |point: Pos2| origin + point.to_vec2() * self.zoom;
        let screen_rect = |rect: Rect| Rect::from_min_max(screen(rect.min), screen(rect.max));
        for edge in &self.connections {
            draw_edge(
                &painter,
                canvas,
                screen_rect(self.nodes[edge.source].rect),
                screen_rect(self.nodes[edge.target].rect),
                edge.kind,
                self.zoom,
            );
        }
        let mut event = None;
        for node in &self.nodes {
            let rect = screen_rect(node.rect);
            if !rect.intersects(canvas) {
                continue;
            }
            let node_response = ui.interact(
                rect.intersect(canvas),
                response.id.with(node.address),
                Sense::click(),
            );
            let active = selected_block == Some(node.address);
            draw_node(
                &painter,
                workspace,
                node,
                rect,
                self.zoom,
                active,
                node_response.hovered(),
                node.address == root,
            );
            let tooltip = if node.internal {
                format!(
                    "Block {:#x}\nDouble-click to show disassembly\nRight-click for favorites",
                    node.address
                )
            } else {
                format!("{:#x} · outside this function", node.address)
            };
            let node_response = node_response
                .on_hover_text(tooltip)
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            if node_response.clicked() {
                event = Some(Action::Select {
                    address: node.address,
                    open_assembly: repeated_click(&node_response),
                });
            }
            if node.internal {
                node_response.context_menu(|ui| {
                    if ui.button("Add Block Favorite…").clicked() {
                        event = Some(Action::AddFavorite(node.address));
                        ui.close_menu();
                    }
                    for (address, call) in workspace
                        .report
                        .block_indirect_calls(&workspace.report.blocks[&node.address])
                    {
                        if ui
                            .button(format!(
                                "{} at {address:#x}",
                                if call.index.is_some() {
                                    "Show Call Candidates"
                                } else {
                                    "Show Call Target"
                                }
                            ))
                            .clicked()
                        {
                            event = Some(Action::ShowCallTargets(address));
                            ui.close_menu();
                        }
                    }
                });
            }
        }
        if let Some(rect) = minimap {
            let map = ui
                .interact(rect, response.id.with("minimap"), Sense::click_and_drag())
                .on_hover_cursor(egui::CursorIcon::Crosshair)
                .on_hover_text("Graph overview. Click or drag to move the viewport.");
            let scale = ((rect.width() - 12.0) / self.bounds.width())
                .min((rect.height() - 12.0) / self.bounds.height());
            let project = |point: Pos2| rect.center() + (point - self.bounds.center()) * scale;
            let navigation = (map.clicked() || map.dragged())
                .then(|| map.interact_pointer_pos())
                .flatten();
            if let Some(pointer) = navigation {
                let point = self.bounds.center()
                    + (pointer.clamp(rect.min, rect.max) - rect.center()) / scale;
                self.offset = -(point.to_vec2() * self.zoom);
                ui.ctx().request_repaint();
            }
            let overview = painter.with_clip_rect(rect);
            overview.rect_filled(rect, 6, SURFACE);
            for node in &self.nodes {
                let size = (node.rect.size() * scale).max(vec2(1.0, 1.0));
                let color = if selected_block == Some(node.address) {
                    ACCENT
                } else {
                    MUTED.gamma_multiply(0.55)
                };
                overview.rect_filled(
                    Rect::from_center_size(project(node.rect.center()), size),
                    1,
                    color,
                );
            }
            let center = pos2(-self.offset.x / self.zoom, -self.offset.y / self.zoom);
            let viewport =
                Rect::from_center_size(project(center), canvas.size() * (scale / self.zoom))
                    .intersect(rect.shrink(2.0));
            if viewport.is_positive() {
                overview.rect_stroke(
                    viewport,
                    2,
                    Stroke::new(1.25_f32, ACCENT),
                    StrokeKind::Inside,
                );
            }
            overview.rect_stroke(rect, 6, Stroke::new(1.0_f32, BORDER), StrokeKind::Inside);
        }
        painter.rect_stroke(canvas, 8, Stroke::new(1.0_f32, BORDER), StrokeKind::Inside);
        event
    }

    fn zoom_at(&mut self, factor: f32, anchor: Vec2) {
        let new_zoom = (self.zoom * factor).clamp(MIN_ZOOM, MAX_ZOOM);
        self.offset = anchor - (anchor - self.offset) * (new_zoom / self.zoom);
        self.zoom = new_zoom;
    }
}

fn legend(ui: &mut Ui, color: Color32, label: &str) {
    let (rect, _) = ui.allocate_exact_size(vec2(10.0, 14.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.0, color);
    ui.label(muted(label).size(12.0));
    ui.add_space(8.0);
}

fn paint_grid(painter: &Painter, canvas: Rect, origin: Pos2) {
    let step = 24.0;
    let mut x = canvas.left() + (origin.x - canvas.left()).rem_euclid(step);
    let first_y = canvas.top() + (origin.y - canvas.top()).rem_euclid(step);
    while x < canvas.right() {
        let mut y = first_y;
        while y < canvas.bottom() {
            painter.circle_filled(pos2(x, y), 0.8, GRID);
            y += step;
        }
        x += step;
    }
}

fn draw_edge(
    painter: &Painter,
    canvas: Rect,
    source: Rect,
    target: Rect,
    kind: EdgeKind,
    zoom: f32,
) {
    let color = match kind {
        EdgeKind::Taken => GREEN,
        EdgeKind::NotTaken | EdgeKind::Recovery => AMBER,
        EdgeKind::Case => ACCENT,
        EdgeKind::Jump | EdgeKind::Fallthrough => BLUE,
    };
    let width = (1.5 * zoom).clamp(0.6, 2.4);
    let stroke = Stroke::new(width, color.gamma_multiply(0.8));
    let port = match kind {
        EdgeKind::Taken => 0.14,
        EdgeKind::NotTaken => -0.14,
        _ => 0.0,
    };
    let (control, tip, direction) = if target.top() > source.bottom() {
        let start = source.center_bottom() + vec2(source.width() * port, 0.0);
        let tip = target.center_top() + vec2(target.width() * port * 0.5, 0.0);
        let bend = ((tip.y - start.y) * 0.45).min(75.0 * zoom);
        (
            [start, start + vec2(0.0, bend), tip - vec2(0.0, bend), tip],
            tip,
            Vec2::Y,
        )
    } else {
        let start = source.right_center() + vec2(0.0, -12.0 * zoom);
        let tip = target.right_center() + vec2(0.0, 13.0 * zoom);
        let right = source.right().max(target.right()) + (30.0 + port * 50.0) * zoom;
        (
            [start, pos2(right, start.y), pos2(right, tip.y), tip],
            tip,
            -Vec2::X,
        )
    };
    if !Rect::from_points(&control).expand(8.0).intersects(canvas) {
        return;
    }
    painter.add(CubicBezierShape::from_points_stroke(
        control,
        false,
        Color32::TRANSPARENT,
        stroke,
    ));
    let size = (7.0 * zoom).clamp(2.0, 12.0);
    let base = tip - direction * size;
    let side = vec2(-direction.y, direction.x) * (size * 0.52);
    painter.add(Shape::convex_polygon(
        vec![tip, base + side, base - side],
        color,
        Stroke::NONE,
    ));
}

#[allow(clippy::too_many_arguments)]
fn draw_node(
    painter: &Painter,
    workspace: &Workspace,
    node: &Node,
    rect: Rect,
    zoom: f32,
    active: bool,
    hovered: bool,
    root: bool,
) {
    let fill = if active {
        SELECTED
    } else if hovered {
        HOVER
    } else {
        SURFACE
    };
    let outline = if active || root {
        ACCENT
    } else if node.internal {
        BORDER
    } else {
        DIM
    };
    painter.rect_filled(rect, 6, fill);
    painter.rect_stroke(
        rect,
        6,
        Stroke::new((1.1 * zoom).clamp(0.45, 2.0), outline),
        StrokeKind::Inside,
    );
    if zoom < 0.33 {
        return;
    }
    let painter = painter.with_clip_rect(rect.shrink(2.0 * zoom));
    let mono = |size| FontId::monospace(size * zoom);
    let pos = |x, y| rect.left_top() + vec2(x * zoom, y * zoom);
    let address_color = if active || root { ACCENT } else { TEXT };
    painter.text(
        pos(12.0, 8.0),
        Align2::LEFT_TOP,
        format!("{:#x}", node.address),
        mono(14.0),
        address_color,
    );
    if node.internal {
        let block = &workspace.report.blocks[&node.address];
        painter.line_segment(
            [pos(10.0, 31.0), pos(NODE_WIDTH - 10.0, 31.0)],
            Stroke::new(zoom.max(0.5), BORDER),
        );
        if let Some(edge) = block
            .successors
            .iter()
            .find(|edge| edge.kind == EdgeKind::Recovery)
        {
            painter.text(
                pos(12.0, 39.0),
                Align2::LEFT_TOP,
                "Decode gap",
                mono(13.0),
                AMBER,
            );
            painter.text(
                pos(12.0, 57.0),
                Align2::LEFT_TOP,
                format!("Resumes at {:#x}", edge.target),
                mono(12.0),
                MUTED,
            );
            return;
        }
        for (line, insn) in workspace
            .report
            .block_instructions(block)
            .take(3)
            .enumerate()
        {
            painter.text(
                pos(12.0, 39.0 + line as f32 * 18.0),
                Align2::LEFT_TOP,
                &insn.text,
                mono(13.0),
                TEXT,
            );
        }
        if let Some((_, table)) = workspace
            .report
            .jump_tables
            .range(block.address..block.end)
            .next()
        {
            painter.text(
                pos(12.0, 93.0),
                Align2::LEFT_TOP,
                table.label(),
                mono(11.0),
                ACCENT,
            );
        } else if let Some((_, call)) = workspace.report.block_indirect_calls(block).next() {
            let label = if let Some(range) = call.selector_range {
                format!("Indirect call · index {}–{}", range.first, range.last)
            } else if let [caller] = call.caller_ranges.as_slice() {
                format!(
                    "Index {}–{} · caller {:#x}",
                    caller.range.first, caller.range.last, caller.source
                )
            } else if !call.caller_ranges.is_empty() {
                format!("Indirect call · {} caller ranges", call.caller_ranges.len())
            } else if call.index.is_some() {
                format!("Indirect call · {} slots", call.targets.len())
            } else {
                format!("Indirect call → {:#x}", call.targets[0])
            };
            painter.text(pos(12.0, 93.0), Align2::LEFT_TOP, label, mono(11.0), ACCENT);
        } else if block.instruction_count > 3 {
            painter.text(
                pos(12.0, 93.0),
                Align2::LEFT_TOP,
                format!("+ {} instructions", block.instruction_count - 3),
                mono(11.0),
                MUTED,
            );
        }
    } else {
        let name = workspace.function_name(node.address);
        let label = name.as_deref().unwrap_or("Outside Function");
        painter.text(pos(12.0, 29.0), Align2::LEFT_TOP, label, mono(12.0), MUTED);
    }
}
