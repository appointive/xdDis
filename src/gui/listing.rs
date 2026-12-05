use super::{
    annotation_dialog::EditDialog,
    annotations::{self, BindingKey, BindingKind, Target},
    model::{DisasmRow, FunctionView, Location, Workspace},
    syntax::{self, Language},
    theme::*,
    views,
};
use eframe::egui::{
    self, Align, Color32, FontId, Label, Layout, Rect, RichText, ScrollArea, Sense, SidePanel,
    Stroke, Ui, pos2, vec2,
};
use std::{collections::BTreeSet, fmt::Write as _};
use xddis::{
    decode::{Flow, Instruction},
    decompile::{DecodeGap, DecompiledFunction, IrExit, IrFunction, Variable},
    image::Mode,
};

const ASSEMBLY_ROW: f32 = 27.0;
const CODE_ROW: f32 = 25.0;

pub enum AssemblyAction {
    Select(u64),
    Follow(Location),
    References(u64),
    Comment(u64),
}

pub enum CodeAction {
    Assembly(u64),
    Resume { source: u64, target: u64 },
    ReturnToGap(Location),
    Comment(u64),
    EditBindings(Box<EditDialog>),
}

pub struct AssemblySettings {
    bytes: bool,
    details: bool,
}

impl Default for AssemblySettings {
    fn default() -> Self {
        Self {
            bytes: true,
            details: true,
        }
    }
}

pub fn assembly(
    ui: &mut Ui,
    workspace: &Workspace,
    view: &FunctionView,
    location: Location,
    reveal: Option<u64>,
    settings: &mut AssemblySettings,
) -> Option<AssemblyAction> {
    if view.rows.is_empty() {
        centered_text(
            ui,
            "Disassembly unavailable",
            "This function has no decoded instructions.",
        );
        return None;
    }
    ui.horizontal(|ui| {
        let architecture = workspace.mode.label();
        let style = if workspace.mode.is_x86() {
            "Intel"
        } else {
            "Native"
        };
        ui.label(mono(format!("{architecture} / {style}"), MUTED).size(12.0));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if icon_button(ui, Icon::Copy, "Copy Function Disassembly").clicked() {
                let mut text = String::new();
                let annotations = workspace.annotations.read().unwrap();
                for row in &view.rows {
                    match row {
                        DisasmRow::Block(address) => {
                            let _ = writeln!(text, "loc_{address:x}:");
                            if let Some(gap) = workspace
                                .report
                                .issues
                                .get(address)
                                .and_then(|issue| issue.recovery_label(*address))
                            {
                                let _ = writeln!(text, "    {gap}");
                            }
                        }
                        DisasmRow::Instruction(address) => {
                            let insn = &workspace.report.instructions[address];
                            let _ = write!(text, "    {address:#018x}  {}", insn.text);
                            if let Some(comment) = annotations.data.comments.get(address) {
                                let _ = write!(text, "  ; {}", annotations::one_line(comment));
                            }
                            text.push('\n');
                        }
                    }
                }
                ui.ctx().copy_text(text);
            }
            ui.toggle_value(&mut settings.bytes, "Bytes")
                .on_hover_text("Show machine bytes");
            ui.toggle_value(&mut settings.details, "Inspector")
                .on_hover_text("Show details for the selected instruction");
        });
    });
    ui.add_space(8.0);

    let instruction = workspace
        .report
        .instructions
        .get(&location.address)
        .filter(|_| settings.details);
    let mut action = None;
    let wide = ui.available_width() >= 830.0;
    if let Some(instruction) = instruction.filter(|_| !wide) {
        chrome(ui, HEADER, |ui| {
            ui.horizontal(|ui| {
                ui.label(mono(format!("{:#x}", instruction.address), ACCENT).size(12.0));
                ui.label(muted(flow_label(instruction.flow)).size(12.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Instruction References").clicked() {
                        action = Some(AssemblyAction::References(instruction.address));
                    }
                });
            });
        });
        ui.add_space(6.0);
    }
    if let Some(instruction) = instruction.filter(|_| wide) {
        let (width, height) = (ui.available_width() - 242.0, ui.available_height());
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(vec2(width, height), Layout::top_down(Align::Min), |ui| {
                ui.set_width(width);
                action = assembly_table(ui, workspace, view, location, reveal, settings.bytes);
            });
            ui.allocate_ui_with_layout(vec2(227.0, height), Layout::top_down(Align::Min), |ui| {
                ui.set_width(227.0);
                action = inspector(ui, workspace, view, instruction).or(action.take());
            });
        });
    } else {
        action = assembly_table(ui, workspace, view, location, reveal, settings.bytes).or(action);
    }
    action
}

fn assembly_table(
    ui: &mut Ui,
    workspace: &Workspace,
    view: &FunctionView,
    location: Location,
    reveal: Option<u64>,
    show_bytes: bool,
) -> Option<AssemblyAction> {
    let width = ui.available_width();
    let asm_x = if show_bytes {
        (width * 0.45).clamp(278.0, 502.0)
    } else {
        160.0
    };
    let byte_columns = ((asm_x - 185.0) / 24.0).max(1.0) as usize;
    let (header, _) = ui.allocate_exact_size(vec2(width, 29.0), Sense::hover());
    ui.painter().rect_filled(header, 5, SURFACE);
    views::cell(ui, header, 14.0, 126.0, "Virtual Address", MUTED, false);
    if show_bytes {
        views::cell(
            ui,
            header,
            160.0,
            asm_x - 170.0,
            "Machine Bytes",
            MUTED,
            false,
        );
    }
    views::cell(
        ui,
        header,
        asm_x + 12.0,
        width - asm_x - 28.0,
        "Instruction",
        MUTED,
        false,
    );
    ui.add_space(4.0);

    let mut scroll = ScrollArea::vertical()
        .auto_shrink([false, false])
        .id_salt(("listing", view.entry));
    if let Some(address) = reveal {
        scroll = scroll.vertical_scroll_offset(
            view.reveal_row(address).saturating_sub(4) as f32 * ASSEMBLY_ROW,
        );
    }
    let mut action = None;
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        scroll.show_rows(ui, ASSEMBLY_ROW, view.rows.len(), |ui, range| {
            for index in range {
                let address = view.rows[index].address();
                let (rect, row) = ui
                    .allocate_exact_size(vec2(ui.available_width(), ASSEMBLY_ROW), Sense::click());
                if matches!(view.rows[index], DisasmRow::Block(_)) {
                    let block = &workspace.report.blocks[&address];
                    let count = block.instruction_count;
                    if let Some(gap) = workspace
                        .report
                        .issues
                        .get(&address)
                        .and_then(|issue| issue.recovery_label(address))
                    {
                        ui.painter()
                            .rect_filled(rect.shrink2(vec2(0.0, 2.0)), 4, HEADER);
                        views::cell(ui, rect, 24.0, rect.width() - 32.0, &gap, AMBER, true);
                        if row.clicked() {
                            action = Some(AssemblyAction::Select(address));
                        }
                        row.on_hover_text(gap);
                        continue;
                    }
                    let plural = if count == 1 { "" } else { "s" };
                    ui.painter()
                        .rect_filled(rect.shrink2(vec2(0.0, 2.0)), 4, HEADER);
                    ui.painter().rect_filled(
                        Rect::from_center_size(
                            pos2(rect.left() + 12.0, rect.center().y),
                            vec2(5.0, 5.0),
                        ),
                        1,
                        BLUE,
                    );
                    views::cell(
                        ui,
                        rect,
                        24.0,
                        rect.width() - 140.0,
                        &format!("loc_{address:x}"),
                        BLUE,
                        true,
                    );
                    views::cell(
                        ui,
                        rect,
                        rect.width() - 118.0,
                        112.0,
                        &format!("{count} instruction{plural}"),
                        DIM,
                        false,
                    );
                    if row.clicked() {
                        action = Some(AssemblyAction::Select(address));
                    }
                    continue;
                }
                let insn = &workspace.report.instructions[&address];
                let active = location.address == address;
                code_row(ui, rect, active, row.hovered());
                let separators: &[f32] = if show_bytes {
                    &[148.0, asm_x]
                } else {
                    &[asm_x]
                };
                for &x in separators {
                    ui.painter().line_segment(
                        [
                            rect.left_top() + vec2(x, 0.0),
                            rect.left_bottom() + vec2(x, 0.0),
                        ],
                        Stroke::new(1.0_f32, BORDER),
                    );
                }
                views::cell(
                    ui,
                    rect,
                    14.0,
                    130.0,
                    &format!("{address:016x}"),
                    if active { ACCENT } else { MUTED },
                    true,
                );
                let full_bytes = bytes(insn);
                if show_bytes {
                    let truncated;
                    let display = if insn.bytes.len() > byte_columns {
                        truncated = format!("{} …", &full_bytes[..byte_columns * 3 - 1]);
                        &truncated
                    } else {
                        &full_bytes
                    };
                    views::cell(ui, rect, 160.0, asm_x - 170.0, display, DIM, true);
                }
                let destination = target_address(workspace, insn);
                let target =
                    destination.and_then(|address| workspace.location(address, Some(view)));
                let symbol = destination.and_then(|address| workspace.target_name(address));
                let comment = workspace
                    .comment(address)
                    .map(|note| annotations::one_line(&note));
                let space = if target.is_some() { 31.0 } else { 8.0 };
                let code = Rect::from_min_max(
                    rect.left_top() + vec2(asm_x + 12.0, 0.0),
                    rect.right_bottom() - vec2(space, 0.0),
                );
                syntax::paint(
                    ui,
                    code,
                    &insn.text,
                    Language::Assembly {
                        flow: insn.flow,
                        mode: workspace.mode,
                        target: symbol.as_deref(),
                        comment: comment.as_deref(),
                    },
                );
                if row.clicked() {
                    action = match (repeated_click(&row), target) {
                        (true, Some(target)) => Some(AssemblyAction::Follow(target)),
                        _ => Some(AssemblyAction::Select(address)),
                    };
                }
                row.widget_info(|| {
                    egui::WidgetInfo::labeled(
                        egui::WidgetType::SelectableLabel,
                        true,
                        format!("{address:#x} {}", insn.text),
                    )
                });
                row.context_menu(|ui| {
                    if ui.button("Edit Comment…").clicked() {
                        action = Some(AssemblyAction::Comment(address));
                        ui.close_menu();
                    }
                    if ui.button("Show References").clicked() {
                        action = Some(AssemblyAction::References(address));
                        ui.close_menu();
                    }
                    if let Some((slot, _)) = workspace.report.import_at_transfer(address) {
                        if ui.button("Show Import References").clicked() {
                            action = Some(AssemblyAction::References(slot));
                            ui.close_menu();
                        }
                    }
                    if let Some(target) = target {
                        if ui.button("Follow Target").clicked() {
                            action = Some(AssemblyAction::Follow(target));
                            ui.close_menu();
                        }
                    }
                    if ui.button("Copy Address").clicked() {
                        ui.ctx().copy_text(format!("{address:#x}"));
                        ui.close_menu();
                    }
                    if ui.button("Copy Instruction").clicked() {
                        ui.ctx().copy_text(insn.text.clone());
                        ui.close_menu();
                    }
                });
                row.on_hover_text(format!("{address:#x}   {full_bytes}\n{}", insn.text));
                if let Some(target) = target {
                    let link = Rect::from_center_size(
                        pos2(rect.right() - 14.0, rect.center().y),
                        vec2(26.0, rect.height()),
                    );
                    let click =
                        ui.interact(link, ui.id().with(("target", address)), Sense::click());
                    if click.hovered() {
                        ui.painter().rect_filled(link.shrink(2.0), 4, HOVER);
                    }
                    Icon::Right.paint(ui.painter(), link.center(), 12.0, ACCENT);
                    let tooltip = workspace.function_name(target.address).map_or_else(
                        || format!("Follow {:#x}", target.address),
                        |name| format!("Follow {name}"),
                    );
                    click.widget_info(|| {
                        egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &tooltip)
                    });
                    if click
                        .on_hover_text(tooltip)
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        action = Some(AssemblyAction::Follow(target));
                    }
                }
            }
        });
    });
    action
}

pub fn compact_assembly(
    ui: &mut Ui,
    workspace: &Workspace,
    view: &FunctionView,
    location: Location,
    reveal: Option<u64>,
) -> Option<AssemblyAction> {
    ui.horizontal(|ui| {
        ui.label(RichText::new("Disassembly").strong());
        ui.label(muted(workspace.mode.label()).size(12.0));
    });
    ui.add_space(5.0);
    assembly_table(ui, workspace, view, location, reveal, false)
}

fn inspector(
    ui: &mut Ui,
    workspace: &Workspace,
    view: &FunctionView,
    insn: &Instruction,
) -> Option<AssemblyAction> {
    let mut action = None;
    chrome(ui, HEADER, |ui| {
        ui.set_width(203.0);
        ui.label(RichText::new("Instruction").strong().size(16.0));
        ui.label(mono(format!("{:#018x}", insn.address), ACCENT));
        ui.add_space(2.0);
        ui.separator();
        ui.add_space(4.0);
        if let Some(table) = workspace.report.jump_tables.get(&insn.address) {
            ui.label(muted(format!("Jump table · {} slots", table.case_targets.len())).size(12.0));
            ui.label(mono(format!("{:#x}", table.address), ACCENT).size(12.0));
            ui.label(mono(table.label(), TEXT).size(12.0));
        } else {
            ui.label(muted(flow_label(insn.flow)).size(12.0));
        }
        ui.label(mono(insn.text.clone(), TEXT))
            .on_hover_text(&insn.text);
        ui.label(mono(bytes(insn), DIM).size(12.0));
        if let Some(address) = target_address(workspace, insn) {
            ui.add_space(4.0);
            ui.label(muted("Target").size(12.0));
            let label = workspace
                .target_name(address)
                .map_or_else(|| format!("{address:#x}"), |name| name.into_owned());
            if let Some(location) = workspace.location(address, Some(view)) {
                if ui
                    .link(label)
                    .on_hover_text(format!("{address:#x}"))
                    .clicked()
                {
                    action = Some(AssemblyAction::Follow(location));
                }
            } else if workspace.report.import_slots.contains_key(&address) {
                if ui
                    .link(label)
                    .on_hover_text("Show import references")
                    .clicked()
                {
                    action = Some(AssemblyAction::References(address));
                }
            } else {
                ui.label(mono(label, TEXT));
            }
        }
        ui.add_space(5.0);
        ui.separator();
        ui.add_space(4.0);
        ui.label(
            muted(format!(
                "{} incoming · {} outgoing",
                workspace.report.references_to(insn.address).len(),
                workspace.references_from_instruction(insn.address).len()
            ))
            .size(12.0),
        );
        if ui.button("View References").clicked() {
            action = Some(AssemblyAction::References(insn.address));
        }
    });
    action
}

pub struct CListing {
    code: DecompiledFunction,
    projected: Vec<String>,
    revision: Option<u64>,
    columns: usize,
    decode_gaps: usize,
}

pub struct IrListing {
    ir: IrFunction,
    rows: Vec<IrRow>,
    columns: usize,
}

struct IrRow {
    address: u64,
    text: String,
    header: bool,
    recovered: bool,
    gap: Option<DecodeGap>,
}

impl IrListing {
    pub fn new(ir: IrFunction) -> Self {
        let mut rows = Vec::new();
        if let Some(text) = ir.input_header() {
            rows.push(IrRow {
                address: ir.entry,
                text,
                header: true,
                recovered: false,
                gap: None,
            });
        }
        for block in &ir.blocks {
            rows.push(IrRow {
                address: block.address,
                text: block.header(),
                header: true,
                recovered: block.recovered,
                gap: None,
            });
            rows.extend(block.operations.iter().map(|operation| IrRow {
                address: operation.address,
                text: operation.display_text().into_owned(),
                header: false,
                recovered: block.recovered,
                gap: None,
            }));
            let gap = match block.terminator.exit {
                IrExit::DecodeGap { resume_at, method } => Some(DecodeGap { resume_at, method }),
                _ => None,
            };
            rows.push(IrRow {
                address: block.terminator.address,
                text: block.terminator.display_text(),
                header: false,
                recovered: block.recovered,
                gap,
            });
        }
        let columns = rows
            .iter()
            .map(|row| row.text.chars().count())
            .max()
            .unwrap_or(0);
        Self { ir, rows, columns }
    }

    pub fn show(
        &self,
        ui: &mut Ui,
        location: Location,
        reveal: Option<u64>,
        gap_sources: &[Location],
    ) -> Option<CodeAction> {
        let mut destination = None;
        ui.horizontal(|ui| {
            let label = match self.ir.architecture {
                Mode::X86 | Mode::X64 => "Lifted IR",
                Mode::Arm64 | Mode::RiscV32 | Mode::RiscV64 => "Typed IR",
                _ => "Control-flow IR",
            };
            ui.label(
                mono(
                    format!("{} / {label}", self.ir.architecture.label()),
                    ACCENT,
                )
                .size(12.0),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                destination =
                    editor_actions(ui, location, gap_sources, "Copy IR", || self.ir.to_string());
            });
        });
        ui.add_space(6.0);
        let width = (170.0 + 9.0 * self.columns as f32).max(ui.available_width() - 2.0);
        let mut scroll = ScrollArea::both()
            .auto_shrink([false, false])
            .id_salt(("lifted-ir", location.function));
        if let Some(index) =
            reveal.and_then(|address| self.rows.iter().position(|row| row.address == address))
        {
            scroll = scroll.vertical_scroll_offset(index.saturating_sub(3) as f32 * CODE_ROW);
        }
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            scroll.show_rows(ui, CODE_ROW, self.rows.len(), |ui, range| {
                for index in range {
                    let row = &self.rows[index];
                    let (rect, response) =
                        ui.allocate_exact_size(vec2(width, CODE_ROW), Sense::click());
                    let selected = location.address == row.address;
                    if row.recovered {
                        recovered_row(ui, rect, selected, response.hovered(), row.header);
                    }
                    if row.header {
                        if !row.recovered && selected {
                            code_row(ui, rect, true, response.hovered());
                        } else if !row.recovered {
                            ui.painter().rect_filled(rect, 0, HEADER);
                        }
                        views::cell(
                            ui,
                            rect,
                            12.0,
                            rect.width() - 24.0,
                            &row.text,
                            if row.recovered {
                                AMBER
                            } else if selected {
                                ACCENT
                            } else {
                                BLUE
                            },
                            true,
                        );
                    } else {
                        if !row.recovered {
                            code_row(ui, rect, selected, response.hovered());
                        }
                        views::cell(
                            ui,
                            rect,
                            12.0,
                            132.0,
                            &format!("{:016x}", row.address),
                            if selected { ACCENT } else { DIM },
                            true,
                        );
                        let content = Rect::from_min_max(
                            rect.left_top() + vec2(155.0, 0.0),
                            rect.right_bottom(),
                        );
                        if let Some(gap) = row.gap {
                            if gap_marker(ui, content, index, None, gap) {
                                destination = Some(CodeAction::Resume {
                                    source: row.address,
                                    target: gap.resume_at,
                                });
                                continue;
                            }
                        } else {
                            syntax::paint(ui, content, &row.text, Language::Ir);
                        }
                    }
                    if instruction_click(response, row.address) {
                        destination = Some(CodeAction::Assembly(row.address));
                    }
                }
            });
        });
        destination
    }
}

impl CListing {
    pub fn new(code: DecompiledFunction) -> Self {
        let columns = code
            .lines
            .iter()
            .map(|line| line.text.chars().count())
            .max()
            .unwrap_or(0);
        let decode_gaps = code
            .lines
            .iter()
            .filter(|line| line.decode_gap.is_some())
            .filter_map(|line| line.address)
            .collect::<BTreeSet<_>>()
            .len();
        Self {
            code,
            projected: Vec::new(),
            revision: None,
            columns,
            decode_gaps,
        }
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        workspace: &Workspace,
        variables_panel: egui::Id,
        location: Location,
        reveal: Option<u64>,
        gap_sources: &[Location],
    ) -> Option<CodeAction> {
        self.refresh(workspace, location.function);
        let code = &self.code;
        let mut toolbar_action = None;
        let show_variables = ui.available_width() >= 875.0
            && (!code.parameters.is_empty() || !code.locals.is_empty());
        ui.horizontal(|ui| {
            if let Some(format) = code.debug_format {
                ui.label(mono(format!("{format} symbols"), ACCENT).size(12.0))
                    .on_hover_text("Names and types from matching debug information. Unmatched locations can still use inferred variables.");
            } else {
                ui.label(muted("Inferred types").size(12.0))
                    .on_hover_text("Types are inferred from observed accesses and the calling convention. Argument and local names are generated.");
            }
            if !show_variables && (!code.parameters.is_empty() || !code.locals.is_empty()) {
                ui.label(muted(format!("{} arguments · {} locals", code.parameters.len(), code.locals.len())).size(12.0));
            }
            if self.decode_gaps > 0 {
                let gaps = self.decode_gaps;
                let suffix = if gaps == 1 { "gap" } else { "gaps" };
                ui.label(RichText::new(format!("{gaps} decode {suffix}")).color(AMBER).size(12.0));
            }
            let assembly = code.opaque_instructions.saturating_sub(self.decode_gaps);
            if assembly > 0 {
                let suffix = if assembly == 1 { "line" } else { "lines" };
                ui.label(RichText::new(format!("{assembly} assembly {suffix}")).color(AMBER).size(12.0));
            }
            let conditions = code.unresolved_conditions;
            if conditions > 0 {
                let suffix = if conditions == 1 { "condition" } else { "conditions" };
                ui.label(RichText::new(format!("{conditions} x86 {suffix}")).color(AMBER).size(12.0));
            }
            if code.uses_goto {
                ui.label(mono("goto", DIM).size(12.0)).on_hover_text("Some branches use explicit labels.");
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                toolbar_action = editor_actions(ui, location, gap_sources, "Copy C Pseudocode", || {
                    if self.projected.is_empty() { code.to_string() } else { format!("{}\n", self.projected.join("\n")) }
                });
                if (!code.parameters.is_empty() || !code.locals.is_empty()) && ui.button("Rename Variable…").clicked() {
                    toolbar_action = Some(CodeAction::EditBindings(Box::new(EditDialog::bindings(location.function, code, workspace))));
                }
            });
        });
        ui.add_space(5.0);
        if show_variables {
            let maximum = (ui.available_width() * 0.36).max(240.0);
            SidePanel::right(variables_panel)
                .default_width(247.0)
                .width_range(180.0..=maximum)
                .resizable(true)
                .frame(panel(HEADER, 10, 7))
                .show_inside(ui, |ui| {
                    ui.set_clip_rect(ui.clip_rect().intersect(ui.max_rect()));
                    ScrollArea::vertical()
                        .id_salt(("recovered-variables", location.function))
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            let annotations = workspace.annotations.read().unwrap();
                            bindings(
                                ui,
                                "Arguments",
                                &code.parameters,
                                &annotations.data,
                                location.function,
                                BindingKind::Argument,
                            );
                            if !code.parameters.is_empty() && !code.locals.is_empty() {
                                ui.add_space(5.0);
                                ui.separator();
                            }
                            bindings(
                                ui,
                                "Local Variables",
                                &code.locals,
                                &annotations.data,
                                location.function,
                                BindingKind::Local,
                            );
                        });
                });
            ui.add_space(2.0);
        }
        self.editor(ui, location, reveal).or(toolbar_action)
    }

    fn refresh(&mut self, workspace: &Workspace, entry: u64) {
        let state = workspace.annotations.read().unwrap();
        if self.revision == Some(state.revision) {
            return;
        }
        self.revision = Some(state.revision);
        let annotations = &state.data;
        self.projected = if annotations.functions.is_empty()
            && annotations.comments.is_empty()
            && !annotations.bindings.contains_key(&entry)
        {
            Vec::new()
        } else {
            annotations::projected_c(&self.code, workspace, entry, annotations)
        };
        self.columns = if self.projected.is_empty() {
            self.code
                .lines
                .iter()
                .map(|line| line.text.chars().count())
                .max()
        } else {
            self.projected.iter().map(|line| line.chars().count()).max()
        }
        .unwrap_or(0);
    }

    fn editor(&self, ui: &mut Ui, location: Location, reveal: Option<u64>) -> Option<CodeAction> {
        let code = &self.code;
        let active_address = code.display_address(location.address);
        let width = (66.0 + 9.0 * self.columns as f32).max(ui.available_width() - 2.0);
        let mut jump = None;
        let mut scroll = ScrollArea::both()
            .auto_shrink([false, false])
            .id_salt(("pseudo-c", location.function));
        if let Some(line) = reveal.and_then(|address| {
            if address == location.function {
                Some(0)
            } else {
                let address = code.display_address(address);
                code.lines
                    .iter()
                    .position(|line| line.address == Some(address))
            }
        }) {
            scroll = scroll.vertical_scroll_offset(line.saturating_sub(3) as f32 * CODE_ROW);
        }
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            scroll.show_rows(ui, CODE_ROW, code.lines.len(), |ui, range| {
                for index in range {
                    let line = &code.lines[index];
                    let (rect, response) =
                        ui.allocate_exact_size(vec2(width, CODE_ROW), Sense::click());
                    let active = line.address == Some(active_address);
                    let hovered = response.hovered() && line.address.is_some();
                    let recovered = code.recovered_lines.contains(&index);
                    let recovery_header = recovered && index == code.recovered_lines.start;
                    if recovered {
                        recovered_row(ui, rect, active, hovered, recovery_header);
                    } else {
                        code_row(ui, rect, active, hovered);
                    }
                    views::cell(
                        ui,
                        rect,
                        12.0,
                        32.0,
                        &(index + 1).to_string(),
                        if active { ACCENT } else { DIM },
                        true,
                    );
                    ui.painter().line_segment(
                        [
                            rect.left_top() + vec2(48.0, 0.0),
                            rect.left_bottom() + vec2(48.0, 0.0),
                        ],
                        Stroke::new(1.0_f32, BORDER),
                    );
                    for depth in 1..(line.text.len() - line.text.trim_start_matches(' ').len()) / 4
                    {
                        let x = 60.0 + depth as f32 * 30.7;
                        ui.painter().line_segment(
                            [
                                rect.left_top() + vec2(x, 0.0),
                                rect.left_bottom() + vec2(x, 0.0),
                            ],
                            Stroke::new(1.0_f32, BORDER),
                        );
                    }
                    let content =
                        Rect::from_min_max(rect.left_top() + vec2(60.0, 0.0), rect.right_bottom());
                    if let (Some(gap), Some(source)) = (line.decode_gap, line.address) {
                        if gap_marker(ui, content, index, Some(source), gap) {
                            jump = Some(CodeAction::Resume {
                                source,
                                target: gap.resume_at,
                            });
                            continue;
                        }
                    } else if recovery_header {
                        views::cell(ui, content, 0.0, content.width(), &line.text, AMBER, true);
                    } else {
                        let text = self
                            .projected
                            .get(index)
                            .map_or(line.text.as_str(), String::as_str);
                        syntax::paint(ui, content, text, Language::C);
                    }
                    if let Some(address) = line.address {
                        let address = if active { location.address } else { address };
                        response.context_menu(|ui| {
                            if ui.button("Edit Comment…").clicked() {
                                jump = Some(CodeAction::Comment(address));
                                ui.close_menu();
                            }
                        });
                        if instruction_click(response, address) {
                            jump = Some(CodeAction::Assembly(address));
                        }
                    }
                }
            });
        });
        jump
    }
}

fn editor_actions(
    ui: &mut Ui,
    location: Location,
    gap_sources: &[Location],
    copy_label: &str,
    copy: impl FnOnce() -> String,
) -> Option<CodeAction> {
    let feedback = ui.id().with(copy_label);
    let now = ui.input(|input| input.time);
    let copied = ui
        .ctx()
        .data(|data| data.get_temp::<f64>(feedback))
        .is_some_and(|until| now < until);
    let (icon, label) = if copied {
        (Icon::Check, "Copied")
    } else {
        (Icon::Copy, "Copy")
    };
    let copy_button = if !gap_sources.is_empty() || ui.available_width() < 95.0 {
        icon_button(ui, icon, if copied { "Copied" } else { copy_label })
    } else {
        compact_button(ui, label, icon).on_hover_text(copy_label)
    };
    if copy_button.clicked() {
        ui.ctx().copy_text(copy());
        ui.ctx()
            .data_mut(|data| data.insert_temp(feedback, now + 1.4));
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(1400));
    }
    let assembly = icon_button(ui, Icon::Code, "Open Selected Address in Disassembly")
        .clicked()
        .then_some(CodeAction::Assembly(location.address));
    let back = match gap_sources {
        [] => None,
        [source] => compact_button(ui, "Back to gap", Icon::Left)
            .on_hover_text(format!("Return to decode gap at {:#x}", source.address))
            .clicked()
            .then_some(CodeAction::ReturnToGap(*source)),
        sources => ui
            .menu_button("Back to gap", |ui| {
                sources.iter().find_map(|source| {
                    if ui.button(format!("{:#x}", source.address)).clicked() {
                        ui.close_menu();
                        Some(CodeAction::ReturnToGap(*source))
                    } else {
                        None
                    }
                })
            })
            .inner
            .flatten(),
    };
    back.or(assembly)
}

fn instruction_click(response: egui::Response, address: u64) -> bool {
    let tooltip = format!("Show instruction at {address:#x}");
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &tooltip));
    response
        .on_hover_text(tooltip)
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

fn gap_marker(ui: &mut Ui, row: Rect, index: usize, source: Option<u64>, gap: DecodeGap) -> bool {
    let painter = ui.painter().with_clip_rect(row);
    let marker = source.map_or_else(
        || "Decode gap".to_owned(),
        |origin| format!("Decode gap at {origin:#x}"),
    );
    let marker = painter.layout_no_wrap(marker, FontId::proportional(13.0), AMBER);
    let marker_width = marker.size().x;
    painter.galley(
        pos2(row.left(), row.center().y - marker.size().y * 0.5),
        marker,
        AMBER,
    );
    let address = painter.layout_no_wrap(
        format!("{:#x}", gap.resume_at),
        FontId::monospace(13.0),
        ACCENT,
    );
    let pill = Rect::from_min_size(
        pos2(row.left() + marker_width + 12.0, row.center().y - 10.5),
        vec2(address.size().x + 31.0, 21.0),
    );
    let response = ui.interact(pill, ui.id().with(("resume-block", index)), Sense::click());
    let fill = if response.is_pointer_button_down_on() {
        HOVER
    } else if response.hovered() {
        SELECTED
    } else {
        SURFACE
    };
    painter.rect_filled(pill, 6, fill);
    control_outline(
        ui,
        pill,
        &response,
        if response.hovered() { ACCENT } else { BORDER },
    );
    Icon::Right.paint(
        &painter,
        pos2(pill.left() + 11.0, pill.center().y),
        11.0,
        ACCENT,
    );
    painter.galley(
        pos2(pill.left() + 22.0, pill.center().y - address.size().y * 0.5),
        address,
        ACCENT,
    );
    painter.text(
        pos2(pill.right() + 9.0, row.center().y),
        egui::Align2::LEFT_CENTER,
        gap.method.label(),
        FontId::proportional(12.0),
        MUTED,
    );
    let label = format!("Go to resumed block at {:#x}", gap.resume_at);
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &label));
    response
        .on_hover_text(format!("{label} · {}", gap.method.label()))
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

fn bindings(
    ui: &mut Ui,
    title: &str,
    variables: &[Variable],
    annotations: &annotations::Annotations,
    entry: u64,
    kind: BindingKind,
) {
    if variables.is_empty() {
        return;
    }
    ui.label(RichText::new(title).size(14.0).strong());
    ui.add_space(3.0);
    for variable in variables {
        let ty = variable.type_name();
        let target = Target::Binding(entry, BindingKey::new(kind, variable));
        let rename = annotations.value(&target);
        let name = rename.unwrap_or(&variable.name);
        let mut detail = format!("{name}\n{ty}\n{}", variable.location);
        if rename.is_some() {
            let _ = write!(detail, "\nUser name · Original: {}", variable.name);
        }
        if let Some(source) = variable
            .source_name
            .as_deref()
            .filter(|source| *source != variable.name)
        {
            let _ = write!(detail, "\nSource name: {source}");
        }
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.add(
                Label::new(mono(name, if rename.is_some() { ACCENT } else { TEXT }).size(13.0))
                    .truncate(),
            )
            .on_hover_text(&detail);
            ui.add(Label::new(mono(ty, BLUE).size(12.0)).truncate())
                .on_hover_text(&detail);
        });
        ui.add_space(2.0);
    }
}

fn code_row(ui: &Ui, rect: Rect, selected: bool, hovered: bool) {
    let fill = if selected {
        SELECTED
    } else if hovered {
        HOVER
    } else {
        SIDEBAR
    };
    ui.painter().rect_filled(rect, 0, fill);
    if selected {
        ui.painter().rect_filled(
            Rect::from_min_size(rect.left_top(), vec2(2.0, rect.height())),
            0,
            ACCENT,
        );
    }
}

fn recovered_row(ui: &Ui, rect: Rect, selected: bool, hovered: bool, header: bool) {
    let fill = if selected {
        SELECTED
    } else if header || hovered {
        Color32::from_rgb(53, 44, 34)
    } else {
        Color32::from_rgb(39, 34, 30)
    };
    ui.painter().rect_filled(rect, 0, fill);
    ui.painter().rect_filled(
        Rect::from_min_size(rect.left_top(), vec2(3.0, rect.height())),
        0,
        if selected { ACCENT } else { AMBER },
    );
}

fn chrome(ui: &mut Ui, fill: Color32, body: impl FnOnce(&mut Ui)) {
    panel(fill, 11, 7)
        .corner_radius(6)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .show(ui, body);
}

fn bytes(instruction: &Instruction) -> String {
    let mut bytes = String::with_capacity(instruction.bytes.len() * 3);
    for byte in &instruction.bytes {
        if !bytes.is_empty() {
            bytes.push(' ');
        }
        let _ = write!(bytes, "{byte:02x}");
    }
    bytes
}

fn target_address(workspace: &Workspace, instruction: &Instruction) -> Option<u64> {
    instruction
        .flow
        .target()
        .or_else(|| {
            workspace
                .report
                .import_at_transfer(instruction.address)
                .map(|(slot, _)| slot)
        })
        .or(instruction.memory_target)
}

fn flow_label(flow: Flow) -> &'static str {
    match flow {
        Flow::Call { target: Some(_) } => "Direct Call",
        Flow::Call { target: None } => "Indirect Call or System Call",
        Flow::Jump { target: Some(_) } => "Direct Jump",
        Flow::Jump { target: None } => "Indirect Jump",
        Flow::Conditional { .. } => "Conditional Branch",
        Flow::Return => "Return",
        Flow::Stop => "Execution Stop",
        Flow::Next => "Fallthrough",
    }
}
