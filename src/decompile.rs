mod arm64_abi;
mod arm64_c;
mod arm64_calls;
mod arm64_ir;
mod calls;
mod ir;
mod lift;
mod presentation;
mod recover;
mod riscv_abi;
mod riscv_c;
mod riscv_calls;
mod riscv_ir;
mod riscv_stack;
mod stack_writes;
mod structure;
mod switches;

pub use crate::decode::arm64_float::{
    Arm64FloatAddress, Arm64FloatEffect, Arm64FloatIndex, Arm64FloatRegister, Arm64FloatWidth,
};
pub use crate::decode::arm64_vector::{
    Arm64VectorDestinationRead, Arm64VectorEffect, Arm64VectorKind, Arm64VectorLayout,
    Arm64VectorMemory, Arm64VectorOperand, Arm64VectorSource, Arm64VectorType,
};
pub use crate::decode::riscv::{
    IntegerEffect as RiscVIntegerEffect, IntegerOperand as RiscVIntegerOperand,
    IntegerOperator as RiscVIntegerOperator,
};
use crate::{
    analysis::{Analysis, RecoveryMethod},
    debug::{DebugFormat, DebugSymbols},
    image::{Format, Mode},
};
pub use arm64_abi::{Arm64Input, Arm64Result, Arm64StackAccess};
pub use arm64_calls::{
    Arm64Argument, Arm64Call, Arm64CallLocation, Arm64CallTarget, Arm64CallType,
};
pub use arm64_ir::{
    Arm64Address, Arm64Effect, Arm64Extension, Arm64Operand, Arm64Predicate, Arm64Register,
    Arm64Shift,
};
pub use ir::{IrBlock, IrExit, IrFunction, IrOperation, IrTerminator, lift_ir};
pub use recover::{Pointee, ValueType, Variable};
pub use riscv_abi::{RiscVInput, RiscVResult};
pub use riscv_calls::{
    RiscVCall, RiscVCallValue, RiscVHighWord, RiscVStackArgument, RiscVStackArgumentSource,
    RiscVStackWord,
};
pub use riscv_stack::RiscVStackAccess;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Range;

/// C-like view of the integer machine state and control flow of a function.
#[derive(Debug)]
pub struct DecompiledFunction {
    pub name: String,
    pub lines: Vec<Line>,
    /// Machine addresses represented by another source row after C structuring.
    pub source_aliases: BTreeMap<u64, u64>,
    /// The recovered code section, excluding the enclosing function's closing brace.
    pub recovered_lines: Range<usize>,
    pub opaque_instructions: usize,
    pub unresolved_conditions: usize,
    pub uses_goto: bool,
    pub parameters: Vec<Variable>,
    pub locals: Vec<Variable>,
    pub debug_format: Option<DebugFormat>,
}

impl DecompiledFunction {
    pub fn display_address(&self, address: u64) -> u64 {
        self.source_aliases
            .get(&address)
            .copied()
            .unwrap_or(address)
    }
}

#[derive(Debug)]
pub struct Line {
    pub address: Option<u64>,
    pub text: String,
    pub decode_gap: Option<DecodeGap>,
}

#[derive(Debug, Clone, Copy)]
pub struct DecodeGap {
    pub resume_at: u64,
    pub method: RecoveryMethod,
}

impl fmt::Display for DecompiledFunction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for line in &self.lines {
            writeln!(f, "{}", line.text)?;
        }
        Ok(())
    }
}

struct Block {
    body: Vec<Line>,
    exit: Exit,
    exit_address: u64,
}

enum Exit {
    Return(String),
    Goto(u64),
    Branch {
        condition: String,
        taken: u64,
        other: u64,
    },
    Switch(switches::Switch),
    DecodeGap {
        resume_at: u64,
        method: RecoveryMethod,
    },
    Stop(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Abi {
    Unknown,
    WindowsX64,
    SystemV64,
    X86Stack,
    Aapcs64,
    DarwinArm64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum X86Mode {
    X86,
    X64,
}

impl X86Mode {
    fn bitness(self) -> u32 {
        self.architecture().bitness()
    }

    fn architecture(self) -> Mode {
        match self {
            Self::X86 => Mode::X86,
            Self::X64 => Mode::X64,
        }
    }
}

impl Abi {
    pub fn for_image(format: Format, mode: Mode) -> Self {
        match (format, mode) {
            (Format::Raw, _) => Self::Unknown,
            (Format::MachO, Mode::Arm64) => Self::DarwinArm64,
            (Format::Elf | Format::Pe, Mode::Arm64) => Self::Aapcs64,
            (Format::Pe, Mode::X64) => Self::WindowsX64,
            (_, Mode::X64) => Self::SystemV64,
            (_, Mode::X86) => Self::X86Stack,
            _ => Self::Unknown,
        }
    }
}

pub fn decompile(report: &Analysis, mode: Mode, entry: u64) -> Option<DecompiledFunction> {
    decompile_with_abi(report, mode, entry, Abi::Unknown)
}

pub fn decompile_with_abi(
    report: &Analysis,
    mode: Mode,
    entry: u64,
    abi: Abi,
) -> Option<DecompiledFunction> {
    decompile_with_debug(report, mode, entry, abi, None)
}

pub fn decompile_with_debug(
    report: &Analysis,
    mode: Mode,
    entry: u64,
    abi: Abi,
    symbols: Option<&DebugSymbols>,
) -> Option<DecompiledFunction> {
    if mode == Mode::Arm64 {
        return arm64_c::decompile(report, entry, abi, symbols);
    }
    if mode.is_riscv() {
        return riscv_c::decompile(report, mode, entry, symbols);
    }
    let function = symbols.and_then(|symbols| symbols.function(entry));
    let LiftedX86 {
        mode,
        mut recovered,
        blocks,
        recovered_blocks,
        count,
    } = lift_x86(report, mode, entry, abi, symbols, lift::View::Pseudocode)?;
    let name = function
        .map(|function| function.name.as_str())
        .or_else(|| {
            report
                .functions
                .get(&entry)
                .map(|function| function.name.as_str())
        })
        .map(|name| identifier(name, entry))
        .unwrap_or_else(|| format!("sub_{entry:x}"));
    let mut text = Writer {
        lines: Vec::new(),
        resume_points: blocks
            .values()
            .chain(recovered_blocks.values())
            .filter_map(|block| match block.exit {
                Exit::DecodeGap { resume_at, .. } => Some(resume_at),
                _ => None,
            })
            .collect(),
    };
    let mut parameters: Vec<_> = recovered.params.iter().map(Variable::declaration).collect();
    if function.is_some_and(|function| function.variadic) {
        parameters.push("...".to_owned());
    }
    if parameters.is_empty() {
        parameters.push(
            if function.is_some_and(|function| function.parameters_known) {
                "void"
            } else if !recovered.enabled {
                "/* Unknown ABI */"
            } else {
                "/* no arguments observed */"
            }
            .to_owned(),
        );
    }
    let declarator = format!("{name}({})", parameters.join(", "));
    let signature = function
        .and_then(|function| function.return_type.as_ref())
        .map_or_else(
            || {
                let result = if recovered.return_void {
                    "void"
                } else {
                    recovered.return_type.c_name()
                };
                format!("{result} {declarator}")
            },
            |ty| ty.declaration(&declarator),
        );
    text.line(None, format!("{signature} {{"));
    if count.simd_registers.vectors != 0 {
        let names: Vec<_> = (0..32)
            .filter(|index| count.simd_registers.vectors & (1 << index) != 0)
            .map(|index| format!("__v{index}"))
            .collect();
        text.indented(1, None, format!("__simd_register {};", names.join(", ")));
    }
    if count.simd_registers.masks != 0 {
        let names: Vec<_> = (0..8)
            .filter(|index| count.simd_registers.masks & (1 << index) != 0)
            .map(|index| format!("__k{index}"))
            .collect();
        text.indented(1, None, format!("uint64_t {};", names.join(", ")));
    }
    for local in &recovered.locals {
        text.indented(1, None, format!("{};", local.declaration()));
    }
    for (register, parameter) in recovered.register_copies() {
        let register = format!("{register:?}").to_ascii_lowercase();
        let ty = ValueType::Unsigned(mode.bitness()).c_name();
        text.indented(
            1,
            None,
            format!("{ty} {register} = ({ty}){};", parameter.name),
        );
    }
    if text.lines.len() > 1 {
        text.line(None, "");
    }
    let start = text.lines.len();
    let structured = structure::render(&mut text, &blocks, entry, report, mode, &recovered);
    let complete = structured.is_some();
    let has_index = structured
        .as_ref()
        .is_some_and(|indices| !indices.is_empty());
    if let Some(indices) = structured {
        structure::name_indices(indices, &mut text, &mut recovered.locals, mode);
    } else {
        text.lines.truncate(start);
        for address in std::iter::once(entry).chain(blocks.keys().copied().filter(|&a| a != entry))
        {
            let block = &blocks[&address];
            text.line(Some(address), format!("loc_{address:x}:"));
            text.body(block, 1);
            text.exit(block, &blocks, 1);
        }
    }
    let mut machine_result = None;
    if recovered.has_inferred_return
        && count.opaque == 0
        && count.conditions == 0
        && !text.lines[start..].iter().any(|line| {
            line.text.contains("__call(")
                || line.text.contains("__jump(")
                || line.text.contains("__read_")
        })
    {
        let register = match mode {
            X86Mode::X86 => "eax",
            X86Mode::X64 => "rax",
        };
        let mut changed = false;
        for line in &mut text.lines[start..] {
            let offsets: Vec<_> = word_offsets(&line.text, register).collect();
            for index in offsets.into_iter().rev() {
                let name = if function.is_some() {
                    "__machine_result"
                } else {
                    "result"
                };
                line.text.replace_range(index..index + register.len(), name);
                changed = true;
            }
        }
        if changed {
            machine_result = Some(if function.is_some() {
                "__machine_result"
            } else {
                "result"
            });
            text.lines.insert(
                1,
                Line {
                    address: None,
                    decode_gap: None,
                    text: format!(
                        "    {} {};",
                        ValueType::Unsigned(mode.bitness()).c_name(),
                        if function.is_some() {
                            "__machine_result"
                        } else {
                            "result"
                        },
                    ),
                },
            );
        }
    }
    let source_aliases = if complete {
        structure::fold_reductions(&mut text, report, mode, &mut recovered.locals)
    } else {
        BTreeMap::new()
    };
    if has_index || !source_aliases.is_empty() {
        let variables = recovered
            .params
            .iter()
            .chain(&recovered.locals)
            .map(|variable| (variable.name.as_str(), variable));
        presentation::simplify(&mut text.lines[1..], mode, variables, machine_result);
    }
    let recovery_start = text.lines.len();
    if !recovered_blocks.is_empty() {
        text.line(None, "");
        text.indented(
            1,
            None,
            "/* Recovered code. Incoming machine state is unknown. */",
        );
        for (&address, block) in &recovered_blocks {
            text.line(Some(address), format!("loc_{address:x}:"));
            text.body(block, 1);
            text.exit(block, &recovered_blocks, 1);
        }
    }
    let uses_goto = !complete
        || text.lines[recovery_start..]
            .iter()
            .any(|line| line.text.contains("goto loc_"));
    let recovery_end = text.lines.len();
    let recovered_lines = (recovery_start + 1).min(recovery_end)..recovery_end;
    text.line(None, "}");
    Some(DecompiledFunction {
        name,
        lines: text.lines,
        source_aliases,
        recovered_lines,
        opaque_instructions: count.opaque,
        unresolved_conditions: count.conditions,
        uses_goto,
        parameters: recovered.params,
        locals: recovered.locals,
        debug_format: function.and(symbols.map(|symbols| symbols.format)),
    })
}

struct LiftedX86 {
    mode: X86Mode,
    recovered: recover::Recovery,
    blocks: BTreeMap<u64, Block>,
    recovered_blocks: BTreeMap<u64, Block>,
    count: lift::Coverage,
}

fn lift_x86(
    report: &Analysis,
    mode: Mode,
    entry: u64,
    abi: Abi,
    symbols: Option<&DebugSymbols>,
    view: lift::View,
) -> Option<LiftedX86> {
    let mode = match mode {
        Mode::X86 => X86Mode::X86,
        Mode::X64 => X86Mode::X64,
        _ => return None,
    };
    let reachable = report.reachable_blocks(entry);
    if reachable.is_empty() {
        return None;
    }
    let abi = match (mode, abi) {
        (X86Mode::X64, Abi::WindowsX64 | Abi::SystemV64) | (X86Mode::X86, Abi::X86Stack) => abi,
        _ => Abi::Unknown,
    };
    let calls = if view == lift::View::Pseudocode {
        calls::resolve(report, mode, abi, &reachable, symbols)
    } else {
        Default::default()
    };
    let debug = symbols.and_then(|symbols| symbols.function(entry));
    let trace_layouts = view == lift::View::Pseudocode
        && mode == X86Mode::X64
        && debug.is_some_and(|debug| {
            debug.parameters.iter().any(|parameter| {
                parameter
                    .value_type
                    .as_ref()
                    .is_some_and(|ty| ty.nonvolatile_record(false).is_some())
            })
        });
    let mut recovered =
        recover::Recovery::new(report, mode, abi, entry, &reachable, calls, trace_layouts);
    if let Some(debug) = debug {
        recovered.apply_debug(debug, mode, entry);
    }
    let mut count = lift::Coverage::default();
    let mut incoming = if view == lift::View::Pseudocode {
        lift::incoming_comparisons(report, mode, entry, &reachable, &recovered)
    } else {
        BTreeMap::new()
    };
    let mut blocks = reachable
        .iter()
        .map(|&address| {
            (
                address,
                lift::block(
                    report,
                    mode,
                    &report.blocks[&address],
                    &recovered,
                    &mut count,
                    view,
                    incoming.remove(&address),
                ),
            )
        })
        .collect();
    if view == lift::View::Pseudocode {
        switches::recover(report, mode, abi, &recovered, &mut blocks);
    }
    let after_gaps = recovered_addresses(report, entry, &reachable);
    let recovered_blocks = if after_gaps.is_empty() {
        BTreeMap::new()
    } else {
        let mut unknown = recover::Recovery::new(
            report,
            mode,
            Abi::Unknown,
            entry,
            &after_gaps,
            Default::default(),
            false,
        );
        unknown.return_void = symbols
            .and_then(|symbols| symbols.function(entry))
            .and_then(|function| function.return_type.as_ref())
            .is_some_and(|ty| ty.is_void);
        after_gaps
            .into_iter()
            .map(|address| {
                (
                    address,
                    lift::block(
                        report,
                        mode,
                        &report.blocks[&address],
                        &unknown,
                        &mut count,
                        view,
                        None,
                    ),
                )
            })
            .collect()
    };
    Some(LiftedX86 {
        mode,
        recovered,
        blocks,
        recovered_blocks,
        count,
    })
}

fn recovered_addresses(report: &Analysis, entry: u64, reachable: &BTreeSet<u64>) -> BTreeSet<u64> {
    if report.issues.is_empty() {
        return BTreeSet::new();
    }
    let mut displayed = report.listing_blocks(entry);
    displayed.retain(|address| !reachable.contains(address));
    displayed
}

fn transfer(target: u64, blocks: &BTreeMap<u64, Block>) -> String {
    if blocks.contains_key(&target) {
        format!("goto loc_{target:x};")
    } else {
        format!("__jump({target:#x});")
    }
}

fn word_offsets<'a>(text: &'a str, word: &'a str) -> impl Iterator<Item = usize> + 'a {
    let identifier = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
    text.match_indices(word).filter_map(move |(index, _)| {
        let starts_word = index == 0 || !identifier(&text.as_bytes()[index - 1]);
        let is_member = text[..index].ends_with('.') || text[..index].ends_with("->");
        let ends_word = text
            .as_bytes()
            .get(index + word.len())
            .is_none_or(|byte| !identifier(byte));
        (starts_word && ends_word && !is_member).then_some(index)
    })
}

fn replace_word_once(text: &str, word: &str, replacement: &str) -> Option<String> {
    let mut offsets = word_offsets(text, word);
    let index = offsets.next()?;
    if offsets.next().is_some() {
        return None;
    }
    let mut edit = text.to_owned();
    edit.replace_range(index..index + word.len(), replacement);
    Some(edit)
}

struct Writer {
    lines: Vec<Line>,
    resume_points: BTreeSet<u64>,
}

impl Writer {
    fn native_body(
        &mut self,
        entry: u64,
        blocks: &BTreeMap<u64, Block>,
        recovered: &BTreeMap<u64, Block>,
    ) -> (Range<usize>, bool) {
        self.resume_points.extend(
            blocks
                .values()
                .chain(recovered.values())
                .filter_map(|block| match block.exit {
                    Exit::DecodeGap { resume_at, .. } => Some(resume_at),
                    _ => None,
                }),
        );
        let start = self.lines.len();
        if !structure::render_native(self, blocks, entry) {
            self.lines.truncate(start);
            let addresses = std::iter::once(entry)
                .chain(blocks.keys().copied().filter(|&address| address != entry));
            for address in addresses {
                self.labeled_block(blocks, address);
            }
        }
        let recovery_start = self.lines.len();
        if !recovered.is_empty() {
            self.line(None, "");
            self.indented(
                1,
                None,
                "/* Recovered code. Incoming machine state is unknown. */",
            );
            for &address in recovered.keys() {
                self.labeled_block(recovered, address);
            }
        }
        let recovery_end = self.lines.len();
        let uses_goto = self
            .lines
            .iter()
            .any(|line| line.text.contains("goto loc_"));
        (
            (recovery_start + 1).min(recovery_end)..recovery_end,
            uses_goto,
        )
    }

    fn labeled_block(&mut self, blocks: &BTreeMap<u64, Block>, address: u64) {
        let block = &blocks[&address];
        self.line(Some(address), format!("loc_{address:x}:"));
        self.body(block, 1);
        self.exit(block, blocks, 1);
    }

    fn line(&mut self, address: Option<u64>, text: impl Into<String>) {
        self.lines.push(Line {
            address,
            text: text.into(),
            decode_gap: None,
        });
    }

    fn indented(&mut self, indent: usize, address: Option<u64>, text: impl AsRef<str>) {
        self.line(
            address,
            format!("{}{}", "    ".repeat(indent), text.as_ref()),
        );
    }

    fn body(&mut self, block: &Block, indent: usize) {
        self.body_lines(&block.body, indent);
    }

    fn body_lines(&mut self, lines: &[Line], indent: usize) {
        for line in lines {
            self.indented(indent, line.address, &line.text);
        }
    }

    fn resume_anchor(&mut self, address: u64, indent: usize) {
        if self.resume_points.contains(&address) {
            self.indented(
                indent,
                Some(address),
                format!("/* Resume destination {address:#x} */"),
            );
        }
    }

    fn exit(&mut self, block: &Block, blocks: &BTreeMap<u64, Block>, indent: usize) {
        let address = Some(block.exit_address);
        let text = match &block.exit {
            Exit::Return(value) if value.is_empty() => "return;".to_owned(),
            Exit::Return(value) => format!("return {value};"),
            Exit::Goto(target) => transfer(*target, blocks),
            Exit::DecodeGap { resume_at, method } => {
                self.lines.push(Line {
                    address,
                    text: format!("{}__decode_gap({:#x}); /* Decode gap. Resume candidate {resume_at:#x} ({}). */",
                        "    ".repeat(indent), block.exit_address, method.label()),
                    decode_gap: Some(DecodeGap { resume_at: *resume_at, method: *method }),
                });
                return;
            }
            Exit::Stop(code) => code.clone(),
            Exit::Switch(switch) => {
                self.indented(indent, address, format!("switch ({}) {{", switch.selector));
                for arm in &switch.arms {
                    for label in &arm.labels {
                        self.indented(indent + 1, address, format!("case {label}:"));
                    }
                    self.indented(indent + 2, address, transfer(arm.target, blocks));
                }
                self.indented(indent + 1, address, "default:");
                self.indented(indent + 2, address, transfer(switch.default, blocks));
                self.indented(indent, None, "}");
                return;
            }
            Exit::Branch {
                condition,
                taken,
                other,
            } => {
                self.indented(
                    indent,
                    address,
                    format!("if ({condition}) {}", transfer(*taken, blocks)),
                );
                transfer(*other, blocks)
            }
        };
        self.indented(indent, address, text);
    }
}

fn identifier(name: &str, address: u64) -> String {
    if is_c_identifier(name) {
        name.to_owned()
    } else {
        format!("sub_{address:x}")
    }
}

pub fn is_c_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let first = chars.next();
    let keyword = matches!(
        name,
        "auto"
            | "break"
            | "case"
            | "char"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "extern"
            | "float"
            | "for"
            | "goto"
            | "if"
            | "inline"
            | "int"
            | "long"
            | "register"
            | "restrict"
            | "return"
            | "short"
            | "signed"
            | "sizeof"
            | "static"
            | "struct"
            | "switch"
            | "typedef"
            | "union"
            | "unsigned"
            | "void"
            | "volatile"
            | "while"
            | "true"
            | "false"
            | "bool"
            | "alignas"
            | "alignof"
            | "asm"
            | "constexpr"
            | "nullptr"
            | "static_assert"
            | "thread_local"
            | "typeof"
            | "typeof_unqual"
            | "_Alignas"
            | "_Alignof"
            | "_Atomic"
            | "_BitInt"
            | "_Bool"
            | "_Complex"
            | "_Decimal32"
            | "_Decimal64"
            | "_Decimal128"
            | "_Generic"
            | "_Imaginary"
            | "_Noreturn"
            | "_Static_assert"
            | "_Thread_local"
    );
    !keyword
        && first.is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}
