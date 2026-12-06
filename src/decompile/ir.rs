use super::{
    Abi, Arm64Call, Arm64Effect, Arm64FloatEffect, Arm64FloatWidth, Arm64Input, Arm64Predicate,
    Arm64Result, Arm64StackAccess, Arm64VectorEffect, Arm64VectorLayout, Exit, RiscVCall,
    RiscVInput, RiscVIntegerEffect, RiscVResult, RiscVStackAccess, arm64_abi, arm64_calls,
    arm64_ir, lift, lift_x86, recovered_addresses, riscv_calls, riscv_ir, riscv_stack,
};
use crate::{
    analysis::{Analysis, DecodeIssue, EdgeKind, IndirectCall, JumpTableSelector, RecoveryMethod},
    debug::DebugSymbols,
    decode::{Flow, Instruction, arm64_float, arm64_values, arm64_vector, riscv, riscv_gpr},
    image::Mode,
};
use serde::Serialize;
use std::{borrow::Cow, fmt};

/// A low-level function view before C control-flow structuring. Operands retain
/// machine widths and recovered names, and the IR may contain opaque operations.
#[derive(Debug, Serialize)]
pub struct IrFunction {
    pub entry: u64,
    pub name: String,
    pub architecture: Mode,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub riscv_ilp32e: bool,
    pub blocks: Vec<IrBlock>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub arm64_inputs: Vec<Arm64Input>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub riscv_inputs: Vec<RiscVInput>,
}

impl IrFunction {
    pub fn input_header(&self) -> Option<String> {
        if !self.arm64_inputs.is_empty() {
            let inputs = self
                .arm64_inputs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            let kind = if self
                .arm64_inputs
                .iter()
                .any(|input| matches!(input, Arm64Input::VectorRegister { .. }))
            {
                "register and stack"
            } else if self.arm64_inputs.iter().any(|input| {
                matches!(
                    input,
                    Arm64Input::FloatRegister { .. } | Arm64Input::FloatStack { .. }
                )
            }) {
                "scalar"
            } else {
                "integer"
            };
            return Some(format!(
                "// Observed AArch64 {kind} inputs ({})",
                inputs.join(", ")
            ));
        }
        if self.riscv_inputs.is_empty() {
            return None;
        }
        let inputs = self
            .riscv_inputs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let abi = if self.riscv_ilp32e { "ILP32E" } else { "ABI" };
        Some(format!("// Observed {abi} inputs ({})", inputs.join(", ")))
    }
}

#[derive(Debug, Serialize)]
pub struct IrBlock {
    pub address: u64,
    pub recovered: bool,
    pub operations: Vec<IrOperation>,
    pub terminator: IrTerminator,
}

impl IrBlock {
    pub fn header(&self) -> String {
        let suffix = if self.recovered {
            "  // Recovered code, incoming state unknown"
        } else {
            ""
        };
        format!("bb_{:x}:{suffix}", self.address)
    }
}

#[derive(Debug, Serialize)]
pub struct IrOperation {
    pub address: u64,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub indirect_call: Option<IndirectCall>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arm64_effect: Option<Arm64Effect>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arm64_float: Option<Arm64FloatEffect>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arm64_vector: Option<Arm64VectorEffect>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arm64_stack_access: Option<Arm64StackAccess>,
    #[serde(skip)]
    pub(super) arm64_sp_offset: Option<i64>,
    /// Entry argument underlying this transfer or pure address calculation.
    #[serde(skip)]
    pub(super) arm64_argument_address: Option<super::arm64_abi::ArgumentAddress>,
    /// Entry integer argument supplying a register offset or a pure scaled value.
    #[serde(skip)]
    pub(super) arm64_argument_index: Option<super::arm64_abi::ScaledArgument>,
    #[serde(skip)]
    pub(super) arm64_frame_registers: u32,
    #[serde(skip)]
    pub(super) arm64_redundant_float_store: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arm64_call: Option<Arm64Call>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub riscv_effect: Option<RiscVIntegerEffect>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub riscv_call: Option<RiscVCall>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack_access: Option<RiscVStackAccess>,
}

impl IrOperation {
    pub fn display_text(&self) -> Cow<'_, str> {
        if let Some(call) = &self.arm64_call {
            return Cow::Owned(format!("{}  // {call}", self.text));
        }
        if let Some(access) = self.arm64_stack_access {
            return Cow::Owned(format!("{}  // {access}", self.text));
        }
        if let Some(call) = &self.riscv_call {
            return Cow::Owned(format!("{}  // {call}", self.text));
        }
        match self.stack_access {
            Some(access) => Cow::Owned(format!("{}  // {access}", self.text)),
            None => Cow::Borrowed(&self.text),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct IrTerminator {
    pub address: u64,
    #[serde(flatten)]
    pub exit: IrExit,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arm64_condition: Option<Arm64Predicate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arm64_result: Option<Arm64Result>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arm64_float_result: Option<Arm64FloatWidth>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arm64_vector_result: Option<Arm64VectorLayout>,
    /// Known displacement from entry SP at an ordinary AArch64 return.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arm64_return_sp_offset: Option<i64>,
    #[serde(skip)]
    pub(super) arm64_restored_registers: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arm64_call: Option<Arm64Call>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub riscv_result: Option<RiscVResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub riscv_call: Option<RiscVCall>,
}

impl IrTerminator {
    pub fn display_text(&self) -> String {
        if let Some(call) = &self.arm64_call {
            return format!("{}  // Tail call {call}", self.exit);
        }
        if let Some(call) = &self.riscv_call {
            return format!("{}  // Tail call {} {call}", self.exit, call.name);
        }
        if let Some(width) = self.arm64_float_result {
            let integer = self
                .arm64_result
                .map_or_else(String::new, |result| format!(" or {result}"));
            return format!(
                "{}  // Floating-point result candidate {} ({}){integer}",
                self.exit,
                width.register(0),
                width.name()
            );
        }
        if let Some(shape) = self.arm64_vector_result {
            let integer = self
                .arm64_result
                .map_or_else(String::new, |result| format!(" or {result}"));
            return format!(
                "{}  // SIMD result candidate v0.{shape}{integer}",
                self.exit
            );
        }
        if let Some(result) = self.arm64_result {
            return format!("{}  // Integer result candidate {result}", self.exit);
        }
        let mut text = self.exit.to_string();
        if let Some(result) = self.riscv_result {
            text.push_str("  // Integer result candidate ");
            text.push_str(riscv_gpr(result.register));
            if let Some(high) = result.high_register {
                text.push('/');
                text.push_str(riscv_gpr(high));
            }
            if let Some(constant) = result.constant {
                text.push_str(&format!(" = {constant:#x}"));
            }
        }
        text
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IrExit {
    Return {
        value: Option<String>,
    },
    Jump {
        target: u64,
    },
    IndirectJump {
        operand: String,
    },
    ImportJump {
        name: String,
        slot: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        thunk: Option<u64>,
    },
    Branch {
        condition: String,
        taken: u64,
        other: u64,
    },
    Switch {
        table_address: u64,
        default_target: u64,
        case_targets: Vec<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        selector: Option<JumpTableSelector>,
    },
    Stop {
        effect: String,
    },
    DecodeGap {
        resume_at: u64,
        method: RecoveryMethod,
    },
}

pub fn lift_ir(
    report: &Analysis,
    mode: Mode,
    entry: u64,
    abi: Abi,
    symbols: Option<&DebugSymbols>,
) -> Option<IrFunction> {
    let debug = symbols.and_then(|symbols| symbols.function(entry));
    let name = debug
        .map(|function| function.name.as_str())
        .or_else(|| {
            report
                .functions
                .get(&entry)
                .map(|function| function.name.as_str())
        })
        .map_or_else(|| format!("sub_{entry:x}"), str::to_owned);
    let mut blocks = if mode.is_x86() {
        let lifted = lift_x86(report, mode, entry, abi, symbols, lift::View::Ir)?;
        lifted
            .blocks
            .into_iter()
            .map(|(address, block)| (address, block, false))
            .chain(
                lifted
                    .recovered_blocks
                    .into_iter()
                    .map(|(address, block)| (address, block, true)),
            )
            .map(|(address, block, recovered)| {
                let operations = block
                    .body
                    .into_iter()
                    .map(|line| {
                        let address = line
                            .address
                            .expect("lifted operations have a source instruction");
                        let flow = report
                            .instructions
                            .get(&address)
                            .map(|instruction| instruction.flow);
                        IrOperation {
                            address,
                            text: format_operation(&line.text, flow),
                            indirect_call: None,
                            arm64_effect: None,
                            arm64_float: None,
                            arm64_vector: None,
                            arm64_stack_access: None,
                            arm64_sp_offset: None,
                            arm64_argument_address: None,
                            arm64_argument_index: None,
                            arm64_frame_registers: 0,
                            arm64_redundant_float_store: false,
                            arm64_call: None,
                            riscv_effect: None,
                            riscv_call: None,
                            stack_access: None,
                        }
                    })
                    .collect();
                let exit = if let Some(table) = report.jump_tables.get(&block.exit_address) {
                    IrExit::Switch {
                        table_address: table.address,
                        default_target: table.default_target,
                        case_targets: table.case_targets.clone(),
                        selector: table.selector.clone(),
                    }
                } else {
                    match block.exit {
                        Exit::Return(value) => IrExit::Return {
                            value: (!value.is_empty()).then_some(value),
                        },
                        Exit::Switch(_) => {
                            unreachable!("structured switches are generated only for C")
                        }
                        Exit::Goto(target) => IrExit::Jump { target },
                        Exit::DecodeGap { resume_at, method } => {
                            IrExit::DecodeGap { resume_at, method }
                        }
                        Exit::Branch {
                            condition,
                            taken,
                            other,
                        } => IrExit::Branch {
                            condition,
                            taken,
                            other,
                        },
                        Exit::Stop(effect) => match effect
                            .strip_prefix("__jump(")
                            .and_then(|operand| operand.strip_suffix(");"))
                        {
                            Some(operand) => IrExit::IndirectJump {
                                operand: operand.to_owned(),
                            },
                            None => IrExit::Stop {
                                effect: format_operation(&effect, None),
                            },
                        },
                    }
                };
                IrBlock {
                    address,
                    recovered,
                    operations,
                    terminator: IrTerminator {
                        address: block.exit_address,
                        exit,
                        riscv_result: None,
                        arm64_condition: None,
                        arm64_result: None,
                        arm64_float_result: None,
                        arm64_vector_result: None,
                        arm64_return_sp_offset: None,
                        arm64_restored_registers: 0,
                        arm64_call: None,
                        riscv_call: None,
                    },
                }
            })
            .collect::<Vec<_>>()
    } else {
        let reachable = report.reachable_blocks(entry);
        let after_gaps = recovered_addresses(report, entry, &reachable);
        reachable
            .into_iter()
            .map(|address| control_flow_block(report, mode, address, false))
            .chain(
                after_gaps
                    .into_iter()
                    .map(|address| control_flow_block(report, mode, address, true)),
            )
            .collect::<Vec<_>>()
    };
    blocks.sort_unstable_by_key(|block| block.address);
    let arm64_inputs = if mode == Mode::Arm64 {
        arm64_calls::annotate(report, abi, &mut blocks, symbols);
        let return_type = debug.and_then(|function| function.return_type.as_ref());
        let allow_integer_result = return_type
            .is_none_or(|ty| !ty.is_void && ty.representation.is_some_and(|ty| ty.bits(64) <= 64));
        let allow_float_result = return_type.is_none_or(|ty| ty.float_bits.is_some());
        arm64_abi::annotate(
            report,
            entry,
            &mut blocks,
            allow_integer_result,
            allow_float_result,
            return_type.is_none_or(|ty| ty.neon_vector),
        )
    } else {
        Vec::new()
    };
    let riscv_inputs = if mode.is_riscv() {
        riscv_calls::annotate(report, mode, &mut blocks, symbols);
        let void = debug
            .and_then(|function| function.return_type.as_ref())
            .is_some_and(|ty| ty.is_void);
        let return_width = debug
            .and_then(|function| function.return_type.as_ref())
            .filter(|_| {
                symbols.is_some_and(|symbols| symbols.has_default_calling_convention(entry))
            })
            .and_then(|ty| super::riscv_abi::scalar(ty, mode.bitness()))
            .map(|ty| ty.bits(mode.bitness()));
        riscv_stack::annotate(report, mode, entry, &mut blocks, void, return_width)
    } else {
        Vec::new()
    };
    (!blocks.is_empty()).then_some(IrFunction {
        entry,
        name,
        architecture: mode,
        riscv_ilp32e: mode == Mode::RiscV32 && report.riscv_ilp32e,
        blocks,
        arm64_inputs,
        riscv_inputs,
    })
}

fn control_flow_block(report: &Analysis, mode: Mode, address: u64, recovered: bool) -> IrBlock {
    if let Some(DecodeIssue::Resynchronized { resume_at, method }) = report.issues.get(&address) {
        return IrBlock {
            address,
            recovered,
            operations: Vec::new(),
            terminator: IrTerminator {
                address,
                riscv_result: None,
                arm64_condition: None,
                arm64_result: None,
                arm64_float_result: None,
                arm64_vector_result: None,
                arm64_return_sp_offset: None,
                arm64_restored_registers: 0,
                arm64_call: None,
                riscv_call: None,
                exit: IrExit::DecodeGap {
                    resume_at: *resume_at,
                    method: *method,
                },
            },
        };
    }
    let block = &report.blocks[&address];
    let mut operations = Vec::new();
    let mut arm64_condition = None;
    let mut last = address;
    let mut exit = block
        .successors
        .iter()
        .find(|edge| edge.kind != EdgeKind::Recovery)
        .map_or_else(
            || IrExit::Stop {
                effect: if block.instruction_count == 0 {
                    "unknown instruction semantics".to_owned()
                } else {
                    "no decoded successor".to_owned()
                },
            },
            |edge| IrExit::Jump {
                target: edge.target,
            },
        );
    for instruction in report.block_instructions(block) {
        last = instruction.address;
        let indirect_call = report.indirect_calls.get(&last);
        let riscv_effect = mode
            .is_riscv()
            .then(|| riscv::integer_effect(instruction, mode))
            .flatten();
        let arm64_float = (mode == Mode::Arm64 && instruction.flow == Flow::Next)
            .then(|| {
                arm64_values::word(instruction)
                    .and_then(|word| arm64_float::decode(word, instruction.address))
            })
            .flatten();
        let arm64_vector =
            (mode == Mode::Arm64 && instruction.flow == Flow::Next && arm64_float.is_none())
                .then(|| {
                    arm64_values::word(instruction)
                        .and_then(|word| arm64_vector::decode(word, instruction.address))
                })
                .flatten();
        let arm64_effect = (mode == Mode::Arm64 && arm64_float.is_none() && arm64_vector.is_none())
            .then(|| arm64_ir::lift(instruction))
            .flatten();
        let text = match (instruction.flow, report.import_at_transfer(last)) {
            (Flow::Next, _) => {
                if let Some(effect) = &arm64_effect {
                    effect.to_string()
                } else if let Some(effect) = arm64_float {
                    arm64_ir::FloatExpression(effect).to_string()
                } else if let Some(effect) = arm64_vector {
                    arm64_ir::VectorExpression(effect).to_string()
                } else if let Some(effect) = &riscv_effect {
                    riscv_ir::render(effect, mode.bitness())
                } else {
                    format!("asm {:?}", instruction.text)
                }
            }
            (Flow::Call { target }, Some((slot, import))) => {
                let mut text = format!("call_import {} via GOT[{slot:#x}]", import.display_name());
                if let Some(thunk) = target {
                    use std::fmt::Write as _;
                    let _ = write!(text, " (thunk {thunk:#x})");
                }
                text
            }
            (
                Flow::Call {
                    target: Some(target),
                },
                None,
            ) => {
                let name = report
                    .functions
                    .get(&target)
                    .map_or_else(|| format!("{target:#x}"), |function| function.name.clone());
                format!("call {name}")
            }
            (Flow::Call { target: None }, None) => match indirect_call {
                Some(call) => format!(
                    "call_indirect machine({:?})  // {}",
                    instruction.text,
                    call.label()
                ),
                None => format!("call_indirect machine({:?})", instruction.text),
            },
            (Flow::Jump { target }, Some((slot, import))) => {
                exit = IrExit::ImportJump {
                    name: import.display_name(),
                    slot,
                    thunk: target,
                };
                break;
            }
            (flow, _) => {
                exit = match flow {
                    Flow::Return => IrExit::Return { value: None },
                    Flow::Jump {
                        target: Some(target),
                    } => IrExit::Jump { target },
                    Flow::Jump { target: None } => match report.jump_tables.get(&last) {
                        Some(table) => IrExit::Switch {
                            table_address: table.address,
                            default_target: table.default_target,
                            case_targets: table.case_targets.clone(),
                            selector: table.selector.clone(),
                        },
                        None => IrExit::IndirectJump {
                            operand: format!("machine({:?})", instruction.text),
                        },
                    },
                    Flow::Conditional { target } => {
                        if mode == Mode::Arm64 {
                            arm64_condition = arm64_ir::predicate(instruction);
                        }
                        IrExit::Branch {
                            condition: arm64_condition.as_ref().map_or_else(
                                || branch_condition(mode, instruction),
                                ToString::to_string,
                            ),
                            taken: target,
                            other: instruction.fallthrough(mode),
                        }
                    }
                    Flow::Stop => IrExit::Stop {
                        effect: format!("asm {:?}", instruction.text),
                    },
                    _ => unreachable!(),
                };
                break;
            }
        };
        operations.push(IrOperation {
            address: last,
            text,
            indirect_call: indirect_call.cloned(),
            arm64_effect,
            arm64_float,
            arm64_vector,
            arm64_stack_access: None,
            arm64_sp_offset: None,
            arm64_argument_address: None,
            arm64_argument_index: None,
            arm64_frame_registers: 0,
            arm64_redundant_float_store: false,
            arm64_call: None,
            riscv_effect,
            riscv_call: None,
            stack_access: None,
        });
    }
    if report.non_returning_calls.contains(&last) {
        exit = IrExit::Stop {
            effect: "non-returning call".to_owned(),
        };
    }
    IrBlock {
        address,
        recovered,
        operations,
        terminator: IrTerminator {
            address: last,
            exit,
            arm64_condition,
            arm64_result: None,
            arm64_float_result: None,
            arm64_vector_result: None,
            arm64_return_sp_offset: None,
            arm64_restored_registers: 0,
            arm64_call: None,
            riscv_result: None,
            riscv_call: None,
        },
    }
}

fn branch_condition(mode: Mode, instruction: &Instruction) -> String {
    if mode.is_riscv() {
        if let Some((lhs, rhs, comparison)) = riscv::branch_comparison(instruction) {
            return format!(
                "{}.{} {}, {}",
                comparison.condition(),
                mode.bitness(),
                riscv_gpr(lhs),
                riscv_gpr(rhs)
            );
        }
    }
    format!("machine_condition({:?})", instruction.text)
}

fn format_operation(statement: &str, flow: Option<Flow>) -> String {
    let statement = statement.strip_suffix(';').unwrap_or(statement);
    if let Some(operands) = statement
        .strip_prefix("__asm(")
        .and_then(|value| value.strip_suffix(')'))
    {
        return format!("asm {operands}");
    }
    if let Some(target) = statement
        .strip_prefix("__call(")
        .and_then(|value| value.strip_suffix(')'))
    {
        let op = if matches!(flow, Some(Flow::Call { target: None })) {
            "call_indirect"
        } else {
            "call"
        };
        return format!("{op} {target}");
    }
    for op in ["cmp", "test"] {
        if let Some((width, operands)) = statement
            .strip_prefix("__")
            .and_then(|value| value.strip_prefix(op))
            .and_then(|value| value.split_once('('))
        {
            return format!(
                "flags = {op}.{width} {}",
                operands.strip_suffix(')').unwrap_or(operands)
            );
        }
    }
    statement.to_owned()
}

impl fmt::Display for IrExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Return { value: Some(value) } => write!(f, "ret {value}"),
            Self::Return { value: None } => f.write_str("ret"),
            Self::Jump { target } => write!(f, "jump bb_{target:x}"),
            Self::IndirectJump { operand } => write!(f, "jump_indirect {operand}"),
            Self::ImportJump { name, slot, thunk } => {
                write!(f, "jump_import {name} via GOT[{slot:#x}]")?;
                if let Some(thunk) = thunk {
                    write!(f, " (thunk {thunk:#x})")?;
                }
                Ok(())
            }
            Self::Branch {
                condition,
                taken,
                other,
            } => write!(f, "branch {condition}, bb_{taken:x}, bb_{other:x}"),
            Self::Stop { effect } => write!(f, "stop {effect}"),
            Self::DecodeGap { resume_at, method } => write!(
                f,
                "decode_gap  // Unknown semantics, resume candidate bb_{resume_at:x} ({})",
                method.label()
            ),
            Self::Switch {
                table_address,
                default_target,
                case_targets,
                selector,
            } => {
                write!(f, "switch {table_address:#x} [")?;
                let first = selector.as_ref().map_or(0, |selector| selector.first_case);
                for (index, target) in case_targets.iter().enumerate() {
                    if index != 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{}:bb_{target:x}", first + index as i64)?;
                }
                write!(f, "] (out of range → bb_{default_target:x})")?;
                if let Some(selector) = selector {
                    write!(f, " ({} before {:#x})", selector.register, selector.before)?;
                }
                Ok(())
            }
        }
    }
}

impl fmt::Display for IrFunction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "fn {} @ {:#x} [{}{}]",
            self.name.escape_debug(),
            self.entry,
            self.architecture.label(),
            if self.riscv_ilp32e { ", ILP32E" } else { "" }
        )?;
        if let Some(header) = self.input_header() {
            writeln!(f, "{header}")?;
        }
        for block in &self.blocks {
            writeln!(f, "\n{}", block.header())?;
            for operation in &block.operations {
                writeln!(
                    f,
                    "  {:#018x}  {}",
                    operation.address,
                    operation.display_text()
                )?;
            }
            writeln!(
                f,
                "  {:#018x}  {}",
                block.terminator.address,
                block.terminator.display_text()
            )?;
        }
        Ok(())
    }
}
