use super::{
    IrBlock, IrExit, ValueType, calls, identifier,
    riscv_abi::{A0, ArgumentLayout, IntegerAbi, Location, scalar},
};
use crate::{
    analysis::Analysis,
    debug::DebugSymbols,
    decode::{Flow, Instruction, riscv_gpr},
    image::Mode,
};
use serde::Serialize;
use std::{collections::BTreeSet, fmt};

/// A call with a verified scalar RISC-V integer ABI signature.
#[derive(Debug, Serialize)]
pub struct RiscVCall {
    pub name: String,
    pub arguments: Vec<RiscVCallValue>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stack_arguments: Vec<RiscVStackArgument>,
    pub result: Option<RiscVCallValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup_address: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct RiscVCallValue {
    pub register: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub high: Option<RiscVHighWord>,
    pub c_type: String,
    #[serde(skip)]
    pub(super) ty: ValueType,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RiscVHighWord {
    Register { register: u32 },
    Stack(RiscVStackWord),
}

#[derive(Debug, Serialize)]
pub struct RiscVStackArgument {
    #[serde(flatten)]
    pub low: RiscVStackWord,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub high: Option<RiscVStackWord>,
    pub c_type: String,
    #[serde(skip)]
    pub(super) ty: ValueType,
}

#[derive(Debug, Serialize)]
pub struct RiscVStackWord {
    /// Byte offset from SP at the call instruction.
    pub offset: i64,
    /// Width of the value. The ABI slot itself is one machine word.
    pub width: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_offset: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<RiscVStackArgumentSource>,
}

impl RiscVStackWord {
    fn new(offset: i64, width: u32) -> Self {
        Self {
            offset,
            width,
            entry_offset: None,
            source: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RiscVStackArgumentSource {
    Constant { value: u64 },
    Incoming { offset: i64, width: u32 },
}

impl RiscVCall {
    pub(super) fn stack_words(&self) -> impl Iterator<Item = &RiscVStackWord> {
        self.arguments
            .iter()
            .filter_map(|argument| match &argument.high {
                Some(RiscVHighWord::Stack(word)) => Some(word),
                _ => None,
            })
            .chain(
                self.stack_arguments
                    .iter()
                    .flat_map(|argument| [&argument.low].into_iter().chain(&argument.high)),
            )
    }

    pub(super) fn stack_words_mut(&mut self) -> impl Iterator<Item = &mut RiscVStackWord> {
        self.arguments
            .iter_mut()
            .filter_map(|argument| match &mut argument.high {
                Some(RiscVHighWord::Stack(word)) => Some(word),
                _ => None,
            })
            .chain(
                self.stack_arguments
                    .iter_mut()
                    .flat_map(|argument| [&mut argument.low].into_iter().chain(&mut argument.high)),
            )
    }
}

impl RiscVCallValue {
    pub(super) fn high_register(&self) -> Option<u32> {
        match self.high {
            Some(RiscVHighWord::Register { register }) => Some(register),
            _ => None,
        }
    }
}

impl fmt::Display for RiscVCall {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("ABI (")?;
        for (index, argument) in self.arguments.iter().enumerate() {
            if index != 0 {
                out.write_str(", ")?;
            }
            write!(out, "{}", riscv_gpr(argument.register))?;
            match &argument.high {
                Some(RiscVHighWord::Register { register }) => {
                    write!(out, "/{}", riscv_gpr(*register))?
                }
                Some(RiscVHighWord::Stack(word)) => write!(out, "/sp[{:#x}]", word.offset)?,
                None => {}
            }
            write!(out, ": {}", argument.c_type)?;
            if let Some(RiscVHighWord::Stack(word)) = &argument.high {
                write!(out, " (high sp[{:#x}]{})", word.offset, stack_source(word))?;
            }
        }
        for argument in &self.stack_arguments {
            write!(out, ", sp[{:#x}]", argument.low.offset)?;
            if let Some(high) = &argument.high {
                write!(
                    out,
                    "/sp[{:#x}]: {} (low sp[{:#x}]{}, high sp[{:#x}]{})",
                    high.offset,
                    argument.c_type,
                    argument.low.offset,
                    stack_source(&argument.low),
                    high.offset,
                    stack_source(high)
                )?;
            } else {
                write!(out, ": {}{}", argument.c_type, stack_source(&argument.low))?;
            }
        }
        match &self.result {
            Some(result) => {
                write!(out, ") -> {}", riscv_gpr(result.register))?;
                if let Some(high) = result.high_register() {
                    write!(out, "/{}", riscv_gpr(high))?;
                }
                write!(out, ": {}", result.c_type)
            }
            None => out.write_str(") -> void"),
        }
    }
}

fn stack_source(word: &RiscVStackWord) -> String {
    match word.source {
        Some(RiscVStackArgumentSource::Constant { value }) => format!(" = {value:#x}"),
        Some(RiscVStackArgumentSource::Incoming { offset, .. }) => {
            format!(" = entry_sp[{offset:#x}]")
        }
        None => String::new(),
    }
}

pub(super) fn annotate(
    report: &Analysis,
    mode: Mode,
    blocks: &mut [IrBlock],
    symbols: Option<&DebugSymbols>,
) {
    if report.import_transfers.is_empty() && symbols.is_none() {
        return;
    }
    let local_blocks: BTreeSet<_> = blocks.iter().map(|block| block.address).collect();
    for block in blocks {
        let mut previous = None;
        for operation in &mut block.operations {
            let instruction = &report.instructions[&operation.address];
            if matches!(instruction.flow, Flow::Call { .. }) {
                operation.riscv_call = resolve(report, mode, instruction, symbols, previous);
            }
            previous = Some(instruction);
        }

        let terminal = &mut block.terminator;
        let tail = match terminal.exit {
            IrExit::ImportJump { .. } => true,
            IrExit::Jump { target } => {
                report.functions.contains_key(&target) && !local_blocks.contains(&target)
            }
            _ => false,
        };
        if tail
            && let Some(instruction) = report.instructions.get(&terminal.address)
            && matches!(instruction.flow, Flow::Jump { .. })
        {
            terminal.riscv_call = resolve(report, mode, instruction, symbols, previous);
        }
    }
}

fn resolve(
    report: &Analysis,
    mode: Mode,
    instruction: &Instruction,
    symbols: Option<&DebugSymbols>,
    previous: Option<&Instruction>,
) -> Option<RiscVCall> {
    let call = matches!(instruction.flow, Flow::Call { .. });
    let mut setup_address = None;
    if let Ok(bytes) = <[u8; 4]>::try_from(instruction.bytes.as_slice()) {
        let word = u32::from_le_bytes(bytes);
        // JAL/JALR can use an alternate link register or write another GPR.
        if !matches!(word & 0x7f, 0x67 | 0x6f) || (word >> 7) & 31 != u32::from(call) {
            return None;
        }
        let scratch = if call { 1 } else { 6 };
        if word & 0x7f == 0x67 && (word >> 15) & 31 == scratch {
            setup_address = previous
                .filter(|prior| {
                    prior.end() == instruction.address
                        && <[u8; 4]>::try_from(prior.bytes.as_slice()).is_ok_and(|bytes| {
                            u32::from_le_bytes(bytes) & 0xfff == 0x17 | (scratch << 7)
                        })
                })
                .map(|prior| prior.address);
        }
    }
    let xlen = mode.bitness();
    if let Some((slot, import)) = report.import_at_transfer(instruction.address) {
        if !calls::is_glibc_import(import) {
            return None;
        }
        let signature = calls::libc_signature(&import.name, xlen)?;
        let result = signature.result.map(|ty| RiscVCallValue {
            register: A0,
            high: None,
            c_type: ty.c_name().trim_end().into(),
            ty,
        });
        let arguments = signature
            .params
            .into_iter()
            .zip(A0..)
            .map(|(parameter, register)| RiscVCallValue {
                register,
                high: None,
                c_type: parameter.spelling,
                ty: parameter.ty,
            })
            .collect();
        return Some(RiscVCall {
            name: identifier(&import.name, slot),
            arguments,
            stack_arguments: Vec::new(),
            result,
            setup_address,
        });
    }

    let target = instruction.flow.target()?;
    if target == instruction.fallthrough(mode) && call {
        return None;
    }
    let symbols = symbols?;
    let function = symbols.function(target)?;
    if !symbols.has_default_calling_convention(target)
        || !function.parameters_known
        || function.variadic
    {
        return None;
    }
    let return_type = function.return_type.as_ref()?;
    let result = if return_type.is_void {
        None
    } else {
        let ty = scalar(return_type, xlen)?;
        Some(RiscVCallValue {
            register: A0,
            high: (ty.bits(xlen) > xlen).then_some(RiscVHighWord::Register { register: A0 + 1 }),
            c_type: return_type.name(),
            ty,
        })
    };
    let mut arguments = Vec::new();
    let mut stack_arguments = Vec::new();
    let mut layout = ArgumentLayout::new(IntegerAbi::new(mode, report.riscv_ilp32e));
    for parameter in &function.parameters {
        let debug_type = parameter.value_type.as_ref()?;
        let ty = scalar(debug_type, xlen)?;
        let c_type = debug_type.name();
        let (low, high) = layout.scalar(ty);
        match low {
            Location::Register(register) => arguments.push(RiscVCallValue {
                register,
                high: high.map(|location| match location {
                    Location::Register(register) => RiscVHighWord::Register { register },
                    Location::Stack(offset) => {
                        RiscVHighWord::Stack(RiscVStackWord::new(offset, xlen))
                    }
                }),
                c_type,
                ty,
            }),
            Location::Stack(offset) => stack_arguments.push(RiscVStackArgument {
                low: RiscVStackWord::new(offset, ty.bits(xlen).min(xlen)),
                high: match high {
                    Some(Location::Stack(offset)) => Some(RiscVStackWord::new(offset, xlen)),
                    _ => None,
                },
                c_type,
                ty,
            }),
        }
    }
    Some(RiscVCall {
        name: identifier(&function.name, target),
        arguments,
        stack_arguments,
        result,
        setup_address,
    })
}
