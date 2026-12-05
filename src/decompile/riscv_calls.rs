use super::{IrBlock, IrExit, ValueType, calls, identifier, riscv_abi::A0};
use crate::{
    analysis::Analysis,
    debug::{DebugSymbols, DebugType},
    decode::{Flow, Instruction, riscv_gpr},
    image::Mode,
};
use serde::Serialize;
use std::{collections::BTreeSet, fmt};

/// A call with a verified register-only RISC-V integer ABI signature.
#[derive(Debug, Serialize)]
pub struct RiscVCall {
    pub name: String,
    pub arguments: Vec<RiscVCallValue>,
    pub result: Option<RiscVCallValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup_address: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct RiscVCallValue {
    pub register: u32,
    pub c_type: String,
    #[serde(skip)]
    pub(super) ty: ValueType,
}

impl fmt::Display for RiscVCall {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("ABI (")?;
        for (index, argument) in self.arguments.iter().enumerate() {
            if index != 0 {
                out.write_str(", ")?;
            }
            write!(out, "{}: {}", riscv_gpr(argument.register), argument.c_type)?;
        }
        match &self.result {
            Some(result) => write!(
                out,
                ") -> {}: {}",
                riscv_gpr(result.register),
                result.c_type
            ),
            None => out.write_str(") -> void"),
        }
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
            c_type: ty.c_name().trim_end().into(),
            ty,
        });
        let arguments = signature
            .params
            .into_iter()
            .zip(A0..)
            .map(|(parameter, register)| RiscVCallValue {
                register,
                c_type: parameter.spelling,
                ty: parameter.ty,
            })
            .collect();
        return Some(RiscVCall {
            name: identifier(&import.name, slot),
            arguments,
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
        || function.parameters.len() > 8
    {
        return None;
    }
    let return_type = function.return_type.as_ref()?;
    let result = if return_type.is_void {
        None
    } else {
        Some(scalar(return_type, xlen, A0)?)
    };
    let arguments = function
        .parameters
        .iter()
        .zip(A0..)
        .map(|(parameter, register)| scalar(parameter.value_type.as_ref()?, xlen, register))
        .collect::<Option<_>>()?;
    Some(RiscVCall {
        name: identifier(&function.name, target),
        arguments,
        result,
        setup_address,
    })
}

fn scalar(ty: &DebugType, xlen: u32, register: u32) -> Option<RiscVCallValue> {
    let representation = ty.representation?;
    let width = representation.bits(xlen);
    if !matches!(width, 8 | 16 | 32 | 64) || width > xlen || ty.size? != u64::from(width / 8) {
        return None;
    }
    Some(RiscVCallValue {
        register,
        c_type: ty.name(),
        ty: representation,
    })
}
