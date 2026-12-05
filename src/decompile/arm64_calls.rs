use super::{Abi, Arm64FloatWidth, IrBlock, IrExit, ValueType, calls, identifier};
use crate::{
    analysis::Analysis,
    debug::{DebugSymbols, DebugType},
    decode::{Flow, Instruction, arm64_values as cpu},
};
use serde::Serialize;
use std::{collections::BTreeSet, fmt};

pub(super) const FLOAT_CALL_CLOBBERS: u32 = 0xffff_00ff;

/// A fixed scalar call identified by matching debug information or a versioned import.
#[derive(Debug, Serialize)]
pub struct Arm64Call {
    pub name: String,
    pub target: Arm64CallTarget,
    pub arguments: Vec<Arm64Argument>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Arm64CallType>,
}

impl Arm64Call {
    /// Outgoing parameter area rounded to the call-aligned stack size.
    pub(super) fn stack_size(&self) -> Option<i64> {
        let mut end = 0;
        for argument in &self.arguments {
            if let Arm64CallLocation::Stack { offset } = argument.location {
                end = end.max(offset.checked_add(i64::from(argument.value_type.width / 8))?);
            }
        }
        Some(end.checked_add(15)? & !15)
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Arm64CallTarget {
    Direct { address: u64 },
    Import { slot: u64, symbol: String },
}

#[derive(Debug, Serialize)]
pub struct Arm64Argument {
    pub location: Arm64CallLocation,
    #[serde(flatten)]
    pub value_type: Arm64CallType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub constant: Option<u64>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub incoming_register: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incoming_float_register: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incoming_stack_offset: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_sp_offset: Option<i64>,
    #[serde(skip)]
    pub(super) stack_initialized: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Arm64CallLocation {
    Register { index: u8 },
    FloatRegister { index: u8 },
    VectorRegister { index: u8 },
    Stack { offset: i64 },
}

#[derive(Debug, Serialize)]
pub struct Arm64CallType {
    pub c_type: String,
    pub width: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub float_width: Option<Arm64FloatWidth>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub vector: bool,
    #[serde(skip)]
    pub(super) integer: Option<ValueType>,
}

impl Arm64CallType {
    fn new(ty: ValueType, c_type: String) -> Self {
        Self {
            c_type,
            width: ty.bits(64) as u8,
            float_width: None,
            vector: false,
            integer: Some(ty),
        }
    }

    pub(super) fn from_debug(ty: &DebugType) -> Option<Self> {
        if ty.neon_vector {
            Some(Self {
                c_type: ty.name(),
                width: 128,
                float_width: None,
                integer: None,
                vector: true,
            })
        } else if let Some(width) = ty.float_bits.and_then(Arm64FloatWidth::from_bits) {
            Some(Self {
                c_type: ty.name(),
                width: width.bits(),
                float_width: Some(width),
                vector: false,
                integer: None,
            })
        } else {
            Some(Self::new(scalar(ty)?, ty.name()))
        }
    }

    pub(super) fn is_pointer(&self) -> bool {
        matches!(
            self.integer,
            Some(ValueType::Pointer | ValueType::TypedPointer { .. })
        )
    }
}

pub(super) fn scalar(ty: &DebugType) -> Option<ValueType> {
    let representation = ty.representation?;
    let width = representation.bits(64);
    (matches!(width, 8 | 16 | 32 | 64) && ty.size? == u64::from(width / 8))
        .then_some(representation)
}

impl fmt::Display for Arm64Call {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}(", self.name)?;
        for (index, argument) in self.arguments.iter().enumerate() {
            if index != 0 {
                out.write_str(", ")?;
            }
            write!(out, "{} ", argument.value_type.c_type)?;
            match argument.location {
                Arm64CallLocation::Register { index } => {
                    let prefix = if argument.value_type.width <= 32 {
                        'w'
                    } else {
                        'x'
                    };
                    write!(out, "{prefix}{index}")?;
                }
                Arm64CallLocation::FloatRegister { index } => {
                    out.write_str(&argument.value_type.float_width.unwrap().register(index))?;
                }
                Arm64CallLocation::VectorRegister { index } => write!(out, "v{index}")?,
                Arm64CallLocation::Stack { offset } => write!(out, "[sp + {offset:#x}]")?,
            }
            if let Some(constant) = argument.constant {
                write!(out, " = {constant:#x}")?;
            } else if let Some(index) = argument.incoming_float_register {
                write!(
                    out,
                    " = input {}",
                    argument.value_type.float_width.unwrap().register(index)
                )?;
            }
        }
        out.write_str(")")?;
        if let Some(result) = &self.result {
            let register = result.float_width.map_or_else(
                || {
                    if result.vector {
                        "v0".into()
                    } else if result.width <= 32 {
                        "w0".into()
                    } else {
                        "x0".into()
                    }
                },
                |width| width.register(0),
            );
            write!(out, " -> {} {register}", result.c_type)?;
        }
        Ok(())
    }
}

pub(super) fn annotate(
    report: &Analysis,
    abi: Abi,
    blocks: &mut [IrBlock],
    symbols: Option<&DebugSymbols>,
) {
    if report.import_transfers.is_empty() && symbols.is_none() {
        return;
    }
    let locals: BTreeSet<_> = blocks.iter().map(|block| block.address).collect();
    for block in blocks {
        for operation in &mut block.operations {
            let instruction = &report.instructions[&operation.address];
            if matches!(instruction.flow, Flow::Call { .. }) {
                operation.arm64_call = resolve(report, abi, instruction, symbols);
            }
        }
        let terminal = &mut block.terminator;
        let external = match terminal.exit {
            IrExit::ImportJump { .. } => true,
            IrExit::Jump { target } => {
                !locals.contains(&target) && report.functions.contains_key(&target)
            }
            _ => false,
        };
        if external {
            terminal.arm64_call = report
                .instructions
                .get(&terminal.address)
                .filter(|instruction| matches!(instruction.flow, Flow::Jump { .. }))
                .and_then(|instruction| resolve(report, abi, instruction, symbols));
        }
    }
}

fn resolve(
    report: &Analysis,
    abi: Abi,
    instruction: &Instruction,
    symbols: Option<&DebugSymbols>,
) -> Option<Arm64Call> {
    let word = cpu::word(instruction)?;
    let direct = matches!(word & 0x7c00_0000, 0x1400_0000);
    let register_transfer = matches!(word & 0xffff_fc1f, 0xd61f_0000 | 0xd63f_0000);
    if !(direct || register_transfer) {
        return None;
    }

    if let Some((slot, import)) = report.import_at_transfer(instruction.address) {
        if !calls::is_glibc_import(import) {
            return None;
        }
        let signature = calls::libc_signature(&import.name, 64)?;
        let result = signature
            .result
            .map(|ty| Arm64CallType::new(ty, ty.c_name().into()));
        let args = signature
            .params
            .into_iter()
            .map(|argument| Arm64CallType::new(argument.ty, argument.spelling));
        return Some(Arm64Call {
            name: identifier(&import.name, slot),
            target: Arm64CallTarget::Import {
                slot,
                symbol: import.display_name(),
            },
            arguments: locations(abi, args)?,
            result,
        });
    }
    let address = instruction.flow.target()?;
    if matches!(instruction.flow, Flow::Call { .. }) && address == instruction.end() {
        return None;
    }
    let symbols = symbols?;
    let function = symbols.function(address)?;
    if !symbols.has_default_calling_convention(address)
        || !function.parameters_known
        || function.variadic
    {
        return None;
    }
    let return_type = function.return_type.as_ref()?;
    let result = if return_type.is_void {
        None
    } else {
        Some(Arm64CallType::from_debug(return_type)?)
    };
    let args = function
        .parameters
        .iter()
        .map(|argument| Arm64CallType::from_debug(argument.value_type.as_ref()?))
        .collect::<Option<Vec<_>>>()?;
    Some(Arm64Call {
        name: identifier(&function.name, address),
        target: Arm64CallTarget::Direct { address },
        arguments: locations(abi, args)?,
        result,
    })
}

pub(super) fn locations(
    abi: Abi,
    arguments: impl IntoIterator<Item = Arm64CallType>,
) -> Option<Vec<Arm64Argument>> {
    let mut next_stack = 0i64;
    let mut next_int = 0u8;
    let mut next_float = 0u8;
    arguments
        .into_iter()
        .map(|value_type| {
            let location = match (value_type.float_width, value_type.vector) {
                (Some(_), false) if next_float < 8 => {
                    let index = next_float;
                    next_float += 1;
                    Arm64CallLocation::FloatRegister { index }
                }
                (None, true) if next_float < 8 => {
                    let index = next_float;
                    next_float += 1;
                    Arm64CallLocation::VectorRegister { index }
                }
                (None, false) if next_int < 8 => {
                    let index = next_int;
                    next_int += 1;
                    Arm64CallLocation::Register { index }
                }
                (_, true) => return None,
                _ => {
                    let size = i64::from(value_type.width / 8);
                    let slot = match abi {
                        Abi::Aapcs64 => 8,
                        Abi::DarwinArm64 => size,
                        _ => return None,
                    };
                    let offset = (next_stack.checked_add(slot - 1)?) & !(slot - 1);
                    next_stack = offset.checked_add(slot)?;
                    Arm64CallLocation::Stack { offset }
                }
            };
            Some(Arm64Argument {
                location,
                value_type,
                constant: None,
                incoming_register: false,
                incoming_float_register: None,
                incoming_stack_offset: None,
                entry_sp_offset: None,
                stack_initialized: false,
            })
        })
        .collect()
}
