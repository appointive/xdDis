mod lanes;
mod mask_test;
pub(super) use mask_test::MaskTest;

use super::{Mode, Site, memory_address, operand};
use crate::decode::x86::{Instruction, OpKind, Register};

#[derive(Default)]
pub(in crate::decompile) struct Registers {
    pub vectors: u32,
    pub masks: u8,
}

fn mask_bits(suffix: &str) -> Option<u32> {
    match suffix {
        "b" => Some(8),
        "w" => Some(16),
        "d" => Some(32),
        "q" => Some(64),
        _ => None,
    }
}

// The pseudocode uses one storage object for each overlapping XMM/YMM/ZMM slot.
// The z setters clear the upper bits, while legacy setters retain them.
pub(super) fn lower(
    instruction: &Instruction,
    mode: Mode,
    site: Site<'_>,
    returned: &mut Option<String>,
    registers: &mut Registers,
) -> Option<String> {
    let name = instruction.vector_name()?;
    if matches!(instruction.memory_segment(), Register::FS | Register::GS) {
        return None;
    }
    let view = Operands {
        instruction,
        mode,
        site,
    };
    let modifiers = instruction.vector_modifiers();
    let statement = if let Some(statement) = lanes::lower(&view, name, modifiers, returned) {
        statement
    } else {
        if modifiers.mask != 0
            || modifiers.zeroing
            || modifiers.broadcast != 0
            || !modifiers.rounding.is_empty()
        {
            return None;
        }
        match name {
            _ if instruction.simd_interleave().is_some() => {
                let (high, chunk) = instruction.simd_interleave()?;
                let width = view.width(0);
                let right = instruction.op_count().checked_sub(1)?;
                let lhs = view.read(right.checked_sub(1)?, width, false)?;
                let rhs = view.read(right, width, !instruction.vector_zeroes_upper())?;
                let half = if high { "high" } else { "low" };
                let operation = format!(
                    "__simd_interleave_{half}{}_{width}({lhs}, {rhs})",
                    chunk * 8
                );
                view.write(width, &operation, false)?
            }
            "vzeroupper" => "__simd_vzeroupper();".to_owned(),
            "movdqa" | "movdqu" | "movaps" | "movups" | "movapd" | "movupd" => {
                let width = view.width(0);
                let aligned = matches!(name, "movdqa" | "movaps" | "movapd");
                view.write(width, &view.read(1, width, aligned)?, aligned)?
            }
            "movd" | "movq" if instruction.op_count() == 2 => {
                let scalar = if name == "movd" { 32 } else { 64 };
                if instruction.op0_register().vector_index().is_some() {
                    let width = view.width(0);
                    if width != 128 {
                        return None;
                    }
                    let value = view.scalar(1, scalar)?;
                    view.write(width, &format!("__simd_from_u{scalar}({value})"), false)?
                } else if instruction.op1_register().vector_index().is_some() {
                    let value = view.scalar(1, scalar)?;
                    operand(instruction, 0, mode, site)?.write(mode, &value, returned, false)?
                } else {
                    return None;
                }
            }
            "pbroadcastd" => {
                let width = view.width(0);
                let value = view.scalar(1, 32)?;
                view.write(
                    width,
                    &format!("__simd_broadcast_u32_{width}({value})"),
                    false,
                )?
            }
            "extracti128" | "extractf128" => {
                let source = view.read(1, 256, false)?;
                let lane = instruction.immediate(2) & 1;
                view.write(128, &format!("__simd_extract128({source}, {lane})"), false)?
            }
            "pshufd" | "psrldq" | "pslldq" => {
                let width = view.width(0);
                let index = instruction.op_count().checked_sub(1)?;
                let source = view.read(
                    index.checked_sub(1)?,
                    width,
                    !instruction.vector_zeroes_upper(),
                )?;
                let immediate = instruction.immediate(index);
                let operation = match name {
                    "pshufd" => "shuffle_u32x4",
                    "psrldq" => "shift_right_bytes128",
                    _ => "shift_left_bytes128",
                };
                view.write(
                    width,
                    &format!("__simd_{operation}_{width}({source}, {immediate:#x})"),
                    false,
                )?
            }
            _ => {
                let operation = match name {
                    "paddb" => "add_u8",
                    "paddw" => "add_u16",
                    "paddd" => "add_u32",
                    "paddq" => "add_u64",
                    "psubb" => "sub_u8",
                    "psubw" => "sub_u16",
                    "psubd" => "sub_u32",
                    "psubq" => "sub_u64",
                    "phaddd" => "horizontal_add_u32",
                    "pxor" | "xorps" | "xorpd" => "xor",
                    "pand" | "andps" | "andpd" => "and",
                    "por" | "orps" | "orpd" => "or",
                    _ => return None,
                };
                let width = view.width(0);
                let right = instruction.op_count().checked_sub(1)?;
                let left = right.checked_sub(1)?;
                let value = if operation == "xor"
                    && instruction.op_register(left).vector_index().is_some()
                    && instruction.op_register(left) == instruction.op_register(right)
                {
                    format!("__simd_zero{width}()")
                } else {
                    let lhs = view.read(left, width, !instruction.vector_zeroes_upper())?;
                    let rhs = view.read(right, width, !instruction.vector_zeroes_upper())?;
                    format!("__simd_{operation}_{width}({lhs}, {rhs})")
                };
                view.write(width, &value, false)?
            }
        }
    };
    for index in 0..instruction.op_count() {
        if let Some(register) = instruction.op_register(index).vector_index() {
            registers.vectors |= 1 << register;
        }
        if let Some(register) = instruction.op_register(index).opmask_index() {
            registers.masks |= 1 << register;
        }
    }
    if modifiers.mask != 0 {
        registers.masks |= 1 << modifiers.mask;
    }
    Some(statement)
}

struct Operands<'a> {
    instruction: &'a Instruction,
    mode: Mode,
    site: Site<'a>,
}

impl Operands<'_> {
    fn width(&self, index: u32) -> usize {
        let bytes = if self.instruction.op_kind(index) == OpKind::Memory {
            self.instruction.memory_size().size()
        } else {
            self.instruction.op_register(index).size()
        };
        bytes * 8
    }

    fn read(&self, index: u32, width: usize, aligned: bool) -> Option<String> {
        if self.width(index) != width || !matches!(width, 128 | 256 | 512) {
            return None;
        }
        if self.instruction.op_kind(index) == OpKind::Memory {
            let address = memory_address(self.instruction, self.mode, self.site);
            let alignment = if aligned { 'a' } else { 'u' };
            Some(format!("__simd_load{alignment}{width}({address})"))
        } else {
            let register = self.instruction.op_register(index).vector_index()?;
            Some(format!("__simd_low{width}(__v{register})"))
        }
    }

    fn write(&self, width: usize, value: &str, aligned: bool) -> Option<String> {
        if self.width(0) != width || !matches!(width, 128 | 256 | 512) {
            return None;
        }
        if self.instruction.op0_kind() == OpKind::Memory {
            let address = memory_address(self.instruction, self.mode, self.site);
            let alignment = if aligned { 'a' } else { 'u' };
            Some(format!(
                "__simd_store{alignment}{width}({address}, {value});"
            ))
        } else {
            let register = self.instruction.op0_register().vector_index()?;
            let zero = if self.instruction.vector_zeroes_upper() {
                "z"
            } else {
                ""
            };
            Some(format!("__simd_set{width}{zero}(&__v{register}, {value});"))
        }
    }

    fn scalar(&self, index: u32, bits: u32) -> Option<String> {
        if let Some(register) = self.instruction.op_register(index).vector_index() {
            Some(format!("__simd_low{bits}(__v{register})"))
        } else {
            let operand = operand(self.instruction, index, self.mode, self.site)?;
            (operand.bits()? == bits).then(|| operand.read(self.mode))
        }
    }
}
