use crate::decode::{
    Flow, Instruction, arm64_memory_target,
    arm64_values::{
        self as cpu, Bitfield, CONDITIONS, LogicOperand, Offset, Product, SP, ShiftedLogic, ValueOp,
    },
};
use serde::Serialize;
use std::fmt;

/// A64 register slot 31 is either the stack pointer or the zero register.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Arm64Register {
    General { index: u8 },
    StackPointer,
    Zero,
}

impl Arm64Register {
    pub(super) fn scalar_fp_gpr(index: u8, address_base: bool) -> Self {
        Self::general(if index == 31 && address_base {
            SP
        } else {
            index
        })
    }

    fn general(index: u8) -> Self {
        match index {
            SP => Self::StackPointer,
            31 => Self::Zero,
            _ => Self::General { index },
        }
    }

    pub(super) fn name(self, width: u8) -> String {
        match (self, width) {
            (Self::General { index }, 32) => format!("w{index}"),
            (Self::General { index }, _) => format!("x{index}"),
            (Self::StackPointer, 32) => "wsp".into(),
            (Self::StackPointer, _) => "sp".into(),
            (Self::Zero, 32) => "wzr".into(),
            (Self::Zero, _) => "xzr".into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Arm64Shift {
    pub operation: &'static str,
    pub amount: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Arm64Extension {
    pub from_width: u8,
    pub signed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Arm64Operand {
    Register {
        register: Arm64Register,
        width: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        extension: Option<Arm64Extension>,
        #[serde(skip_serializing_if = "Option::is_none")]
        shift: Option<Arm64Shift>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        inverted: bool,
    },
    Immediate {
        value: u64,
    },
    Condition {
        condition: &'static str,
    },
}

impl Arm64Operand {
    fn reg(index: u8, width: u8) -> Self {
        Self::Register {
            register: Arm64Register::general(index),
            width,
            extension: None,
            shift: None,
            inverted: false,
        }
    }

    fn shifted(operand: ShiftedLogic, width: u8) -> Self {
        Self::Register {
            register: Arm64Register::general(operand.register),
            width,
            extension: None,
            shift: (operand.amount != 0).then_some(Arm64Shift {
                operation: operand.shift.label(),
                amount: operand.amount as u8,
            }),
            inverted: operand.invert,
        }
    }

    fn extended(reg: u8, option: u8, shift: u8, width: u8) -> Self {
        let from_width = 8 << (option & 3);
        Self::Register {
            register: Arm64Register::general(reg),
            width: from_width.min(width).max(32),
            extension: (from_width < width).then_some(Arm64Extension {
                from_width,
                signed: option >= 4,
            }),
            shift: (shift != 0).then_some(Arm64Shift {
                operation: "lsl",
                amount: shift,
            }),
            inverted: false,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Arm64Address {
    Literal {
        address: u64,
    },
    Base {
        base: Arm64Register,
        offset: i64,
        #[serde(skip_serializing_if = "Option::is_none")]
        index: Option<Arm64Operand>,
        /// Apply this increment to the base after a successful transfer.
        #[serde(skip_serializing_if = "Option::is_none")]
        writeback: Option<i64>,
    },
}

impl From<super::Arm64FloatAddress> for Arm64Address {
    fn from(address: super::Arm64FloatAddress) -> Self {
        match address {
            super::Arm64FloatAddress::Literal { address } => Self::Literal { address },
            super::Arm64FloatAddress::Base {
                base,
                offset,
                index,
                writeback,
                ..
            } => Self::Base {
                base: Arm64Register::scalar_fp_gpr(base, true),
                offset,
                index: index.map(|index| {
                    Arm64Operand::extended(index.register, index.extension, index.shift, 64)
                }),
                writeback,
            },
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Arm64Effect {
    Compute {
        destination: Arm64Register,
        width: u8,
        operator: &'static str,
        operands: Vec<Arm64Operand>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        sets_flags: bool,
    },
    ConditionalCompare {
        width: u8,
        subtract: bool,
        left: Arm64Operand,
        right: Arm64Operand,
        condition: &'static str,
        else_nzcv: u8,
    },
    Load {
        destination: Arm64Register,
        #[serde(skip_serializing_if = "Option::is_none")]
        second: Option<Arm64Register>,
        address: Arm64Address,
        access_width: u8,
        width: u8,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        signed: bool,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        unprivileged: bool,
    },
    Store {
        source: Arm64Register,
        #[serde(skip_serializing_if = "Option::is_none")]
        second: Option<Arm64Register>,
        address: Arm64Address,
        access_width: u8,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        unprivileged: bool,
    },
    Nop,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Arm64Predicate {
    Flags {
        condition: &'static str,
    },
    Zero {
        register: Arm64Register,
        width: u8,
        nonzero: bool,
    },
    Bit {
        register: Arm64Register,
        bit: u8,
        set: bool,
    },
}

pub(super) fn predicate(instruction: &Instruction) -> Option<Arm64Predicate> {
    let word = cpu::word(instruction)?;
    let register = Arm64Register::general((word & 31) as u8);
    let inverted = word & 0x0100_0000 != 0;
    match word & 0x7e00_0000 {
        0x3400_0000 => Some(Arm64Predicate::Zero {
            register,
            width: width(word),
            nonzero: inverted,
        }),
        0x3600_0000 => Some(Arm64Predicate::Bit {
            register,
            bit: (((word >> 19) & 31) | ((word >> 31) << 5)) as u8,
            set: inverted,
        }),
        _ if word & 0xff00_0000 == 0x5400_0000 => Some(Arm64Predicate::Flags {
            condition: CONDITIONS[(word & 15) as usize],
        }),
        _ => None,
    }
}

fn width(word: u32) -> u8 {
    if word >> 31 == 0 { 32 } else { 64 }
}

pub(super) fn lift(instruction: &Instruction) -> Option<Arm64Effect> {
    use Arm64Operand::{Condition, Immediate};

    if instruction.flow != Flow::Next {
        return None;
    }
    let word = cpu::word(instruction)?;
    let width = width(word);
    let dst = (word & 31) as u8;
    let src = ((word >> 5) & 31) as u8;
    let rm = ((word >> 16) & 31) as u8;
    let reg = |index| Arm64Operand::reg(index, width);
    let compute = |operator, operands| Arm64Effect::Compute {
        destination: Arm64Register::general(dst),
        width,
        operator,
        operands,
        sets_flags: false,
    };

    if word == 0xd503_201f {
        return Some(Arm64Effect::Nop);
    }
    if let Some(effect) = memory(word, instruction.address, dst, src) {
        return Some(effect);
    }
    if let Some(operator) = cpu::register_binary(word) {
        return Some(compute(operator, vec![reg(src), reg(rm)]));
    }
    if let Some(operand) = cpu::shifted_add_sub(word) {
        return Some(add_sub(
            dst,
            src,
            Arm64Operand::shifted(operand, width),
            width,
            word,
        ));
    }
    if let Some(field) = cpu::bitfield(word) {
        use cpu::BitfieldKind::{Insert, Signed, Unsigned};
        return Some(match field {
            Bitfield::Extract { right, shift: 0 } => compute("copy", vec![reg(right)]),
            Bitfield::Extract { right, shift } if right == src => compute(
                "ror",
                vec![
                    reg(src),
                    Immediate {
                        value: u64::from(shift),
                    },
                ],
            ),
            Bitfield::Extract { right, shift } => compute(
                "extr",
                vec![
                    reg(src),
                    reg(right),
                    Immediate {
                        value: u64::from(shift),
                    },
                ],
            ),
            Bitfield::Move(field) if field.rotate == 0 && field.end == width - 1 => {
                compute("copy", vec![reg(src)])
            }
            Bitfield::Move(field) if field.kind != Insert && field.end == width - 1 => compute(
                if field.kind == Signed { "asr" } else { "lsr" },
                vec![
                    reg(src),
                    Immediate {
                        value: u64::from(field.rotate),
                    },
                ],
            ),
            Bitfield::Move(field) if field.kind == Unsigned && field.end + 1 == field.rotate => {
                compute(
                    "lsl",
                    vec![
                        reg(src),
                        Immediate {
                            value: u64::from(width - field.rotate),
                        },
                    ],
                )
            }
            Bitfield::Move(field) => {
                let mut operands = vec![
                    reg(src),
                    Immediate {
                        value: u64::from(field.rotate),
                    },
                    Immediate {
                        value: u64::from(field.end),
                    },
                ];
                if field.reads_destination() {
                    operands.insert(0, reg(dst));
                }
                compute(field.kind.operator(), operands)
            }
        });
    }
    if word & 0x3fe0_0800 == 0x1a80_0000 {
        let operation = (((word >> 30) & 1) << 1) | ((word >> 10) & 1);
        let condition = CONDITIONS[((word >> 12) & 15) as usize];
        return Some(compute(
            ["csel", "csinc", "csinv", "csneg"][operation as usize],
            vec![reg(src), reg(rm), Arm64Operand::Condition { condition }],
        ));
    }

    match cpu::value_op(instruction) {
        ValueOp::Constant { value, .. } => {
            let address = word & 0x1f00_0000 == 0x1000_0000;
            Some(Arm64Effect::Compute {
                destination: Arm64Register::general(dst),
                width: if address { 64 } else { width },
                operator: if address { "addr" } else { "const" },
                operands: vec![Immediate { value }],
                sets_flags: false,
            })
        }
        ValueOp::Copy { src, .. } => Some(compute("copy", vec![reg(src)])),
        ValueOp::MovePart { mask, value, .. } => Some(compute(
            "insert_mask",
            vec![reg(dst), Immediate { value: mask }, Immediate { value }],
        )),
        ValueOp::AddSub { left, right, .. } => {
            let right = match right {
                Offset::Immediate(value) => Immediate {
                    value: value as u64,
                },
                Offset::Register { reg, option, shift } => {
                    Arm64Operand::extended(reg, option, shift, width)
                }
            };
            Some(add_sub(dst, left, right, width, word))
        }
        ValueOp::Carry(op) => Some(Arm64Effect::Compute {
            destination: Arm64Register::general(op.dst),
            width,
            operator: if op.subtract { "sbc" } else { "adc" },
            operands: vec![reg(op.left), reg(op.right), Condition { condition: "hs" }],
            sets_flags: op.flags,
        }),
        ValueOp::ConditionalCompare(compare) => Some(Arm64Effect::ConditionalCompare {
            width,
            subtract: compare.subtract,
            left: reg(compare.left),
            right: match compare.right {
                cpu::CompareOperand::Register(register) => reg(register),
                cpu::CompareOperand::Immediate(value) => Immediate {
                    value: u64::from(value),
                },
            },
            condition: CONDITIONS[usize::from(compare.condition)],
            else_nzcv: compare.else_nzcv,
        }),
        ValueOp::Logic { src, op, value, .. } => {
            let dst = if dst == 31 && op != 3 && matches!(value, LogicOperand::Immediate(_)) {
                SP
            } else {
                dst
            };
            let right = match value {
                LogicOperand::Immediate(value) => Immediate { value },
                LogicOperand::Register(value) => Arm64Operand::shifted(value, width),
            };
            Some(Arm64Effect::Compute {
                destination: Arm64Register::general(dst),
                width,
                operator: ["and", "or", "xor", "and"][op as usize],
                operands: vec![reg(src), right],
                sets_flags: op == 3,
            })
        }
        ValueOp::Unary { src, op, .. } => Some(compute(op.label(), vec![reg(src)])),
        ValueOp::Multiply(multiply) => {
            let (operator, input_width) = match multiply.product {
                Product::Word | Product::Doubleword => {
                    (if multiply.subtract { "msub" } else { "madd" }, width)
                }
                Product::SignedLong => (
                    if multiply.subtract {
                        "smsubl"
                    } else {
                        "smaddl"
                    },
                    32,
                ),
                Product::UnsignedLong => (
                    if multiply.subtract {
                        "umsubl"
                    } else {
                        "umaddl"
                    },
                    32,
                ),
                Product::SignedHigh => ("smulh", 64),
                Product::UnsignedHigh => ("umulh", 64),
            };
            let mut operands = vec![
                Arm64Operand::reg(multiply.left, input_width),
                Arm64Operand::reg(multiply.right, input_width),
            ];
            if let Some(accumulator) = multiply.accumulator {
                operands.push(reg(accumulator));
            }
            Some(compute(operator, operands))
        }
        ValueOp::ShiftRight { src, shift, .. } => Some(compute(
            "lsr",
            vec![
                reg(src),
                Immediate {
                    value: u64::from(shift),
                },
            ],
        )),
        _ => None,
    }
}

fn add_sub(dst: u8, left: u8, right: Arm64Operand, width: u8, word: u32) -> Arm64Effect {
    let sets_flags = word & (1 << 29) != 0;
    let sp_form = word & 0x1f80_0000 == 0x1100_0000 || word & 0x1f20_0000 == 0x0b20_0000;
    let dst = if dst == 31 && !sets_flags && sp_form {
        SP
    } else {
        dst
    };
    Arm64Effect::Compute {
        destination: Arm64Register::general(dst),
        width,
        operator: if word & (1 << 30) == 0 { "add" } else { "sub" },
        operands: vec![Arm64Operand::reg(left, width), right],
        sets_flags,
    }
}

fn memory(word: u32, pc: u64, first: u8, base: u8) -> Option<Arm64Effect> {
    let destination = Arm64Register::general(first);
    let size = (word >> 30) as u8;
    if word & 0x3f00_0000 == 0x1800_0000 {
        let (access_width, width, signed) = match size {
            0 => (32, 32, false),
            1 => (64, 64, false),
            2 => (32, 64, true),
            _ => return None,
        };
        return Some(Arm64Effect::Load {
            destination,
            second: None,
            address: Arm64Address::Literal {
                address: arm64_memory_target(word, pc)?,
            },
            access_width,
            width,
            signed,
            unprivileged: false,
        });
    }

    let base_register = Arm64Register::general(if base == 31 { SP } else { base });
    if word & 0x3e00_0000 == 0x2800_0000 {
        let load = word & (1 << 22) != 0;
        let mode = (word >> 23) & 3;
        if mode == 0 {
            return None;
        }
        let (access_width, width, signed) = match (load, size) {
            (_, 0) => (32, 32, false),
            (_, 2) => (64, 64, false),
            (true, 1) => (32, 64, true),
            _ => return None,
        };
        let second = ((word >> 10) & 31) as u8;
        let displacement =
            i64::from((((word >> 15) & 127) as i32) << 25 >> 25) * i64::from(access_width / 8);
        let writeback = matches!(mode, 1 | 3).then_some(displacement);
        if load && first == second
            || writeback.is_some() && base != 31 && (base == first || base == second)
        {
            return None;
        }
        let address = Arm64Address::Base {
            base: base_register,
            offset: if mode == 1 { 0 } else { displacement },
            index: None,
            writeback,
        };
        let second = Some(Arm64Register::general(second));
        return Some(if load {
            Arm64Effect::Load {
                destination,
                second,
                address,
                access_width,
                width,
                signed,
                unprivileged: false,
            }
        } else {
            Arm64Effect::Store {
                source: destination,
                second,
                address,
                access_width,
                unprivileged: false,
            }
        });
    }

    let bytes = 1 << size;
    let (offset, writeback) = cpu::memory_operand(word, bytes)?;
    if writeback.is_some() && base != 31 && base == first {
        return None;
    }
    let (offset, index) = match offset {
        Offset::Immediate(offset) => (offset, None),
        Offset::Register { reg, option, shift } => {
            (0, Some(Arm64Operand::extended(reg, option, shift, 64)))
        }
    };
    let address = Arm64Address::Base {
        base: base_register,
        offset,
        index,
        writeback,
    };
    let unprivileged = word & 0x3f20_0c00 == 0x3800_0800;
    let access_width = bytes * 8;
    let op = (word >> 22) & 3;
    match (op, size) {
        (0, _) => Some(Arm64Effect::Store {
            source: destination,
            second: None,
            address,
            access_width,
            unprivileged,
        }),
        (1, _) | (2, 0..=2) | (3, 0..=1) => Some(Arm64Effect::Load {
            destination,
            second: None,
            address,
            access_width,
            width: if size == 3 || op == 2 { 64 } else { 32 },
            signed: op >= 2,
            unprivileged,
        }),
        _ => None,
    }
}

impl fmt::Display for Arm64Operand {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Immediate { value } => write!(out, "{value:#x}"),
            Self::Condition { condition } => write!(out, "nzcv.{condition}"),
            Self::Register {
                register,
                width,
                extension,
                shift,
                inverted,
            } => {
                if inverted {
                    out.write_str("not(")?;
                }
                if let Some(shift) = shift {
                    write!(out, "{}(", shift.operation)?;
                }
                if let Some(extension) = extension {
                    write!(
                        out,
                        "{}{}(",
                        if extension.signed { "sxt" } else { "uxt" },
                        extension.from_width
                    )?;
                }
                out.write_str(&register.name(width))?;
                if extension.is_some() {
                    out.write_str(")")?;
                }
                if let Some(shift) = shift {
                    write!(out, ", {})", shift.amount)?;
                }
                if inverted {
                    out.write_str(")")?;
                }
                Ok(())
            }
        }
    }
}

impl fmt::Display for Arm64Address {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Literal { address } => write!(out, "[{address:#x}]"),
            Self::Base {
                base,
                offset,
                index,
                ..
            } => {
                write!(out, "[{}", base.name(64))?;
                if *offset < 0 {
                    write!(out, " - {:#x}", offset.unsigned_abs())?;
                }
                if *offset > 0 {
                    write!(out, " + {offset:#x}")?;
                }
                if let Some(index) = index {
                    write!(out, " + {index}")?;
                }
                out.write_str("]")
            }
        }
    }
}

impl Arm64Address {
    fn render_writeback(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Self::Base {
            base,
            writeback: Some(delta),
            ..
        } = self
        {
            let register = base.name(64);
            let sign = if *delta < 0 { '-' } else { '+' };
            write!(
                out,
                "; {register} = {register} {sign} {:#x}",
                delta.unsigned_abs()
            )?;
        }
        Ok(())
    }
}

pub(super) struct VectorExpression(pub super::Arm64VectorEffect);

impl fmt::Display for VectorExpression {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        use super::{
            Arm64FloatWidth, Arm64VectorDestinationRead, Arm64VectorEffect::*, Arm64VectorMemory,
            Arm64VectorSource,
        };

        let source = |source, lane_bits| match source {
            Arm64VectorSource::General { index } => Arm64Register::scalar_fp_gpr(index, false)
                .name(if lane_bits == 64 { 64 } else { 32 }),
            Arm64VectorSource::Lane { index, lane } => format!("v{index}[{lane}]"),
        };
        match self.0 {
            Binary {
                operator,
                shape,
                element,
                destination,
                left,
                right,
                accumulator,
            } => {
                write!(
                    out,
                    "v{destination} = {operator}.{}{}x{} ",
                    element.prefix(),
                    shape.lane_bits,
                    shape.lanes
                )?;
                if accumulator {
                    write!(out, "v{destination}, ")?;
                }
                write!(out, "v{left}, v{right}")
            }
            Transform {
                operator,
                destination,
                result,
                left,
                right,
                shift,
                destination_read,
            } => {
                write!(out, "v{destination} = {operator}.{result} ")?;
                match destination_read {
                    Some(Arm64VectorDestinationRead::Accumulate) => {
                        write!(out, "v{destination}.{result}, ")?
                    }
                    Some(Arm64VectorDestinationRead::PreserveLowHalf) => {
                        write!(out, "low64(v{destination}), ")?
                    }
                    None => {}
                }
                write!(out, "v{}.{}", left.index, left.value_type)?;
                if let Some(right) = right {
                    write!(out, ", v{}.{}", right.index, right.value_type)?;
                }
                if let Some(shift) = shift {
                    write!(out, ", {shift}")?;
                }
                Ok(())
            }
            Immediate {
                destination,
                shape,
                lane_value,
                ..
            } => {
                write!(
                    out,
                    "v{destination} = splat.u{}x{} {lane_value:#x}",
                    shape.lane_bits, shape.lanes
                )
            }
            FloatImmediate {
                destination,
                shape,
                bits,
            } => {
                let width = Arm64FloatWidth::from_bits(shape.lane_bits).unwrap();
                let value = crate::decode::arm64_float::immediate(width, bits);
                write!(
                    out,
                    "v{destination} = splat.f{}x{} {value}",
                    shape.lane_bits, shape.lanes
                )
            }
            Broadcast {
                destination,
                shape,
                source: input,
            } => {
                write!(
                    out,
                    "v{destination} = splat.u{}x{} {}",
                    shape.lane_bits,
                    shape.lanes,
                    source(input, shape.lane_bits)
                )
            }
            Insert {
                destination,
                lane,
                lane_bits,
                source: input,
            } => {
                write!(
                    out,
                    "v{destination} = insert.u{lane_bits} v{destination}, {lane}, {}",
                    source(input, lane_bits)
                )
            }
            ExtractBytes {
                destination,
                left,
                right,
                shape,
                offset,
            } => {
                write!(
                    out,
                    "v{destination} = ext.b8x{} v{left}, v{right}, {offset}",
                    shape.lanes
                )
            }
            Extract {
                destination,
                width,
                source,
                lane_bits,
                lane,
                signed,
            } => {
                let operation = if signed {
                    "extract_signed"
                } else {
                    "extract_unsigned"
                };
                let target = Arm64Register::scalar_fp_gpr(destination, false);
                let expression = format!("{operation}.{lane_bits}->{width} v{source}[{lane}]");
                match (target, width) {
                    (Arm64Register::Zero, _) => write!(out, "discard({expression})"),
                    (_, 32) => write!(out, "{} = zext.32->64({expression})", target.name(64)),
                    _ => write!(out, "{} = {expression}", target.name(64)),
                }
            }
            Reduce {
                operator,
                destination,
                shape,
                source,
                element,
            } => {
                write!(
                    out,
                    "v{destination} = {operator}.{}{}x{} v{source}",
                    element.prefix(),
                    shape.lane_bits,
                    shape.lanes
                )
            }
            Memory {
                load,
                first,
                count,
                second,
                format,
                address,
                post_register,
                ..
            } => {
                let address = Arm64Address::from(address);
                if let Arm64VectorMemory::Lane { lane_bits, lane } = format {
                    if load {
                        write!(
                            out,
                            "v{first} = load_lane.{lane_bits} {address}, v{first}, {lane}"
                        )?;
                    } else {
                        write!(out, "store_lane.{lane_bits} {address}, v{first}, {lane}")?;
                    }
                } else {
                    let regs = super::Arm64VectorEffect::registers(first, count, second)
                        .map(|index| format!("v{index}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    match (load, format) {
                        (true, Arm64VectorMemory::Interleaved { layout }) => {
                            write!(out, "{regs} = load_interleaved.{count}x{layout} {address}")?
                        }
                        (false, Arm64VectorMemory::Interleaved { layout }) => {
                            write!(out, "store_interleaved.{count}x{layout} {address}, {regs}")?
                        }
                        (true, _) => write!(out, "{regs} = load_vec.{} {address}", format.bits())?,
                        (false, _) => write!(out, "store_vec.{} {address}, {regs}", format.bits())?,
                    }
                }
                address.render_writeback(out)?;
                if let (Some(index), Arm64Address::Base { base, .. }) = (post_register, address) {
                    let base = base.name(64);
                    let offset = Arm64Register::scalar_fp_gpr(index, false).name(64);
                    write!(out, "; {base} = {base} + {offset}")?;
                }
                Ok(())
            }
        }
    }
}

pub(super) struct FloatExpression(pub super::Arm64FloatEffect);

impl fmt::Display for FloatExpression {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        use super::Arm64FloatEffect::*;
        let operator =
            |mnemonic, width: super::Arm64FloatWidth| format!("{mnemonic}.f{}", width.bits());
        match self.0 {
            Unary {
                operator: name,
                destination,
                source,
            } => {
                write!(
                    out,
                    "{destination} = {} {source}",
                    operator(name, destination.width)
                )?;
                if destination.width != source.width {
                    write!(out, " (from f{})", source.width.bits())?;
                }
                Ok(())
            }
            SimdConvert {
                operator,
                destination,
                source,
            } => {
                let bits = destination.width.bits();
                let integer = if matches!(operator, "scvtf" | "fcvtzs") {
                    'i'
                } else {
                    'u'
                };
                if matches!(operator, "scvtf" | "ucvtf") {
                    write!(
                        out,
                        "{destination} = {operator}.{integer}{bits}->f{bits} {source}"
                    )
                } else {
                    write!(
                        out,
                        "{destination} = {operator}.f{bits}->{integer}{bits} {source}"
                    )
                }
            }
            Binary {
                operator: name,
                destination,
                left,
                right,
            } => {
                write!(
                    out,
                    "{destination} = {} {left}, {right}",
                    operator(name, destination.width)
                )
            }
            Fused {
                operator: name,
                destination,
                left,
                right,
                addend,
            } => {
                write!(
                    out,
                    "{destination} = {} {left}, {right}, {addend}",
                    operator(name, destination.width)
                )
            }
            Immediate { destination, bits } => {
                let value = crate::decode::arm64_float::immediate(destination.width, bits);
                write!(
                    out,
                    "{destination} = const.f{} {value}",
                    destination.width.bits()
                )
            }
            Compare {
                left,
                right,
                signaling,
            } => {
                let name = if signaling { "fcmpe" } else { "fcmp" };
                let right = right.map_or_else(|| "0.0".to_owned(), |reg| reg.to_string());
                write!(out, "nzcv = {} {left}, {right}", operator(name, left.width))
            }
            ConditionalCompare {
                left,
                right,
                condition,
                else_nzcv,
                signaling,
            } => {
                let name = if signaling { "fccmpe" } else { "fccmp" };
                write!(
                    out,
                    "nzcv = {} {condition}, {left}, {right}, {else_nzcv:#x}",
                    operator(name, left.width)
                )
            }
            Select {
                destination,
                left,
                right,
                condition,
            } => {
                write!(
                    out,
                    "{destination} = select_nzcv.f{} {condition}, {left}, {right}",
                    destination.width.bits()
                )
            }
            FromInteger {
                operator: name,
                destination,
                source,
                integer_width,
                fractional_bits,
            } => {
                let source = Arm64Register::scalar_fp_gpr(source, false).name(integer_width);
                let mode = if fractional_bits.is_some() {
                    "_fixed"
                } else {
                    ""
                };
                write!(
                    out,
                    "{destination} = {name}{mode}.{integer_width}->f{} {source}",
                    destination.width.bits()
                )?;
                if let Some(bits) = fractional_bits {
                    write!(out, ", {bits}")?;
                }
                Ok(())
            }
            ToInteger {
                operator: name,
                destination,
                integer_width,
                source,
                fractional_bits,
            } => {
                let destination = Arm64Register::scalar_fp_gpr(destination, false);
                let mut compute = if let Some(bits) = fractional_bits {
                    format!(
                        "{name}_fixed.f{}->{integer_width} {source}, {bits}",
                        source.width.bits()
                    )
                } else {
                    format!("{name}.f{}->{integer_width} {source}", source.width.bits())
                };
                if name == "fmov" && source.width.bits() < integer_width {
                    compute = format!("zext.{}->{integer_width}({compute})", source.width.bits());
                }
                match (destination, integer_width) {
                    (Arm64Register::Zero, _) => write!(out, "discard({compute})"),
                    (_, 32) => write!(out, "{} = zext.32->64({compute})", destination.name(64)),
                    _ => write!(out, "{} = {compute}", destination.name(64)),
                }
            }
            Load {
                destination,
                second,
                address,
                ..
            } => {
                let address = Arm64Address::from(address);
                write!(out, "{destination}")?;
                if let Some(second) = second {
                    write!(
                        out,
                        ", {second} = load_pair.f{} {address}",
                        destination.width.bits()
                    )?;
                } else {
                    write!(out, " = load.f{} {address}", destination.width.bits())?;
                }
                address.render_writeback(out)
            }
            Store {
                source,
                second,
                address,
                ..
            } => {
                let address = Arm64Address::from(address);
                if let Some(second) = second {
                    write!(
                        out,
                        "store_pair.f{} {address}, {source}, {second}",
                        source.width.bits()
                    )?;
                } else {
                    write!(out, "store.f{} {address}, {source}", source.width.bits())?;
                }
                address.render_writeback(out)
            }
        }
    }
}

impl fmt::Display for Arm64Effect {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Nop => out.write_str("nop"),
            Self::ConditionalCompare {
                width,
                subtract,
                left,
                right,
                condition,
                else_nzcv,
            } => {
                let operator = if *subtract { "sub" } else { "add" };
                if matches!(*condition, "al" | "nv") {
                    return write!(out, "nzcv = {operator}_flags.{width} {left}, {right}");
                }
                write!(
                    out,
                    "nzcv = {condition}(nzcv) ? {operator}_flags.{width} {left}, {right} : nzcv({else_nzcv:#x})"
                )
            }
            Self::Compute {
                destination,
                width,
                operator,
                operands,
                sets_flags,
            } => {
                let discard = *destination == Arm64Register::Zero && !sets_flags;
                let extend = *destination != Arm64Register::Zero && *width == 32 && !sets_flags;
                if discard {
                    out.write_str("discard(")?;
                } else {
                    if *destination != Arm64Register::Zero {
                        out.write_str(&destination.name(if extend { 64 } else { *width }))?;
                        if *sets_flags {
                            out.write_str(", ")?;
                        }
                    }
                    if *sets_flags {
                        out.write_str("nzcv")?;
                    }
                    out.write_str(" = ")?;
                }
                if extend {
                    out.write_str("zext.32->64(")?;
                }
                let flags = if *sets_flags { "_flags" } else { "" };
                write!(out, "{operator}{flags}.{width}")?;
                for (index, operand) in operands.iter().enumerate() {
                    write!(out, "{}{operand}", if index == 0 { " " } else { ", " })?;
                }
                if discard || extend {
                    out.write_str(")")?;
                }
                Ok(())
            }
            Self::Load {
                destination,
                second,
                address,
                access_width,
                width,
                signed,
                unprivileged,
            } => {
                let access = if *unprivileged {
                    "load_unprivileged"
                } else if second.is_some() {
                    "load_pair"
                } else {
                    "load"
                };
                let extension = if *signed { "sext" } else { "zext" };
                if let Some(second) = second {
                    write!(
                        out,
                        "{}, {} = ",
                        destination.name(*width),
                        second.name(*width)
                    )?;
                    if *signed {
                        write!(out, "{access}_signed.{access_width}->{width} {address}")?;
                    } else {
                        write!(out, "{access}.{access_width} {address}")?;
                    }
                } else {
                    let discard = *destination == Arm64Register::Zero;
                    if discard {
                        out.write_str("discard(")?;
                    } else {
                        write!(out, "{} = ", destination.name(64))?;
                    }
                    let zero = *width == 32 && !discard;
                    let extend = *width > *access_width && !discard;
                    if zero {
                        out.write_str("zext.32->64(")?;
                    }
                    if extend {
                        write!(out, "{extension}.{access_width}->{width}(")?;
                    }
                    write!(out, "{access}.{access_width} {address}")?;
                    for _ in 0..(u8::from(discard) + u8::from(zero) + u8::from(extend)) {
                        out.write_str(")")?;
                    }
                }
                address.render_writeback(out)
            }
            Self::Store {
                source,
                second,
                address,
                access_width,
                unprivileged,
            } => {
                let width = (*access_width).max(32);
                let access = if *unprivileged {
                    "store_unprivileged"
                } else if second.is_some() {
                    "store_pair"
                } else {
                    "store"
                };
                write!(
                    out,
                    "{access}.{access_width} {address}, {}",
                    source.name(width)
                )?;
                if let Some(second) = second {
                    write!(out, ", {}", second.name(width))?;
                }
                address.render_writeback(out)
            }
        }
    }
}

impl fmt::Display for Arm64Predicate {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Flags {
                condition: "al" | "nv",
            } => out.write_str("true"),
            Self::Flags { condition } => write!(out, "nzcv.{condition}"),
            Self::Zero {
                register,
                width,
                nonzero,
            } => write!(
                out,
                "{}.{} {}, 0",
                if nonzero { "ne" } else { "eq" },
                width,
                register.name(width)
            ),
            Self::Bit { register, bit, set } => write!(
                out,
                "{} {}, {bit}",
                if set { "bit_set" } else { "bit_clear" },
                register.name(if bit < 32 { 32 } else { 64 })
            ),
        }
    }
}
