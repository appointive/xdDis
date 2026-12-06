use super::{
    arm64::{adr_offset, logical_immediate},
    bits, signed,
};
use crate::decode::{Flow, Instruction};

pub(crate) const CALL_CLOBBERS: u32 = ((1 << 19) - 1) | (1 << 30);
pub(crate) const FLAGS: u32 = 1 << 31;
pub(crate) const SP: u8 = 32;
pub(crate) const CONDITIONS: [&str; 16] = [
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
];

pub(crate) fn condition_holds(condition: u8, nzcv: u8) -> bool {
    let (n, z, c, v) = (nzcv & 8 != 0, nzcv & 4 != 0, nzcv & 2 != 0, nzcv & 1 != 0);
    let matched = match condition >> 1 {
        0 => z,
        1 => c,
        2 => n,
        3 => v,
        4 => c && !z,
        5 => n == v,
        6 => !z && n == v,
        _ => return true,
    };
    matched ^ (condition & 1 != 0)
}

#[derive(Clone, Copy)]
pub(crate) enum CompareOperand {
    Register(u8),
    Immediate(u8),
}

#[derive(Clone, Copy)]
pub(crate) struct ConditionalCompare {
    pub(crate) wide: bool,
    pub(crate) subtract: bool,
    pub(crate) left: u8,
    pub(crate) right: CompareOperand,
    pub(crate) condition: u8,
    pub(crate) else_nzcv: u8,
}

impl ConditionalCompare {
    pub(crate) fn decode(word: u32) -> Option<Self> {
        // Register and immediate forms differ only in bit 11 and the second operand.
        if word & 0x3fe0_0410 != 0x3a40_0000 {
            return None;
        }
        let operand = bits(word, 16, 5) as u8;
        Some(Self {
            wide: word >> 31 != 0,
            subtract: word & (1 << 30) != 0,
            left: bits(word, 5, 5) as u8,
            right: if word & (1 << 11) == 0 {
                CompareOperand::Register(operand)
            } else {
                CompareOperand::Immediate(operand)
            },
            condition: bits(word, 12, 4) as u8,
            else_nzcv: bits(word, 0, 4) as u8,
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Offset {
    Immediate(i64),
    Register { reg: u8, option: u8, shift: u8 },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shift {
    Lsl,
    Lsr,
    Asr,
    Ror,
}

impl Shift {
    pub(crate) fn decode(bits: u32) -> Self {
        [Self::Lsl, Self::Lsr, Self::Asr, Self::Ror][bits as usize]
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Lsl => "lsl",
            Self::Lsr => "lsr",
            Self::Asr => "asr",
            Self::Ror => "ror",
        }
    }

    fn apply(self, value: u64, amount: u32, wide: bool) -> u64 {
        match (self, wide) {
            (Self::Lsl, true) => value << amount,
            (Self::Lsr, true) => value >> amount,
            (Self::Asr, true) => ((value as i64) >> amount) as u64,
            (Self::Ror, true) => value.rotate_right(amount),
            (Self::Lsl, false) => u64::from((value as u32) << amount),
            (Self::Lsr, false) => u64::from((value as u32) >> amount),
            (Self::Asr, false) => u64::from(((value as i32) >> amount) as u32),
            (Self::Ror, false) => u64::from((value as u32).rotate_right(amount)),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ShiftedLogic {
    pub(crate) register: u8,
    pub(crate) shift: Shift,
    pub(crate) amount: u32,
    pub(crate) invert: bool,
}

pub(crate) fn logical_register(word: u32) -> Option<(u8, ShiftedLogic)> {
    let amount = bits(word, 10, 6);
    if word & 0x1f00_0000 != 0x0a00_0000 || (word >> 31 == 0 && amount >= 32) {
        return None;
    }
    Some((
        bits(word, 29, 2) as u8,
        ShiftedLogic {
            register: bits(word, 16, 5) as u8,
            shift: Shift::decode(bits(word, 22, 2)),
            amount,
            invert: bits(word, 21, 1) != 0,
        },
    ))
}

pub(crate) fn shifted_add_sub(word: u32) -> Option<ShiftedLogic> {
    let amount = bits(word, 10, 6);
    let shift = Shift::decode(bits(word, 22, 2));
    if word & 0x1f20_0000 != 0x0b00_0000 || (word >> 31 == 0 && amount >= 32) || shift == Shift::Ror
    {
        return None;
    }
    Some(ShiftedLogic {
        register: bits(word, 16, 5) as u8,
        shift,
        amount,
        invert: false,
    })
}

pub(crate) fn register_binary(word: u32) -> Option<&'static str> {
    Some(match word & 0x7fe0_fc00 {
        0x1ac0_0800 => "udiv",
        0x1ac0_0c00 => "sdiv",
        0x1ac0_2000 => "lsl",
        0x1ac0_2400 => "lsr",
        0x1ac0_2800 => "asr",
        0x1ac0_2c00 => "ror",
        _ => return None,
    })
}

pub(crate) enum Bitfield {
    Extract { right: u8, shift: u32 },
    Move(BitfieldMove),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BitfieldKind {
    Signed,
    Insert,
    Unsigned,
}

impl BitfieldKind {
    pub(crate) fn from_operator(operator: &str) -> Option<Self> {
        Some(match operator {
            "sbfm" => Self::Signed,
            "bfm" => Self::Insert,
            "ubfm" => Self::Unsigned,
            _ => return None,
        })
    }

    pub(crate) fn operator(self) -> &'static str {
        match self {
            Self::Signed => "sbfm",
            Self::Insert => "bfm",
            Self::Unsigned => "ubfm",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct BitfieldMove {
    pub(crate) kind: BitfieldKind,
    pub(crate) width: u8,
    pub(crate) rotate: u8,
    pub(crate) end: u8,
}

pub(crate) struct BitfieldRange {
    pub(crate) source_lsb: u8,
    pub(crate) destination_lsb: u8,
    pub(crate) count: u8,
}

impl BitfieldMove {
    pub(crate) fn new(kind: BitfieldKind, width: u8, rotate: u8, end: u8) -> Option<Self> {
        (matches!(width, 32 | 64) && rotate < width && end < width).then_some(Self {
            kind,
            width,
            rotate,
            end,
        })
    }

    pub(crate) fn range(self) -> BitfieldRange {
        if self.rotate <= self.end {
            BitfieldRange {
                source_lsb: self.rotate,
                destination_lsb: 0,
                count: self.end - self.rotate + 1,
            }
        } else {
            BitfieldRange {
                source_lsb: 0,
                destination_lsb: self.width - self.rotate,
                count: self.end + 1,
            }
        }
    }

    pub(crate) fn reads_destination(self) -> bool {
        self.kind == BitfieldKind::Insert && self.range().count != self.width
    }

    pub(crate) fn evaluate(self, old_destination: u64, source: u64) -> u64 {
        let range = self.range();
        let mask = low_bits(range.count);
        let bits = (source >> range.source_lsb) & mask;
        let result = match self.kind {
            BitfieldKind::Signed => {
                let sign = 1 << (range.count - 1);
                (bits ^ sign).wrapping_sub(sign) << range.destination_lsb
            }
            BitfieldKind::Unsigned => bits << range.destination_lsb,
            BitfieldKind::Insert => {
                (old_destination & !(mask << range.destination_lsb))
                    | (bits << range.destination_lsb)
            }
        };
        result & low_bits(self.width)
    }
}

pub(crate) fn low_bits(count: u8) -> u64 {
    u64::MAX >> (64 - count)
}

pub(crate) fn extract_pair(width: u8, shift: u8, left: u64, right: u64) -> u64 {
    let mask = low_bits(width);
    if shift == 0 {
        right & mask
    } else {
        (((right & mask) >> shift) | (left << (width - shift))) & mask
    }
}

pub(crate) fn bitfield(word: u32) -> Option<Bitfield> {
    let extract = word & 0x7fa0_0000 == 0x1380_0000;
    if !extract && word & 0x1f80_0000 != 0x1300_0000 {
        return None;
    }
    let wide = word >> 31;
    if bits(word, 22, 1) != wide {
        return None;
    }
    let width = 32u8 << wide;
    let end = bits(word, 10, 6);
    if end >= u32::from(width) {
        return None;
    }
    if extract {
        return Some(Bitfield::Extract {
            right: bits(word, 16, 5) as u8,
            shift: end,
        });
    }
    let kind = match bits(word, 29, 2) {
        0 => BitfieldKind::Signed,
        1 => BitfieldKind::Insert,
        2 => BitfieldKind::Unsigned,
        _ => return None,
    };
    BitfieldMove::new(kind, width, bits(word, 16, 6) as u8, end as u8).map(Bitfield::Move)
}

#[derive(Clone, Copy)]
pub(crate) enum LogicOperand {
    Immediate(u64),
    Register(ShiftedLogic),
}

impl LogicOperand {
    pub(crate) fn value(self, wide: bool, get: impl FnOnce(u8) -> Option<u64>) -> Option<u64> {
        match self {
            Self::Immediate(value) => Some(value),
            Self::Register(operand) => {
                let value = operand
                    .shift
                    .apply(get(operand.register)?, operand.amount, wide);
                Some(if operand.invert { !value } else { value })
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Product {
    Word,
    Doubleword,
    SignedLong,
    UnsignedLong,
    SignedHigh,
    UnsignedHigh,
}

#[derive(Clone, Copy)]
pub(crate) struct Multiply {
    pub(crate) dst: u8,
    pub(crate) left: u8,
    pub(crate) right: u8,
    pub(crate) accumulator: Option<u8>,
    pub(crate) product: Product,
    pub(crate) subtract: bool,
}

impl Multiply {
    pub(crate) fn evaluate(self, mut get: impl FnMut(u8) -> Option<u64>) -> Option<u64> {
        let left = get(self.left)?;
        let right = get(self.right)?;
        let product = match self.product {
            Product::Word | Product::Doubleword => left.wrapping_mul(right),
            Product::SignedLong => (i64::from(left as i32) * i64::from(right as i32)) as u64,
            Product::UnsignedLong => u64::from(left as u32) * u64::from(right as u32),
            Product::SignedHigh => {
                ((i128::from(left as i64) * i128::from(right as i64)) >> 64) as u64
            }
            Product::UnsignedHigh => ((u128::from(left) * u128::from(right)) >> 64) as u64,
        };
        let Some(accumulator) = self.accumulator else {
            return Some(product);
        };
        let accumulator = get(accumulator)?;
        let value = if self.subtract {
            accumulator.wrapping_sub(product)
        } else {
            accumulator.wrapping_add(product)
        };
        Some(if self.product == Product::Word {
            u64::from(value as u32)
        } else {
            value
        })
    }
}

pub(crate) fn multiply(word: u32) -> Option<Multiply> {
    let product = match word & 0xffe0_0000 {
        0x1b00_0000 => Product::Word,
        0x9b00_0000 => Product::Doubleword,
        0x9b20_0000 => Product::SignedLong,
        0x9ba0_0000 => Product::UnsignedLong,
        0x9b40_0000 if word & 0xfc00 == 0x7c00 => Product::SignedHigh,
        0x9bc0_0000 if word & 0xfc00 == 0x7c00 => Product::UnsignedHigh,
        _ => return None,
    };
    Some(Multiply {
        dst: bits(word, 0, 5) as u8,
        left: bits(word, 5, 5) as u8,
        right: bits(word, 16, 5) as u8,
        accumulator: (!matches!(product, Product::SignedHigh | Product::UnsignedHigh))
            .then(|| bits(word, 10, 5) as u8),
        product,
        subtract: bits(word, 15, 1) != 0,
    })
}

#[derive(Clone, Copy)]
pub(crate) enum Unary {
    Rbit,
    Rev16,
    Rev32,
    Rev,
    Clz,
    Cls,
}

impl Unary {
    pub(crate) fn decode(word: u32) -> Option<Self> {
        let wide = word >> 31 != 0;
        match word & 0x7fff_fc00 {
            0x5ac0_0000 => Some(Self::Rbit),
            0x5ac0_0400 => Some(Self::Rev16),
            0x5ac0_0800 if wide => Some(Self::Rev32),
            0x5ac0_0800 => Some(Self::Rev),
            0x5ac0_0c00 if wide => Some(Self::Rev),
            0x5ac0_1000 => Some(Self::Clz),
            0x5ac0_1400 => Some(Self::Cls),
            _ => None,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Rbit => "rbit",
            Self::Rev16 => "rev16",
            Self::Rev32 => "rev32",
            Self::Rev => "rev",
            Self::Clz => "clz",
            Self::Cls => "cls",
        }
    }

    pub(crate) fn evaluate(self, value: u64, wide: bool) -> u64 {
        match (self, wide) {
            (Self::Rbit, true) => value.reverse_bits(),
            (Self::Rbit, false) => u64::from((value as u32).reverse_bits()),
            (Self::Rev16, _) => {
                let swapped =
                    (value & 0xff00_ff00_ff00_ff00) >> 8 | (value & 0x00ff_00ff_00ff_00ff) << 8;
                if wide {
                    swapped
                } else {
                    u64::from(swapped as u32)
                }
            }
            (Self::Rev32, _) => {
                u64::from((value as u32).swap_bytes())
                    | (u64::from(((value >> 32) as u32).swap_bytes()) << 32)
            }
            (Self::Rev, true) => value.swap_bytes(),
            (Self::Rev, false) => u64::from((value as u32).swap_bytes()),
            (Self::Clz, true) => u64::from(value.leading_zeros()),
            (Self::Clz, false) => u64::from((value as u32).leading_zeros()),
            (Self::Cls, true) => {
                let leading = if (value as i64) < 0 {
                    value.leading_ones()
                } else {
                    value.leading_zeros()
                };
                u64::from(leading - 1)
            }
            (Self::Cls, false) => {
                let value = value as u32;
                let leading = if (value as i32) < 0 {
                    value.leading_ones()
                } else {
                    value.leading_zeros()
                };
                u64::from(leading - 1)
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct CarryArithmetic {
    pub(crate) dst: u8,
    pub(crate) left: u8,
    pub(crate) right: u8,
    pub(crate) wide: bool,
    pub(crate) subtract: bool,
    pub(crate) flags: bool,
}

impl CarryArithmetic {
    pub(crate) fn decode(word: u32) -> Option<Self> {
        (word & 0x1fe0_fc00 == 0x1a00_0000).then(|| Self {
            dst: bits(word, 0, 5) as u8,
            left: bits(word, 5, 5) as u8,
            right: bits(word, 16, 5) as u8,
            wide: word >> 31 != 0,
            subtract: bits(word, 30, 1) != 0,
            flags: bits(word, 29, 1) != 0,
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ValueOp {
    Preserve,
    Clobber(u32),
    Constant {
        dst: u8,
        value: u64,
    },
    Copy {
        dst: u8,
        src: u8,
        wide: bool,
    },
    MovePart {
        dst: u8,
        mask: u64,
        value: u64,
        wide: bool,
    },
    AddSub {
        dst: u8,
        left: u8,
        right: Offset,
        wide: bool,
        sub: bool,
        flags: bool,
    },
    Carry(CarryArithmetic),
    ConditionalCompare(ConditionalCompare),
    ShiftRight {
        dst: u8,
        src: u8,
        shift: u8,
        wide: bool,
    },
    Bitfield {
        dst: u8,
        src: u8,
        field: BitfieldMove,
    },
    Extract {
        dst: u8,
        left: u8,
        right: u8,
        shift: u8,
        wide: bool,
    },
    Logic {
        dst: u8,
        src: u8,
        op: u8,
        value: LogicOperand,
        wide: bool,
    },
    Multiply(Multiply),
    Unary {
        dst: u8,
        src: u8,
        op: Unary,
        wide: bool,
    },
    Load {
        dst: u8,
        base: u8,
        bytes: u8,
        signed: bool,
        wide: bool,
        offset: Offset,
        writeback: Option<i64>,
    },
    Unknown,
}

pub(crate) fn register_mask(register: u8) -> u32 {
    if register >= 31 { 0 } else { 1 << register }
}

pub(crate) fn extend(value: u64, option: u8) -> u64 {
    match option {
        0 => u64::from(value as u8),
        1 => u64::from(value as u16),
        2 => u64::from(value as u32),
        4 => value as i8 as i64 as u64,
        5 => value as i16 as i64 as u64,
        6 => value as i32 as i64 as u64,
        _ => value,
    }
}

impl ValueOp {
    pub(crate) fn writes(self, reg: u8) -> bool {
        self.writes_mask() & register_mask(reg) != 0
    }

    pub(crate) fn writes_mask(self) -> u32 {
        match self {
            Self::Preserve => 0,
            Self::Clobber(mask) => mask,
            Self::Constant { dst, .. }
            | Self::Copy { dst, .. }
            | Self::MovePart { dst, .. }
            | Self::ShiftRight { dst, .. }
            | Self::Bitfield { dst, .. }
            | Self::Extract { dst, .. }
            | Self::Unary { dst, .. } => register_mask(dst),
            Self::AddSub { dst, flags, .. } => register_mask(dst) | if flags { FLAGS } else { 0 },
            Self::Carry(op) => register_mask(op.dst) | if op.flags { FLAGS } else { 0 },
            Self::ConditionalCompare(_) => FLAGS,
            Self::Logic { dst, op, .. } => register_mask(dst) | if op == 3 { FLAGS } else { 0 },
            Self::Multiply(multiply) => register_mask(multiply.dst),
            Self::Load {
                dst,
                base,
                writeback,
                ..
            } => {
                register_mask(dst)
                    | if writeback.is_some() {
                        register_mask(base)
                    } else {
                        0
                    }
            }
            Self::Unknown => u32::MAX,
        }
    }

    pub(crate) fn reads_mask(self) -> u32 {
        let offset_mask = |offset| match offset {
            Offset::Register { reg, .. } => register_mask(reg),
            Offset::Immediate(_) => 0,
        };
        match self {
            Self::Copy { src, .. } | Self::ShiftRight { src, .. } | Self::Unary { src, .. } => {
                register_mask(src)
            }
            Self::Logic { src, value, .. } => {
                register_mask(src)
                    | match value {
                        LogicOperand::Immediate(_) => 0,
                        LogicOperand::Register(operand) => register_mask(operand.register),
                    }
            }
            Self::Multiply(multiply) => {
                register_mask(multiply.left)
                    | register_mask(multiply.right)
                    | multiply.accumulator.map_or(0, register_mask)
            }
            Self::MovePart { dst, .. } => register_mask(dst),
            Self::Bitfield { dst, src, field } => {
                register_mask(src)
                    | if field.reads_destination() {
                        register_mask(dst)
                    } else {
                        0
                    }
            }
            Self::Extract {
                left, right, shift, ..
            } => register_mask(right) | if shift == 0 { 0 } else { register_mask(left) },
            Self::AddSub { left, right, .. } => register_mask(left) | offset_mask(right),
            Self::Carry(op) => FLAGS | register_mask(op.left) | register_mask(op.right),
            Self::ConditionalCompare(compare) => {
                let right = match compare.right {
                    CompareOperand::Register(register) => register_mask(register),
                    CompareOperand::Immediate(_) => 0,
                };
                register_mask(compare.left) | right | if compare.condition < 14 { FLAGS } else { 0 }
            }
            Self::Load { base, offset, .. } => register_mask(base) | offset_mask(offset),
            Self::Unknown => u32::MAX,
            _ => 0,
        }
    }
}

pub(crate) fn value_op(instruction: &Instruction) -> ValueOp {
    use ValueOp::*;
    if instruction.flow != Flow::Next {
        return if matches!(instruction.flow, Flow::Call { .. }) {
            Clobber(CALL_CLOBBERS)
        } else {
            Preserve
        };
    }
    let Some(word) = word(instruction) else {
        return Unknown;
    };
    if let Some(compare) = self::ConditionalCompare::decode(word) {
        return ConditionalCompare(compare);
    }
    if let Some(op) = CarryArithmetic::decode(word) {
        return Carry(op);
    }
    let dst = bits(word, 0, 5) as u8;
    let src = bits(word, 5, 5) as u8;
    let rm = bits(word, 16, 5) as u8;
    let wide = word >> 31 != 0;
    let pc = word & 0x9f00_0000;
    if matches!(pc, 0x1000_0000 | 0x9000_0000) {
        let offset = adr_offset(word);
        let value = if pc == 0x9000_0000 {
            (instruction.address & !0xfff).wrapping_add_signed(offset * 4096)
        } else {
            instruction.address.wrapping_add_signed(offset)
        };
        return Constant { dst, value };
    }
    if let Some(value) = logical_immediate(word) {
        return Logic {
            dst,
            src,
            op: bits(word, 29, 2) as u8,
            value: LogicOperand::Immediate(value),
            wide,
        };
    }
    if word & 0x7fe0_ffe0 == 0x2a00_03e0 {
        return Copy { dst, src: rm, wide };
    }
    if let Some((op, operand)) = logical_register(word) {
        return Logic {
            dst,
            src,
            op,
            value: LogicOperand::Register(operand),
            wide,
        };
    }
    if let Some(multiply) = multiply(word) {
        return Multiply(multiply);
    }
    if let Some(op) = self::Unary::decode(word) {
        return Unary { dst, src, op, wide };
    }
    if word & 0x1f80_0000 == 0x1280_0000 {
        let shift = bits(word, 21, 2) * 16;
        if !wide && shift >= 32 {
            return Unknown;
        }
        let value = u64::from(bits(word, 5, 16)) << shift;
        return match bits(word, 29, 2) {
            0 => Constant {
                dst,
                value: !value & if wide { u64::MAX } else { u64::from(u32::MAX) },
            },
            2 => Constant { dst, value },
            3 => MovePart {
                dst,
                mask: 0xffff << shift,
                value,
                wide,
            },
            _ => Unknown,
        };
    }
    let arithmetic = word & 0x1f80_0000;
    let register_add = word & 0x1f20_0000;
    if arithmetic == 0x1100_0000 || matches!(register_add, 0x0b00_0000 | 0x0b20_0000) {
        let stack_left = arithmetic == 0x1100_0000 || register_add == 0x0b20_0000;
        let right = if arithmetic == 0x1100_0000 {
            Offset::Immediate(i64::from(bits(word, 10, 12) << (bits(word, 22, 1) * 12)))
        } else if register_add == 0x0b20_0000 && bits(word, 22, 2) == 0 && bits(word, 10, 3) <= 4 {
            Offset::Register {
                reg: rm,
                option: bits(word, 13, 3) as u8,
                shift: bits(word, 10, 3) as u8,
            }
        } else if register_add == 0x0b00_0000
            && bits(word, 22, 2) == 0
            && (wide || bits(word, 10, 6) < 32)
        {
            Offset::Register {
                reg: rm,
                option: 3,
                shift: bits(word, 10, 6) as u8,
            }
        } else {
            return Unknown;
        };
        let flags = bits(word, 29, 1) != 0;
        // The immediate form reads SP for Rn=31. SP has no tracked value.
        let left = if stack_left && src == 31 { SP } else { src };
        return AddSub {
            dst,
            left,
            right,
            wide,
            sub: bits(word, 30, 1) != 0,
            flags,
        };
    }
    if let Some(field) = bitfield(word) {
        return match field {
            self::Bitfield::Move(field)
                if field.kind == BitfieldKind::Unsigned && field.end == field.width - 1 =>
            {
                ShiftRight {
                    dst,
                    src,
                    shift: field.rotate,
                    wide,
                }
            }
            self::Bitfield::Move(field) => Bitfield { dst, src, field },
            self::Bitfield::Extract { right, shift } => Extract {
                dst,
                left: src,
                right,
                shift: shift as u8,
                wide,
            },
        };
    }
    let bytes = 1 << bits(word, 30, 2);
    if let Some((offset, writeback)) = memory_operand(word, bytes) {
        let op = bits(word, 22, 2);
        return match op {
            0 => Clobber(if writeback.is_some() {
                register_mask(src)
            } else {
                0
            }),
            1 | 2 | 3 if op == 1 || (op == 2 && bytes < 8) || (op == 3 && bytes < 4) => Load {
                dst,
                base: if src == 31 { SP } else { src },
                bytes,
                signed: op >= 2,
                wide: bytes == 8 || op == 2,
                offset,
                writeback,
            },
            _ => Unknown,
        };
    }
    if word & 0x3e00_0000 == 0x2800_0000 {
        let mut writes = if bits(word, 23, 1) != 0 {
            register_mask(src)
        } else {
            0
        };
        if bits(word, 22, 1) != 0 {
            writes |= register_mask(dst) | register_mask(bits(word, 10, 5) as u8);
        }
        return Clobber(writes);
    }
    if word & 0x3fe0_0800 == 0x1a80_0000
        || matches!(
            word & 0x7fe0_fc00,
            0x1ac0_0800 | 0x1ac0_0c00 | 0x1ac0_2000 | 0x1ac0_2400 | 0x1ac0_2800 | 0x1ac0_2c00
        )
    {
        return Clobber(register_mask(dst));
    }
    match word {
        0xd503_201f | 0xd503_241f | 0xd503_245f | 0xd503_249f | 0xd503_24df => Preserve,
        0xd503_233f | 0xd503_237f | 0xd503_23bf | 0xd503_23ff => Clobber(1 << 30),
        _ => Unknown,
    }
}

pub(crate) fn memory_operand(word: u32, bytes: u8) -> Option<(Offset, Option<i64>)> {
    match word & 0x3f20_0c00 {
        0x3820_0800 => {
            let option = bits(word, 13, 3) as u8;
            if !matches!(option, 2 | 3 | 6 | 7) {
                return None;
            }
            Some((
                Offset::Register {
                    reg: bits(word, 16, 5) as u8,
                    option,
                    shift: (bits(word, 12, 1) * bytes.trailing_zeros()) as u8,
                },
                None,
            ))
        }
        _ if word & 0x3f00_0000 == 0x3900_0000 => Some((
            Offset::Immediate(i64::from(bits(word, 10, 12) * u32::from(bytes))),
            None,
        )),
        _ if word & 0x3f20_0000 == 0x3800_0000 => {
            let offset = signed(bits(word, 12, 9), 9);
            match bits(word, 10, 2) {
                1 => Some((Offset::Immediate(0), Some(offset))),
                3 => Some((Offset::Immediate(offset), Some(offset))),
                _ => Some((Offset::Immediate(offset), None)),
            }
        }
        _ => None,
    }
}

pub(crate) enum StackEffect {
    Adjust(i64),
    Store {
        offset: i64,
        adjust: i64,
        bytes: u8,
        first: u8,
        second: Option<u8>,
    },
    Unknown,
}

pub(crate) fn stack_effect(instruction: &Instruction) -> StackEffect {
    use StackEffect::*;
    match instruction.flow {
        Flow::Conditional { .. } | Flow::Jump { target: Some(_) } => return Adjust(0),
        Flow::Next => {}
        _ => return Unknown,
    }
    let Some(word) = word(instruction) else {
        return Unknown;
    };
    let sp_base = bits(word, 5, 5) == 31;
    let first = bits(word, 0, 5) as u8;
    let size = bits(word, 30, 2);
    if word & 0x3e00_0000 == 0x2800_0000 {
        let load = bits(word, 22, 1) == 1;
        let mode = bits(word, 23, 2);
        let bytes = match size {
            0 => 4,
            1 if load && mode != 0 => 4,
            2 => 8,
            _ => return Unknown,
        };
        let displacement = signed(bits(word, 15, 7), 7) * i64::from(bytes);
        let adjust = if sp_base && matches!(mode, 1 | 3) {
            displacement
        } else {
            0
        };
        if load {
            return Adjust(adjust);
        }
        if sp_base {
            return Store {
                offset: if mode == 1 { 0 } else { displacement },
                adjust,
                bytes,
                first,
                second: Some(bits(word, 10, 5) as u8),
            };
        }
        return Unknown;
    }
    if bits(word, 22, 2) == 0 {
        let bytes = 1 << size;
        if let Some((offset, writeback)) = memory_operand(word, bytes) {
            return match offset {
                Offset::Immediate(offset) if sp_base => Store {
                    offset,
                    adjust: writeback.unwrap_or(0),
                    bytes,
                    first,
                    second: None,
                },
                _ => Unknown,
            };
        }
    }
    match value_op(instruction) {
        ValueOp::AddSub {
            dst: 31,
            left,
            right,
            wide,
            sub,
            flags: false,
        } if word & 0x1f80_0000 == 0x1100_0000 || word & 0x1f20_0000 == 0x0b20_0000 => {
            match right {
                Offset::Immediate(amount) if wide && left == SP => {
                    Adjust(if sub { -amount } else { amount })
                }
                _ => Unknown,
            }
        }
        ValueOp::Logic {
            dst: 31,
            op,
            value: LogicOperand::Immediate(_),
            ..
        } if op != 3 => Unknown,
        ValueOp::Load {
            base: SP,
            writeback,
            ..
        } => Adjust(writeback.unwrap_or(0)),
        ValueOp::Unknown => Unknown,
        _ => Adjust(0),
    }
}

pub(crate) fn word(instruction: &Instruction) -> Option<u32> {
    Some(u32::from_le_bytes(
        instruction.bytes.as_slice().try_into().ok()?,
    ))
}

pub(crate) fn is_abi_return(word: u32) -> bool {
    matches!(word, 0xd65f_03c0 | 0xd65f_0bff | 0xd65f_0fff)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiply_uses_the_encoded_width_and_signedness() {
        for (word, left, right, accumulator, expected) in [
            (0x9b22_0c20, 0xffff_fffe, 3, 7, 1),
            (
                0x9ba6_9ca4,
                0xffff_ffff,
                2,
                0xffff_fffe,
                0xffff_ffff_0000_0000,
            ),
            (0x9b50_7dee, u64::MAX, 7, 0, u64::MAX),
            (0x9bd3_7e51, u64::MAX, 7, 0, 6),
            (0x1b02_fc20, 0xffff_ffff, 2, 0, 2),
        ] {
            let operation = multiply(word).unwrap();
            let actual = operation.evaluate(|register| {
                if register == operation.left {
                    Some(left)
                } else if register == operation.right {
                    Some(right)
                } else if operation.accumulator == Some(register) {
                    Some(accumulator)
                } else {
                    None
                }
            });
            assert_eq!(actual, Some(expected), "instruction {word:#010x}");
        }
    }
}
