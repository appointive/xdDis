use super::{
    arm64::{adr_offset, logical_immediate},
    bits, signed,
};
use crate::decode::{Flow, Instruction};

pub(crate) const CALL_CLOBBERS: u32 = ((1 << 19) - 1) | (1 << 30);
pub(crate) const FLAGS: u32 = 1 << 31;
pub(crate) const SP: u8 = 32;

#[derive(Clone, Copy)]
pub(crate) enum Offset {
    Immediate(i64),
    Register { reg: u8, option: u8, shift: u8 },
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
    ShiftRight {
        dst: u8,
        src: u8,
        shift: u8,
        wide: bool,
    },
    Logic {
        dst: u8,
        src: u8,
        op: u8,
        value: u64,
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
            | Self::ShiftRight { dst, .. } => register_mask(dst),
            Self::AddSub { dst, flags, .. } => register_mask(dst) | if flags { FLAGS } else { 0 },
            Self::Logic { dst, op, .. } => register_mask(dst) | if op == 3 { FLAGS } else { 0 },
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
            Self::Copy { src, .. } | Self::ShiftRight { src, .. } | Self::Logic { src, .. } => {
                register_mask(src)
            }
            Self::MovePart { dst, .. } => register_mask(dst),
            Self::AddSub { left, right, .. } => register_mask(left) | offset_mask(right),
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
            value,
            wide,
        };
    }
    if word & 0x7fe0_ffe0 == 0x2a00_03e0 {
        return Copy { dst, src: rm, wide };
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
    if word & 0x7f80_0000 == 0x5300_0000
        && bits(word, 22, 1) == u32::from(wide)
        && bits(word, 10, 6) == if wide { 63 } else { 31 }
        && (wide || bits(word, 16, 6) < 32)
    {
        return ShiftRight {
            dst,
            src,
            shift: bits(word, 16, 6) as u8,
            wide,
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
    if word & 0x1f80_0000 == 0x1300_0000
        || word & 0x3fe0_0800 == 0x1a80_0000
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

fn memory_operand(word: u32, bytes: u8) -> Option<(Offset, Option<i64>)> {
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
                    shift: (bits(word, 12, 1) * bits(word, 30, 2)) as u8,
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
        ValueOp::Logic { dst: 31, op, .. } if op != 3 => Unknown,
        ValueOp::Load {
            base: SP,
            writeback,
            ..
        } => Adjust(writeback.unwrap_or(0)),
        // Logical shifted-register instructions cannot modify SP or memory.
        ValueOp::Unknown
            if word & 0x1f00_0000 == 0x0a00_0000 && (word >> 31 != 0 || bits(word, 10, 6) < 32) =>
        {
            Adjust(0)
        }
        ValueOp::Unknown => Unknown,
        _ => Adjust(0),
    }
}

pub(crate) fn word(instruction: &Instruction) -> Option<u32> {
    Some(u32::from_le_bytes(
        instruction.bytes.as_slice().try_into().ok()?,
    ))
}
