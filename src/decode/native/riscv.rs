use super::{bits, signed};
use crate::{
    decode::{Flow, Instruction},
    image::Mode,
};

mod address;
pub(crate) use address::{AddressTracker, elf_plt_slot, links_ra, loads_gp};

#[derive(Clone, Copy)]
pub(crate) enum SwitchOp {
    Constant(u32, u64),
    Add(u32, u32, u32),
    AddImmediate(u32, u32, i64, bool),
    ShiftLeft(u32, u32, u32),
    LoadWord(u32, u32, i64, bool),
}

pub(crate) fn switch_op(instruction: &Instruction, mode: Mode) -> Option<SwitchOp> {
    use SwitchOp::*;

    if instruction.flow != Flow::Next {
        return None;
    }
    match instruction.bytes.as_slice() {
        [_, _] => {
            let word = u32::from(u16::from_le_bytes(instruction.bytes[..2].try_into().ok()?));
            let rd = bits(word, 7, 5);
            let rs2 = bits(word, 2, 5);
            let immediate = (bits(word, 12, 1) << 5) | rs2;
            match (word & 3, word >> 13) {
                (1, 0) => Some(AddImmediate(rd, rd, signed(immediate, 6), false)),
                (1, 1) if mode == Mode::RiscV64 && rd != 0 => {
                    Some(AddImmediate(rd, rd, signed(immediate, 6), true))
                }
                (1, 2) => Some(Constant(rd, mode.wrap_address(signed(immediate, 6) as u64))),
                (2, 0) if immediate < mode.bitness() => Some(ShiftLeft(rd, rd, immediate)),
                (2, 4) if rd != 0 && rs2 != 0 => {
                    let rs1 = if bits(word, 12, 1) == 1 { rd } else { 0 };
                    Some(Add(rd, rs1, rs2))
                }
                (0, 2) => {
                    let dest = bits(word, 2, 3) + 8;
                    let base = bits(word, 7, 3) + 8;
                    let offset = (bits(word, 5, 1) << 6)
                        | (bits(word, 10, 3) << 3)
                        | (bits(word, 6, 1) << 2);
                    Some(LoadWord(dest, base, i64::from(offset), true))
                }
                _ => None,
            }
        }
        [_, _, _, _] => {
            let word = u32::from_le_bytes(instruction.bytes[..4].try_into().ok()?);
            let rd = bits(word, 7, 5);
            let rs1 = bits(word, 15, 5);
            let immediate = signed(bits(word, 20, 12), 12);
            let funct = bits(word, 12, 3);
            match (word & 0x7f, funct) {
                (opcode @ (0x17 | 0x37), _) => {
                    let upper = i64::from((word & 0xffff_f000) as i32);
                    let base = if opcode == 0x17 {
                        instruction.address
                    } else {
                        0
                    };
                    Some(Constant(
                        rd,
                        mode.wrap_address(base.wrapping_add_signed(upper)),
                    ))
                }
                (0x13, 0) => Some(AddImmediate(rd, rs1, immediate, false)),
                (0x1b, 0) if mode == Mode::RiscV64 => Some(AddImmediate(rd, rs1, immediate, true)),
                (0x13, 1) if word >> 26 == 0 && bits(word, 20, 6) < mode.bitness() => {
                    Some(ShiftLeft(rd, rs1, bits(word, 20, 6)))
                }
                (0x33, 0) if word >> 25 == 0 => Some(Add(rd, rs1, bits(word, 20, 5))),
                (0x03, 2 | 6) if funct == 2 || mode == Mode::RiscV64 => {
                    Some(LoadWord(rd, rs1, immediate, funct == 2))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

pub(crate) fn switch_guard_registers(
    instruction: &Instruction,
    taken: bool,
) -> Option<(u32, u32, bool)> {
    let (lhs, rhs, comparison) = branch_comparison(instruction)?;
    match (comparison, taken) {
        (Comparison::LessUnsigned, true) | (Comparison::GreaterEqualUnsigned, false) => {
            Some((lhs, rhs, false))
        }
        (Comparison::GreaterEqualUnsigned, true) | (Comparison::LessUnsigned, false) => {
            Some((rhs, lhs, true))
        }
        _ => None,
    }
}

pub(crate) enum Comparison {
    Equal,
    NotEqual,
    LessSigned,
    GreaterEqualSigned,
    LessUnsigned,
    GreaterEqualUnsigned,
}

impl Comparison {
    pub(crate) fn condition(&self) -> &'static str {
        match self {
            Self::Equal => "eq",
            Self::NotEqual => "ne",
            Self::LessSigned => "slt",
            Self::GreaterEqualSigned => "sge",
            Self::LessUnsigned => "ult",
            Self::GreaterEqualUnsigned => "uge",
        }
    }
}

pub(crate) fn branch_comparison(instruction: &Instruction) -> Option<(u32, u32, Comparison)> {
    if !matches!(instruction.flow, Flow::Conditional { .. }) {
        return None;
    }
    match instruction.bytes.as_slice() {
        [a, b] => {
            let word = u32::from(u16::from_le_bytes([*a, *b]));
            let comparison = match word & 0xe003 {
                0xc001 => Comparison::Equal,
                0xe001 => Comparison::NotEqual,
                _ => return None,
            };
            Some((bits(word, 7, 3) + 8, 0, comparison))
        }
        [a, b, c, d] => {
            let word = u32::from_le_bytes([*a, *b, *c, *d]);
            if word & 0x7f != 0x63 {
                return None;
            }
            let comparison = match bits(word, 12, 3) {
                0 => Comparison::Equal,
                1 => Comparison::NotEqual,
                4 => Comparison::LessSigned,
                5 => Comparison::GreaterEqualSigned,
                6 => Comparison::LessUnsigned,
                7 => Comparison::GreaterEqualUnsigned,
                _ => return None,
            };
            Some((bits(word, 15, 5), bits(word, 20, 5), comparison))
        }
        _ => None,
    }
}

pub(crate) fn switch_jump_operand(instruction: &Instruction) -> Option<(u32, i64)> {
    if instruction.flow != (Flow::Jump { target: None }) {
        return None;
    }
    match instruction.bytes.as_slice() {
        [a, b] => {
            let word = u32::from(u16::from_le_bytes([*a, *b]));
            (word & 0xf07f == 0x8002).then_some((bits(word, 7, 5), 0))
        }
        [a, b, c, d] => {
            let word = u32::from_le_bytes([*a, *b, *c, *d]);
            (word & 0x7fff == 0x67).then_some((bits(word, 15, 5), signed(bits(word, 20, 12), 12)))
        }
        _ => None,
    }
}

pub(in crate::decode) fn flow(
    bytes: &[u8],
    address: u64,
    mode: Mode,
    mnemonic: &str,
) -> Option<(Flow, bool)> {
    let target = |displacement| mode.wrap_address(address.wrapping_add_signed(displacement));
    let result = match bytes.len() {
        2 => compressed(
            u32::from(u16::from_le_bytes(bytes.try_into().ok()?)),
            mode,
            target,
        ),
        4 => standard(
            u32::from_le_bytes(bytes.try_into().ok()?),
            mode,
            target,
            mnemonic,
        ),
        _ => return None,
    };
    Some(result)
}

fn standard(word: u32, mode: Mode, target: impl Fn(i64) -> u64, mnemonic: &str) -> (Flow, bool) {
    let rd = bits(word, 7, 5);
    match word & 0x7f {
        0x6f => {
            let immediate = (bits(word, 31, 1) << 20)
                | (bits(word, 21, 10) << 1)
                | (bits(word, 20, 1) << 11)
                | (bits(word, 12, 8) << 12);
            (transfer(rd, Some(target(signed(immediate, 21)))), true)
        }
        0x63 => {
            let immediate = (bits(word, 31, 1) << 12)
                | (bits(word, 25, 6) << 5)
                | (bits(word, 8, 4) << 1)
                | (bits(word, 7, 1) << 11);
            (
                Flow::Conditional {
                    target: target(signed(immediate, 13)),
                },
                true,
            )
        }
        0x67 => {
            let base = bits(word, 15, 5);
            let immediate = signed(bits(word, 20, 12), 12);
            let absolute = (base == 0).then(|| mode.wrap_address(immediate as u64) & !1);
            if rd == 0 && matches!(base, 1 | 5) && immediate == 0 {
                (Flow::Return, false)
            } else {
                (transfer(rd, absolute), false)
            }
        }
        _ => (
            match mnemonic {
                "mret" | "sret" | "uret" | "dret" => Flow::Return,
                "ebreak" | "unimp" => Flow::Stop,
                _ => Flow::Next,
            },
            false,
        ),
    }
}

fn compressed(word: u32, mode: Mode, target: impl Fn(i64) -> u64) -> (Flow, bool) {
    let function = bits(word, 13, 3);
    match (word & 3, function) {
        (1, 5) | (1, 1) if function == 5 || mode == Mode::RiscV32 => {
            let immediate = (bits(word, 12, 1) << 11)
                | (bits(word, 11, 1) << 4)
                | (bits(word, 9, 2) << 8)
                | (bits(word, 8, 1) << 10)
                | (bits(word, 7, 1) << 6)
                | (bits(word, 6, 1) << 7)
                | (bits(word, 3, 3) << 1)
                | (bits(word, 2, 1) << 5);
            let rd = u32::from(function == 1);
            (transfer(rd, Some(target(signed(immediate, 12)))), true)
        }
        (1, 6 | 7) => {
            let immediate = (bits(word, 12, 1) << 8)
                | (bits(word, 10, 2) << 3)
                | (bits(word, 5, 2) << 6)
                | (bits(word, 3, 2) << 1)
                | (bits(word, 2, 1) << 5);
            (
                Flow::Conditional {
                    target: target(signed(immediate, 9)),
                },
                true,
            )
        }
        (2, 4) if bits(word, 2, 5) == 0 => {
            let base = bits(word, 7, 5);
            let link = bits(word, 12, 1);
            let flow = match (link, base) {
                (1, 0) => Flow::Stop, // C.EBREAK
                (0, 1 | 5) => Flow::Return,
                (0, 0) => Flow::Stop, // Reserved encoding.
                _ => transfer(link, None),
            };
            (flow, false)
        }
        _ if word == 0 => (Flow::Stop, false),
        _ => (Flow::Next, false),
    }
}

fn transfer(rd: u32, target: Option<u64>) -> Flow {
    if matches!(rd, 1 | 5) {
        Flow::Call { target }
    } else {
        Flow::Jump { target }
    }
}

pub(super) fn paired_memory_target(mode: Mode, address: u64, auipc: u32, word: u32) -> Option<u64> {
    let base = auipc_base(mode, address, auipc, word)?;
    let immediate = match word & 0x7f {
        0x13 if bits(word, 12, 3) == 0 && bits(word, 7, 5) != 0 => bits(word, 20, 12),
        0x03 => bits(word, 20, 12),
        0x23 => (bits(word, 25, 7) << 5) | bits(word, 7, 5),
        _ => return None,
    };
    Some(mode.wrap_address(base.wrapping_add_signed(signed(immediate, 12))))
}

pub(super) fn paired_transfer(mode: Mode, address: u64, auipc: u32, word: u32) -> Option<Flow> {
    if word & 0x7f != 0x67 {
        return None;
    }
    let base = auipc_base(mode, address, auipc, word)?;
    let immediate = signed(bits(word, 20, 12), 12);
    let target = mode.wrap_address(base.wrapping_add_signed(immediate)) & !1;
    Some(transfer(bits(word, 7, 5), Some(target)))
}

fn auipc_base(mode: Mode, address: u64, auipc: u32, word: u32) -> Option<u64> {
    let register = bits(auipc, 7, 5);
    if auipc & 0x7f != 0x17 || register == 0 || bits(word, 15, 5) != register {
        return None;
    }
    let upper = i64::from((auipc & 0xffff_f000) as i32);
    Some(mode.wrap_address(address.wrapping_add_signed(upper)))
}
