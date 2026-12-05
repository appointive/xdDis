use super::{bits, signed};
use crate::{
    decode::{Flow, Instruction},
    image::Mode,
};
use serde::Serialize;

/// A RISC-V integer effect before ABI recovery. Register indices are architectural
/// numbers, including x0, and widths are in bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IntegerEffect {
    Constant {
        destination: u32,
        value: u64,
    },
    Address {
        destination: u32,
        address: u64,
    },
    Binary {
        destination: u32,
        operator: IntegerOperator,
        left: u32,
        right: IntegerOperand,
        width: u32,
    },
    Load {
        destination: u32,
        base: u32,
        offset: i64,
        width: u32,
        signed: bool,
    },
    Store {
        source: u32,
        base: u32,
        offset: i64,
        width: u32,
    },
}

/// Binary operations follow the RISC-V integer semantics for their width.
/// On RV64, a 32-bit binary result is sign-extended to 64 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegerOperator {
    Add,
    Sub,
    And,
    Or,
    Xor,
    Slt,
    Ult,
    Shl,
    Lshr,
    Ashr,
    Mul,
    Mulh,
    Mulhu,
    Mulhsu,
    Sdiv,
    Udiv,
    Srem,
    Urem,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegerOperand {
    Register(u32),
    Immediate(i64),
}

use IntegerEffect::*;
use IntegerOperand::{Immediate, Register};
use IntegerOperator::*;

pub(crate) fn integer_effect(instruction: &Instruction, mode: Mode) -> Option<IntegerEffect> {
    if instruction.flow != Flow::Next {
        return None;
    }
    match instruction.bytes.as_slice() {
        [a, b] => compressed(u32::from(u16::from_le_bytes([*a, *b])), mode),
        [a, b, c, d] => standard(
            u32::from_le_bytes([*a, *b, *c, *d]),
            mode,
            instruction.address,
        ),
        _ => None,
    }
}

fn standard(word: u32, mode: Mode, address: u64) -> Option<IntegerEffect> {
    let destination = bits(word, 7, 5);
    let left = bits(word, 15, 5);
    let rs2 = bits(word, 20, 5);
    let immediate = signed(bits(word, 20, 12), 12);
    let funct = bits(word, 12, 3);
    let code = word & 0x7f;
    let xlen = mode.bitness();
    let upper = i64::from((word & 0xffff_f000) as i32);
    let result = match code {
        // AUIPC with rd=x0 shares its encoding with Zicfilp landing pads.
        0x17 if destination != 0 => Address {
            destination,
            address: mode.wrap_address(address.wrapping_add_signed(upper)),
        },
        0x37 => Constant {
            destination,
            value: mode.wrap_address(upper as u64),
        },
        0x03 => {
            let (width, signed) = match funct {
                0..=2 => (8 << funct, true),
                3 if xlen == 64 => (64, true),
                4 | 5 => (8 << (funct - 4), false),
                6 if xlen == 64 => (32, false),
                _ => return None,
            };
            Load {
                destination,
                base: left,
                offset: immediate,
                width,
                signed,
            }
        }
        0x23 if funct < 3 || (funct == 3 && xlen == 64) => Store {
            source: rs2,
            base: left,
            offset: signed((bits(word, 25, 7) << 5) | destination, 12),
            width: 8 << funct,
        },
        0x13 | 0x1b => {
            if code == 0x1b && xlen != 64 {
                return None;
            }
            let width = if code == 0x1b { 32 } else { xlen };
            let (operator, right) = if matches!(funct, 1 | 5) {
                let shamt = if width == 64 { 6 } else { 5 };
                let operator = match (funct, word >> (20 + shamt)) {
                    (1, 0) => Shl,
                    (5, 0) => Lshr,
                    (5, flags) if flags == 1 << (10 - shamt) => Ashr,
                    _ => return None,
                };
                (operator, i64::from(bits(word, 20, shamt)))
            } else {
                let operator = match funct {
                    0 => Add,
                    2 if code == 0x13 => Slt,
                    3 if code == 0x13 => Ult,
                    4 if code == 0x13 => Xor,
                    6 if code == 0x13 => Or,
                    7 if code == 0x13 => And,
                    _ => return None,
                };
                (operator, immediate)
            };
            binary(destination, operator, left, Immediate(right), width)
        }
        0x33 | 0x3b => {
            let word_result = code == 0x3b;
            if word_result && xlen != 64 {
                return None;
            }
            let width = if word_result { 32 } else { xlen };
            let operator = match (word >> 25, funct) {
                (0, 0) => Add,
                (0x20, 0) => Sub,
                (0, 1) => Shl,
                (0, 5) => Lshr,
                (0x20, 5) => Ashr,
                (0, 2) if !word_result => Slt,
                (0, 3) if !word_result => Ult,
                (0, 4) if !word_result => Xor,
                (0, 6) if !word_result => Or,
                (0, 7) if !word_result => And,
                (1, 0) => Mul,
                (1, 1) if !word_result => Mulh,
                (1, 2) if !word_result => Mulhsu,
                (1, 3) if !word_result => Mulhu,
                (1, 4) => Sdiv,
                (1, 5) => Udiv,
                (1, 6) => Srem,
                (1, 7) => Urem,
                _ => return None,
            };
            binary(destination, operator, left, Register(rs2), width)
        }
        _ => return None,
    };
    Some(result)
}

fn compressed(word: u32, mode: Mode) -> Option<IntegerEffect> {
    let xlen = mode.bitness();
    let destination = bits(word, 7, 5);
    let source = bits(word, 2, 5);
    let high = bits(word, 12, 1);
    let immediate = (high << 5) | source;
    let imm = signed(immediate, 6);
    let compact_dest = 8 + bits(word, 2, 3);
    let compact_base = 8 + bits(word, 7, 3);
    let funct = word >> 13;
    let result = match (word & 3, funct) {
        (0, 0) => {
            let amount = (bits(word, 11, 2) << 4)
                | (bits(word, 7, 4) << 6)
                | (bits(word, 6, 1) << 2)
                | (bits(word, 5, 1) << 3);
            if amount == 0 {
                return None;
            }
            binary(compact_dest, Add, 2, Immediate(i64::from(amount)), xlen)
        }
        (0 | 2, 2 | 3 | 6 | 7) if funct & 1 == 0 || xlen == 64 => {
            let width = if funct & 1 == 0 { 32 } else { 64 };
            let stack = word & 3 == 2;
            let store = funct >= 6;
            let base = if stack { 2 } else { compact_base };
            let offset = i64::from(compressed_memory_offset(word, stack, store, width / 8));
            if store {
                Store {
                    source: if stack { source } else { compact_dest },
                    base,
                    offset,
                    width,
                }
            } else {
                if stack && destination == 0 {
                    return None;
                }
                Load {
                    destination: if stack { destination } else { compact_dest },
                    base,
                    offset,
                    width,
                    signed: true,
                }
            }
        }
        (1, 0) => binary(destination, Add, destination, Immediate(imm), xlen),
        (1, 1) if xlen == 64 && destination != 0 => {
            binary(destination, Add, destination, Immediate(imm), 32)
        }
        (1, 2) => Constant {
            destination,
            value: mode.wrap_address(imm as u64),
        },
        (1, 3) if destination == 2 => {
            let field = (high << 9)
                | (bits(word, 6, 1) << 4)
                | (bits(word, 5, 1) << 6)
                | (bits(word, 3, 2) << 7)
                | (bits(word, 2, 1) << 5);
            if field == 0 {
                return None;
            }
            binary(2, Add, 2, Immediate(signed(field, 10)), xlen)
        }
        (1, 3) if immediate != 0 => Constant {
            destination,
            value: mode.wrap_address((imm << 12) as u64),
        },
        (1, 4) => {
            let (operator, right, width) = match bits(word, 10, 2) {
                kind @ (0 | 1) if immediate < xlen => (
                    if kind == 0 { Lshr } else { Ashr },
                    Immediate(i64::from(immediate)),
                    xlen,
                ),
                2 => (And, Immediate(imm), xlen),
                3 => {
                    let funct = bits(word, 5, 2);
                    let (operator, width) = match (high, funct) {
                        (0, funct) => ([Sub, Xor, Or, And][funct as usize], xlen),
                        (1, 0) if xlen == 64 => (Sub, 32),
                        (1, 1) if xlen == 64 => (Add, 32),
                        _ => return None,
                    };
                    (operator, Register(compact_dest), width)
                }
                _ => return None,
            };
            binary(compact_base, operator, compact_base, right, width)
        }
        (2, 0) if immediate < xlen => binary(
            destination,
            Shl,
            destination,
            Immediate(i64::from(immediate)),
            xlen,
        ),
        (2, 4) if source != 0 => binary(
            destination,
            Add,
            if high == 0 { 0 } else { destination },
            Register(source),
            xlen,
        ),
        _ => return None,
    };
    Some(result)
}

fn binary(
    destination: u32,
    operator: IntegerOperator,
    left: u32,
    right: IntegerOperand,
    width: u32,
) -> IntegerEffect {
    Binary {
        destination,
        operator,
        left,
        right,
        width,
    }
}

pub(in crate::decode) fn compressed_memory_offset(
    word: u32,
    stack: bool,
    store: bool,
    width: u32,
) -> u32 {
    match (stack, store, width) {
        (false, _, 4) => {
            (bits(word, 10, 3) << 3) | (bits(word, 6, 1) << 2) | (bits(word, 5, 1) << 6)
        }
        (false, _, _) => (bits(word, 10, 3) << 3) | (bits(word, 5, 2) << 6),
        (true, false, 4) => {
            (bits(word, 12, 1) << 5) | (bits(word, 4, 3) << 2) | (bits(word, 2, 2) << 6)
        }
        (true, false, _) => {
            (bits(word, 12, 1) << 5) | (bits(word, 5, 2) << 3) | (bits(word, 2, 3) << 6)
        }
        (true, true, 4) => (bits(word, 9, 4) << 2) | (bits(word, 7, 2) << 6),
        (true, true, _) => (bits(word, 10, 3) << 3) | (bits(word, 7, 3) << 6),
    }
}
