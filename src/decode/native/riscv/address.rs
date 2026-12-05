use super::{IntegerEffect, IntegerOperand, IntegerOperator, bits, integer_effect, signed};
use crate::{
    decode::{AddressOrigin, Flow, Instruction},
    image::Mode,
};

const RA: u32 = 1;
const GP: u32 = 3;
const T1: u32 = 6;
const T2: u32 = 7;
const A0: u32 = 10;
const T3: u32 = 28;

pub(crate) fn elf_plt_slot(mode: Mode, address: u64, bytes: &[u8]) -> Option<u64> {
    if address % 16 != 0 {
        return None;
    }
    let first = word(bytes)?;
    let (offset, register) = if first == 0x0000_0017 {
        (4, T2)
    } else {
        (0, T3)
    };
    let upper = word(bytes.get(offset..)?)?;
    let load = word(bytes.get(offset + 4..)?)?;
    let jump = word(bytes.get(offset + 8..)?)?;
    if offset == 0 && word(bytes.get(12..)?)? != 0x13 {
        return None;
    }
    if upper & 0xfff != (register << 7) | 0x17
        || !is_pointer_load(mode, load)
        || bits(load, 7, 5) != register
        || bits(load, 15, 5) != register
        || jump != (register << 15) | (T1 << 7) | 0x67
    {
        return None;
    }
    let base = address.checked_add(offset as u64)?;
    let immediate = i64::from((upper & 0xffff_f000) as i32) + signed(bits(load, 20, 12), 12);
    Some(mode.wrap_address(base.wrapping_add_signed(immediate)))
}

pub(crate) fn loads_gp(bytes: &[u8]) -> bool {
    if word(bytes).is_none_or(|first| first & 0xfff != (GP << 7) | 0x17) {
        return false;
    }
    let Some(rest) = bytes.get(4..) else {
        return false;
    };
    let len = match half(rest) {
        Some(add) if add & 0xef83 == (GP << 7) | 1 => 2,
        _ if word(rest).is_some_and(|add| add & 0xf_ffff == (GP << 15) | (GP << 7) | 0x13) => 4,
        _ => return false,
    };
    let tail = &rest[len..];
    half(tail) == Some(0x8082) || word(tail) == Some(0x0000_8067)
}

pub(crate) fn links_ra(instruction: &Instruction) -> bool {
    match instruction.bytes.len() {
        2 => matches!(instruction.flow, Flow::Call { .. }),
        4 => word(&instruction.bytes).is_some_and(|op| bits(op, 7, 5) == RA),
        _ => false,
    }
}

pub(crate) struct AddressTracker {
    mode: Mode,
    registers: [Option<AddressOrigin>; 32],
}

impl AddressTracker {
    pub(crate) fn new(mode: Mode) -> Self {
        Self {
            mode,
            registers: [None; 32],
        }
    }

    pub(crate) fn first_argument(&self) -> Option<AddressOrigin> {
        self.registers[A0 as usize]
    }

    pub(crate) fn transfer_slot(&mut self, instruction: &Instruction) -> Option<u64> {
        let slot = if matches!(
            instruction.flow,
            Flow::Call { target: None } | Flow::Jump { target: None }
        ) {
            self.indirect_register(instruction).and_then(|register| {
                match self.registers[register as usize] {
                    Some(AddressOrigin::Load(slot)) => Some(slot),
                    _ => None,
                }
            })
        } else {
            None
        };
        if instruction.flow == Flow::Next {
            self.observe(instruction);
        } else {
            self.registers.fill(None);
        }
        slot
    }

    fn indirect_register(&self, instruction: &Instruction) -> Option<u32> {
        if instruction.bytes.len() == 2 {
            let op = half(&instruction.bytes)?;
            (op & 0xe07f == 0x8002).then_some(bits(op, 7, 5))
        } else {
            let op = word(&instruction.bytes)?;
            (op & 0xfff0_707f == 0x67).then_some(bits(op, 15, 5))
        }
    }

    fn observe(&mut self, instruction: &Instruction) {
        use IntegerEffect::*;
        use IntegerOperand::{Immediate, Register};

        let Some(effect) = integer_effect(instruction, self.mode) else {
            match (word(&instruction.bytes), half(&instruction.bytes)) {
                // Unlifted integer extensions in these groups still write only rd.
                (Some(op), _) if matches!(op & 0x7f, 0x13 | 0x1b | 0x33 | 0x3b) => {
                    self.registers[bits(op, 7, 5) as usize] = None;
                }
                (None, Some(op))
                    if self.mode == Mode::RiscV32 && matches!(op & 0xe003, 0xe000 | 0xe002) => {} // C.FSW / C.FSWSP
                _ => self.registers.fill(None),
            }
            return;
        };
        let xlen = self.mode.bitness();
        let (destination, value) = match effect {
            Address {
                destination,
                address,
            } => (destination, Some(AddressOrigin::Address(address))),
            Binary {
                destination,
                operator: IntegerOperator::Add,
                left,
                right,
                width,
            } if width == xlen => {
                let value = match (left, right) {
                    (left, Immediate(offset)) => self.add(left, offset),
                    (left, Register(0)) => self.add(left, 0),
                    (0, Register(right)) => self.add(right, 0),
                    _ => None,
                };
                (destination, value)
            }
            Load {
                destination,
                base,
                offset,
                width,
                ..
            } if width == xlen => (destination, self.load(base, offset)),
            Binary { destination, .. }
            | Constant { destination, .. }
            | Load { destination, .. } => (destination, None),
            Store { .. } => return,
        };
        if destination != 0 {
            self.registers[destination as usize] = value;
        }
    }

    fn add(&self, register: u32, offset: i64) -> Option<AddressOrigin> {
        match self.registers[register as usize]? {
            AddressOrigin::Address(base) => Some(AddressOrigin::Address(self.offset(base, offset))),
            load @ AddressOrigin::Load(_) if offset == 0 => Some(load),
            _ => None,
        }
    }

    fn load(&self, register: u32, offset: i64) -> Option<AddressOrigin> {
        let AddressOrigin::Address(base) = self.registers[register as usize]? else {
            return None;
        };
        Some(AddressOrigin::Load(self.offset(base, offset)))
    }

    fn offset(&self, address: u64, immediate: i64) -> u64 {
        self.mode
            .wrap_address(address.wrapping_add_signed(immediate))
    }
}

fn is_pointer_load(mode: Mode, op: u32) -> bool {
    match mode {
        Mode::RiscV32 => op & 0x707f == 0x2003,
        Mode::RiscV64 => op & 0x707f == 0x3003,
        _ => false,
    }
}

fn word(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?))
}

fn half(bytes: &[u8]) -> Option<u32> {
    Some(u32::from(u16::from_le_bytes(
        bytes.get(..2)?.try_into().ok()?,
    )))
}
