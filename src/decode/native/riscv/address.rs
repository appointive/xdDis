use super::{bits, signed};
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
            let effect = if instruction.bytes.len() == 2 {
                half(&instruction.bytes).and_then(|op| self.compressed(op))
            } else {
                word(&instruction.bytes).and_then(|op| self.standard(op, instruction.address))
            };
            if let Some((rd, value)) = effect {
                if rd != 0 {
                    self.registers[rd as usize] = value;
                }
            } else {
                self.registers.fill(None);
            }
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

    fn standard(&self, op: u32, address: u64) -> Option<(u32, Option<AddressOrigin>)> {
        let rd = bits(op, 7, 5);
        let rs = bits(op, 15, 5);
        let imm = signed(bits(op, 20, 12), 12);
        let value = match op & 0x7f {
            0x17 => Some(AddressOrigin::Address(
                self.offset(address, i64::from((op & 0xffff_f000) as i32)),
            )),
            0x13 if bits(op, 12, 3) == 0 => self.add(rs, imm),
            0x03 if is_pointer_load(self.mode, op) => self.load(rs, imm),
            0x33 if op >> 25 == 0 && bits(op, 12, 3) == 0 && bits(op, 20, 5) == 0 => {
                self.add(rs, 0)
            }
            0x03 | 0x13 | 0x1b | 0x33 | 0x37 | 0x3b => None,
            0x23 => return Some((0, None)), // Stores leave the address registers untouched.
            _ => return None,
        };
        Some((rd, value))
    }

    fn compressed(&self, op: u32) -> Option<(u32, Option<AddressOrigin>)> {
        let rd = bits(op, 7, 5);
        match (op & 3, op >> 13) {
            (0, 0) => Some((bits(op, 2, 3) + 8, None)), // C.ADDI4SPN
            (0, 2) if self.mode == Mode::RiscV32 => {
                let offset = (bits(op, 5, 1) << 6) | (bits(op, 10, 3) << 3) | (bits(op, 6, 1) << 2);
                Some((
                    bits(op, 2, 3) + 8,
                    self.load(bits(op, 7, 3) + 8, i64::from(offset)),
                ))
            }
            (0, 3) if self.mode == Mode::RiscV64 => {
                let offset = (bits(op, 5, 2) << 6) | (bits(op, 10, 3) << 3);
                Some((
                    bits(op, 2, 3) + 8,
                    self.load(bits(op, 7, 3) + 8, i64::from(offset)),
                ))
            }
            (1, 0) => {
                let imm = signed((bits(op, 12, 1) << 5) | bits(op, 2, 5), 6);
                Some((rd, self.add(rd, imm)))
            }
            (1, 1) if self.mode == Mode::RiscV64 => Some((rd, None)), // C.ADDIW
            (0, 2) | (1, 2 | 3) | (2, 0 | 2) => {
                let rd = if op & 3 == 0 { bits(op, 2, 3) + 8 } else { rd };
                Some((rd, None))
            }
            (2, 3) if self.mode == Mode::RiscV64 => Some((rd, None)), // C.LDSP
            (2, 4) if bits(op, 12, 1) == 0 => Some((rd, self.add(bits(op, 2, 5), 0))),
            (2, 4) => Some((rd, None)),        // C.ADD
            (0 | 2, 6 | 7) => Some((0, None)), // C.SW / C.SD / stack forms
            _ => None,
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
