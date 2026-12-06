use super::{bits, signed};
use crate::decode::{AddressOrigin as Origin, Flow, Instruction, PointerIndex};

const AUTIA1716: u32 = 0xd503_219f;

pub(in crate::decode) fn flow(word: u32, address: u64, mnemonic: &str) -> Flow {
    let target =
        |start, width| address.wrapping_add_signed(signed(bits(word, start, width), width) * 4);
    if word & 0x7c00_0000 == 0x1400_0000 {
        let target = Some(target(0, 26));
        return if word >> 31 == 1 {
            Flow::Call { target }
        } else {
            Flow::Jump { target }
        };
    }
    if word & 0xff00_0000 == 0x5400_0000 {
        let target = target(5, 19);
        // Both AL and NV conditions are always true in A64.
        return if word & 0xf >= 0xe {
            Flow::Jump {
                target: Some(target),
            }
        } else {
            Flow::Conditional { target }
        };
    }
    match word & 0x7e00_0000 {
        0x3400_0000 => {
            return Flow::Conditional {
                target: target(5, 19),
            };
        }
        0x3600_0000 => {
            return Flow::Conditional {
                target: target(5, 14),
            };
        }
        _ => {}
    }
    match mnemonic {
        "blr" | "blraa" | "blrab" | "blraaz" | "blrabz" => Flow::Call { target: None },
        "br" | "braa" | "brab" | "braaz" | "brabz" => Flow::Jump { target: None },
        "ret" | "retaa" | "retab" | "eret" | "eretaa" | "eretab" | "drps" => Flow::Return,
        "brk" | "hlt" | "udf" | "dcps1" | "dcps2" | "dcps3" => Flow::Stop,
        _ => Flow::Next,
    }
}

pub(crate) fn memory_target(word: u32, address: u64) -> Option<u64> {
    if word & 0x9f00_0000 == 0x1000_0000 {
        return Some(address.wrapping_add_signed(adr_offset(word)));
    }
    if word & 0x3b00_0000 == 0x1800_0000 {
        return Some(address.wrapping_add_signed(signed(bits(word, 5, 19), 19) * 4));
    }
    None
}

pub(super) fn paired_memory_target(address: u64, adrp: u32, word: u32) -> Option<u64> {
    let base = bits(adrp, 0, 5);
    if adrp & 0x9f00_0000 != 0x9000_0000 || base == 31 || bits(word, 5, 5) != base {
        return None;
    }
    let shift = if word & 0xff80_0000 == 0x9100_0000 {
        bits(word, 22, 1) * 12 // ADD Xd, Xn, #imm{, LSL #12}
    } else if word & 0x3f00_0000 == 0x3900_0000 {
        bits(word, 30, 2) // Integer loads and stores with scaled unsigned immediate.
    } else {
        return None;
    };
    let page = (address & !0xfff).wrapping_add_signed(adr_offset(adrp) * 4096);
    Some(page.wrapping_add(u64::from(bits(word, 10, 12)) << shift))
}

pub(in crate::decode) fn adr_offset(word: u32) -> i64 {
    signed((bits(word, 5, 19) << 2) | bits(word, 29, 2), 21)
}

pub(in crate::decode) fn logical_immediate(word: u32) -> Option<u64> {
    let wide = word >> 31 != 0;
    let n = bits(word, 22, 1);
    if word & 0x1f80_0000 != 0x1200_0000 || (!wide && n != 0) {
        return None;
    }
    let imms = bits(word, 10, 6);
    let length = ((n << 6) | (!imms & 63)).checked_ilog2()?;
    if length == 0 {
        return None;
    }
    let element = 1u32 << length;
    let levels = element - 1;
    let ones = (imms & levels) + 1;
    if ones == element {
        return None;
    }
    let rotation = bits(word, 16, 6) & levels;
    let pattern = (1u64 << ones) - 1;
    let element_mask = u64::MAX >> (64 - element);
    let rotated = if rotation == 0 {
        pattern
    } else {
        ((pattern >> rotation) | (pattern << (element - rotation))) & element_mask
    };
    let width = if wide { 64 } else { 32 };
    Some(
        (0..width)
            .step_by(element as usize)
            .fold(0, |value, shift| value | (rotated << shift)),
    )
}

pub(crate) fn elf_plt_slot(entry: u64, bytes: &[u8]) -> Option<u64> {
    let mut words = bytes
        .chunks_exact(4)
        .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()));
    let mut address = entry;
    let mut adrp = words.next()?;
    if matches!(adrp, 0xd503_245f | 0xd503_24df) {
        adrp = words.next()?;
        address = address.checked_add(4)?;
    }
    let ldr = words.next()?;
    let add = words.next()?;
    if adrp & 0x9f00_001f != 0x9000_0010
        || ldr & 0xffc0_03ff != 0xf940_0211
        || add & 0xffc0_03ff != 0x9100_0210
        || bits(ldr, 10, 12) * 8 != bits(add, 10, 12)
    {
        return None;
    }
    let mut branch = words.next()?;
    if branch == AUTIA1716 {
        branch = words.next()?;
    }
    (branch == 0xd61f_0220)
        .then(|| (address & !0xfff).wrapping_add_signed(adr_offset(adrp) * 4096))
        .map(|page| page.wrapping_add(u64::from(bits(add, 10, 12))))
}

// Keep provenance inside a decoded block. Any instruction with unmodeled
// effects ends the proof, and a call clears all registers before fallthrough.
#[derive(Default)]
pub(crate) struct Arm64AddressTracker {
    registers: [Option<Origin>; 31],
    next: Option<u64>,
    written: u32,
}

impl Arm64AddressTracker {
    pub(crate) fn first_argument(&self) -> Option<Origin> {
        self.registers[0]
    }

    pub(crate) fn transfer_slot(&mut self, instruction: &Instruction) -> Option<u64> {
        match self.observe_transfer(instruction)? {
            Origin::Load(slot) => Some(slot),
            _ => None,
        }
    }

    pub(crate) fn observe_transfer(&mut self, instruction: &Instruction) -> Option<Origin> {
        if self.next.is_some() && self.next != Some(instruction.address) {
            self.registers.fill(None);
            self.written = u32::MAX;
        }
        self.next = Some(instruction.end());
        let word = u32::from_le_bytes(instruction.bytes.as_slice().try_into().ok()?);
        let rd = bits(word, 0, 5) as usize;
        let rn = bits(word, 5, 5) as usize;
        let get = |register: usize| self.registers.get(register).copied().flatten();
        let source = get(rn);
        if instruction.flow != Flow::Next {
            self.registers.fill(None);
            self.written = u32::MAX;
            return matches!(word & 0xffff_fc1f, 0xd61f_0000 | 0xd63f_0000)
                .then_some(source)
                .flatten();
        }
        let pc_kind = word & 0x9f00_0000;
        let origin = if matches!(pc_kind, 0x1000_0000 | 0x9000_0000) {
            let offset = adr_offset(word);
            Some(Origin::Address(if pc_kind == 0x9000_0000 {
                (instruction.address & !0xfff).wrapping_add_signed(offset * 4096)
            } else {
                instruction.address.wrapping_add_signed(offset)
            }))
        } else if word & 0xbf80_0000 == 0x9100_0000 {
            let offset = i64::from(bits(word, 10, 12) << (bits(word, 22, 1) * 12));
            match source {
                Some(Origin::Address(address)) => {
                    let delta = if word & 0x4000_0000 == 0 {
                        offset
                    } else {
                        -offset
                    };
                    Some(Origin::Address(address.wrapping_add_signed(delta)))
                }
                _ if offset == 0 => source,
                _ => None,
            }
        } else if word & 0xffc0_0000 == 0xf940_0000 {
            match source {
                Some(Origin::Address(address)) => Some(Origin::Load(
                    address.wrapping_add(u64::from(bits(word, 10, 12)) * 8),
                )),
                _ => None,
            }
        } else if word & 0xffe0_1c00 == 0xf860_1800 {
            // LDR Xt, [Xn, Rm{, extend} #3] loads a pointer-sized table entry.
            let register = bits(word, 16, 5) as u8;
            match (source, register, bits(word, 13, 3)) {
                (Some(Origin::Address(table)), 0..=30, option @ (2 | 3 | 6 | 7)) => {
                    let index = match option {
                        2 => PointerIndex::Uxtw,
                        3 => PointerIndex::Lsl,
                        6 => PointerIndex::Sxtw,
                        _ => PointerIndex::Sxtx,
                    };
                    Some(Origin::IndexedLoad {
                        table,
                        instruction: instruction.address,
                        register,
                        index,
                        entry_value: self.written & (1 << register) == 0,
                    })
                }
                _ => None,
            }
        } else if word & 0xff00_0000 == 0x5800_0000 {
            memory_target(word, instruction.address).map(Origin::Load)
        } else if word & 0x7fe0_ffe0 == 0x2a00_03e0 {
            if word >> 31 == 0 {
                None
            } else {
                get(bits(word, 16, 5) as usize)
            }
        } else if word & 0x1f80_0000 == 0x1280_0000 {
            None
        } else if let Some(op) = super::arm64_values::CarryArithmetic::decode(word) {
            if let Some(value) = self.registers.get_mut(usize::from(op.dst)) {
                *value = None;
                self.written |= 1 << op.dst;
            }
            None
        } else {
            match word {
                0xd503_201f | 0xd503_245f | 0xd503_249f | 0xd503_24df => {}
                _ if super::arm64_values::ConditionalCompare::decode(word).is_some() => {}
                AUTIA1716 => {
                    self.written |= 1 << 17;
                    if !matches!((get(16), get(17)), (Some(Origin::Address(a)), Some(Origin::Load(b))) if a == b)
                    {
                        self.registers[17] = None;
                    }
                }
                _ if word & 0xfe00_03e0 == 0xa800_03e0 => {
                    // A stack pair load writes its two destinations, not
                    // the other registers holding a GOT address or pointer.
                    if word & (1 << 22) != 0 {
                        for register in [rd, bits(word, 10, 5) as usize] {
                            if let Some(value) = self.registers.get_mut(register) {
                                *value = None;
                                self.written |= 1 << register;
                            }
                        }
                    }
                }
                _ => {
                    self.registers.fill(None);
                    self.written = u32::MAX;
                }
            }
            return None;
        };
        if let Some(register) = self.registers.get_mut(rd) {
            *register = origin;
            self.written |= 1 << rd;
        }
        None
    }
}

pub(crate) fn unsigned_guard(
    compare: &Instruction,
    branch: &Instruction,
    taken: bool,
) -> Option<(u8, bool, usize)> {
    let cmp = u32::from_le_bytes(compare.bytes.as_slice().try_into().ok()?);
    let br = u32::from_le_bytes(branch.bytes.as_slice().try_into().ok()?);
    if cmp & 0x7f80_001f != 0x7100_001f
        || br & 0xff00_0010 != 0x5400_0000
        || compare.end() != branch.address
        || bits(cmp, 5, 5) == 31
    {
        return None;
    }
    let limit = (bits(cmp, 10, 12) << (bits(cmp, 22, 1) * 12)) as usize;
    let count = match (br & 0xf, taken) {
        (8, false) | (9, true) => limit + 1, // HI / LS
        (2, false) | (3, true) => limit,     // HS / LO
        _ => return None,
    };
    Some((bits(cmp, 5, 5) as u8, cmp >> 31 != 0, count))
}
