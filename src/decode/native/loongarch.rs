use super::{Flow, bits, signed};

pub(in crate::decode) mod vector;

#[derive(Clone, Copy)]
struct Value {
    address: u64,
    pc_relative: bool,
}

impl Value {
    fn constant(address: u64) -> Self {
        Self {
            address,
            pc_relative: false,
        }
    }

    fn target(self) -> Option<u64> {
        self.pc_relative.then_some(self.address)
    }

    fn add(self, other: Self) -> Option<Self> {
        if self.pc_relative && other.pc_relative {
            return None;
        }
        Some(Self {
            address: self.address.wrapping_add(other.address),
            pc_relative: self.pc_relative || other.pc_relative,
        })
    }
}

/// Track known general-purpose register values inside one LoongArch64 basic block.
#[derive(Default)]
pub(super) struct AddressTracker {
    registers: [Option<Value>; 32],
}

impl AddressTracker {
    pub(super) fn target(&mut self, pc: u64, word: u32, flow: Flow) -> Option<u64> {
        if flow != Flow::Next {
            // Calls can return inside the block with different register values.
            self.registers.fill(None);
            return None;
        }
        let rd = bits(word, 0, 5) as usize;
        let rj = bits(word, 5, 5) as usize;
        let rk = bits(word, 10, 5) as usize;
        let high_opcode = word >> 25;
        let opcode = word >> 22;
        let immediate = signed(bits(word, 10, 12), 12) as u64;
        if let Some((address, load_to_gpr)) = self.memory(word, rj, rk, immediate) {
            if load_to_gpr {
                self.write(rd, None);
            }
            return address.and_then(Value::target);
        }
        if let Some(instruction) = vector::decode(word) {
            let offset = match instruction.memory() {
                Some(vector::Memory::Offset(offset)) => Some(Value::constant(offset as u64)),
                Some(vector::Memory::Indexed) => self.read(rk),
                None => None,
            };
            if instruction.writes_gpr() {
                self.write(rd, None);
            }
            return self
                .read(rj)
                .zip(offset)
                .and_then(|(base, offset)| base.add(offset))
                .and_then(Value::target);
        }

        match high_opcode {
            0x0a => {
                self.write(
                    rd,
                    Some(Value::constant(
                        (signed(bits(word, 5, 20), 20) << 12) as u64,
                    )),
                );
                return None;
            }
            0x0b => {
                let high = (signed(bits(word, 5, 20), 20) << 32) as u64;
                let value = self.read(rd).map(|value| Value {
                    address: (value.address & 0xffff_ffff) | high,
                    ..value
                });
                self.write(rd, value);
                return None;
            }
            0x0c..=0x0f => {
                let shift = match high_opcode {
                    0x0c => 2,
                    0x0f => 18,
                    _ => 12,
                };
                let mut address = pc.wrapping_add_signed(signed(bits(word, 5, 20), 20) << shift);
                if high_opcode == 0x0d {
                    address &= !0xfff;
                }
                self.write(
                    rd,
                    Some(Value {
                        address,
                        pc_relative: true,
                    }),
                );
                return (rd != 0 && high_opcode == 0x0c).then_some(address);
            }
            _ => {}
        }

        let source = self.read(rj);
        let (value, reference) = match opcode {
            0x0a => (
                source.filter(|value| !value.pc_relative).map(|value| {
                    let address = value.address.wrapping_add(immediate) as i32 as i64 as u64;
                    Value::constant(address)
                }),
                false,
            ),
            0x0b => (
                source.and_then(|value| value.add(Value::constant(immediate))),
                true,
            ),
            0x0c => (
                source.map(|value| Value {
                    address: (value.address & 0x000f_ffff_ffff_ffff)
                        | (u64::from(bits(word, 10, 12)) << 52),
                    ..value
                }),
                false,
            ),
            0x0e => (
                source.map(|value| Value {
                    address: value.address | u64::from(bits(word, 10, 12)),
                    ..value
                }),
                true,
            ),
            0x0d | 0x0f => (None, false),
            _ if word >> 26 == 0x04 => {
                let offset = (signed(bits(word, 10, 16), 16) << 16) as u64;
                (
                    source.and_then(|value| value.add(Value::constant(offset))),
                    true,
                )
            }
            _ => match word >> 15 {
                0x21 => (
                    source.zip(self.read(rk)).and_then(|(a, b)| a.add(b)),
                    rj != 0 && rk != 0,
                ),
                0x2a if rj == 0 || rk == 0 => (self.read(rj | rk), false),
                0x20..=0x25 | 0x28..=0x2b | 0x2e..=0x33 | 0x38 | 0x3b => (None, false),
                _ => {
                    if floating_writes_gpr(word) || immediate_shift(word).is_some() {
                        self.write(rd, None);
                    } else if !is_floating_arithmetic(word) {
                        // Unknown register effects cannot carry an address forward.
                        self.registers.fill(None);
                    }
                    return None;
                }
            },
        };
        self.write(rd, value);
        if reference && rd != 0 {
            return value.and_then(Value::target);
        }
        None
    }

    fn read(&self, register: usize) -> Option<Value> {
        if register == 0 {
            return Some(Value::constant(0));
        }
        self.registers[register]
    }

    fn write(&mut self, register: usize, value: Option<Value>) {
        if register != 0 {
            self.registers[register] = value;
        }
    }

    fn memory(
        &self,
        word: u32,
        base: usize,
        index: usize,
        immediate: u64,
    ) -> Option<(Option<Value>, bool)> {
        let opcode = word >> 22;
        if matches!(opcode, 0xa0..=0xaa | 0xac..=0xaf) {
            let address = self
                .read(base)
                .and_then(|base| base.add(Value::constant(immediate)));
            return Some((address, matches!(opcode, 0xa0..=0xa3 | 0xa8..=0xaa)));
        }
        let load = if let Some((_, load)) = indexed_integer_memory(word) {
            load
        } else if matches!(
            word & 0xffff_8000,
            0x3830_0000 | 0x3834_0000 | 0x3838_0000 | 0x383c_0000
        ) {
            false
        } else {
            return None;
        };
        let address = self
            .read(base)
            .zip(self.read(index))
            .and_then(|(a, b)| a.add(b));
        Some((address, load))
    }
}

pub(in crate::decode) fn compare_mnemonic(word: u32) -> Option<&'static str> {
    let names = match bits(word, 16, 4) {
        0 => ["fcmp.caf", "fcmp.saf"],
        1 => ["fcmp.clt", "fcmp.slt"],
        2 => ["fcmp.ceq", "fcmp.seq"],
        3 => ["fcmp.cle", "fcmp.sle"],
        4 => ["fcmp.cun", "fcmp.sun"],
        5 => ["fcmp.cult", "fcmp.sult"],
        6 => ["fcmp.cueq", "fcmp.sueq"],
        7 => ["fcmp.cule", "fcmp.sule"],
        8 => ["fcmp.cne", "fcmp.sne"],
        10 => ["fcmp.cor", "fcmp.sor"],
        12 => ["fcmp.cune", "fcmp.sune"],
        _ => return None,
    };
    Some(names[bits(word, 15, 1) as usize])
}

pub(in crate::decode) fn indexed_integer_memory(word: u32) -> Option<(&'static str, bool)> {
    Some(match word & 0xffff_8000 {
        0x3800_0000 => ("ldx.b", true),
        0x3804_0000 => ("ldx.h", true),
        0x3808_0000 => ("ldx.w", true),
        0x380c_0000 => ("ldx.d", true),
        0x3810_0000 => ("stx.b", false),
        0x3814_0000 => ("stx.h", false),
        0x3818_0000 => ("stx.w", false),
        0x381c_0000 => ("stx.d", false),
        0x3820_0000 => ("ldx.bu", true),
        0x3824_0000 => ("ldx.hu", true),
        0x3828_0000 => ("ldx.wu", true),
        _ => return None,
    })
}

pub(in crate::decode) fn immediate_shift(word: u32) -> Option<(&'static str, u32)> {
    let word_name = match word & 0xffff_8000 {
        0x0040_8000 => Some("slli.w"),
        0x0044_8000 => Some("srli.w"),
        0x0048_8000 => Some("srai.w"),
        0x004c_8000 => Some("rotri.w"),
        _ => None,
    };
    if let Some(name) = word_name {
        return Some((name, bits(word, 10, 5)));
    }
    let name = match word & 0xffff_0000 {
        0x0041_0000 => "slli.d",
        0x0045_0000 => "srli.d",
        0x0049_0000 => "srai.d",
        0x004d_0000 => "rotri.d",
        _ => return None,
    };
    Some((name, bits(word, 10, 6)))
}

fn floating_writes_gpr(word: u32) -> bool {
    matches!(
        word & 0xffff_fc00,
        0x0114_b400 | 0x0114_b800 | 0x0114_bc00 | 0x0114_c800 | 0x0114_dc00
    )
}

fn is_floating_arithmetic(word: u32) -> bool {
    matches!(
        word >> 20,
        0x010
            ..=0x011
                | 0x081
                | 0x082
                | 0x085
                | 0x086
                | 0x089
                | 0x08a
                | 0x08d
                | 0x08e
                | 0x0c1
                | 0x0c2
                | 0x0d0
    )
}
