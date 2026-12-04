use super::{Flow, Instruction};

/// Track relocated addresses through eBPF registers within one basic block.
#[derive(Default)]
pub(super) struct AddressTracker {
    registers: [Option<u64>; 11],
}

impl AddressTracker {
    pub(super) fn target(&mut self, instruction: &Instruction) -> Option<u64> {
        match instruction.flow {
            Flow::Next => {}
            Flow::Call { .. } => {
                // R0 is the return value and R1–R5 are caller-saved.
                self.registers[..6].fill(None);
                return None;
            }
            _ => {
                self.registers.fill(None);
                return None;
            }
        }
        let &[opcode, regs, a, b, c, d, e, f, ..] = instruction.bytes.as_slice() else {
            self.registers.fill(None);
            return None;
        };
        let dst = usize::from(regs & 15);
        let src = usize::from(regs >> 4);
        let base = |register, registers: &[Option<u64>]| registers.get(register).copied().flatten();
        let offset = i64::from(i16::from_le_bytes([a, b]));
        let immediate = i64::from(i32::from_le_bytes([c, d, e, f]));
        let class = opcode & 7;
        if opcode & 0xe0 == 0x60 && matches!(class, 1..=3) {
            let register = if class == 1 { src } else { dst };
            let address =
                base(register, &self.registers).and_then(|base| base.checked_add_signed(offset));
            if class == 1 {
                self.write(dst, None);
            }
            return address;
        }
        let value = match opcode {
            0x18 if src == 0 => instruction.memory_target,
            0x18 => None,
            0xbf => base(src, &self.registers),
            0x07 => base(dst, &self.registers).and_then(|base| base.checked_add_signed(immediate)),
            0x17 => base(dst, &self.registers).and_then(|base| base.checked_add_signed(-immediate)),
            _ if matches!(class, 4 | 7) => None,
            _ => {
                self.registers.fill(None);
                return None;
            }
        };
        self.write(dst, value);
        None
    }

    fn write(&mut self, register: usize, value: Option<u64>) {
        if let Some(slot) = self.registers.get_mut(register) {
            *slot = value;
        }
    }
}
