use super::{Operand, Reader, Register, Vector};

impl Reader<'_> {
    pub(super) fn opmask_compare(&mut self, map: u8, op: u8, enc: &Vector) -> Option<()> {
        // The extension bits used for a vector destination are reserved for k0–k7.
        if enc.ll == 3 || self.instruction.zeroing || enc.r_hi != 0 || enc.rex & 4 != 0 {
            return None;
        }
        let wide = enc.rex & 8 != 0;
        let mut scalar = false;
        let (name, element, immediate) = match (map, op, enc.selection, wide) {
            (1, 0x64 | 0x65 | 0x74 | 0x75, 1, _) => {
                let names = if op & 0x10 == 0 {
                    ["pcmpgtb", "pcmpgtw"]
                } else {
                    ["pcmpeqb", "pcmpeqw"]
                };
                (names[usize::from(op & 1)], 0, false)
            }
            (1, 0x66 | 0x76, 1, false) => {
                (if op == 0x66 { "pcmpgtd" } else { "pcmpeqd" }, 4, false)
            }
            (2, 0x29 | 0x37, 1, true) => (if op == 0x29 { "pcmpeqq" } else { "pcmpgtq" }, 8, false),
            (3, 0x1e, 1, false) => ("pcmpud", 4, true),
            (3, 0x1e, 1, true) => ("pcmpuq", 8, true),
            (3, 0x1f, 1, false) => ("pcmpd", 4, true),
            (3, 0x1f, 1, true) => ("pcmpq", 8, true),
            (3, 0x3e, 1, false) => ("pcmpub", 0, true),
            (3, 0x3e, 1, true) => ("pcmpuw", 0, true),
            (3, 0x3f, 1, false) => ("pcmpb", 0, true),
            (3, 0x3f, 1, true) => ("pcmpw", 0, true),
            (1, 0xc2, selection, wide) if (selection & 1 != 0) == wide => {
                scalar = selection >= 2;
                (
                    ["cmpps", "cmppd", "cmpss", "cmpsd"][selection as usize],
                    if wide { 8 } else { 4 },
                    true,
                )
            }
            _ => return None,
        };
        let modrm = self.byte()?;
        let register = modrm >= 0xc0;
        let packed_sae = op == 0xc2 && map == 1 && register && enc.extra && !scalar;
        let width = if scalar {
            16
        } else if packed_sae {
            64
        } else {
            enc.width
        };
        let access_width = if scalar || enc.extra && !register {
            element
        } else {
            width
        };
        if enc.extra {
            if register {
                // Only floating comparisons encode SAE on a register operand.
                if op != 0xc2 || map != 1 || enc.ll != 0 {
                    return None;
                }
                self.instruction.rounding = "sae";
            } else {
                if scalar || element == 0 {
                    return None;
                }
                self.instruction.broadcast = width / element;
            }
        }
        let dest = Operand::Reg(Register::opmask(modrm >> 3 & 7));
        let left = Operand::Reg(Register::vector(enc.source, width));
        let right = if register {
            Operand::Reg(Register::vector(
                (modrm & 7) | (enc.rex & 1) << 3 | enc.b_hi,
                width,
            ))
        } else {
            Operand::Mem(self.memory(modrm, access_width, enc.rex, access_width as i64)?)
        };
        if immediate {
            let imm = self.immediate(1, 1)?;
            self.named(name, width, [dest, left, right, imm]);
        } else {
            self.named(name, width, [dest, left, right]);
        }
        self.instruction.vector_instruction = true;
        self.instruction.vector_encoding = true;
        Some(())
    }
}
