use super::{Operand, Reader, Register, Vector};
use crate::image::Mode;

impl Reader<'_> {
    pub(super) fn mask_instruction(&mut self, map: u8, op: u8, enc: &Vector) -> Option<()> {
        let modrm = self.byte()?;
        let register_form = modrm >= 0xc0;
        let wide = enc.rex & 8 != 0;
        let reg_extended = enc.rex & 4 != 0;
        let rm_extended = enc.rex & 1 != 0;
        let reg = mask_register(modrm >> 3 & 7);
        let rm = mask_register(modrm & 7);
        let index = usize::from(wide) * 2 + usize::from(enc.selection == 0);
        let width = 1 << index;
        let names = ["kmovb", "kmovw", "kmovd", "kmovq"];
        self.instruction.vector_instruction = true;

        if map == 3 {
            if !register_form
                || reg_extended
                || rm_extended
                || enc.selection != 1
                || enc.width != 16
                || enc.source != 0
            {
                return None;
            }
            let size_index = usize::from(op & 1) * 2 + usize::from(wide);
            let direction = if op & 2 == 0 {
                ["kshiftrb", "kshiftrw", "kshiftrd", "kshiftrq"]
            } else {
                ["kshiftlb", "kshiftlw", "kshiftld", "kshiftlq"]
            };
            let immediate = self.immediate(1, 1)?;
            self.named(direction[size_index], 1 << size_index, [reg, rm, immediate]);
            return Some(());
        }

        if matches!(op, 0x92 | 0x93) {
            let gpr_index = match (wide, enc.selection) {
                (false, 1) => 0,
                (false, 0) => 1,
                (false, 3) => 2,
                (true, 3) if self.instruction.mode == Mode::X64 => 3,
                _ => return None,
            };
            if !register_form
                || enc.width != 16
                || enc.source != 0
                || self.instruction.mode == Mode::X86 && (reg_extended || rm_extended)
            {
                return None;
            }
            let gpr_width = if wide { 8 } else { 4 };
            let operands = if op == 0x92 && !reg_extended {
                [reg, self.reg((modrm & 7) | (enc.rex & 1) << 3, gpr_width)]
            } else if op == 0x93 && !rm_extended {
                [
                    self.reg((modrm >> 3 & 7) | (enc.rex & 4) << 1, gpr_width),
                    rm,
                ]
            } else {
                return None;
            };
            self.named(names[gpr_index], 1 << gpr_index, operands);
            return Some(());
        }

        if enc.selection > 1 || reg_extended || (register_form && rm_extended) {
            return None;
        }
        if matches!(op, 0x90 | 0x91) {
            if enc.width != 16 || enc.source != 0 {
                return None;
            }
            let source = if register_form {
                rm
            } else {
                Operand::Mem(self.memory(modrm, width, enc.rex, 1)?)
            };
            let operands = if op == 0x90 {
                [reg, source]
            } else {
                [source, reg]
            };
            self.named(names[index], width, operands);
            return Some(());
        }

        if !register_form {
            return None;
        }
        let binary = match op {
            0x44 => Some(["knotb", "knotw", "knotd", "knotq"]),
            0x98 => Some(["kortestb", "kortestw", "kortestd", "kortestq"]),
            0x99 => Some(["ktestb", "ktestw", "ktestd", "ktestq"]),
            _ => None,
        };
        if let Some(names) = binary {
            if enc.width != 16 || enc.source != 0 {
                return None;
            }
            self.named(names[index], width, [reg, rm]);
            return Some(());
        }
        if enc.width != 32 || enc.source >= 8 {
            return None;
        }
        let (name, width) = if op == 0x4b {
            match index {
                0 => ("kunpckbw", 2),
                1 => ("kunpckwd", 4),
                3 => ("kunpckdq", 8),
                _ => return None,
            }
        } else {
            let names = match op {
                0x41 => ["kandb", "kandw", "kandd", "kandq"],
                0x42 => ["kandnb", "kandnw", "kandnd", "kandnq"],
                0x45 => ["korb", "korw", "kord", "korq"],
                0x46 => ["kxnorb", "kxnorw", "kxnord", "kxnorq"],
                0x47 => ["kxorb", "kxorw", "kxord", "kxorq"],
                0x4a => ["kaddb", "kaddw", "kaddd", "kaddq"],
                _ => return None,
            };
            (names[index], width)
        };
        self.named(name, width, [reg, mask_register(enc.source), rm]);
        Some(())
    }
}

fn mask_register(id: u8) -> Operand {
    Operand::Reg(Register::opmask(id))
}
