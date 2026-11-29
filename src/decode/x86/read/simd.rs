use super::{Operand, Reader, Register, Vector};

impl Reader<'_> {
    pub(super) fn vector_broadcast(&mut self, opcode: u8, enc: &Vector) -> Option<()> {
        if !enc.modern || enc.selection != 1 || enc.source != 0 || enc.extra || enc.ll == 3 {
            return None;
        }
        let wide = enc.rex & 8 != 0;
        let (name, bytes) = match opcode {
            0x18 if !wide => ("broadcastss", 4),
            0x19 if enc.evex && wide || !enc.evex && !wide && enc.width == 32 => ("broadcastsd", 8),
            0x58 if !wide => ("pbroadcastd", 4),
            _ => return None,
        };
        let modrm = self.byte()?;
        let source = if modrm >= 0xc0 {
            let id = modrm & 7 | (enc.rex & 1) << 3 | enc.b_hi;
            Operand::Reg(Register::vector(id, 16))
        } else {
            Operand::Mem(self.memory(
                modrm,
                bytes,
                enc.rex,
                if enc.evex { bytes as i64 } else { 1 },
            )?)
        };
        let id = modrm >> 3 & 7 | (enc.rex & 4) << 1 | enc.r_hi;
        let destination = Operand::Reg(Register::vector(id, enc.width));
        self.instruction.vector_instruction = true;
        self.instruction.vector_encoding = true;
        self.named(name, enc.width, [destination, source]);
        Some(())
    }

    pub(super) fn fused_arithmetic(&mut self, opcode: u8, enc: &Vector) -> Option<()> {
        if !enc.modern || enc.selection != 1 {
            return None;
        }
        let wide = enc.rex & 8 != 0;
        let names = match opcode {
            0x98 => ["fmadd132ps", "fmadd132pd"],
            0x99 => ["fmadd132ss", "fmadd132sd"],
            0x9a => ["fmsub132ps", "fmsub132pd"],
            0x9b => ["fmsub132ss", "fmsub132sd"],
            0xa8 => ["fmadd213ps", "fmadd213pd"],
            0xa9 => ["fmadd213ss", "fmadd213sd"],
            0xaa => ["fmsub213ps", "fmsub213pd"],
            0xab => ["fmsub213ss", "fmsub213sd"],
            0xb8 => ["fmadd231ps", "fmadd231pd"],
            0xb9 => ["fmadd231ss", "fmadd231sd"],
            0xba => ["fmsub231ps", "fmsub231pd"],
            0xbb => ["fmsub231ss", "fmsub231sd"],
            _ => return None,
        };
        let modrm = self.byte()?;
        let register = modrm >= 0xc0;
        let scalar = opcode & 1 != 0;
        if scalar && enc.evex && enc.extra && !register {
            return None;
        }
        let width = if enc.evex && enc.extra && register {
            self.instruction.rounding = ["rn-sae", "rd-sae", "ru-sae", "rz-sae"][enc.ll as usize];
            if scalar { 16 } else { 64 }
        } else {
            if enc.ll == 3 || scalar && enc.width != 16 {
                return None;
            }
            enc.width
        };
        let third = if register {
            let id = modrm & 7 | (enc.rex & 1) << 3 | enc.b_hi;
            Operand::Reg(Register::vector(id, width))
        } else {
            let bytes = if scalar {
                if wide { 8 } else { 4 }
            } else if enc.evex && enc.extra {
                let size = if wide { 8 } else { 4 };
                self.instruction.broadcast = width / size;
                size
            } else {
                width
            };
            Operand::Mem(self.memory(
                modrm,
                bytes,
                enc.rex,
                if enc.evex { bytes as i64 } else { 1 },
            )?)
        };
        let id = modrm >> 3 & 7 | (enc.rex & 4) << 1 | enc.r_hi;
        let dest = Operand::Reg(Register::vector(id, width));
        let second = Operand::Reg(Register::vector(enc.source, width));
        self.instruction.vector_instruction = true;
        self.instruction.vector_encoding = true;
        self.named(names[usize::from(wide)], width, [dest, second, third]);
        Some(())
    }

    pub(super) fn packed_shift(&mut self, opcode: u8, enc: &Vector) -> Option<()> {
        if enc.evex || enc.selection > 1 || enc.modern && enc.selection != 1 {
            return None;
        }
        let modrm = self.byte()?;
        if modrm < 0xc0 {
            return None;
        }
        let op = modrm >> 3 & 7;
        let name = match (opcode, op) {
            (0x71, 2) => "psrlw",
            (0x71, 4) => "psraw",
            (0x71, 6) => "psllw",
            (0x72, 2) => "psrld",
            (0x72, 4) => "psrad",
            (0x72, 6) => "pslld",
            (0x73, 2) => "psrlq",
            (0x73, 3) if enc.selection == 1 => "psrldq",
            (0x73, 6) => "psllq",
            (0x73, 7) if enc.selection == 1 => "pslldq",
            _ => return None,
        };
        let width = if enc.selection == 0 { 8 } else { enc.width };
        let register = modrm & 7 | (enc.rex & 1) << 3;
        if width == 8 && register >= 8 {
            return None;
        }
        let rm = Operand::Reg(Register::vector(register, width));
        let immediate = self.immediate(1, 1)?;
        if enc.modern {
            let destination = Operand::Reg(Register::vector(enc.source, width));
            self.named(name, width, [destination, rm, immediate]);
        } else {
            self.named(name, width, [rm, immediate]);
        }
        Some(())
    }

    pub(super) fn vector_lane_transfer(&mut self, map: u8, opcode: u8, enc: &Vector) -> Option<()> {
        if enc.evex || !enc.modern || enc.selection != 1 || enc.rex & 8 != 0 || enc.source != 0 {
            return None;
        }
        let width = enc.width;
        let modrm = self.byte()?;
        let reg = Operand::Reg(Register::vector(modrm >> 3 & 7 | (enc.rex & 4) << 1, width));
        if map != 3 || width != 32 {
            return None;
        }
        let rm = if modrm >= 0xc0 {
            Operand::Reg(Register::vector(modrm & 7 | (enc.rex & 1) << 3, 16))
        } else {
            Operand::Mem(self.memory(modrm, 16, enc.rex, 1)?)
        };
        self.instruction.vector_instruction = true;
        self.instruction.vector_encoding = true;
        let name = if opcode == 0x39 {
            "extracti128"
        } else {
            "extractf128"
        };
        let immediate = self.immediate(1, 1)?;
        self.named(name, width, [rm, reg, immediate]);
        Some(())
    }
}
