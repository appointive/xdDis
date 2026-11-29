use super::{Mode, Operand, Reader, Register, Vector};
use crate::decode::x86::{ConversionForm, SimdConversion, SimdLane};

impl Reader<'_> {
    pub(super) fn vector_conversion(&mut self, opcode: u8, enc: &Vector) -> Option<()> {
        use ConversionForm::*;
        use SimdLane::*;

        let wide = enc.rex & 8 != 0;
        let gpr = if wide && self.instruction.mode == Mode::X64 {
            I64
        } else {
            I32
        };
        let pp = enc.selection;
        let (name, from, to, form) = match (opcode, pp) {
            (0x5a, 2) if !enc.evex || !wide => ("cvtss2sd", F32, F64, Scalar),
            (0x5a, 3) if !enc.evex || wide => ("cvtsd2ss", F64, F32, Scalar),
            (0x2a, 2) => ("cvtsi2ss", gpr, F32, FromGpr),
            (0x2a, 3) => ("cvtsi2sd", gpr, F64, FromGpr),
            (0x2c, 2) => ("cvttss2si", F32, gpr, ToGpr),
            (0x2c, 3) => ("cvttsd2si", F64, gpr, ToGpr),
            (0x2d, 2) => ("cvtss2si", F32, gpr, ToGpr),
            (0x2d, 3) => ("cvtsd2si", F64, gpr, ToGpr),
            _ => {
                let (name, from, to) = packed_conversion(opcode, pp, enc.evex.then_some(wide))?;
                (name, from, to, Packed)
            }
        };
        let scalar = form != Packed;
        let integer_register = matches!(form, FromGpr | ToGpr);
        if enc.modern && matches!(form, Packed | ToGpr) && enc.source != 0
            || integer_register && self.instruction.mask != 0
        {
            return None;
        }

        let modrm = self.byte()?;
        let register = modrm >= 0xc0;
        let truncate = name.starts_with("cvtt");
        let largest = if enc.evex && enc.extra && register {
            let supports_rounding = match form {
                Packed => !matches!(name, "cvtps2pd" | "cvtdq2pd" | "cvtudq2pd"),
                Scalar => name == "cvtsd2ss",
                FromGpr => to == F32 || from == I64,
                ToGpr => true,
            };
            if !supports_rounding {
                return None;
            }
            self.instruction.rounding = if truncate {
                "sae"
            } else {
                ["rn-sae", "rd-sae", "ru-sae", "rz-sae"][enc.ll as usize]
            };
            if scalar { 16 } else { 64 }
        } else {
            if enc.evex && (enc.ll == 3 || scalar && enc.extra) {
                return None;
            }
            if scalar { 16 } else { enc.width }
        };
        let lanes = if scalar {
            1
        } else {
            largest / from.bytes().max(to.bytes())
        };
        let mut source_bytes = lanes * from.bytes();
        if enc.evex && enc.extra && !register {
            self.instruction.broadcast = lanes;
            source_bytes = from.bytes();
        }

        let reg_id = modrm >> 3 & 7 | (enc.rex & 4) << 1 | enc.r_hi;
        let rm_id = modrm & 7 | (enc.rex & 1) << 3 | enc.b_hi;
        let vector = |id, bytes: usize| Operand::Reg(Register::vector(id, bytes.max(16)));
        let integer =
            |id, bytes| (id < 16).then(|| Operand::Reg(Register::integer(id, bytes, true)));
        let source = if register {
            if form == FromGpr {
                integer(rm_id, from.bytes())?
            } else {
                vector(rm_id, lanes * from.bytes())
            }
        } else {
            Operand::Mem(self.memory(
                modrm,
                source_bytes,
                enc.rex,
                if enc.evex { source_bytes as i64 } else { 1 },
            )?)
        };
        let dest = if form == ToGpr {
            integer(reg_id, to.bytes())?
        } else {
            vector(reg_id, lanes * to.bytes())
        };
        if enc.modern && matches!(form, Scalar | FromGpr) {
            self.named(name, largest, [dest, vector(enc.source, 16), source]);
        } else {
            self.named(name, largest, [dest, source]);
        }
        self.instruction.conversion = Some(SimdConversion {
            from,
            to,
            form,
            truncate,
            lanes,
        });
        Some(())
    }
}

fn packed_conversion(
    opcode: u8,
    pp: u8,
    wide: Option<bool>,
) -> Option<(&'static str, SimdLane, SimdLane)> {
    use SimdLane::*;
    Some(match (opcode, pp, wide) {
        (0x5a, 0, None | Some(false)) => ("cvtps2pd", F32, F64),
        (0x5a, 1, None | Some(true)) => ("cvtpd2ps", F64, F32),
        (0x5b, 0, None | Some(false)) => ("cvtdq2ps", I32, F32),
        (0x5b, 0, Some(true)) => ("cvtqq2ps", I64, F32),
        (0x5b, 1, None | Some(false)) => ("cvtps2dq", F32, I32),
        (0x5b, 2, None | Some(false)) => ("cvttps2dq", F32, I32),
        (0xe6, 1, None | Some(true)) => ("cvttpd2dq", F64, I32),
        (0xe6, 2, None | Some(false)) => ("cvtdq2pd", I32, F64),
        (0xe6, 2, Some(true)) => ("cvtqq2pd", I64, F64),
        (0xe6, 3, None | Some(true)) => ("cvtpd2dq", F64, I32),
        (0x78, 0, Some(false)) => ("cvttps2udq", F32, U32),
        (0x78, 0, Some(true)) => ("cvttpd2udq", F64, U32),
        (0x78, 1, Some(false)) => ("cvttps2uqq", F32, U64),
        (0x78, 1, Some(true)) => ("cvttpd2uqq", F64, U64),
        (0x79, 0, Some(false)) => ("cvtps2udq", F32, U32),
        (0x79, 0, Some(true)) => ("cvtpd2udq", F64, U32),
        (0x79, 1, Some(false)) => ("cvtps2uqq", F32, U64),
        (0x79, 1, Some(true)) => ("cvtpd2uqq", F64, U64),
        (0x7a, 1, Some(false)) => ("cvttps2qq", F32, I64),
        (0x7a, 1, Some(true)) => ("cvttpd2qq", F64, I64),
        (0x7a, 2, Some(false)) => ("cvtudq2pd", U32, F64),
        (0x7a, 2, Some(true)) => ("cvtuqq2pd", U64, F64),
        (0x7a, 3, Some(false)) => ("cvtudq2ps", U32, F32),
        (0x7a, 3, Some(true)) => ("cvtuqq2ps", U64, F32),
        (0x7b, 1, Some(false)) => ("cvtps2qq", F32, I64),
        (0x7b, 1, Some(true)) => ("cvtpd2qq", F64, I64),
        _ => return None,
    })
}
