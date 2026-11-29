use super::{Operand, Reader, Register};

impl Reader<'_> {
    pub(super) fn x87(&mut self, opcode: u8) -> Option<()> {
        let modrm = self.byte()?;
        let group = usize::from(modrm >> 3 & 7);
        if modrm >= 0xc0 {
            return self.x87_register(opcode, modrm, group);
        }
        let float_op = [
            "fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr",
        ];
        let int_op = [
            "fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr",
        ];
        let (name, width) = match (opcode, group) {
            (0xd8, _) => (float_op[group], 4),
            (0xdc, _) => (float_op[group], 8),
            (0xda, _) => (int_op[group], 4),
            (0xde, _) => (int_op[group], 2),
            (0xd9, 0) => ("fld", 4),
            (0xd9, 2) => ("fst", 4),
            (0xd9, 3) => ("fstp", 4),
            (0xd9, 5) => ("fldcw", 2),
            (0xd9, 7) => ("fnstcw", 2),
            (0xdb | 0xdf, 0..=3) => (
                ["fild", "fisttp", "fist", "fistp"][group],
                if opcode == 0xdb { 4 } else { 2 },
            ),
            (0xdb, 5) => ("fld", 10),
            (0xdb, 7) => ("fstp", 10),
            (0xdd, 0..=3) => (["fld", "fisttp", "fst", "fstp"][group], 8),
            (0xdd, 7) => ("fnstsw", 2),
            (0xdf, 5) => ("fild", 8),
            (0xdf, 7) => ("fistp", 8),
            _ => return None,
        };
        let operand = self.rm(modrm, width)?;
        self.named(name, width, [operand]);
        Some(())
    }

    fn x87_register(&mut self, opcode: u8, modrm: u8, group: usize) -> Option<()> {
        let st = Operand::Reg(Register::st(modrm & 7));
        let top = Operand::Reg(Register::st(0));
        match (opcode, modrm) {
            (0xd8, _) => {
                let name = [
                    "fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr",
                ][group];
                if matches!(group, 2 | 3) {
                    self.named(name, 10, [st]);
                } else {
                    self.named(name, 10, [top, st]);
                }
            }
            (0xd9, 0xc0..=0xc7) => self.named("fld", 10, [st]),
            (0xd9, 0xc8..=0xcf) => self.named("fxch", 10, [st]),
            (0xdd, 0xd0..=0xd7) => self.named("fst", 10, [st]),
            (0xdd, 0xd8..=0xdf) => self.named("fstp", 10, [st]),
            (0xdd, 0xe0..=0xe7) => self.named("fucom", 10, [st]),
            (0xdd, 0xe8..=0xef) => self.named("fucomp", 10, [st]),
            (0xde, 0xc0..=0xc7) => self.named("faddp", 10, [st, top]),
            (0xde, 0xc8..=0xcf) => self.named("fmulp", 10, [st, top]),
            (0xdf, 0xe0) => self.named("fnstsw", 2, [Operand::Reg(Register::AX)]),
            _ => {
                let name = match (opcode, modrm) {
                    (0xd9, 0xd0) => "fnop",
                    (0xd9, 0xe0) => "fchs",
                    (0xd9, 0xe1) => "fabs",
                    (0xd9, 0xe4) => "ftst",
                    (0xd9, 0xe5) => "fxam",
                    (0xd9, 0xe8..=0xee) => [
                        "fld1", "fldl2t", "fldl2e", "fldpi", "fldlg2", "fldln2", "fldz",
                    ][(modrm - 0xe8) as usize],
                    (0xd9, 0xf5) => "fprem1",
                    (0xd9, 0xf8) => "fprem",
                    (0xd9, 0xfa) => "fsqrt",
                    (0xd9, 0xfc) => "frndint",
                    (0xd9, 0xfd) => "fscale",
                    (0xd9, 0xfe) => "fsin",
                    (0xd9, 0xff) => "fcos",
                    (0xda, 0xe9) => "fucompp",
                    (0xde, 0xd9) => "fcompp",
                    (0xdb, 0xe2) => "fnclex",
                    (0xdb, 0xe3) => "fninit",
                    _ => return None,
                };
                self.named(name, 10, []);
            }
        }
        Some(())
    }
}
