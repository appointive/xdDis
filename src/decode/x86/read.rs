use super::{
    CONDITIONS, ConditionCode, Instruction, Memory, Mnemonic::*, OpKind, Operand, Prefix, Register,
};
use crate::{decode::Flow, image::Mode};

mod avx512;
mod conversions;
mod opmask;
mod simd;
mod x87;

const ARITH: [super::Mnemonic; 8] = [Add, Or, Adc, Sbb, And, Sub, Xor, Cmp];
const JCC: [super::Mnemonic; 16] = [
    Jo, Jno, Jb, Jae, Je, Jne, Jbe, Ja, Js, Jns, Jp, Jnp, Jl, Jge, Jle, Jg,
];
const SETCC: [super::Mnemonic; 16] = [
    Seto, Setno, Setb, Setae, Sete, Setne, Setbe, Seta, Sets, Setns, Setp, Setnp, Setl, Setge,
    Setle, Setg,
];
const CMOVCC: [super::Mnemonic; 16] = [
    Cmovo, Cmovno, Cmovb, Cmovae, Cmove, Cmovne, Cmovbe, Cmova, Cmovs, Cmovns, Cmovp, Cmovnp,
    Cmovl, Cmovge, Cmovle, Cmovg,
];

pub(super) fn empty(mode: Mode, ip: u64) -> Instruction {
    Instruction {
        ip,
        mode,
        length: 0,
        mnemonic: Unknown,
        name: "",
        operands: [Operand::Absent; 4],
        count: 0,
        condition: ConditionCode::None,
        prefix: Prefix::default(),
        width: 0,
        short: false,
        far: false,
        mask: 0,
        zeroing: false,
        broadcast: 0,
        rounding: "",
        conversion: None,
        vector_encoding: false,
        vector_instruction: false,
        flow: Flow::Next,
    }
}

pub(in crate::decode) fn decode(mode: Mode, code: &[u8], ip: u64) -> Option<Instruction> {
    let mut input = Reader {
        code: &code[..code.len().min(15)],
        pos: 0,
        instruction: empty(mode, ip),
    };
    input.prefixes();
    let opcode = input.byte()?;
    input.primary(opcode)?;
    let mut result = input.instruction;
    ip.checked_add(input.pos as u64)?;
    result.length = input.pos;
    if result.prefix.lock
        && (!matches!(result.op0_kind(), OpKind::Memory)
            || !matches!(
                result.mnemonic,
                Add | Or
                    | Adc
                    | Sbb
                    | And
                    | Sub
                    | Xor
                    | Inc
                    | Dec
                    | Not
                    | Neg
                    | Xchg
                    | Xadd
                    | Cmpxchg
                    | Btc
                    | Btr
                    | Bts
            ))
    {
        return None;
    }
    Some(result)
}

/// A length independent of the missing opcode's mnemonic or operand semantics.
pub(crate) fn x86_envelope_length(mode: Mode, code: &[u8]) -> Option<usize> {
    let mut reader = Reader {
        code: &code[..code.len().min(15)],
        pos: 0,
        instruction: empty(mode, 0),
    };
    reader.prefixes();
    let immediate = match reader.byte()? {
        0xd8..=0xdf => false, // x87 instructions all carry a ModR/M byte.
        0x0f => match reader.byte()? {
            0xff | 0xb9 => false, // UD0 and UD1
            0x38 => {
                reader.byte()?;
                false
            }
            0x3a => {
                reader.byte()?;
                true
            }
            _ => return None,
        },
        header @ (0xc4 | 0x62) => {
            let p0 = reader.byte()?;
            if mode == Mode::X86 && p0 & 0xc0 != 0xc0 {
                return None;
            }
            let p1 = reader.byte()?;
            let map = if header == 0x62 {
                if p0 & 8 != 0 || p1 & 4 == 0 {
                    return None;
                }
                reader.byte()?;
                p0 & 7
            } else {
                p0 & 31
            };
            if !matches!(map, 2 | 3) {
                return None;
            }
            // These opcode maps encode ModR/M, with an additional byte in map 3.
            reader.byte()?;
            map == 3
        }
        _ => return None,
    };
    let modrm = reader.byte()?;
    if modrm < 0xc0 {
        reader.memory(modrm, 0, reader.instruction.prefix.rex, 1)?;
    }
    if immediate {
        reader.byte()?;
    }
    Some(reader.pos)
}

impl Instruction {
    pub(super) fn address_width(&self) -> usize {
        let size = self.mode.bitness() as usize / 8;
        if self.prefix.address_override {
            size / 2
        } else {
            size
        }
    }
}

struct Reader<'a> {
    code: &'a [u8],
    pos: usize,
    instruction: Instruction,
}

impl Reader<'_> {
    fn byte(&mut self) -> Option<u8> {
        let byte = *self.code.get(self.pos)?;
        self.pos += 1;
        Some(byte)
    }

    fn int(&mut self, size: usize) -> Option<u64> {
        let bytes = self.code.get(self.pos..self.pos + size)?;
        let mut value = [0; 8];
        value[..size].copy_from_slice(bytes);
        self.pos += size;
        Some(u64::from_le_bytes(value))
    }

    fn signed(&mut self, size: usize) -> Option<i64> {
        let shift = (8 - size) * 8;
        Some(((self.int(size)? << shift) as i64) >> shift)
    }

    fn immediate(&mut self, size: usize, width: usize) -> Option<Operand> {
        use OpKind::*;
        let kind = match (size, width) {
            (1, 2) => Immediate8to16,
            (1, 4) => Immediate8to32,
            (1, 8) => Immediate8to64,
            (4, 8) => Immediate32to64,
            (1, _) => Immediate8,
            (2, _) => Immediate16,
            (4, _) => Immediate32,
            (8, _) => Immediate64,
            _ => return None,
        };
        let value = if size < width {
            self.signed(size)? as u64
        } else {
            self.int(size)?
        };
        Some(Operand::Imm(kind, value))
    }

    fn prefixes(&mut self) {
        while let Some(&byte) = self.code.get(self.pos) {
            let prefix = &mut self.instruction.prefix;
            match byte {
                0xf0 => prefix.lock = true,
                0xf2 | 0xf3 => prefix.repeat = byte,
                0x66 => prefix.op16 = true,
                0x67 => prefix.address_override = true,
                0x26 => prefix.segment = Register::ES,
                0x2e => prefix.segment = Register::CS,
                0x36 => prefix.segment = Register::SS,
                0x3e => prefix.segment = Register::DS,
                0x64 => prefix.segment = Register::FS,
                0x65 => prefix.segment = Register::GS,
                0x40..=0x4f if self.instruction.mode == Mode::X64 => {
                    prefix.rex = byte;
                    self.pos += 1;
                    continue;
                }
                _ => break,
            }
            prefix.rex = 0;
            self.pos += 1;
        }
    }

    fn set<const N: usize>(
        &mut self,
        mnemonic: super::Mnemonic,
        width: usize,
        operands: [Operand; N],
    ) {
        self.instruction.mnemonic = mnemonic;
        self.instruction.width = width;
        self.instruction.count = N as u8;
        self.instruction.operands[..N].copy_from_slice(&operands);
    }

    fn named<const N: usize>(&mut self, name: &'static str, width: usize, operands: [Operand; N]) {
        self.set(Unknown, width, operands);
        self.instruction.name = name;
    }

    fn reg(&self, id: u8, width: usize) -> Operand {
        Operand::Reg(Register::integer(
            id,
            width,
            self.instruction.prefix.rex != 0,
        ))
    }

    fn reg_field(&self, modrm: u8, width: usize) -> Operand {
        self.reg(
            (modrm >> 3 & 7) | (self.instruction.prefix.rex & 4) << 1,
            width,
        )
    }

    fn rm(&mut self, modrm: u8, width: usize) -> Option<Operand> {
        let rex = self.instruction.prefix.rex;
        if modrm >= 0xc0 {
            return Some(self.reg((modrm & 7) | (rex & 1) << 3, width));
        }
        self.memory(modrm, width, rex, 1).map(Operand::Mem)
    }

    fn memory(&mut self, modrm: u8, width: usize, rex: u8, disp8_scale: i64) -> Option<Memory> {
        let address_width = self.instruction.address_width();
        let kind = modrm >> 6;
        let field = modrm & 7;
        let mut mem = Memory {
            width,
            scale: 1,
            segment: self.instruction.prefix.segment,
            ..Memory::default()
        };
        if address_width == 2 {
            use Register::*;
            let (base, index) = [
                (BX, SI),
                (BX, DI),
                (BP, SI),
                (BP, DI),
                (SI, None),
                (DI, None),
                (BP, None),
                (BX, None),
            ][field as usize];
            if kind == 0 && field == 6 {
                mem.displacement = self.int(2)? as i64;
            } else {
                mem.base = base;
                mem.index = index;
                mem.displacement = match kind {
                    0 => 0,
                    1 => self.signed(1)?,
                    _ => self.signed(2)?,
                };
            }
            return Some(mem);
        }
        let (base, sib) = if field == 4 {
            let byte = self.byte()?;
            let index = (byte >> 3 & 7) | (rex & 2) << 2;
            if index != 4 {
                mem.index = Register::integer(index, address_width, true);
                mem.scale = 1 << (byte >> 6);
            }
            (byte & 7, true)
        } else {
            (field, false)
        };
        let missing_base = kind == 0 && base == 5;
        if !missing_base {
            mem.base = Register::integer(base | (rex & 1) << 3, address_width, true);
        } else if !sib && self.instruction.mode == Mode::X64 {
            mem.base = if address_width == 8 {
                Register::RIP
            } else {
                Register::EIP
            };
        }
        mem.displacement = match kind {
            0 if missing_base
                && mem.base == Register::None
                && mem.index == Register::None
                && address_width == 4 =>
            {
                self.int(4)? as i64
            }
            0 if missing_base => self.signed(4)?,
            0 => 0,
            1 => self.signed(1)? * disp8_scale,
            _ => self.signed(4)?,
        };
        Some(mem)
    }

    fn branch(&mut self, mnemonic: super::Mnemonic, size: usize, width: usize) -> Option<()> {
        let displacement = self.signed(size)?;
        let mut target = self.instruction.mode.wrap_address(
            self.instruction
                .ip
                .wrapping_add(self.pos as u64)
                .wrapping_add_signed(displacement),
        );
        if size == 2 {
            target &= 0xffff;
        }
        self.set(mnemonic, width, [Operand::Near(target)]);
        self.instruction.short =
            size == 1 && !matches!(mnemonic, Loop | Loope | Loopne | Jcxz | Jecxz | Jrcxz);
        self.instruction.flow = match mnemonic {
            Call => Flow::Call {
                target: Some(target),
            },
            Jmp => Flow::Jump {
                target: Some(target),
            },
            _ => Flow::Conditional { target },
        };
        Some(())
    }

    fn primary(&mut self, op: u8) -> Option<()> {
        let prefix = self.instruction.prefix;
        let wide = self.instruction.mode == Mode::X64;
        let width = if prefix.rex & 8 != 0 {
            8
        } else if prefix.op16 {
            2
        } else {
            4
        };
        let stack = if prefix.op16 {
            2
        } else if wide {
            8
        } else {
            4
        };
        let near = if !wide && prefix.op16 { 2 } else { 4 };
        match op {
            0x00..=0x3d if op & 7 <= 5 => {
                let mnemonic = ARITH[(op >> 3) as usize];
                let width = if op & 1 == 0 { 1 } else { width };
                let operands = if op & 7 >= 4 {
                    [self.reg(0, width), self.immediate(width.min(4), width)?]
                } else {
                    let modrm = self.byte()?;
                    let reg = self.reg_field(modrm, width);
                    let rm = self.rm(modrm, width)?;
                    if op & 2 == 0 { [rm, reg] } else { [reg, rm] }
                };
                self.set(mnemonic, width, operands);
            }
            0x40..=0x4f if !wide => self.set(
                if op < 0x48 { Inc } else { Dec },
                width,
                [self.reg(op & 7, width)],
            ),
            0x50..=0x5f => self.set(
                if op < 0x58 { Push } else { Pop },
                stack,
                [self.reg((op & 7) | (prefix.rex & 1) << 3, stack)],
            ),
            0x63 if wide => {
                let modrm = self.byte()?;
                let source = self.rm(modrm, if width == 8 { 4 } else { width })?;
                self.set(Movsxd, width, [self.reg_field(modrm, width), source]);
            }
            0x68 | 0x6a => {
                let value = self.immediate(if op == 0x68 { stack.min(4) } else { 1 }, stack)?;
                self.set(Push, stack, [value]);
            }
            0x69 | 0x6b => {
                let modrm = self.byte()?;
                let rm = self.rm(modrm, width)?;
                let value = self.immediate(if op == 0x69 { width.min(4) } else { 1 }, width)?;
                self.set(Imul, width, [self.reg_field(modrm, width), rm, value]);
            }
            0x70..=0x7f => {
                let condition = usize::from(op & 15);
                self.instruction.condition = CONDITIONS[condition];
                self.branch(JCC[condition], 1, if wide { 8 } else { 4 })?;
            }
            0x80..=0x83 if op != 0x82 || !wide => {
                let modrm = self.byte()?;
                let width = if op == 0x80 || op == 0x82 { 1 } else { width };
                let operand = self.rm(modrm, width)?;
                let value = self.immediate(if op == 0x81 { width.min(4) } else { 1 }, width)?;
                self.set(ARITH[(modrm >> 3 & 7) as usize], width, [operand, value]);
            }
            0x84..=0x8b => {
                let modrm = self.byte()?;
                let width = if op & 1 == 0 { 1 } else { width };
                let reg = self.reg_field(modrm, width);
                let rm = self.rm(modrm, width)?;
                let mnemonic = match op {
                    0x84 | 0x85 => Test,
                    0x86 | 0x87 => Xchg,
                    _ => Mov,
                };
                self.set(
                    mnemonic,
                    width,
                    if op >= 0x8a { [reg, rm] } else { [rm, reg] },
                );
            }
            0x8d => {
                let modrm = self.byte()?;
                if modrm >= 0xc0 {
                    return None;
                }
                let rm = self.rm(modrm, 0)?;
                self.set(Lea, width, [self.reg_field(modrm, width), rm]);
            }
            0x8f => {
                let modrm = self.byte()?;
                if modrm >> 3 & 7 != 0 {
                    return None;
                }
                let rm = self.rm(modrm, stack)?;
                self.set(Pop, stack, [rm]);
            }
            0x90 if prefix.rex & 1 == 0 => {
                let name = if prefix.repeat == 0xf3 { Pause } else { Nop };
                if name == Pause {
                    self.instruction.prefix.repeat = 0;
                }
                self.set(name, width, []);
            }
            0x90..=0x97 => self.set(
                Xchg,
                width,
                [
                    self.reg(0, width),
                    self.reg((op & 7) | (prefix.rex & 1) << 3, width),
                ],
            ),
            0x98 | 0x99 => {
                let name = if op == 0x98 {
                    [Cbw, Cwde, Cdqe]
                } else {
                    [Cwd, Cdq, Cqo]
                };
                self.set(name[(width / 2).ilog2() as usize], width, []);
            }
            0x9a | 0xea if !wide => {
                let address = self.int(near)? as u32;
                let selector = self.int(2)? as u16;
                let name = if op == 0x9a { Call } else { Jmp };
                self.set(name, near, [Operand::Far(selector, address)]);
                self.instruction.flow = if name == Call {
                    Flow::Call { target: None }
                } else {
                    Flow::Jump { target: None }
                };
                self.instruction.far = true;
            }
            0x9c | 0x9d => self.set(if op == 0x9c { Pushf } else { Popf }, stack, []),
            0xa0..=0xa3 => {
                let width = if op & 1 == 0 { 1 } else { width };
                let displacement = self.int(self.instruction.address_width())? as i64;
                let mem = Operand::Mem(Memory {
                    displacement,
                    width,
                    scale: 1,
                    segment: prefix.segment,
                    ..Memory::default()
                });
                let reg = self.reg(0, width);
                self.set(
                    Mov,
                    width,
                    if op & 2 == 0 { [reg, mem] } else { [mem, reg] },
                );
                self.instruction.name = if self.instruction.address_width() == 8 {
                    "movabs"
                } else {
                    ""
                };
            }
            0xa4 | 0xa5 => {
                let (width, name) = if op == 0xa4 {
                    (1, Movsb)
                } else {
                    (width, [Movsw, Movsd, Movsq][(width / 2).ilog2() as usize])
                };
                self.set(name, width, []);
            }
            0xa6 | 0xa7 | 0xaa..=0xaf => {
                let row = match op {
                    0xa6 | 0xa7 => 0,
                    0xaa | 0xab => 1,
                    0xac | 0xad => 2,
                    _ => 3,
                };
                let col = if op & 1 == 0 {
                    0
                } else {
                    width.ilog2() as usize
                };
                let names = [
                    ["cmpsb", "cmpsw", "cmpsd", "cmpsq"],
                    ["stosb", "stosw", "stosd", "stosq"],
                    ["lodsb", "lodsw", "lodsd", "lodsq"],
                    ["scasb", "scasw", "scasd", "scasq"],
                ];
                self.named(names[row][col], 1 << col, []);
            }
            0xa8 | 0xa9 => {
                let width = if op == 0xa8 { 1 } else { width };
                let value = self.immediate(width.min(4), width)?;
                self.set(Test, width, [self.reg(0, width), value]);
            }
            0xb0..=0xbf => {
                let width = if op < 0xb8 { 1 } else { width };
                let value = self.immediate(width, width)?;
                self.set(
                    Mov,
                    width,
                    [self.reg((op & 7) | (prefix.rex & 1) << 3, width), value],
                );
                if width == 8 {
                    self.instruction.name = "movabs";
                }
            }
            0xc0 | 0xc1 | 0xd0..=0xd3 => {
                let modrm = self.byte()?;
                let width = if op & 1 == 0 { 1 } else { width };
                let names = [Rol, Ror, Unknown, Unknown, Shl, Shr, Shl, Sar];
                let id = usize::from(modrm >> 3 & 7);
                let rm = self.rm(modrm, width)?;
                let value = match op {
                    0xc0 | 0xc1 => self.immediate(1, 1)?,
                    0xd0 | 0xd1 => Operand::Imm(OpKind::Immediate8, 1),
                    _ => Operand::Reg(Register::CL),
                };
                self.set(names[id], width, [rm, value]);
                if id == 2 {
                    self.instruction.name = "rcl";
                }
                if id == 3 {
                    self.instruction.name = "rcr";
                }
            }
            0xc2 | 0xc3 | 0xca | 0xcb => {
                let name = if op & 8 == 0 { Ret } else { Retf };
                if op & 1 == 0 {
                    let value = self.immediate(2, 2)?;
                    self.set(name, stack, [value]);
                } else {
                    self.set(name, stack, []);
                }
                self.instruction.flow = Flow::Return;
            }
            0xc4 | 0xc5 | 0x62 => return self.vector_prefix(op),
            0xc6 | 0xc7 => {
                let modrm = self.byte()?;
                if modrm >> 3 & 7 != 0 {
                    return None;
                }
                let width = if op == 0xc6 { 1 } else { width };
                let rm = self.rm(modrm, width)?;
                let value = self.immediate(width.min(4), width)?;
                self.set(Mov, width, [rm, value]);
            }
            0xc8 => {
                let allocation = self.immediate(2, 2)?;
                let level = self.immediate(1, 1)?;
                self.set(Enter, stack, [allocation, level]);
            }
            0xc9 => self.set(Leave, stack, []),
            0xcc | 0xcd | 0xcf => {
                match op {
                    0xcc => self.set(Int3, width, []),
                    0xcd => {
                        let value = self.immediate(1, 1)?;
                        self.set(Int, width, [value]);
                    }
                    _ => self.set(Iret, stack, []),
                }
                self.instruction.flow = if op == 0xcf { Flow::Return } else { Flow::Stop };
            }
            0xd8..=0xdf => return self.x87(op),
            0xe0..=0xe3 => {
                let address = self.instruction.address_width();
                let name = match op {
                    0xe0 => Loopne,
                    0xe1 => Loope,
                    0xe2 => Loop,
                    _ => [Jcxz, Jecxz, Jrcxz][(address / 2).ilog2() as usize],
                };
                self.branch(name, 1, address)?;
            }
            0xe8 | 0xe9 | 0xeb => {
                self.branch(
                    if op == 0xe8 { Call } else { Jmp },
                    if op == 0xeb { 1 } else { near },
                    if wide {
                        8
                    } else if op == 0xeb {
                        4
                    } else {
                        near
                    },
                )?;
            }
            0xf4 | 0xf5 | 0xf8..=0xfd => {
                let name = match op {
                    0xf4 => Hlt,
                    0xf5 => Cmc,
                    0xf9 => Stc,
                    0xfa => Cli,
                    0xfb => Sti,
                    0xfc => Cld,
                    0xfd => Std,
                    _ => Unknown,
                };
                self.set(name, width, []);
                if op == 0xf8 {
                    self.instruction.name = "clc";
                }
            }
            0xf6 | 0xf7 => {
                let modrm = self.byte()?;
                let group = modrm >> 3 & 7;
                let width = if op == 0xf6 { 1 } else { width };
                let rm = self.rm(modrm, width)?;
                if group <= 1 {
                    let value = self.immediate(width.min(4), width)?;
                    self.set(Test, width, [rm, value]);
                } else {
                    self.set(
                        [Not, Neg, Mul, Imul, Div, Idiv][(group - 2) as usize],
                        width,
                        [rm],
                    );
                }
            }
            0xfe | 0xff => {
                let modrm = self.byte()?;
                let group = modrm >> 3 & 7;
                let name = match (op, group) {
                    (_, 0) => Inc,
                    (_, 1) => Dec,
                    (0xff, 2 | 3) => Call,
                    (0xff, 4 | 5) => Jmp,
                    (0xff, 6) => Push,
                    _ => return None,
                };
                let far = name == Call && group == 3 || name == Jmp && group == 5;
                if far && modrm >= 0xc0 {
                    return None;
                }
                let width = if op == 0xfe {
                    1
                } else if matches!(name, Call | Jmp) && wide {
                    8
                } else if name == Push {
                    stack
                } else {
                    width
                };
                let rm = self.rm(modrm, if far { width + 2 } else { width })?;
                self.set(name, width, [rm]);
                self.instruction.far = far;
                self.instruction.flow = match name {
                    Call => Flow::Call { target: None },
                    Jmp => Flow::Jump { target: None },
                    _ => Flow::Next,
                };
            }
            0x0f => return self.escape(width, near),
            _ => return None,
        }
        Some(())
    }

    fn escape(&mut self, width: usize, near: usize) -> Option<()> {
        let op = self.byte()?;
        let mode = self.instruction.mode;
        match op {
            0x05 | 0x07 | 0x0b | 0x34 | 0x35 => {
                let name = match op {
                    5 => Syscall,
                    7 => Sysret,
                    0x0b => Ud2,
                    0x34 => Sysenter,
                    _ => Sysexit,
                };
                self.set(name, width, []);
                self.instruction.flow = match name {
                    Sysret | Sysexit => Flow::Return,
                    Ud2 => Flow::Stop,
                    _ => Flow::Call { target: None },
                };
            }
            0x1e if self.instruction.prefix.repeat == 0xf3 => {
                let name = match self.byte()? {
                    0xfa => Endbr64,
                    0xfb => Endbr32,
                    _ => return None,
                };
                self.instruction.prefix.repeat = 0;
                self.set(name, width, []);
            }
            0x19..=0x1f => {
                let modrm = self.byte()?;
                let rm = self.rm(modrm, width)?;
                self.set(Nop, width, [rm]);
            }
            0x31 | 0xa2 => self.named(if op == 0x31 { "rdtsc" } else { "cpuid" }, width, []),
            0x40..=0x4f | 0x90..=0x9f => {
                let condition = (op & 15) as usize;
                self.instruction.condition = CONDITIONS[condition];
                let modrm = self.byte()?;
                if op < 0x90 {
                    let rm = self.rm(modrm, width)?;
                    self.set(CMOVCC[condition], width, [self.reg_field(modrm, width), rm]);
                } else {
                    let rm = self.rm(modrm, 1)?;
                    self.set(SETCC[condition], 1, [rm]);
                }
            }
            0x80..=0x8f => {
                let condition = (op & 15) as usize;
                self.instruction.condition = CONDITIONS[condition];
                self.branch(
                    JCC[condition],
                    near,
                    if mode == Mode::X64 { 8 } else { near },
                )?;
            }
            0xa3 | 0xab | 0xb3 | 0xbb => {
                let modrm = self.byte()?;
                let rm = self.rm(modrm, width)?;
                let name = match op {
                    0xa3 => Bt,
                    0xab => Bts,
                    0xb3 => Btr,
                    _ => Btc,
                };
                self.set(name, width, [rm, self.reg_field(modrm, width)]);
            }
            0xba => {
                let modrm = self.byte()?;
                let name = match modrm >> 3 & 7 {
                    4 => Bt,
                    5 => Bts,
                    6 => Btr,
                    7 => Btc,
                    _ => return None,
                };
                let rm = self.rm(modrm, width)?;
                let index = self.immediate(1, 1)?;
                self.set(name, width, [rm, index]);
            }
            0xa4 | 0xa5 | 0xac | 0xad => {
                let modrm = self.byte()?;
                let rm = self.rm(modrm, width)?;
                let count = if op & 1 != 0 {
                    Operand::Reg(Register::CL)
                } else {
                    self.immediate(1, 1)?
                };
                self.set(
                    if op < 0xac { Shld } else { Shrd },
                    width,
                    [rm, self.reg_field(modrm, width), count],
                );
            }
            0xaf | 0xb6 | 0xb7 | 0xbe | 0xbf => {
                let modrm = self.byte()?;
                let (name, source) = match op {
                    0xaf => (Imul, width),
                    0xb6 => (Movzx, 1),
                    0xb7 => (Movzx, 2),
                    0xbe => (Movsx, 1),
                    _ => (Movsx, 2),
                };
                let rm = self.rm(modrm, source)?;
                self.set(name, width, [self.reg_field(modrm, width), rm]);
            }
            0xb0 | 0xb1 | 0xc0 | 0xc1 => {
                let modrm = self.byte()?;
                let width = if op & 1 == 0 { 1 } else { width };
                let rm = self.rm(modrm, width)?;
                self.set(
                    if op < 0xc0 { Cmpxchg } else { Xadd },
                    width,
                    [rm, self.reg_field(modrm, width)],
                );
            }
            0xb8 | 0xbc | 0xbd => {
                let modrm = self.byte()?;
                let rm = self.rm(modrm, width)?;
                let repeat = self.instruction.prefix.repeat == 0xf3;
                let name = match (op, repeat) {
                    (0xb8, true) => "popcnt",
                    (0xbc, true) => "tzcnt",
                    (0xbd, true) => "lzcnt",
                    (0xbc, false) => "bsf",
                    (0xbd, false) => "bsr",
                    _ => return None,
                };
                self.instruction.prefix.repeat = 0;
                self.named(name, width, [self.reg_field(modrm, width), rm]);
            }
            0xc8..=0xcf => self.set(
                Bswap,
                width,
                [self.reg((op & 7) | (self.instruction.prefix.rex & 1) << 3, width)],
            ),
            0xae => {
                let modrm = self.byte()?;
                let name = match modrm {
                    0xe8 => "lfence",
                    0xf0 => "mfence",
                    0xf8 => "sfence",
                    _ => return None,
                };
                self.named(name, width, []);
            }
            _ => {
                let prefix = self.instruction.prefix;
                let selection = if prefix.repeat == 0xf3 {
                    2
                } else if prefix.repeat == 0xf2 {
                    3
                } else if prefix.op16 {
                    1
                } else {
                    0
                };
                let encoding = Vector {
                    selection,
                    width: 16,
                    rex: prefix.rex,
                    r_hi: 0,
                    b_hi: 0,
                    source: 0,
                    modern: false,
                    evex: false,
                    extra: false,
                    ll: 0,
                };
                match op {
                    0x38 | 0x3a => {
                        let opcode = self.byte()?;
                        if op == 0x38 && matches!(opcode, 0xf0 | 0xf1) {
                            let modrm = self.byte()?;
                            if prefix.repeat == 0xf2 {
                                let source =
                                    self.rm(modrm, if opcode == 0xf0 { 1 } else { width })?;
                                let destination = self.reg_field(modrm, width.max(4));
                                self.named("crc32", width.max(4), [destination, source]);
                            } else if prefix.repeat == 0 && modrm < 0xc0 {
                                let memory = self.rm(modrm, width)?;
                                let register = self.reg_field(modrm, width);
                                let operands = if opcode == 0xf0 {
                                    [register, memory]
                                } else {
                                    [memory, register]
                                };
                                self.named("movbe", width, operands);
                            } else {
                                return None;
                            }
                            self.instruction.prefix.repeat = 0;
                            return Some(());
                        }
                        self.vector_map(if op == 0x38 { 2 } else { 3 }, opcode, encoding)?;
                    }
                    _ => self.vector(op, encoding)?,
                }
                self.instruction.prefix.repeat = 0;
            }
        }
        Some(())
    }

    fn vector_prefix(&mut self, header: u8) -> Option<()> {
        let p0 = self.byte()?;
        if self.instruction.mode == Mode::X86 && p0 & 0xc0 != 0xc0 {
            if p0 >= 0xc0 {
                return None;
            }
            let width = if self.instruction.prefix.op16 { 2 } else { 4 };
            let mem = self.rm(p0, width + 2)?;
            self.named(
                match header {
                    0x62 => "bound",
                    0xc4 => "les",
                    _ => "lds",
                },
                width,
                [self.reg_field(p0, width), mem],
            );
            return Some(());
        }
        let map = match header {
            0xc4 => p0 & 31,
            0x62 => p0 & 15,
            _ => 1,
        };
        let encoding = match header {
            0xc5 => Vector {
                selection: p0 & 3,
                width: if p0 & 4 == 0 { 16 } else { 32 },
                rex: (!p0 >> 5 & 4),
                r_hi: 0,
                b_hi: 0,
                source: !p0 >> 3 & 15,
                modern: true,
                evex: false,
                extra: false,
                ll: 0,
            },
            0xc4 => {
                if !matches!(map, 1..=3) {
                    return None;
                }
                let p1 = self.byte()?;
                Vector {
                    selection: p1 & 3,
                    width: if p1 & 4 == 0 { 16 } else { 32 },
                    rex: !p0 >> 5 & 7 | p1 >> 4 & 8,
                    r_hi: 0,
                    b_hi: 0,
                    source: !p1 >> 3 & 15,
                    modern: true,
                    evex: false,
                    extra: false,
                    ll: 0,
                }
            }
            _ => {
                if !matches!(map, 1..=3) {
                    return None;
                }
                let p1 = self.byte()?;
                let p2 = self.byte()?;
                if p1 & 4 == 0 {
                    return None;
                }
                let ll = p2 >> 5 & 3;
                self.instruction.mask = p2 & 7;
                self.instruction.zeroing = p2 & 0x80 != 0;
                if self.instruction.zeroing && self.instruction.mask == 0 {
                    return None;
                }
                Vector {
                    selection: p1 & 3,
                    width: 16 << ll.min(2),
                    rex: !p0 >> 5 & 7 | p1 >> 4 & 8,
                    r_hi: !p0 & 16,
                    b_hi: !p0 >> 2 & 16,
                    source: !p1 >> 3 & 15 | (!p2 << 1 & 16),
                    modern: true,
                    evex: true,
                    extra: p2 & 0x10 != 0,
                    ll,
                }
            }
        };
        let op = self.byte()?;
        if map == 2 && matches!(op, 0x98..=0x9b | 0xa8..=0xab | 0xb8..=0xbb) {
            return self.fused_arithmetic(op, &encoding);
        }
        if map == 2 && matches!(op, 0x18 | 0x19 | 0x58) {
            return self.vector_broadcast(op, &encoding);
        }
        if !encoding.evex
            && matches!((map, op), (1, 0x41..=0x42 | 0x44..=0x47 | 0x4a..=0x4b | 0x90..=0x93 | 0x98..=0x99) | (3, 0x30..=0x33))
        {
            return self.mask_instruction(map, op, &encoding);
        }
        if map != 1 {
            if encoding.evex {
                return self.opmask_compare(map, op, &encoding);
            }
            return self.vector_map(map, op, encoding);
        }
        if op == 0x77 && !encoding.evex && encoding.selection == 0 && encoding.source == 0 {
            self.named(
                if encoding.width == 16 {
                    "vzeroupper"
                } else {
                    "vzeroall"
                },
                0,
                [],
            );
            self.instruction.vector_instruction = true;
            return Some(());
        }
        self.vector(op, encoding)
    }

    fn vector(&mut self, op: u8, enc: Vector) -> Option<()> {
        self.instruction.vector_instruction = true;
        self.instruction.vector_encoding = enc.modern;
        if matches!(op, 0x71..=0x73) {
            return self.packed_shift(op, &enc);
        }
        if enc.evex && matches!(op, 0x64..=0x66 | 0x74..=0x76 | 0xc2) {
            return self.opmask_compare(1, op, &enc);
        }
        if matches!(op, 0x2a | 0x2c | 0x2d | 0x5a | 0x5b | 0xe6)
            || enc.evex && matches!(op, 0x78..=0x7b)
        {
            return self.vector_conversion(op, &enc);
        }
        if matches!(op, 0x6e | 0x7e | 0xc4 | 0xd6 | 0xd7) {
            return self.vector_transfer(op, &enc);
        }
        let row = match op {
            0x10 | 0x11 => ["movups", "movupd", "movss", "movsd"],
            0x12 => ["movlps", "movlpd", "movsldup", "movddup"],
            0x13 => ["movlps", "movlpd", "", ""],
            0x14 => ["unpcklps", "unpcklpd", "", ""],
            0x15 => ["unpckhps", "unpckhpd", "", ""],
            0x16 => ["movhps", "movhpd", "movshdup", ""],
            0x17 => ["movhps", "movhpd", "", ""],
            0x28 | 0x29 => ["movaps", "movapd", "", ""],
            0x2e => ["ucomiss", "ucomisd", "", ""],
            0x2f => ["comiss", "comisd", "", ""],
            0x51 => ["sqrtps", "sqrtpd", "sqrtss", "sqrtsd"],
            0x54 => ["andps", "andpd", "", ""],
            0x55 => ["andnps", "andnpd", "", ""],
            0x56 => ["orps", "orpd", "", ""],
            0x57 => ["xorps", "xorpd", "", ""],
            0x58 => ["addps", "addpd", "addss", "addsd"],
            0x59 => ["mulps", "mulpd", "mulss", "mulsd"],
            0x5c => ["subps", "subpd", "subss", "subsd"],
            0x5d => ["minps", "minpd", "minss", "minsd"],
            0x5e => ["divps", "divpd", "divss", "divsd"],
            0x5f => ["maxps", "maxpd", "maxss", "maxsd"],
            0x60 => ["punpcklbw", "punpcklbw", "", ""],
            0x61 => ["punpcklwd", "punpcklwd", "", ""],
            0x62 => ["punpckldq", "punpckldq", "", ""],
            0x64 => ["pcmpgtb", "pcmpgtb", "", ""],
            0x65 => ["pcmpgtw", "pcmpgtw", "", ""],
            0x66 => ["pcmpgtd", "pcmpgtd", "", ""],
            0x6c => ["", "punpcklqdq", "", ""],
            0x6d => ["", "punpckhqdq", "", ""],
            0x6f | 0x7f => [
                "movq",
                "movdqa",
                "movdqu",
                if enc.evex { "movdqu8" } else { "" },
            ],
            0x70 => ["pshufw", "pshufd", "pshufhw", "pshuflw"],
            0x74 => ["pcmpeqb", "pcmpeqb", "", ""],
            0x75 => ["pcmpeqw", "pcmpeqw", "", ""],
            0x76 => ["pcmpeqd", "pcmpeqd", "", ""],
            0xc2 => ["cmpps", "cmppd", "cmpss", "cmpsd"],
            0xc6 => ["shufps", "shufpd", "", ""],
            0xd4 => ["paddq", "paddq", "", ""],
            0xd5 => ["pmullw", "pmullw", "", ""],
            0xda => ["pminub", "pminub", "", ""],
            0xdb => ["pand", "pand", "", ""],
            0xde => ["pmaxub", "pmaxub", "", ""],
            0xdf => ["pandn", "pandn", "", ""],
            0xe0 => ["pavgb", "pavgb", "", ""],
            0xe3 => ["pavgw", "pavgw", "", ""],
            0xea => ["pminsw", "pminsw", "", ""],
            0xeb => ["por", "por", "", ""],
            0xee => ["pmaxsw", "pmaxsw", "", ""],
            0xef => ["pxor", "pxor", "", ""],
            0xf4 => ["pmuludq", "pmuludq", "", ""],
            0xf8 => ["psubb", "psubb", "", ""],
            0xf9 => ["psubw", "psubw", "", ""],
            0xfa => ["psubd", "psubd", "", ""],
            0xfb => ["psubq", "psubq", "", ""],
            0xfc => ["paddb", "paddb", "", ""],
            0xfd => ["paddw", "paddw", "", ""],
            0xfe => ["paddd", "paddd", "", ""],
            _ => return None,
        };
        let mut name = row[enc.selection as usize];
        if name.is_empty()
            || enc.modern && enc.selection == 0 && matches!(op, 0x60..=0x7f | 0xd4..=0xfe)
        {
            return None;
        }
        let modrm = self.byte()?;
        let reg_reg = modrm >= 0xc0;
        if enc.evex
            && !reg_reg
            && self.instruction.zeroing
            && matches!(op, 0x11 | 0x13 | 0x17 | 0x29 | 0x7f)
        {
            return None;
        }
        if !enc.modern && reg_reg && enc.selection == 0 {
            if op == 0x12 {
                name = "movhlps";
            }
            if op == 0x16 {
                name = "movlhps";
            }
        }
        let evex_dword = enc.rex & 8 == 0;
        if enc.evex && matches!(op, 0x6f | 0x7f) {
            name = match (enc.selection, evex_dword) {
                (1, true) => "movdqa32",
                (1, false) => "movdqa64",
                (2, true) => "movdqu32",
                (2, false) => "movdqu64",
                (3, true) => "movdqu8",
                (3, false) => "movdqu16",
                _ => return None,
            };
        }
        if enc.evex && enc.selection == 1 {
            name = match (op, evex_dword) {
                (0xdb, true) => "pandd",
                (0xdb, false) => "pandq",
                (0xdf, true) => "pandnd",
                (0xdf, false) => "pandnq",
                (0xeb, true) => "pord",
                (0xeb, false) => "porq",
                (0xef, true) => "pxord",
                (0xef, false) => "pxorq",
                _ => name,
            };
        }
        let scalar = if matches!(op, 0x2e | 0x2f) {
            if enc.selection == 0 { 4 } else { 8 }
        } else if matches!(op, 0x10 | 0x11 | 0x51 | 0x58..=0x5f | 0xc2) && enc.selection >= 2 {
            if enc.selection == 2 { 4 } else { 8 }
        } else {
            0
        };
        let mmx = !enc.modern && enc.selection == 0 && matches!(op, 0x60..=0x7f | 0xd4..=0xfe);
        let mut width = if mmx {
            8
        } else if scalar != 0 {
            16
        } else {
            enc.width
        };
        if enc.evex && enc.extra && reg_reg {
            if !matches!(op, 0x51 | 0x58 | 0x59 | 0x5c | 0x5e) {
                return None;
            }
            if scalar == 0 {
                width = 64;
            }
            self.instruction.rounding = ["rn-sae", "rd-sae", "ru-sae", "rz-sae"][enc.ll as usize];
        } else if enc.evex && enc.ll == 3 {
            return None;
        }
        let mut memory_width = if scalar != 0 {
            scalar
        } else if matches!(op, 0x12 | 0x13 | 0x16 | 0x17) && enc.selection <= 1 {
            8
        } else {
            width
        };
        if enc.evex && enc.extra && !reg_reg {
            if scalar != 0 || !matches!(op, 0x51 | 0x54..=0x59 | 0x5c..=0x5f | 0xc2) {
                return None;
            }
            memory_width = if enc.selection == 1 { 8 } else { 4 };
            self.instruction.broadcast = width / memory_width;
        }
        let reg = Operand::Reg(Register::vector(
            (modrm >> 3 & 7) | (enc.rex & 4) << 1 | enc.r_hi,
            width,
        ));
        let rm = if reg_reg {
            Operand::Reg(Register::vector(
                (modrm & 7) | (enc.rex & 1) << 3 | enc.b_hi,
                width,
            ))
        } else {
            Operand::Mem(self.memory(
                modrm,
                memory_width,
                enc.rex,
                if enc.evex { memory_width as i64 } else { 1 },
            )?)
        };
        let source = Operand::Reg(Register::vector(enc.source, width));
        let reversed = matches!(op, 0x11 | 0x13 | 0x17 | 0x29 | 0x7f);
        let (dest, right) = if reversed { (rm, reg) } else { (reg, rm) };
        let takes_source = enc.modern
            && (matches!(op, 0x14 | 0x15 | 0x54..=0x59 | 0x5c..=0x62 | 0x64..=0x66 | 0x6c..=0x6d | 0x74..=0x76 | 0xc2 | 0xc6 | 0xd4 | 0xd5 | 0xda | 0xdb | 0xde | 0xdf | 0xe0 | 0xe3 | 0xea | 0xeb | 0xee | 0xef | 0xf4 | 0xf8..=0xfe)
                || scalar != 0 && (op == 0x51 || matches!(op, 0x10 | 0x11) && reg_reg));
        let imm = if matches!(op, 0x70 | 0xc2 | 0xc6) {
            Some(self.immediate(1, 1)?)
        } else {
            None
        };
        match (takes_source, imm) {
            (true, Some(imm)) => self.named(name, width, [dest, source, right, imm]),
            (true, None) => self.named(name, width, [dest, source, right]),
            (false, Some(imm)) => self.named(name, width, [dest, right, imm]),
            (false, None) => self.named(name, width, [dest, right]),
        }
        Some(())
    }

    fn vector_map(&mut self, map: u8, op: u8, enc: Vector) -> Option<()> {
        if matches!((map, op), (3, 0x19 | 0x39)) {
            return self.vector_lane_transfer(map, op, &enc);
        }
        if enc.modern && matches!((map, op), (2, 0xf2 | 0xf3 | 0xf5..=0xf7) | (3, 0xf0)) {
            return self.bmi(map, op, &enc);
        }
        let mmx = !enc.modern
            && enc.selection == 0
            && matches!((map, op),
            (2, 0x00..=0x0b | 0x1c..=0x1e) | (3, 0x0f));
        if !mmx && enc.selection != 1 {
            return None;
        }
        let width = if mmx { 8 } else { enc.width };
        let (name, source, mem_width) = match (map, op) {
            (2, 0xdb) if width == 16 => ("aesimc", false, width),
            (2, 0xdc..=0xdf) => (
                ["aesenc", "aesenclast", "aesdec", "aesdeclast"][(op - 0xdc) as usize],
                true,
                width,
            ),
            (3, 0x44) => ("pclmulqdq", true, width),
            (3, 0xdf) if width == 16 => ("aeskeygenassist", false, width),
            (2, 0x00..=0x0b) => (
                [
                    "pshufb",
                    "phaddw",
                    "phaddd",
                    "phaddsw",
                    "pmaddubsw",
                    "phsubw",
                    "phsubd",
                    "phsubsw",
                    "psignb",
                    "psignw",
                    "psignd",
                    "pmulhrsw",
                ][op as usize],
                true,
                width,
            ),
            (2, 0x1c..=0x1e) => (
                ["pabsb", "pabsw", "pabsd"][(op - 0x1c) as usize],
                false,
                width,
            ),
            (2, 0x20..=0x25 | 0x30..=0x35) => {
                let index = (op & 15) as usize;
                let names = if op < 0x30 {
                    [
                        "pmovsxbw", "pmovsxbd", "pmovsxbq", "pmovsxwd", "pmovsxwq", "pmovsxdq",
                    ]
                } else {
                    [
                        "pmovzxbw", "pmovzxbd", "pmovzxbq", "pmovzxwd", "pmovzxwq", "pmovzxdq",
                    ]
                };
                (names[index], false, width / [2, 4, 8, 2, 4, 2][index])
            }
            (2, 0x28 | 0x29 | 0x2b | 0x37 | 0x40) => (
                match op {
                    0x28 => "pmuldq",
                    0x29 => "pcmpeqq",
                    0x2b => "packusdw",
                    0x37 => "pcmpgtq",
                    _ => "pmulld",
                },
                true,
                width,
            ),
            (2, 0x38..=0x3f) => (
                [
                    "pminsb", "pminsd", "pminuw", "pminud", "pmaxsb", "pmaxsd", "pmaxuw", "pmaxud",
                ][(op - 0x38) as usize],
                true,
                width,
            ),
            (3, 0x08..=0x0f) => {
                let names = [
                    "roundps", "roundpd", "roundss", "roundsd", "blendps", "blendpd", "pblendw",
                    "palignr",
                ];
                let mem = match op {
                    0x0a if width == 16 => 4,
                    0x0b if width == 16 => 8,
                    0x0a | 0x0b => return None,
                    _ => width,
                };
                (names[(op - 0x08) as usize], op >= 0x0a, mem)
            }
            (3, 0x40..=0x42) => {
                if op == 0x41 && width != 16 {
                    return None;
                }
                (
                    ["dpps", "dppd", "mpsadbw"][(op - 0x40) as usize],
                    true,
                    width,
                )
            }
            _ => return None,
        };
        let takes_source = enc.modern && source;
        if enc.modern && !takes_source && enc.source != 0 {
            return None;
        }
        let modrm = self.byte()?;
        if mmx && ((enc.rex & 4) != 0 || modrm >= 0xc0 && enc.rex & 1 != 0) {
            return None;
        }
        let dest = Operand::Reg(Register::vector(
            (modrm >> 3 & 7) | (enc.rex & 4) << 1,
            width,
        ));
        let rm = if modrm >= 0xc0 {
            let width = if matches!((map, op), (2, 0x20..=0x25 | 0x30..=0x35)) {
                16
            } else {
                width
            };
            Operand::Reg(Register::vector((modrm & 7) | (enc.rex & 1) << 3, width))
        } else {
            Operand::Mem(self.memory(modrm, mem_width, enc.rex, 1)?)
        };
        let held = Operand::Reg(Register::vector(enc.source, width));
        if map == 3 {
            let imm = self.immediate(1, 1)?;
            if takes_source {
                self.named(name, width, [dest, held, rm, imm]);
            } else {
                self.named(name, width, [dest, rm, imm]);
            }
        } else if takes_source {
            self.named(name, width, [dest, held, rm]);
        } else {
            self.named(name, width, [dest, rm]);
        }
        self.instruction.vector_instruction = true;
        self.instruction.vector_encoding = enc.modern;
        Some(())
    }

    fn bmi(&mut self, map: u8, op: u8, enc: &Vector) -> Option<()> {
        if enc.width != 16 || enc.evex {
            return None;
        }
        let width = if enc.rex & 8 != 0 && self.instruction.mode == Mode::X64 {
            8
        } else {
            4
        };
        let modrm = self.byte()?;
        let reg = |number| Operand::Reg(Register::integer(number, width, true));
        let field = reg((modrm >> 3 & 7) | (enc.rex & 4) << 1);
        let source = reg(enc.source);
        let rm = if modrm >= 0xc0 {
            reg((modrm & 7) | (enc.rex & 1) << 3)
        } else {
            Operand::Mem(self.memory(modrm, width, enc.rex, 1)?)
        };
        match (map, op, enc.selection) {
            (2, 0xf2, 0) => self.named("andn", width, [field, source, rm]),
            (2, 0xf3, 0) => {
                let name = match modrm >> 3 & 7 {
                    1 => "blsr",
                    2 => "blsmsk",
                    3 => "blsi",
                    _ => return None,
                };
                self.named(name, width, [source, rm]);
            }
            (2, 0xf5, 0) => self.named("bzhi", width, [field, rm, source]),
            (2, 0xf5, 2) => self.named("pext", width, [field, source, rm]),
            (2, 0xf5, 3) => self.named("pdep", width, [field, source, rm]),
            (2, 0xf6, 3) => self.named("mulx", width, [field, source, rm]),
            (2, 0xf7, selection) => {
                self.named(
                    ["bextr", "shlx", "sarx", "shrx"][selection as usize],
                    width,
                    [field, rm, source],
                );
            }
            (3, 0xf0, 3) if enc.source == 0 => {
                let count = self.immediate(1, 1)?;
                self.named("rorx", width, [field, rm, count]);
            }
            _ => return None,
        }
        Some(())
    }

    fn vector_transfer(&mut self, op: u8, enc: &Vector) -> Option<()> {
        if enc.evex {
            return None;
        }
        let modrm = self.byte()?;
        let reg_num = (modrm >> 3 & 7) | (enc.rex & 4) << 1;
        let rm_num = (modrm & 7) | (enc.rex & 1) << 3;
        let vreg = |num, width| Operand::Reg(Register::vector(num, width));
        let packed = if enc.selection == 0 && !enc.modern {
            8
        } else {
            16
        };
        match (op, enc.selection) {
            (0xd7, 0 | 1)
                if modrm >= 0xc0 && (!enc.modern || enc.selection == 1 && enc.source == 0) =>
            {
                let width = if enc.modern { enc.width } else { packed };
                let dest = Operand::Reg(Register::integer(reg_num, 4, true));
                self.named("pmovmskb", width, [dest, vreg(rm_num, width)]);
            }
            (0x6e | 0x7e, 0 | 1)
                if !enc.modern || enc.selection == 1 && enc.source == 0 && enc.width == 16 =>
            {
                let width = if enc.rex & 8 != 0 { 8 } else { 4 };
                let name = if width == 8 { "movq" } else { "movd" };
                let gpr = if modrm >= 0xc0 {
                    Operand::Reg(Register::integer(rm_num, width, true))
                } else {
                    Operand::Mem(self.memory(modrm, width, enc.rex, 1)?)
                };
                let vector = vreg(reg_num, packed);
                self.named(
                    name,
                    width,
                    if op == 0x6e {
                        [vector, gpr]
                    } else {
                        [gpr, vector]
                    },
                );
            }
            (0x7e, 2) | (0xd6, 1) if !enc.modern || enc.source == 0 && enc.width == 16 => {
                let rm = if modrm >= 0xc0 {
                    vreg(rm_num, 16)
                } else {
                    Operand::Mem(self.memory(modrm, 8, enc.rex, 1)?)
                };
                let vector = vreg(reg_num, 16);
                self.named(
                    "movq",
                    8,
                    if op == 0x7e {
                        [vector, rm]
                    } else {
                        [rm, vector]
                    },
                );
            }
            (0xc4, 0 | 1) if !enc.modern || enc.selection == 1 && enc.width == 16 => {
                let dest = vreg(reg_num, packed);
                let rm = if modrm >= 0xc0 {
                    Operand::Reg(Register::integer(rm_num, 4, true))
                } else {
                    Operand::Mem(self.memory(modrm, 2, enc.rex, 1)?)
                };
                let lane = self.immediate(1, 1)?;
                if enc.modern {
                    self.named("pinsrw", 16, [dest, vreg(enc.source, 16), rm, lane]);
                } else {
                    self.named("pinsrw", packed, [dest, rm, lane]);
                }
            }
            _ => return None,
        }
        Some(())
    }
}

struct Vector {
    selection: u8,
    width: usize,
    rex: u8,
    r_hi: u8,
    b_hi: u8,
    source: u8,
    modern: bool,
    evex: bool,
    extra: bool,
    ll: u8,
}
