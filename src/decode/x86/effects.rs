use super::{ConditionCode, Instruction, Mnemonic, OpKind, Operand, Register};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum OpAccess {
    #[default]
    None,
    Read,
    CondRead,
    Write,
    CondWrite,
    ReadWrite,
    ReadCondWrite,
}

#[derive(Clone, Copy)]
pub(crate) struct UsedRegister(Register, OpAccess);
impl UsedRegister {
    pub(crate) fn register(self) -> Register {
        self.0
    }
    pub(crate) fn access(self) -> OpAccess {
        self.1
    }
}

#[derive(Clone, Copy)]
pub(crate) struct UsedMemory(OpAccess);
impl UsedMemory {
    pub(crate) fn access(self) -> OpAccess {
        self.0
    }
}

#[derive(Default)]
pub(crate) struct InstructionInfo {
    operands: [OpAccess; 4],
    registers: Vec<UsedRegister>,
    memory: Vec<UsedMemory>,
}

impl InstructionInfo {
    pub(crate) fn op_access(&self, index: u32) -> OpAccess {
        self.operands
            .get(index as usize)
            .copied()
            .unwrap_or_default()
    }
    pub(crate) fn used_registers(&self) -> &[UsedRegister] {
        &self.registers
    }
    pub(crate) fn used_memory(&self) -> &[UsedMemory] {
        &self.memory
    }

    fn register(&mut self, register: Register, access: OpAccess) {
        if register != Register::None {
            self.registers.push(UsedRegister(register, access));
        }
    }

    fn populate(&mut self, instruction: &Instruction) {
        use Mnemonic::*;
        use OpAccess::*;
        self.operands.fill(None);
        self.registers.clear();
        self.memory.clear();
        let op = instruction.mnemonic();
        let width = instruction.mode.bitness() as usize / 8;
        let stack = Register::integer(4, width, true);
        let bit_operation = instruction.bit_operation().is_some();
        let opaque = op == Unknown && !instruction.vector_instruction && !bit_operation;
        let default = if opaque { ReadCondWrite } else { Read };
        self.operands[..instruction.op_count() as usize].fill(default);
        if instruction.op_count() != 0 {
            self.operands[0] = match op {
                Mov | Movsx | Movsxd | Movzx | Lea | Pop | Bswap => Write,
                Btc | Btr | Bts => ReadWrite,
                Xor | Sub
                    if instruction.op0_kind() == OpKind::Register
                        && instruction.op0_register() == instruction.op1_register() =>
                {
                    self.operands[1] = None;
                    Write
                }
                Imul if instruction.op_count() == 3 => Write,
                Adc | Add | And | Dec | Inc | Neg | Not | Or | Rol | Ror | Sar | Sbb | Shl
                | Shr | Shld | Shrd | Sub | Xadd | Xchg | Xor => ReadWrite,
                Imul if instruction.op_count() == 2 => ReadWrite,
                Cmpxchg => ReadCondWrite,
                Nop => None,
                _ if bit_operation => Write,
                _ if instruction.vector_instruction => {
                    if is_vector_compare(instruction) {
                        Read
                    } else if instruction.name.starts_with("fmadd")
                        || instruction.name.starts_with("fmsub")
                    {
                        ReadWrite
                    } else if matches!(instruction.operands[0], Operand::Reg(register) if register.opmask_index().is_some())
                    {
                        Write
                    } else if instruction.mask != 0
                        && matches!(instruction.operands[0], Operand::Mem(_))
                    {
                        CondWrite
                    } else if instruction.mask != 0 && !instruction.zeroing {
                        ReadCondWrite
                    } else if matches!(instruction.operands[0], Operand::Mem(_))
                        || instruction.vector_encoding
                        || instruction.name.starts_with("mov")
                        || instruction.name.starts_with('k')
                        || instruction.name == "pmovmskb"
                        || instruction.conversion.is_some_and(|conversion| {
                            matches!(
                                conversion.form,
                                super::ConversionForm::Packed | super::ConversionForm::ToGpr
                            )
                        })
                    {
                        Write
                    } else {
                        ReadWrite
                    }
                }
                _ if instruction.condition != ConditionCode::None
                    && instruction.name.starts_with("set") =>
                {
                    Write
                }
                _ if instruction.condition != ConditionCode::None
                    && instruction.name.starts_with("cmov") =>
                {
                    CondWrite
                }
                _ => default,
            };
        }
        if matches!(op, Xchg | Xadd) {
            self.operands[1] = ReadWrite;
        }
        if instruction.mask != 0 {
            self.register(Register::opmask(instruction.mask), Read);
        }

        for i in 0..instruction.op_count() as usize {
            let access = if instruction.mask != 0
                && self.operands[i] == Read
                && matches!(instruction.operands[i], Operand::Mem(_))
            {
                self.operands[i] = CondRead;
                CondRead
            } else {
                self.operands[i]
            };
            if access == None {
                continue;
            }
            match instruction.operands[i] {
                Operand::Reg(register) => self.register(register, access),
                Operand::Mem(mem) => {
                    self.register(mem.base, Read);
                    self.register(mem.index, Read);
                    if op != Lea {
                        self.memory.push(UsedMemory(access));
                    }
                }
                _ => {}
            }
        }

        match op {
            Push | Pushf | Call => {
                self.register(stack, ReadWrite);
                self.memory.push(UsedMemory(Write));
            }
            Pop | Popf | Ret | Retf | Iret => {
                self.register(stack, ReadWrite);
                self.memory.push(UsedMemory(Read));
            }
            Leave | Enter => {
                self.register(stack, ReadWrite);
                self.register(Register::integer(5, width, true), ReadWrite);
                self.memory.push(UsedMemory(ReadWrite));
            }
            Jcxz | Jecxz | Jrcxz | Loop | Loope | Loopne => {
                let size = match op {
                    Jcxz => 2,
                    Jecxz => 4,
                    Jrcxz => 8,
                    _ => instruction.width,
                };
                self.register(
                    Register::integer(1, size, true),
                    if matches!(op, Loop | Loope | Loopne) {
                        ReadWrite
                    } else {
                        Read
                    },
                );
            }
            Cbw | Cdqe | Cwde => {
                self.register(Register::integer(0, instruction.width, true), ReadWrite)
            }
            Cwd | Cdq | Cqo => {
                self.register(Register::integer(0, instruction.width, true), Read);
                self.register(Register::integer(2, instruction.width, true), Write);
            }
            Mul | Imul | Div | Idiv if instruction.op_count() == 1 => {
                let size = instruction.width.max(2);
                self.register(Register::integer(0, size, true), ReadWrite);
                if instruction.width != 1 {
                    self.register(
                        Register::integer(2, size, true),
                        if matches!(op, Div | Idiv) {
                            ReadWrite
                        } else {
                            Write
                        },
                    );
                }
            }
            Cmpxchg => self.register(Register::integer(0, instruction.width, true), ReadCondWrite),
            Movsb | Movsw | Movsd | Movsq => {
                let size = instruction.address_width();
                let repeated = instruction.prefix.repeat != 0;
                let index_access = if repeated { ReadCondWrite } else { ReadWrite };
                self.register(Register::integer(6, size, true), index_access);
                self.register(Register::integer(7, size, true), index_access);
                if repeated {
                    self.register(Register::integer(1, size, true), ReadWrite);
                }
                self.memory
                    .push(UsedMemory(if repeated { CondRead } else { Read }));
                self.memory
                    .push(UsedMemory(if repeated { CondWrite } else { Write }));
            }
            Unknown if opaque => {
                // Unmodelled implicit accesses must inhibit C simplifications.
                for id in 0..(if width == 8 { 16 } else { 8 }) {
                    self.register(Register::integer(id, width, true), ReadCondWrite);
                }
                self.memory.push(UsedMemory(ReadCondWrite));
            }
            _ => {}
        }
    }
}

pub(crate) struct InstructionInfoFactory(InstructionInfo);
impl InstructionInfoFactory {
    pub(crate) fn new() -> Self {
        Self(InstructionInfo::default())
    }
    pub(crate) fn info(&mut self, instruction: &Instruction) -> &InstructionInfo {
        self.0.populate(instruction);
        &self.0
    }
}

pub(crate) struct RflagsBits;
impl RflagsBits {
    const CF: u32 = 1;
    const PF: u32 = 1 << 2;
    const AF: u32 = 1 << 4;
    const ZF: u32 = 1 << 6;
    const SF: u32 = 1 << 7;
    pub(crate) const DF: u32 = 1 << 10;
    const OF: u32 = 1 << 11;
    const STATUS: u32 = Self::CF | Self::PF | Self::AF | Self::ZF | Self::SF | Self::OF;
}

impl Instruction {
    pub(crate) fn rflags_read(&self) -> u32 {
        use Mnemonic::*;
        use RflagsBits as F;
        match self.mnemonic {
            Adc | Sbb | Cmc => F::CF,
            Movsb | Movsw | Movsd | Movsq => F::DF,
            Loope | Loopne => F::ZF,
            Pushf => u32::MAX,
            Unknown if self.bit_operation().is_some() => 0,
            Unknown if !self.vector_instruction => u32::MAX,
            _ => match self.condition {
                ConditionCode::None => 0,
                ConditionCode::o | ConditionCode::no => F::OF,
                ConditionCode::b | ConditionCode::ae => F::CF,
                ConditionCode::e | ConditionCode::ne => F::ZF,
                ConditionCode::be | ConditionCode::a => F::CF | F::ZF,
                ConditionCode::s | ConditionCode::ns => F::SF,
                ConditionCode::p | ConditionCode::np => F::PF,
                ConditionCode::l | ConditionCode::ge => F::SF | F::OF,
                ConditionCode::le | ConditionCode::g => F::SF | F::OF | F::ZF,
            },
        }
    }

    pub(crate) fn rflags_modified(&self) -> u32 {
        use Mnemonic::*;
        use RflagsBits as F;
        match self.mnemonic {
            Inc | Dec => F::STATUS & !F::CF,
            Add | Adc | Sub | Sbb | Cmp | Test | And | Or | Xor | Neg | Cmpxchg | Xadd | Mul
            | Imul | Div | Idiv | Sar | Shl | Shr | Shld | Shrd => F::STATUS,
            Rol | Ror => F::CF | F::OF,
            Cld | Std => F::DF,
            Cmc | Stc => F::CF,
            Bt | Btc | Btr | Bts => F::STATUS & !F::ZF,
            Popf | Iret => u32::MAX,
            Unknown if self.bit_operation().is_some() => match self.name {
                "andn" | "blsr" | "blsmsk" | "blsi" | "bzhi" | "bextr" => F::STATUS,
                _ => 0,
            },
            Unknown if !self.vector_instruction => u32::MAX,
            Unknown if is_vector_compare(self) => F::STATUS,
            _ => 0,
        }
    }
}

fn is_vector_compare(instruction: &Instruction) -> bool {
    matches!(
        instruction.name,
        "comiss" | "comisd" | "ucomiss" | "ucomisd"
    ) || instruction.name.starts_with("ktest")
        || instruction.name.starts_with("kortest")
}
