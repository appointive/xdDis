//! Shared machine instructions for the x86 decoder, renderer and lifter.
mod effects;
mod read;
mod registers;
#[path = "render/x86.rs"]
mod render;
mod startup;

pub(crate) use effects::{InstructionInfo, InstructionInfoFactory, OpAccess, RflagsBits};
pub(super) use read::decode;
pub(crate) use read::x86_envelope_length;
pub(crate) use registers::Register;
pub(super) use render::format;
pub(crate) use startup::X64FirstArgument;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SimdLane {
    U8,
    U16,
    U32,
    U64,
    I8,
    I16,
    I32,
    I64,
    F32,
    F64,
}

impl SimdLane {
    pub(crate) fn bytes(self) -> usize {
        match self {
            Self::U8 | Self::I8 => 1,
            Self::U16 | Self::I16 => 2,
            Self::U32 | Self::I32 | Self::F32 => 4,
            Self::U64 | Self::I64 | Self::F64 => 8,
        }
    }

    pub(crate) fn c_name(self) -> &'static str {
        match self {
            Self::U8 => "uint8_t",
            Self::U16 => "uint16_t",
            Self::U32 => "uint32_t",
            Self::U64 => "uint64_t",
            Self::I8 => "int8_t",
            Self::I16 => "int16_t",
            Self::I32 => "int32_t",
            Self::I64 => "int64_t",
            Self::F32 => "float",
            Self::F64 => "double",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConversionForm {
    Packed,
    Scalar,
    FromGpr,
    ToGpr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SimdConversion {
    pub from: SimdLane,
    pub to: SimdLane,
    pub form: ConversionForm,
    pub truncate: bool,
    pub lanes: usize,
}

#[derive(Clone, Copy)]
pub(crate) struct VectorModifiers {
    pub mask: u8,
    pub zeroing: bool,
    pub broadcast: usize,
    pub rounding: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mnemonic {
    Unknown,
    Adc,
    Add,
    And,
    Bswap,
    Bt,
    Btc,
    Btr,
    Bts,
    Call,
    Cbw,
    Cdq,
    Cdqe,
    Clc,
    Cld,
    Cli,
    Cmc,
    Cmp,
    Cmpxchg,
    Cqo,
    Cwd,
    Cwde,
    Dec,
    Div,
    Endbr32,
    Endbr64,
    Enter,
    Hlt,
    Idiv,
    Imul,
    Inc,
    Int,
    Int3,
    Iret,
    Jmp,
    Jcxz,
    Jecxz,
    Jrcxz,
    Lea,
    Leave,
    Loop,
    Loope,
    Loopne,
    Mov,
    Movsb,
    Movsw,
    Movsd,
    Movsq,
    Movsx,
    Movsxd,
    Movzx,
    Mul,
    Neg,
    Nop,
    Not,
    Or,
    Pause,
    Pop,
    Popf,
    Push,
    Pushf,
    Ret,
    Retf,
    Rol,
    Ror,
    Sar,
    Sbb,
    Shl,
    Shr,
    Shld,
    Shrd,
    Stc,
    Std,
    Sti,
    Sub,
    Syscall,
    Sysenter,
    Sysexit,
    Sysret,
    Test,
    Ud2,
    Xadd,
    Xchg,
    Xor,
    Jo,
    Jno,
    Jb,
    Jae,
    Je,
    Jne,
    Jbe,
    Ja,
    Js,
    Jns,
    Jp,
    Jnp,
    Jl,
    Jge,
    Jle,
    Jg,
    Seto,
    Setno,
    Setb,
    Setae,
    Sete,
    Setne,
    Setbe,
    Seta,
    Sets,
    Setns,
    Setp,
    Setnp,
    Setl,
    Setge,
    Setle,
    Setg,
    Cmovo,
    Cmovno,
    Cmovb,
    Cmovae,
    Cmove,
    Cmovne,
    Cmovbe,
    Cmova,
    Cmovs,
    Cmovns,
    Cmovp,
    Cmovnp,
    Cmovl,
    Cmovge,
    Cmovle,
    Cmovg,
}

#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConditionCode {
    None,
    o,
    no,
    b,
    ae,
    e,
    ne,
    be,
    a,
    s,
    ns,
    p,
    np,
    l,
    ge,
    le,
    g,
}

const CONDITIONS: [ConditionCode; 16] = {
    use ConditionCode::*;
    [o, no, b, ae, e, ne, be, a, s, ns, p, np, l, ge, le, g]
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpKind {
    Register,
    Memory,
    NearBranch16,
    NearBranch32,
    NearBranch64,
    FarBranch16,
    FarBranch32,
    Immediate8,
    Immediate16,
    Immediate32,
    Immediate64,
    Immediate8to16,
    Immediate8to32,
    Immediate8to64,
    Immediate32to64,
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Memory {
    base: Register,
    index: Register,
    segment: Register,
    scale: u32,
    displacement: i64,
    width: usize,
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) enum Operand {
    #[default]
    Absent,
    Reg(Register),
    Imm(OpKind, u64),
    Near(u64),
    Far(u16, u32),
    Mem(Memory),
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Prefix {
    lock: bool,
    repeat: u8,
    segment: Register,
    op16: bool,
    address_override: bool,
    rex: u8,
}

#[derive(Debug, Clone)]
pub(crate) struct Instruction {
    ip: u64,
    mode: crate::image::Mode,
    length: usize,
    mnemonic: Mnemonic,
    name: &'static str,
    operands: [Operand; 4],
    count: u8,
    condition: ConditionCode,
    prefix: Prefix,
    width: usize,
    short: bool,
    far: bool,
    mask: u8,
    zeroing: bool,
    broadcast: usize,
    rounding: &'static str,
    conversion: Option<SimdConversion>,
    vector_encoding: bool,
    vector_instruction: bool,
    flow: super::Flow,
}

impl Instruction {
    pub(crate) fn bit_operation(&self) -> Option<&'static str> {
        match self.name {
            "andn" | "blsr" | "blsmsk" | "blsi" | "bzhi" | "bextr" | "pext" | "pdep" | "shlx"
            | "shrx" | "sarx" | "rorx" => Some(self.name),
            _ => None,
        }
    }

    pub(crate) fn ip(&self) -> u64 {
        self.ip
    }
    pub(crate) fn len(&self) -> usize {
        self.length
    }
    pub(crate) fn is_invalid(&self) -> bool {
        self.length == 0
    }
    pub(crate) fn mnemonic(&self) -> Mnemonic {
        self.mnemonic
    }

    pub(crate) fn vector_name(&self) -> Option<&'static str> {
        self.vector_instruction.then_some(self.name)
    }

    pub(crate) fn vector_modifiers(&self) -> VectorModifiers {
        VectorModifiers {
            mask: self.mask,
            zeroing: self.zeroing,
            broadcast: self.broadcast,
            rounding: self.rounding,
        }
    }

    pub(crate) fn simd_conversion(&self) -> Option<SimdConversion> {
        self.conversion
    }

    pub(crate) fn simd_interleave(&self) -> Option<(bool, usize)> {
        Some(match self.vector_name()? {
            "unpcklps" => (false, 4),
            "unpckhps" => (true, 4),
            "unpcklpd" => (false, 8),
            "unpckhpd" => (true, 8),
            _ => return None,
        })
    }

    pub(crate) fn vector_lane(&self) -> Option<SimdLane> {
        use SimdLane::*;
        Some(match self.vector_name()? {
            "addps" | "subps" | "mulps" | "divps" | "sqrtps" | "minps" | "maxps" | "addss"
            | "subss" | "mulss" | "divss" | "sqrtss" | "minss" | "maxss" | "cmpps" | "cmpss"
            | "movaps" | "movups" | "movss" | "broadcastss" => F32,
            "addpd" | "subpd" | "mulpd" | "divpd" | "sqrtpd" | "minpd" | "maxpd" | "addsd"
            | "subsd" | "mulsd" | "divsd" | "sqrtsd" | "minsd" | "maxsd" | "cmppd" | "cmpsd"
            | "movapd" | "movupd" | "movsd" | "broadcastsd" => F64,
            "paddb" | "psubb" | "movdqu8" | "pcmpub" | "pcmpeqb" => U8,
            "paddw" | "psubw" | "pmullw" | "movdqu16" | "pcmpuw" | "pcmpeqw" => U16,
            "paddd" | "psubd" | "pmulld" | "phaddd" | "movdqa32" | "movdqu32" | "pcmpud"
            | "pcmpeqd" | "pbroadcastd" | "pandd" | "pandnd" | "pord" | "pxord" => U32,
            "paddq" | "psubq" | "movdqa64" | "movdqu64" | "pcmpuq" | "pcmpeqq" | "pandq"
            | "pandnq" | "porq" | "pxorq" => U64,
            "pcmpb" | "pcmpgtb" => I8,
            "pcmpw" | "pcmpgtw" => I16,
            "pcmpd" | "pcmpgtd" => I32,
            "pcmpq" | "pcmpgtq" => I64,
            name if name.starts_with("fmadd") || name.starts_with("fmsub") => {
                if name.ends_with("ps") || name.ends_with("ss") {
                    F32
                } else if name.ends_with("pd") || name.ends_with("sd") {
                    F64
                } else {
                    return None;
                }
            }
            _ => return None,
        })
    }

    pub(crate) fn vector_zeroes_upper(&self) -> bool {
        self.vector_encoding
    }
    pub(crate) fn condition_code(&self) -> ConditionCode {
        self.condition
    }
    pub(crate) fn op_count(&self) -> u32 {
        u32::from(self.count)
    }
    pub(crate) fn op_kinds(&self) -> impl DoubleEndedIterator<Item = OpKind> + '_ {
        (0..self.op_count()).map(|i| self.op_kind(i))
    }
    pub(crate) fn op_kind(&self, index: u32) -> OpKind {
        use OpKind::*;
        match self
            .operands
            .get(index as usize)
            .copied()
            .unwrap_or_default()
        {
            Operand::Reg(_) | Operand::Absent => Register,
            Operand::Mem(_) => Memory,
            Operand::Imm(kind, _) => kind,
            Operand::Near(_) if self.mode.is_x86() && self.width == 2 && !self.short => {
                NearBranch16
            }
            Operand::Near(_) if self.mode.bitness() == 64 => NearBranch64,
            Operand::Near(_) => NearBranch32,
            Operand::Far(_, _) if self.width == 2 => FarBranch16,
            Operand::Far(_, _) => FarBranch32,
        }
    }
    pub(crate) fn op_register(&self, index: u32) -> Register {
        match self.operands.get(index as usize) {
            Some(Operand::Reg(reg)) => *reg,
            _ => Register::None,
        }
    }
    pub(crate) fn immediate(&self, index: u32) -> u64 {
        match self.operands.get(index as usize) {
            Some(Operand::Imm(_, value)) => *value,
            _ => 0,
        }
    }
    pub(crate) fn op0_kind(&self) -> OpKind {
        self.op_kind(0)
    }
    pub(crate) fn op1_kind(&self) -> OpKind {
        self.op_kind(1)
    }
    pub(crate) fn op0_register(&self) -> Register {
        self.op_register(0)
    }
    pub(crate) fn op1_register(&self) -> Register {
        self.op_register(1)
    }
    fn memory(&self) -> Memory {
        self.operands
            .iter()
            .find_map(|op| match op {
                Operand::Mem(mem) => Some(*mem),
                _ => None,
            })
            .unwrap_or_default()
    }
    pub(crate) fn memory_base(&self) -> Register {
        self.memory().base
    }
    pub(crate) fn memory_index(&self) -> Register {
        self.memory().index
    }
    pub(crate) fn memory_segment(&self) -> Register {
        self.memory().segment
    }
    pub(crate) fn memory_index_scale(&self) -> u32 {
        self.memory().scale
    }
    pub(crate) fn memory_displacement64(&self) -> u64 {
        if self.is_ip_rel_memory_operand() {
            self.ip_rel_memory_address()
        } else {
            self.memory().displacement as u64
        }
    }
    pub(crate) fn memory_displacement32(&self) -> u32 {
        self.memory_displacement64() as u32
    }
    pub(crate) fn memory_size(&self) -> MemorySize {
        MemorySize(self.memory().width)
    }
    pub(crate) fn is_ip_rel_memory_operand(&self) -> bool {
        matches!(self.memory_base(), Register::EIP | Register::RIP)
    }
    pub(crate) fn ip_rel_memory_address(&self) -> u64 {
        let target = self
            .ip
            .wrapping_add(self.length as u64)
            .wrapping_add_signed(self.memory().displacement);
        if self.memory_base() == Register::EIP {
            u64::from(target as u32)
        } else {
            target
        }
    }
    pub(crate) fn has_lock_prefix(&self) -> bool {
        self.prefix.lock
    }
    pub(crate) fn has_rep_prefix(&self) -> bool {
        self.prefix.repeat == 0xf3
    }
    pub(crate) fn has_repne_prefix(&self) -> bool {
        self.prefix.repeat == 0xf2
    }
    pub(crate) fn stack_pointer_increment(&self) -> i32 {
        let width = self.width as i32;
        match self.mnemonic {
            Mnemonic::Push => -width,
            Mnemonic::Pop => width,
            _ => 0,
        }
    }
    pub(crate) fn operand_width(&self) -> usize {
        self.width
    }
    pub(crate) fn is_near_indirect_jump64(&self) -> bool {
        self.mnemonic == Mnemonic::Jmp
            && !self.far
            && self.width == 8
            && matches!(self.op0_kind(), OpKind::Memory | OpKind::Register)
    }
    pub(super) fn flow(&self) -> super::Flow {
        self.flow
    }
}

pub(crate) struct MemorySize(usize);

impl MemorySize {
    pub(crate) fn size(&self) -> usize {
        self.0
    }
}

// Internal compatibility entry point used when the lifter needs machine operands.
pub(crate) struct Decoder<'a> {
    mode: crate::image::Mode,
    bytes: &'a [u8],
    ip: u64,
}

pub(crate) struct DecoderOptions;

impl DecoderOptions {
    pub(crate) const NONE: Self = Self;
}

impl<'a> Decoder<'a> {
    pub(crate) fn with_ip(bitness: u32, bytes: &'a [u8], ip: u64, _: DecoderOptions) -> Self {
        let mode = if bitness == 64 {
            crate::image::Mode::X64
        } else {
            crate::image::Mode::X86
        };
        Self { mode, bytes, ip }
    }

    pub(crate) fn decode(&self) -> Instruction {
        decode(self.mode, self.bytes, self.ip).unwrap_or_else(|| read::empty(self.mode, self.ip))
    }
}
