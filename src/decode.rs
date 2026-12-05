use crate::image::Mode;
use serde::{Deserialize, Serialize};
use std::fmt;
use x86::{Mnemonic, OpKind, Register};

mod builtin;
mod native;
mod render;
pub(crate) mod x86;
pub(crate) use builtin::ebpf_lddw_hint;
pub(crate) use native::arm64::{
    Arm64AddressTracker, elf_plt_slot as arm64_elf_plt_slot, memory_target as arm64_memory_target,
    unsigned_guard as arm64_unsigned_guard,
};
pub(crate) use native::arm64_float;
pub(crate) use native::arm64_values;
pub(crate) use native::arm64_vector;
pub(crate) use native::riscv;
pub(crate) use render::riscv::gpr as riscv_gpr;
pub(crate) use x86::x86_envelope_length;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Syntax {
    #[default]
    Intel,
    Att,
}

impl Syntax {
    pub fn supported_by(self, mode: Mode) -> bool {
        mode.is_x86() || matches!(self, Self::Intel)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Flow {
    Next,
    Call { target: Option<u64> },
    Jump { target: Option<u64> },
    Conditional { target: u64 },
    Return,
    Stop,
}

impl Flow {
    pub fn target(self) -> Option<u64> {
        match self {
            Self::Call { target } | Self::Jump { target } => target,
            Self::Conditional { target } => Some(target),
            _ => None,
        }
    }

    pub(crate) fn continues_block(self) -> bool {
        matches!(self, Self::Next | Self::Call { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instruction {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub text: String,
    pub flow: Flow,
    pub memory_target: Option<u64>,
}

impl Instruction {
    pub fn end(&self) -> u64 {
        self.address + self.bytes.len() as u64
    }

    pub(crate) fn fallthrough(&self, mode: Mode) -> u64 {
        mode.wrap_address(self.end())
    }
}

pub struct Disassembler {
    mode: Mode,
    syntax: Syntax,
}

impl Disassembler {
    pub fn new(mode: Mode, syntax: Syntax) -> Self {
        Self { mode, syntax }
    }

    pub(crate) fn supports_image(&self, mode: Mode) -> bool {
        self.mode == mode && self.syntax.supported_by(mode)
    }

    pub fn decode(
        &mut self,
        bytes: &[u8],
        address: u64,
    ) -> Result<Instruction, InvalidInstruction> {
        if self.mode.is_x86() {
            return decode_x86(self.mode, self.syntax, bytes, address);
        }
        builtin::decode(self.mode, self.syntax, bytes, address)
            .ok_or(InvalidInstruction { address })
    }
}

fn decode_x86(
    mode: Mode,
    syntax: Syntax,
    bytes: &[u8],
    address: u64,
) -> Result<Instruction, InvalidInstruction> {
    let instruction = x86::decode(mode, bytes, address).ok_or(InvalidInstruction { address })?;
    let explicit_memory = instruction.op_kinds().any(|kind| kind == OpKind::Memory);
    let memory_target = if explicit_memory
        && (instruction.mnemonic() == Mnemonic::Lea
            || !matches!(instruction.memory_segment(), Register::FS | Register::GS))
    {
        if instruction.is_ip_rel_memory_operand() {
            Some(instruction.ip_rel_memory_address())
        } else if instruction.memory_base() == Register::None
            && instruction.memory_index() == Register::None
        {
            Some(instruction.memory_displacement64())
        } else {
            None
        }
    } else {
        None
    };

    Ok(Instruction {
        address,
        bytes: bytes[..instruction.len()].to_vec(),
        text: x86::format(&instruction, syntax),
        flow: instruction.flow(),
        memory_target,
    })
}

pub(crate) fn x86_import_operand(instruction: &Instruction, mode: Mode) -> Option<u64> {
    let slot = instruction.memory_target?;
    if !matches!(
        instruction.flow,
        Flow::Call { target: None } | Flow::Jump { target: None }
    ) {
        return None;
    }
    let machine = x86::decode(mode, &instruction.bytes, instruction.address)?;
    (matches!(machine.mnemonic(), Mnemonic::Call | Mnemonic::Jmp)
        && machine.op0_kind() == OpKind::Memory
        && machine.memory_size().size() * 8 == mode.bitness() as usize)
        .then_some(slot)
}

pub(crate) fn x64_thunk_slot(
    decoder: &mut Disassembler,
    mut entry: u64,
    mut bytes: &[u8],
) -> Option<u64> {
    if let Some(tail) = bytes.strip_prefix(&[0xf3, 0x0f, 0x1e, 0xfa]) {
        entry = entry.checked_add(4)?;
        bytes = tail;
    }
    let instruction = decoder.decode(bytes, entry).ok()?;
    if instruction.flow != (Flow::Jump { target: None }) {
        return None;
    }
    x86_import_operand(&instruction, Mode::X64)
}

#[derive(Clone, Copy)]
pub(crate) enum AddressOrigin {
    Address(u64),
    Load(u64),
    IndexedLoad {
        table: u64,
        instruction: u64,
        register: u8,
        index: PointerIndex,
        entry_value: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PointerIndex {
    Uxtw,
    Lsl,
    Sxtw,
    Sxtx,
}

pub(crate) use native::MemoryReferences;

pub(crate) fn paired_transfer(
    mode: Mode,
    previous: &Instruction,
    current: &Instruction,
) -> Option<Flow> {
    native::paired_transfer(mode, previous, current)
}

#[derive(Debug)]
pub struct InvalidInstruction {
    pub address: u64,
}

impl fmt::Display for InvalidInstruction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "invalid, truncated, or unsupported instruction at {:#x}",
            self.address
        )
    }
}

impl std::error::Error for InvalidInstruction {}
