use super::render::{immediate, signed_immediate};
use super::{Flow, Instruction, Syntax};
use crate::image::Mode;

mod arm64;
mod ebpf;
mod loongarch;
mod riscv;

pub(crate) use ebpf::ebpf_lddw_hint;

struct Decoded {
    length: usize,
    text: String,
    flow: Flow,
    memory_target: Option<u64>,
}

impl Decoded {
    fn new(length: usize, text: impl Into<String>, flow: Flow) -> Self {
        Self {
            length,
            text: text.into(),
            flow,
            memory_target: None,
        }
    }

    fn memory(mut self, target: Option<u64>) -> Self {
        self.memory_target = target;
        self
    }
}

pub(super) fn decode(
    mode: Mode,
    syntax: Syntax,
    bytes: &[u8],
    address: u64,
) -> Option<Instruction> {
    if address % mode.instruction_alignment() != 0 || matches!(syntax, Syntax::Att) {
        return None;
    }
    let decoded = match mode {
        Mode::X86 | Mode::X64 => return None,
        Mode::Arm64 => arm64::decode(bytes, address),
        Mode::RiscV32 | Mode::RiscV64 => riscv::decode(mode, bytes, address),
        Mode::LoongArch64 => loongarch::decode(bytes, address),
        Mode::Ebpf => ebpf::decode(bytes, address),
    }?;
    address.checked_add(decoded.length as u64)?;
    Some(Instruction {
        address,
        bytes: bytes.get(..decoded.length)?.to_vec(),
        text: decoded.text,
        flow: decoded.flow,
        memory_target: decoded.memory_target,
    })
}

fn bits(word: u32, start: u32, width: u32) -> u32 {
    (word >> start) & ((1 << width) - 1)
}

fn signed(value: u32, width: u32) -> i32 {
    ((value << (32 - width)) as i32) >> (32 - width)
}
