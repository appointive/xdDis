use super::{Flow, Instruction};
use crate::image::Mode;

pub(super) mod arm64;
pub(super) mod riscv;
pub(super) fn paired_memory_target(
    mode: Mode,
    (address, previous): (u64, u32),
    word: u32,
) -> Option<u64> {
    match mode {
        Mode::Arm64 => arm64::paired_memory_target(address, previous, word),
        Mode::RiscV32 | Mode::RiscV64 => riscv::paired_memory_target(mode, address, previous, word),
        Mode::X86 | Mode::X64 | Mode::LoongArch64 | Mode::Ebpf => None,
    }
}

pub(super) fn paired_transfer(
    mode: Mode,
    previous: &Instruction,
    current: &Instruction,
) -> Option<Flow> {
    if !matches!(mode, Mode::RiscV32 | Mode::RiscV64)
        || previous.end() != current.address
        || !matches!(
            current.flow,
            Flow::Call { target: None } | Flow::Jump { target: None } | Flow::Return
        )
    {
        return None;
    }
    let first = u32::from_le_bytes(previous.bytes.as_slice().try_into().ok()?);
    let second = u32::from_le_bytes(current.bytes.as_slice().try_into().ok()?);
    riscv::paired_transfer(mode, previous.address, first, second)
}

fn bits(word: u32, start: u32, count: u32) -> u32 {
    (word >> start) & ((1 << count) - 1)
}

fn signed(value: u32, bits: u32) -> i64 {
    i64::from(((value << (32 - bits)) as i32) >> (32 - bits))
}
