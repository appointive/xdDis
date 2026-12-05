use super::{Flow, Instruction};
use crate::image::Mode;

pub(super) mod arm64;
pub(crate) mod arm64_float;
pub(crate) mod arm64_values;
pub(crate) mod arm64_vector;
mod ebpf;
pub(in crate::decode) mod loongarch;
pub(crate) mod riscv;

pub(crate) struct MemoryReferences {
    mode: Mode,
    previous: Option<(u64, u32)>,
    loongarch: loongarch::AddressTracker,
    ebpf: ebpf::AddressTracker,
}

impl MemoryReferences {
    pub(crate) fn new(mode: Mode) -> Self {
        Self {
            mode,
            previous: None,
            loongarch: loongarch::AddressTracker::default(),
            ebpf: ebpf::AddressTracker::default(),
        }
    }

    pub(crate) fn target(&mut self, instruction: &Instruction) -> Option<u64> {
        if self.mode == Mode::Ebpf {
            return self.ebpf.target(instruction);
        }
        let word = instruction
            .bytes
            .as_slice()
            .try_into()
            .ok()
            .map(u32::from_le_bytes);
        let previous = std::mem::replace(
            &mut self.previous,
            word.map(|word| (instruction.address, word)),
        );
        let word = word?;
        if self.mode == Mode::LoongArch64 {
            return self
                .loongarch
                .target(instruction.address, word, instruction.flow);
        }
        let (address, previous) = previous?;
        match self.mode {
            Mode::Arm64 => arm64::paired_memory_target(address, previous, word),
            Mode::RiscV32 | Mode::RiscV64 => {
                riscv::paired_memory_target(self.mode, address, previous, word)
            }
            _ => None,
        }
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
