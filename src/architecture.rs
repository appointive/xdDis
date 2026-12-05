use object::Architecture;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    #[serde(rename = "x86")]
    X86,
    #[serde(rename = "x86_64")]
    X64,
    #[serde(rename = "aarch64")]
    Arm64,
    #[serde(rename = "riscv32")]
    RiscV32,
    #[serde(rename = "riscv64")]
    RiscV64,
    #[serde(rename = "loongarch64")]
    LoongArch64,
    #[serde(rename = "ebpf")]
    Ebpf,
}

impl Mode {
    pub fn bitness(self) -> u32 {
        match self {
            Self::X86 | Self::RiscV32 => 32,
            Self::X64 | Self::Arm64 | Self::RiscV64 | Self::LoongArch64 | Self::Ebpf => 64,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X64 => "x86-64",
            Self::Arm64 => "AArch64",
            Self::RiscV32 => "RISC-V 32",
            Self::RiscV64 => "RISC-V 64",
            Self::LoongArch64 => "LoongArch64",
            Self::Ebpf => "eBPF",
        }
    }

    pub fn is_x86(self) -> bool {
        matches!(self, Self::X86 | Self::X64)
    }

    pub(crate) fn is_riscv(self) -> bool {
        matches!(self, Self::RiscV32 | Self::RiscV64)
    }

    pub fn supports_pseudocode(self) -> bool {
        self.is_x86() || self.is_riscv() || self == Self::Arm64
    }

    pub(crate) fn instruction_alignment(self) -> u64 {
        match self {
            Self::X86 | Self::X64 => 1,
            Self::Arm64 | Self::LoongArch64 => 4,
            Self::Ebpf => 8,
            Self::RiscV32 | Self::RiscV64 => 2,
        }
    }

    pub(crate) fn wrap_address(self, address: u64) -> u64 {
        if self.bitness() == 32 {
            u64::from(address as u32)
        } else {
            address
        }
    }

    pub(crate) fn from_object(architecture: Architecture) -> Option<Self> {
        match architecture {
            Architecture::I386 => Some(Self::X86),
            Architecture::X86_64 => Some(Self::X64),
            Architecture::Aarch64 => Some(Self::Arm64),
            Architecture::Riscv32 => Some(Self::RiscV32),
            Architecture::Riscv64 => Some(Self::RiscV64),
            Architecture::LoongArch64 => Some(Self::LoongArch64),
            Architecture::Bpf => Some(Self::Ebpf),
            _ => None,
        }
    }

    pub(crate) fn object_architecture(self) -> Architecture {
        match self {
            Self::X86 => Architecture::I386,
            Self::X64 => Architecture::X86_64,
            Self::Arm64 => Architecture::Aarch64,
            Self::RiscV32 => Architecture::Riscv32,
            Self::RiscV64 => Architecture::Riscv64,
            Self::LoongArch64 => Architecture::LoongArch64,
            Self::Ebpf => Architecture::Bpf,
        }
    }
}
