use super::{Registers, mask_bits};
use crate::decode::x86::{ConditionCode, Instruction};

pub(in crate::decompile::lift) struct MaskTest {
    pub address: u64,
    pub writes: u32,
    bits: u32,
    left: u8,
    right: u8,
    or: bool,
}

impl MaskTest {
    pub fn new(instruction: &Instruction, registers: &mut Registers) -> Option<Self> {
        let name = instruction.vector_name()?;
        let (or, suffix) = if let Some(suffix) = name.strip_prefix("kortest") {
            (true, suffix)
        } else {
            (false, name.strip_prefix("ktest")?)
        };
        let bits = mask_bits(suffix)?;
        let left = instruction.op0_register().opmask_index()?;
        let right = instruction.op1_register().opmask_index()?;
        registers.masks |= (1 << left) | (1 << right);
        Some(Self {
            address: instruction.ip(),
            writes: instruction.rflags_modified(),
            bits,
            left,
            right,
            or,
        })
    }

    pub fn expression(&self) -> String {
        let op = if self.or { "ortest" } else { "test" };
        format!(
            "__mask_{op}{}(__k{}, __k{});",
            self.bits, self.left, self.right
        )
    }

    pub fn condition(&self, condition: ConditionCode) -> Option<String> {
        let (a, b, w) = (self.left, self.right, self.bits);
        let selected = if a == b {
            format!("(uint{w}_t)__k{a}")
        } else {
            let op = if self.or { "|" } else { "&" };
            format!("(uint{w}_t)(__k{a} {op} __k{b})")
        };
        let zf = format!("{selected} == 0");
        let nz = format!("{selected} != 0");
        let (cf, nc) = if self.or {
            let all = u64::MAX >> (64 - w);
            (
                format!("{selected} == {all:#x}"),
                format!("{selected} != {all:#x}"),
            )
        } else {
            let excluded = format!("(uint{w}_t)(~__k{a} & __k{b})");
            (format!("{excluded} == 0"), format!("{excluded} != 0"))
        };
        Some(match condition {
            ConditionCode::e => zf,
            ConditionCode::ne => nz,
            ConditionCode::b => cf,
            ConditionCode::ae => nc,
            ConditionCode::be => format!("({cf} || {zf})"),
            ConditionCode::a => format!("({nc} && {nz})"),
            _ => return None,
        })
    }
}
