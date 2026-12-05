use super::{Mode, Operand, Site, cast, machine, operand, signed, unsigned};
use crate::{
    analysis::{Analysis, Block, EdgeKind, ReferenceKind},
    decode::{
        Flow,
        x86::{ConditionCode, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, Register},
    },
};
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry};

#[derive(Clone, PartialEq, Eq)]
struct Operands {
    bits: u32,
    lhs: String,
    rhs: String,
    test: bool,
    inline_safe: bool,
    register_only: bool,
    // Keep subregisters in the identity. AL and AH share a clobber mask but differ at a join.
    registers: [Register; 2],
    lhs_signed: Option<String>,
    rhs_signed: Option<String>,
}

#[derive(Clone)]
pub(in crate::decompile) struct Comparison {
    pub(super) address: Option<u64>,
    pub(super) writes: u32,
    available: u32,
    operands: Operands,
}

impl Comparison {
    pub(super) fn from_instruction(
        instruction: &Instruction,
        mode: Mode,
        site: Site<'_>,
    ) -> Option<Self> {
        let lhs = operand(instruction, 0, mode, site)?;
        let rhs = operand(instruction, 1, mode, site)?;
        let writes = instruction.rflags_modified();
        Some(Self {
            address: Some(instruction.ip()),
            writes,
            available: writes,
            operands: Operands {
                bits: lhs.bits()?,
                lhs: lhs.read(mode),
                rhs: rhs.read(mode),
                test: instruction.mnemonic() == Mnemonic::Test,
                inline_safe: !matches!(lhs, Operand::Memory(..))
                    && !matches!(rhs, Operand::Memory(..)),
                register_only: matches!(lhs, Operand::Register(..) | Operand::Immediate(..))
                    && matches!(rhs, Operand::Register(..) | Operand::Immediate(..)),
                registers: [instruction.op0_register(), instruction.op1_register()],
                lhs_signed: lhs.signed_name(),
                rhs_signed: rhs.signed_name(),
            },
        })
    }

    pub(super) fn inline_safe(&self) -> bool {
        self.operands.inline_safe
    }

    pub(super) fn expression(&self) -> String {
        let Operands {
            bits,
            lhs,
            rhs,
            test,
            ..
        } = &self.operands;
        let op = if *test { "test" } else { "cmp" };
        format!("__{op}{bits}({lhs}, {rhs});")
    }

    pub(super) fn condition(&self, code: ConditionCode, consume_compare: bool) -> Option<String> {
        use ConditionCode as C;
        let required = code.required_flags();
        if required == 0
            || self.available & required != required
            || !self.inline_safe() && !consume_compare
        {
            return None;
        }
        let Operands {
            bits,
            lhs,
            rhs,
            test,
            lhs_signed,
            rhs_signed,
            ..
        } = &self.operands;
        if *test {
            let expression = if lhs == rhs {
                lhs.clone()
            } else {
                format!("({lhs} & {rhs})")
            };
            let result = match code {
                C::e => format!("{expression} == 0"),
                C::ne => format!("{expression} != 0"),
                C::s | C::l => format!("{} < 0", cast(signed(*bits), &expression)),
                C::ns | C::ge => format!("{} >= 0", cast(signed(*bits), &expression)),
                _ => return None,
            };
            return Some(result);
        }
        let (op, signed_comparison) = match code {
            C::e => ("==", false),
            C::ne => ("!=", false),
            C::b => ("<", false),
            C::be => ("<=", false),
            C::a => (">", false),
            C::ae => (">=", false),
            C::l => ("<", true),
            C::le => ("<=", true),
            C::g => (">", true),
            C::ge => (">=", true),
            _ => return None,
        };
        let ty = if signed_comparison {
            signed(*bits)
        } else {
            unsigned(*bits)
        };
        let left = if signed_comparison {
            lhs_signed.clone()
        } else {
            None
        }
        .unwrap_or_else(|| cast(ty, lhs));
        let right = if signed_comparison {
            rhs_signed.clone().or_else(|| {
                (lhs_signed.is_some() && rhs.bytes().all(|byte| byte.is_ascii_digit()))
                    .then(|| rhs.clone())
            })
        } else {
            None
        }
        .unwrap_or_else(|| cast(ty, rhs));
        Some(format!("{left} {op} {right}"))
    }
}

#[derive(Default)]
pub(super) struct Effects {
    read_flags: u32,
    written_flags: u32,
    written_registers: u16,
}

fn register_bit(register: Register) -> u16 {
    if register.is_gpr() {
        1 << register.number()
    } else {
        0
    }
}

impl Effects {
    pub(super) fn tracked(instruction: &Instruction, flow: Flow) -> bool {
        !matches!(
            flow,
            Flow::Call { .. } | Flow::Return | Flow::Stop | Flow::Jump { target: None }
        ) && instruction.mnemonic() != Mnemonic::Hlt
            && !instruction.has_lock_prefix()
            && !instruction.has_rep_prefix()
            && !instruction.has_repne_prefix()
            && (instruction.mnemonic() != Mnemonic::Unknown
                || instruction.bit_operation().is_some())
    }

    pub(super) fn from_instruction(
        instruction: &Instruction,
        flow: Flow,
        info: &mut InstructionInfoFactory,
    ) -> Option<Self> {
        if !Self::tracked(instruction, flow) {
            return None;
        }
        let writes = |access| {
            matches!(
                access,
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            )
        };
        let accesses = info.info(instruction);
        // A debug-described register value can also have a named stack home.
        if accesses
            .used_memory()
            .iter()
            .any(|used| writes(used.access()))
        {
            return None;
        }
        let written_registers = accesses
            .used_registers()
            .iter()
            .filter(|used| writes(used.access()))
            .fold(0, |mask, used| mask | register_bit(used.register()));
        Some(Self {
            read_flags: instruction.rflags_read(),
            written_flags: instruction.rflags_modified(),
            written_registers,
        })
    }

    fn add(&mut self, other: Self) {
        self.read_flags |= other.read_flags;
        self.written_flags |= other.written_flags;
        self.written_registers |= other.written_registers;
    }

    pub(super) fn apply(&self, mut comparison: Comparison) -> Option<Comparison> {
        if !comparison.operands.register_only
            || comparison
                .operands
                .registers
                .iter()
                .any(|&register| register_bit(register) & self.written_registers != 0)
        {
            return None;
        }
        if self.read_flags & comparison.available != 0 {
            // A previous consumer may still need the original compare instruction.
            comparison.address = None;
        }
        comparison.available &= !self.written_flags;
        (comparison.available != 0).then_some(comparison)
    }
}

enum Transfer {
    Clear,
    Produce(Box<Comparison>),
    Preserve(Effects),
}

impl Transfer {
    fn for_block(
        report: &Analysis,
        block: &Block,
        mode: Mode,
        recovery: &super::Recovery,
        info: &mut InstructionInfoFactory,
    ) -> Self {
        if report.issues.contains_key(&block.address) {
            return Self::Clear;
        }
        let mut tail = Effects::default();
        for decoded in report.block_instructions(block).rev() {
            let instruction = machine(mode, decoded);
            let site = recovery.site(decoded.address);
            if site.frame_operation() {
                return Self::Clear;
            }
            if matches!(instruction.mnemonic(), Mnemonic::Cmp | Mnemonic::Test) {
                return Comparison::from_instruction(&instruction, mode, site)
                    .filter(|_| Effects::tracked(&instruction, decoded.flow))
                    .and_then(|comparison| tail.apply(comparison))
                    .map_or(Self::Clear, |mut comparison| {
                        comparison.address = None;
                        Self::Produce(Box::new(comparison))
                    });
            }
            let Some(effects) = Effects::from_instruction(&instruction, decoded.flow, info) else {
                return Self::Clear;
            };
            tail.add(effects);
        }
        Self::Preserve(tail)
    }

    fn outgoing(&self, incoming: Option<&Comparison>) -> Option<Comparison> {
        match self {
            Self::Clear => None,
            Self::Produce(comparison) => Some((**comparison).clone()),
            Self::Preserve(effects) => effects.apply(incoming?.clone()),
        }
    }
}

pub(in crate::decompile) fn incoming_comparisons(
    report: &Analysis,
    mode: Mode,
    entry: u64,
    reachable: &BTreeSet<u64>,
    recovery: &super::Recovery,
) -> BTreeMap<u64, Comparison> {
    if reachable.len() < 2 {
        return BTreeMap::new();
    }
    let mut info = InstructionInfoFactory::new();
    let transfers: BTreeMap<_, _> = reachable
        .iter()
        .map(|&address| {
            (
                address,
                Transfer::for_block(report, &report.blocks[&address], mode, recovery, &mut info),
            )
        })
        .collect();
    let barriers: BTreeSet<_> = reachable
        .iter()
        .copied()
        .filter(|&address| {
            address == entry
                || report.issues.contains_key(&address)
                || has_external_predecessor(report, address, reachable)
        })
        .collect();

    // An absent entry has not been reached. A present None is a proven unknown input.
    let mut incoming = BTreeMap::from([(entry, None)]);
    let mut pending = VecDeque::from([entry]);
    let mut queued = BTreeSet::from([entry]);
    while let Some(address) = pending.pop_front() {
        queued.remove(&address);
        let outgoing = transfers[&address].outgoing(incoming[&address].as_ref());
        for edge in &report.blocks[&address].successors {
            if !reachable.contains(&edge.target) {
                continue;
            }
            let comparison = if matches!(edge.kind, EdgeKind::Case | EdgeKind::Recovery)
                || barriers.contains(&edge.target)
            {
                None
            } else {
                outgoing.as_ref()
            };
            let changed = match incoming.entry(edge.target) {
                Entry::Vacant(slot) => {
                    slot.insert(comparison.cloned());
                    true
                }
                Entry::Occupied(mut slot) => meet(slot.get_mut(), comparison),
            };
            if changed && queued.insert(edge.target) {
                pending.push_back(edge.target);
            }
        }
    }
    incoming
        .into_iter()
        .filter_map(|(address, comparison)| Some((address, comparison?)))
        .collect()
}

fn meet(current: &mut Option<Comparison>, incoming: Option<&Comparison>) -> bool {
    let Some(previous) = current.as_mut() else {
        return false;
    };
    let common = incoming
        .filter(|incoming| previous.operands == incoming.operands)
        .map_or(0, |incoming| previous.available & incoming.available);
    if common == previous.available {
        return false;
    }
    previous.available = common;
    if common == 0 {
        *current = None;
    }
    true
}

fn has_external_predecessor(report: &Analysis, address: u64, reachable: &BTreeSet<u64>) -> bool {
    // The block ending here can enter by fallthrough, which has no cross-reference.
    report
        .blocks
        .range(..address)
        .next_back()
        .is_some_and(|(&source, block)| {
            block.end == address
                && !reachable.contains(&source)
                && block.successors.iter().any(|edge| edge.target == address)
        })
        || report.references_to(address).iter().any(|reference| {
            matches!(reference.kind, ReferenceKind::Call | ReferenceKind::Branch)
                && report
                    .blocks
                    .range(..=reference.source)
                    .next_back()
                    .is_none_or(|(&source, block)| {
                        reference.source >= block.end || !reachable.contains(&source)
                    })
        })
}
