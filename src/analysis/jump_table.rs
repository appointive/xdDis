use super::{Analysis, Block, EdgeKind, JumpTable, SwitchGuard, SwitchNormalization};
use crate::decode::x86::{Decoder, DecoderOptions, Instruction as X86, Mnemonic, OpKind, Register};
use crate::{
    decode::{Flow, Instruction},
    image::Image,
};
use std::collections::{BTreeMap, BTreeSet};

const MAX_CASES: usize = 256;

pub(super) struct Candidate {
    pub dispatch: u64,
    pub guard_block: u64,
    pub jump: u64,
    pub table: JumpTable,
}

pub(super) fn find(
    image: &Image<'_>,
    report: &Analysis,
    case_entries: &BTreeSet<u64>,
) -> Vec<Candidate> {
    let dispatches: Vec<_> = report
        .blocks
        .values()
        .filter(|block| {
            (1..=5).contains(&block.instruction_count)
                && !report.functions.contains_key(&block.address)
                && !case_entries.contains(&block.address)
                && report
                    .block_instructions(block)
                    .next_back()
                    .is_some_and(|instruction| {
                        matches!(instruction.flow, Flow::Jump { target: None })
                    })
        })
        .collect();
    if dispatches.is_empty() {
        return Vec::new();
    }
    // Track known incoming blocks only for plausible dispatches.
    let mut incoming: BTreeMap<_, Option<u64>> = dispatches
        .iter()
        .map(|block| (block.address, None))
        .collect();
    let mut shared = BTreeSet::new();
    for block in report.blocks.values() {
        for edge in &block.successors {
            if let Some(source) = incoming.get_mut(&edge.target) {
                if source.is_some_and(|source| source != block.address) {
                    shared.insert(edge.target);
                }
                *source = Some(block.address);
            }
        }
    }
    dispatches
        .into_iter()
        .filter_map(|dispatch| {
            if shared.contains(&dispatch.address) {
                return None;
            }
            let guard = report.blocks.get(&incoming[&dispatch.address]?)?;
            recover(image, report, guard, dispatch, case_entries)
        })
        .collect()
}

fn recover(
    image: &Image<'_>,
    report: &Analysis,
    guard: &Block,
    dispatch: &Block,
    case_entries: &BTreeSet<u64>,
) -> Option<Candidate> {
    let default_target = guard
        .successors
        .iter()
        .find(|edge| edge.kind == EdgeKind::Taken)?
        .target;
    if guard.end != dispatch.address
        || default_target == dispatch.address
        || !guard
            .successors
            .iter()
            .any(|edge| edge.kind == EdgeKind::NotTaken && edge.target == dispatch.address)
    {
        return None;
    }
    let mut guard_ops = report.block_instructions(guard).rev();
    let branch = decode(guard_ops.next()?);
    let compare = decode(guard_ops.next()?);
    if case_entries.contains(&branch.ip())
        || compare.mnemonic() != Mnemonic::Cmp
        || compare.op0_kind() != OpKind::Register
        || !plain(&compare)
        || !matches!(
            compare.op1_kind(),
            OpKind::Immediate8to32
                | OpKind::Immediate8to64
                | OpKind::Immediate32
                | OpKind::Immediate32to64
        )
    {
        return None;
    }
    let index = compare.op0_register();
    if !index.is_gpr32() && !index.is_gpr64() {
        return None;
    }
    let bound = usize::try_from(compare.immediate(1)).ok()?;
    let count = match branch.mnemonic() {
        Mnemonic::Ja => bound.checked_add(1)?,
        Mnemonic::Jae => bound,
        _ => return None,
    };
    if !(2..=MAX_CASES).contains(&count) {
        return None;
    }
    let instructions: Vec<_> = report.block_instructions(dispatch).map(decode).collect();
    if instructions.iter().any(|instruction| !plain(instruction)) {
        return None;
    }
    let (jump, body) = instructions.split_last()?;
    if jump.mnemonic() != Mnemonic::Jmp {
        return None;
    }
    let before_compare = guard_ops.next().map(decode);
    let zeroed_before_guard = before_compare.as_ref().is_some_and(|instruction| {
        matches!(
            instruction.mnemonic(),
            Mnemonic::Mov | Mnemonic::Lea | Mnemonic::Sub | Mnemonic::Add
        ) && instruction.op0_kind() == OpKind::Register
            && instruction.op0_register() == index
    });
    let (address, encoding) = if jump.is_near_indirect_jump64()
        && jump.op0_kind() == OpKind::Memory
        && jump.memory_base() == Register::None
        && jump.memory_index_scale() == 8
        && jump.memory_index().is_gpr64()
        && safe_segment(jump)
    {
        let jump_index = jump.memory_index();
        check_setup(body, index, jump_index, None, zeroed_before_guard)?;
        (jump.memory_displacement64(), Encoding::Absolute)
    } else {
        let [setup @ .., load, add] = body else {
            return None;
        };
        let destination = jump.op0_register();
        if jump.op0_kind() != OpKind::Register
            || !destination.is_gpr64()
            || add.mnemonic() != Mnemonic::Add
            || add.op0_register() != destination
            || add.op1_kind() != OpKind::Register
            || load.op0_kind() != OpKind::Register
            || load.op1_kind() != OpKind::Memory
            || load.memory_index_scale() != 4
            || !safe_segment(load)
        {
            return None;
        }
        let base = add.op1_register();
        let table_index = load.memory_index();
        if !base.is_gpr64()
            || base == destination
            || base == table_index
            || load.memory_base() != base
            || !table_index.is_gpr64()
        {
            return None;
        }
        let origin = check_setup(setup, index, table_index, Some(base), zeroed_before_guard)?;
        let address = origin.checked_add_signed(load.memory_displacement64() as i64)?;
        let register = load.op0_register();
        let encoding = match load.mnemonic() {
            Mnemonic::Movsxd if register == destination => Encoding::SignedRelative(origin),
            Mnemonic::Mov if register.is_gpr32() && register.full_register() == destination => {
                Encoding::UnsignedRelative(origin)
            }
            _ => return None,
        };
        (address, encoding)
    };
    let size = count * encoding.width();
    let end = address.checked_add(size as u64)?;
    let bytes = image.file_data_at(address, size)?;
    // Executable sections can contain embedded data. A table must not conflict
    // with any already decoded instruction.
    if report
        .instructions
        .range(..end)
        .next_back()
        .is_some_and(|(_, instruction)| instruction.end() > address)
    {
        return None;
    }
    let case_targets = bytes
        .chunks_exact(encoding.width())
        .map(|entry| {
            let target = encoding.target(entry)?;
            if (address..end).contains(&target)
                || report
                    .instructions
                    .range(..target)
                    .next_back()
                    .is_some_and(|(_, instruction)| instruction.end() > target)
                || report.issues.contains_key(&target)
            {
                return None;
            }
            let bytes = image.code_at(target)?;
            (!Decoder::with_ip(64, bytes, target, DecoderOptions::NONE)
                .decode()
                .is_invalid())
            .then_some(target)
        })
        .collect::<Option<Vec<_>>>()?;
    Some(Candidate {
        dispatch: dispatch.address,
        guard_block: guard.address,
        jump: jump.ip(),
        table: JumpTable {
            address,
            default_target,
            case_targets,
            selector: None,
            guard: Some(SwitchGuard {
                block: guard.address,
                dispatch: dispatch.address,
                compare: compare.ip(),
                register: index,
                normalization: before_compare
                    .as_ref()
                    .and_then(|instruction| normalization(instruction, index)),
            }),
        },
    })
}

fn normalization(instruction: &X86, destination: Register) -> Option<SwitchNormalization> {
    if !plain(instruction)
        || instruction.op0_kind() != OpKind::Register
        || instruction.op0_register() != destination
    {
        return None;
    }
    let (source, first) = match instruction.mnemonic() {
        Mnemonic::Sub | Mnemonic::Add
            if matches!(
                instruction.op1_kind(),
                OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32
                    | OpKind::Immediate32to64
            ) =>
        {
            let immediate = instruction.immediate(1);
            let first = if instruction.mnemonic() == Mnemonic::Sub {
                immediate
            } else {
                0_u64.wrapping_sub(immediate)
            };
            (destination, first)
        }
        Mnemonic::Lea if instruction.memory_index() == Register::None => {
            let base = instruction.memory_base();
            let source = if destination.is_gpr32() && base.is_gpr() {
                base.full_register32()
            } else if destination.is_gpr64() && base.is_gpr64() {
                base
            } else {
                return None;
            };
            (
                source,
                0_u64.wrapping_sub(instruction.memory_displacement64()),
            )
        }
        _ => return None,
    };
    let first = if destination.is_gpr32() {
        u64::from(first as u32)
    } else {
        first
    };
    Some(SwitchNormalization {
        address: instruction.ip(),
        register: source,
        first,
    })
}

fn check_setup(
    setup: &[X86],
    bound: Register,
    index: Register,
    base: Option<Register>,
    zeroed_before_guard: bool,
) -> Option<u64> {
    let mut origin = None;
    let mut copied_index = false;
    for instruction in setup {
        let dest = instruction.op0_register();
        if instruction.mnemonic() == Mnemonic::Lea
            && Some(dest) == base
            && origin.is_none()
            && instruction.memory_base() == Register::RIP
            && (dest != bound.full_register() || copied_index)
        {
            origin = Some(instruction.ip_rel_memory_address());
        } else if instruction.mnemonic() == Mnemonic::Mov
            && !copied_index
            && dest.full_register() == index
            && instruction.op1_kind() == OpKind::Register
            && instruction.op1_register() == bound
            && (dest.is_gpr32() && bound.is_gpr32() || dest.is_gpr64() && bound.is_gpr64())
        {
            copied_index = true;
        } else {
            return None;
        }
    }
    let inherited = index == bound.full_register() && (bound.is_gpr64() || zeroed_before_guard);
    (origin.is_some() == base.is_some() && (copied_index || inherited))
        .then_some(origin.unwrap_or(0))
}

fn decode(instruction: &Instruction) -> X86 {
    Decoder::with_ip(
        64,
        &instruction.bytes,
        instruction.address,
        DecoderOptions::NONE,
    )
    .decode()
}

fn safe_segment(instruction: &X86) -> bool {
    !matches!(instruction.memory_segment(), Register::FS | Register::GS)
}

fn plain(instruction: &X86) -> bool {
    !instruction.has_lock_prefix()
        && !instruction.has_rep_prefix()
        && !instruction.has_repne_prefix()
}

#[derive(Clone, Copy)]
enum Encoding {
    Absolute,
    SignedRelative(u64),
    UnsignedRelative(u64),
}

impl Encoding {
    fn width(self) -> usize {
        if matches!(self, Self::Absolute) { 8 } else { 4 }
    }

    fn target(self, entry: &[u8]) -> Option<u64> {
        match self {
            Self::Absolute => Some(u64::from_le_bytes(entry.try_into().ok()?)),
            Self::SignedRelative(base) => {
                base.checked_add_signed(i64::from(i32::from_le_bytes(entry.try_into().ok()?)))
            }
            Self::UnsignedRelative(base) => {
                base.checked_add(u64::from(u32::from_le_bytes(entry.try_into().ok()?)))
            }
        }
    }
}
