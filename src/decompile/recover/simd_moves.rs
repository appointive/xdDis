use super::Fact;
use crate::decode::{
    Flow,
    x86::{Instruction, OpKind, SimdLane},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    Unused,
    Typed(SimdLane),
    Unknown,
}

pub(super) fn infer(block: &mut [Fact]) {
    if !block
        .iter()
        .any(|fact| memory_move(&fact.instruction).is_some())
    {
        return;
    }
    // For a load, inspect consumers up to the next definition. For a store,
    // consult the last definition. The move itself only copies bits.
    let mut uses = [Use::Unused; 32];
    for fact in block.iter_mut().rev() {
        let instruction = &fact.instruction;
        if matches!(fact.flow, Flow::Call { .. }) || instruction.is_invalid() {
            uses.fill(Use::Unknown);
            continue;
        }
        if let Some((register, false)) = memory_move(instruction) {
            if let Use::Typed(lane) = uses[register] {
                fact.simd_move_lane = fitting_lane(instruction, lane);
            }
        }
        for index in slots(fact.vector_writes) {
            uses[index] = Use::Unused;
        }
        for index in slots(fact.vector_reads) {
            let usage = operation_use(instruction, index).map_or(Use::Unknown, Use::Typed);
            uses[index] = match uses[index] {
                Use::Unused => usage,
                previous if previous == usage => usage,
                _ => Use::Unknown,
            };
        }
    }

    let mut definitions = [None; 32];
    for fact in block {
        let instruction = &fact.instruction;
        if matches!(fact.flow, Flow::Call { .. }) || instruction.is_invalid() {
            definitions.fill(None);
            continue;
        }
        if let Some((register, true)) = memory_move(instruction) {
            fact.simd_move_lane =
                definitions[register].and_then(|lane| fitting_lane(instruction, lane));
        }
        let lane = instruction
            .simd_conversion()
            .map(|conversion| conversion.to)
            .or_else(|| interleaved_lane(instruction, &definitions))
            .or_else(|| operation_lane(instruction))
            .or(fact.simd_move_lane);
        for index in slots(fact.vector_writes) {
            definitions[index] = lane;
        }
    }
}

fn interleaved_lane(
    instruction: &Instruction,
    definitions: &[Option<SimdLane>; 32],
) -> Option<SimdLane> {
    let (_, chunk) = instruction.simd_interleave()?;
    if instruction.vector_modifiers().mask != 0 {
        return None;
    }
    let right = instruction.op_count().checked_sub(1)?;
    let lane_at = |index| definitions[usize::from(instruction.op_register(index).vector_index()?)];
    let lhs = lane_at(right.checked_sub(1)?)?;
    (lhs == lane_at(right)? && chunk >= lhs.bytes()).then_some(lhs)
}

fn fitting_lane(instruction: &Instruction, lane: SimdLane) -> Option<SimdLane> {
    let bytes = instruction.memory_size().size();
    let original = instruction.vector_lane();
    let scalar = matches!(instruction.vector_name(), Some("movss" | "movsd"));
    if scalar && !matches!(lane, SimdLane::F32 | SimdLane::F64)
        || instruction.vector_modifiers().mask != 0
            && original.is_none_or(|original| original.bytes() != lane.bytes())
    {
        return None;
    }
    (bytes != 0 && bytes % lane.bytes() == 0).then_some(lane)
}

fn memory_move(instruction: &Instruction) -> Option<(usize, bool)> {
    let name = instruction.vector_name()?;
    if !is_move(name)
        || matches!(name, "movss" | "movsd") && instruction.vector_modifiers().mask != 0
    {
        return None;
    }
    if instruction.op0_kind() == OpKind::Memory {
        Some((
            usize::from(instruction.op1_register().vector_index()?),
            true,
        ))
    } else if instruction.op_kind(1) == OpKind::Memory {
        Some((
            usize::from(instruction.op0_register().vector_index()?),
            false,
        ))
    } else {
        None
    }
}

fn operation_lane(instruction: &Instruction) -> Option<SimdLane> {
    let name = instruction.vector_name()?;
    if is_move(name) {
        return None;
    }
    instruction
        .vector_lane()
        .filter(|lane| matches!(lane, SimdLane::F32 | SimdLane::F64))
}

fn operation_use(instruction: &Instruction, slot: usize) -> Option<SimdLane> {
    let Some(conversion) = instruction.simd_conversion() else {
        return operation_lane(instruction);
    };
    let source = instruction.op_count().checked_sub(1)?;
    let source = instruction
        .op_register(source)
        .vector_index()
        .map(usize::from);
    (source == Some(slot)).then_some(conversion.from)
}

fn is_move(name: &str) -> bool {
    matches!(
        name,
        "movss"
            | "movsd"
            | "movaps"
            | "movups"
            | "movapd"
            | "movupd"
            | "movdqa"
            | "movdqu"
            | "movdqa32"
            | "movdqa64"
            | "movdqu32"
            | "movdqu64"
            | "movd"
            | "movq"
    )
}

fn slots(mut bits: u32) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        if bits == 0 {
            return None;
        }
        let index = bits.trailing_zeros() as usize;
        bits &= bits - 1;
        Some(index)
    })
}
