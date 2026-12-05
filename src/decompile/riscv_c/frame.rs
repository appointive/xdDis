use super::{Effect, IrExit, Operand, Operator};
use crate::decompile::{IrBlock, IrOperation, RiscVStackArgument};
use std::{collections::BTreeMap, ops::Range};

const RA: u32 = 1;
const SP: u32 = 2;
const FP: u32 = 8;

/// Recognize a complete frame in one returning block whose saved slots are
/// inaccessible to the live body and to calls' outgoing arguments.
pub(super) fn body(block: &IrBlock, xlen: u32) -> Option<Range<usize>> {
    let tail = block.terminator.riscv_call.as_ref();
    if block.recovered || tail.is_none() && !matches!(block.terminator.exit, IrExit::Return { .. })
    {
        return None;
    }
    let mut ops = block.operations.as_slice();
    if let Some(setup) = tail.and_then(|call| call.setup_address)
        && ops.last().is_some_and(|op| op.address == setup)
    {
        ops = &ops[..ops.len() - 1];
    }
    if ops.len() < 5 {
        return None;
    }
    let frame = add_immediate(&ops[0], SP, SP, xlen)?.checked_neg()?;
    if frame <= 0 || add_immediate(ops.last()?, SP, SP, xlen)? != frame {
        return None;
    }
    let has_fp = ops.len() >= 7 && add_immediate(&ops[3], FP, SP, xlen) == Some(frame);
    let saved = if has_fp { &[RA, FP][..] } else { &[RA][..] };
    let first = 1 + saved.len() + usize::from(has_fp);
    let end = ops.len() - 1 - saved.len();
    let saves = &ops[1..1 + saved.len()];
    let restores = &ops[end..ops.len() - 1];
    let word = i64::from(xlen / 8);
    let mut slots = Vec::new();
    for &register in saved {
        let save = saves.iter().find(|op| matches!(op.riscv_effect,
            Some(Effect::Store { source, base: SP, width, .. }) if source == register && width == xlen))?;
        let slot = save.stack_access?;
        if slot.entry_register != Some(register)
            || slot.offset < -frame
            || slot.offset.checked_add(word)? > 0
        {
            return None;
        }
        let restored = restores.iter().any(|op| matches!(op.riscv_effect,
            Some(Effect::Load { destination, base: SP, width, .. }) if destination == register && width == xlen)
            && op.stack_access.is_some_and(|access| access.offset == slot.offset && access.width == slot.width));
        if !restored {
            return None;
        }
        slots.push(slot.offset..slot.offset + word);
    }
    if let [ra, fp] = slots.as_slice()
        && ra.start < fp.end
        && fp.start < ra.end
    {
        return None;
    }
    let keeps_frame_slots = |argument: &RiscVStackArgument| {
        argument.entry_offset.is_some_and(|offset| {
            offset.checked_add(word).is_some_and(|end| {
                slots
                    .iter()
                    .all(|slot| offset >= slot.end || slot.start >= end)
            })
        })
    };
    if let Some(call) = tail
        && !call.stack_arguments.iter().all(keeps_frame_slots)
    {
        return None;
    }
    let live = first..end;
    let mut body = ops[live.clone()].iter().peekable();
    while let Some(op) = body.next() {
        if let Some(call) = &op.riscv_call {
            if !call.stack_arguments.iter().all(keeps_frame_slots) {
                return None;
            }
            continue;
        }
        if body
            .peek()
            .and_then(|next| next.riscv_call.as_ref())
            .is_some_and(|call| call.setup_address == Some(op.address))
        {
            continue;
        }
        let protected = |register| matches!(register, RA | SP) || has_fp && register == FP;
        match op.riscv_effect? {
            Effect::Binary {
                destination,
                left,
                right,
                ..
            } => {
                if protected(destination)
                    || protected(left)
                    || matches!(right, Operand::Register(register) if protected(register))
                {
                    return None;
                }
            }
            Effect::Constant { destination, .. } | Effect::Address { destination, .. }
                if !protected(destination) => {}
            Effect::Load { destination, .. }
            | Effect::Store {
                source: destination,
                ..
            } if !protected(destination) => {
                let access = op.stack_access?;
                let end = access.offset.checked_add(i64::from(access.width / 8))?;
                if slots
                    .iter()
                    .any(|slot| access.offset < slot.end && slot.start < end)
                {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(live)
}

/// In an already verified frame, find private slots written exactly once for
/// the sole call. The write must supply all bytes read as that argument.
pub(super) fn outgoing_stores(
    operations: &[IrOperation],
    word: i64,
) -> Option<(u64, BTreeMap<u64, &RiscVStackArgument>)> {
    let mut calls = operations.iter().filter(|op| op.riscv_call.is_some());
    let transfer = calls.next()?;
    let call = transfer.riscv_call.as_ref()?;
    if calls.next().is_some() || call.stack_arguments.is_empty() {
        return None;
    }
    let mut accesses: Vec<_> = operations
        .iter()
        .filter_map(|op| Some((op.stack_access?, op)))
        .collect();
    accesses.sort_unstable_by_key(|(access, _)| access.offset);
    let mut stores = BTreeMap::new();
    for argument in &call.stack_arguments {
        let Some(offset) = argument.entry_offset.filter(|offset| offset % word == 0) else {
            continue;
        };
        let Some(end) = offset.checked_add(word).filter(|end| *end <= 0) else {
            continue;
        };
        let first =
            accesses.partition_point(|(access, _)| access.offset <= offset.saturating_sub(word));
        let mut overlaps = accesses[first..]
            .iter()
            .take_while(|(access, _)| access.offset < end)
            .filter(|(access, _)| access.offset + i64::from(access.width / 8) > offset);
        if let Some((access, store)) = overlaps.next()
            && overlaps.next().is_none()
            && access.offset == offset
            && access.width >= argument.width
            && access.width <= word as u32 * 8
            && store.address < transfer.address
            && matches!(store.riscv_effect, Some(Effect::Store { .. }))
        {
            stores.insert(store.address, argument);
        }
    }
    Some((transfer.address, stores))
}

fn add_immediate(operation: &IrOperation, destination: u32, source: u32, xlen: u32) -> Option<i64> {
    match operation.riscv_effect? {
        Effect::Binary {
            destination: dst,
            operator: Operator::Add,
            left,
            right: Operand::Immediate(value),
            width,
        } if dst == destination && left == source && width == xlen => Some(value),
        _ => None,
    }
}
