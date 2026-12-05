use super::{Effect, IntegerAbi, IrExit, Operand, Operator};
use crate::decompile::{IrBlock, IrOperation, RiscVStackWord};
use std::{collections::BTreeMap, ops::Range};

const RA: u32 = 1;
const SP: u32 = 2;
const FP: u32 = 8;

/// Recognize a complete frame in one returning block whose saved slots are
/// inaccessible to the live body and to calls' outgoing arguments.
pub(super) fn body(block: &IrBlock, abi: IntegerAbi) -> Option<Range<usize>> {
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
    let frame = add_immediate(&ops[0], SP, SP, abi.xlen)?.checked_neg()?;
    if frame <= 0 || add_immediate(ops.last()?, SP, SP, abi.xlen)? != frame {
        return None;
    }
    let word = i64::from(abi.xlen / 8);
    let mut slots: BTreeMap<u32, Range<i64>> = BTreeMap::new();
    for save in &ops[1..] {
        let Some(Effect::Store {
            source: register,
            base: SP,
            width,
            ..
        }) = save.riscv_effect
        else {
            break;
        };
        if width != abi.xlen
            || !matches!(register, RA | 8 | 9) && (abi.ilp32e || !matches!(register, 18..=27))
        {
            break;
        }
        let slot = save.stack_access?;
        let end = slot.offset.checked_add(word)?;
        if slot.entry_register != Some(register)
            || slot.offset < -frame
            || end > 0
            || slots.contains_key(&register)
            || slots
                .values()
                .any(|other| slot.offset < other.end && other.start < end)
        {
            return None;
        }
        slots.insert(register, slot.offset..end);
    }
    if !slots.contains_key(&RA) {
        return None;
    }
    let first = 1 + slots.len();
    let has_fp = slots.contains_key(&FP)
        && ops
            .get(first)
            .and_then(|op| add_immediate(op, FP, SP, abi.xlen))
            == Some(frame);
    let first = first + usize::from(has_fp);
    let end = ops.len().checked_sub(1 + slots.len())?;
    if first > end {
        return None;
    }
    let mut restores = slots.clone();
    for op in &ops[end..ops.len() - 1] {
        let Some(Effect::Load {
            destination,
            base: SP,
            width,
            ..
        }) = op.riscv_effect
        else {
            return None;
        };
        let slot = restores.remove(&destination)?;
        if width != abi.xlen
            || op
                .stack_access
                .is_none_or(|access| access.offset != slot.start)
        {
            return None;
        }
    }
    let keeps_frame_slots = |argument: &RiscVStackWord| {
        argument.entry_offset.is_some_and(|offset| {
            offset.checked_add(word).is_some_and(|end| {
                slots
                    .values()
                    .all(|slot| offset >= slot.end || slot.start >= end)
            })
        })
    };
    if let Some(call) = tail
        && !call.stack_words().all(keeps_frame_slots)
    {
        return None;
    }
    let live = first..end;
    let mut body = ops[live.clone()].iter().peekable();
    while let Some(op) = body.next() {
        if let Some(call) = &op.riscv_call {
            if !call.stack_words().all(keeps_frame_slots) {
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
        let protected = |register| register == SP || has_fp && register == FP;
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
                    .values()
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
) -> Option<(u64, BTreeMap<u64, &RiscVStackWord>)> {
    let mut calls = operations.iter().filter(|op| op.riscv_call.is_some());
    let transfer = calls.next()?;
    let call = transfer.riscv_call.as_ref()?;
    if calls.next().is_some() || call.stack_words().next().is_none() {
        return None;
    }
    let mut accesses: Vec<_> = operations
        .iter()
        .filter_map(|op| Some((op.stack_access?, op)))
        .collect();
    accesses.sort_unstable_by_key(|(access, _)| access.offset);
    let mut stores = BTreeMap::new();
    for argument in call.stack_words() {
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
