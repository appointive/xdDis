use super::{Effect, IrExit, Operand, Operator};
use crate::decompile::{IrBlock, IrOperation};
use std::ops::Range;

const RA: u32 = 1;
const SP: u32 = 2;
const FP: u32 = 8;

/// Recognize a complete frame in one returning block. Only register-only ABI
/// calls may cross the frame, and the live body cannot expose its saved slots.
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
    let live = first..end;
    let mut body = ops[live.clone()].iter().peekable();
    while let Some(op) = body.next() {
        if op.riscv_call.is_some()
            || body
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
