use super::{Effect, IrExit, Operand, Operator};
use crate::decompile::{IrBlock, IrOperation};
use std::ops::Range;

const RA: u32 = 1;
const SP: u32 = 2;
const FP: u32 = 8;

/// Recognize a complete leaf frame contained in one returning block. Every
/// remaining stack reference is expressed relative to the entry stack pointer.
pub(super) fn body(block: &IrBlock, xlen: u32) -> Option<Range<usize>> {
    if block.recovered || !matches!(block.terminator.exit, IrExit::Return { .. }) {
        return None;
    }
    let ops = &block.operations;
    if ops.len() < 7 {
        return None;
    }
    let frame = add_immediate(&ops[0], SP, SP, xlen)?.checked_neg()?;
    if frame <= 0 || add_immediate(ops.last()?, SP, SP, xlen)? != frame {
        return None;
    }
    let saves = &ops[1..3];
    let restores = &ops[ops.len() - 3..ops.len() - 1];
    let word = i64::from(xlen / 8);
    let mut slots = Vec::new();
    for register in [RA, FP] {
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
            && op.stack_access == Some(slot));
        if !restored {
            return None;
        }
        slots.push(slot.offset..slot.offset + word);
    }
    if slots[0].start < slots[1].end && slots[1].start < slots[0].end {
        return None;
    }

    if add_immediate(&ops[3], FP, SP, xlen)? != frame {
        return None;
    }
    let live = 4..ops.len() - 3;
    for op in &ops[live.clone()] {
        let protected = |register| matches!(register, RA | SP | FP);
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
