use super::{Analysis, Block, EdgeKind, JumpTable, JumpTableSelector, jump_table::Candidate};
use crate::{
    decode::{
        Disassembler, Flow, Instruction, Syntax, arm64_unsigned_guard,
        arm64_values::{Offset, SP, StackEffect, ValueOp, extend, stack_effect, value_op, word},
    },
    image::{Format, Image},
};
use std::collections::{BTreeMap, BTreeSet};

const MAX_CASES: usize = 4096;

pub(super) fn find(
    image: &Image<'_>,
    report: &Analysis,
    case_entries: &BTreeSet<u64>,
) -> Vec<Candidate> {
    let dispatches: Vec<_> = report
        .blocks
        .values()
        .filter(|block| {
            (3..=12).contains(&block.instruction_count)
                && !report.functions.contains_key(&block.address)
                && !case_entries.contains(&block.address)
                && report
                    .block_instructions(block)
                    .next_back()
                    .is_some_and(|instruction| {
                        instruction.flow == (Flow::Jump { target: None })
                            && word(instruction)
                                .is_some_and(|bits| bits & 0xffff_fc1f == 0xd61f_0000)
                    })
        })
        .collect();
    if dispatches.is_empty() {
        return Vec::new();
    }
    let mut incoming = BTreeMap::<u64, Vec<(u64, EdgeKind)>>::new();
    for block in report.blocks.values() {
        for edge in &block.successors {
            incoming
                .entry(edge.target)
                .or_default()
                .push((block.address, edge.kind));
        }
    }
    let control = Control {
        image,
        report,
        incoming,
        case_entries,
    };
    dispatches
        .into_iter()
        .filter_map(|dispatch| control.recover(dispatch))
        .collect()
}

struct Control<'a, 'data> {
    image: &'a Image<'data>,
    report: &'a Analysis,
    incoming: BTreeMap<u64, Vec<(u64, EdgeKind)>>,
    case_entries: &'a BTreeSet<u64>,
}

impl Control<'_, '_> {
    fn recover(&self, dispatch: &Block) -> Option<Candidate> {
        let [(predecessor, taken)] = self.incoming.get(&dispatch.address)?.as_slice() else {
            return None;
        };
        let other = match taken {
            EdgeKind::Taken => EdgeKind::NotTaken,
            EdgeKind::NotTaken => EdgeKind::Taken,
            _ => return None,
        };
        let guard = &self.report.blocks[predecessor];
        let default_target = guard
            .successors
            .iter()
            .find(|edge| edge.kind == other)?
            .target;
        if default_target == dispatch.address || self.image.code_at(default_target).is_none() {
            return None;
        }
        let mut tail = self.report.block_instructions(guard).rev();
        let branch = tail.next()?;
        let compare = tail.next()?;
        if self
            .case_entries
            .range((
                std::ops::Bound::Excluded(guard.address),
                std::ops::Bound::Excluded(guard.end),
            ))
            .next()
            .is_some()
        {
            return None;
        }
        let (index, wide, count) =
            arm64_unsigned_guard(compare, branch, *taken == EdgeKind::Taken)?;
        if !(2..=MAX_CASES).contains(&count) {
            return None;
        }
        let previous = tail.next();
        let defined = previous
            .into_iter()
            .chain(tail)
            .map(value_op)
            .find(|op| op.writes(index));
        let zero = wide || defined.is_some_and(|op| zero_extending_write(op, index));
        let selector = selector_label(compare, previous, index, wide);
        let mut trace = Dispatch {
            registers: [Value::Incoming; 31],
            control: self,
            guard: guard.address,
            before: branch.address,
        };
        trace.set(index, Value::Index { zero });
        let mut instructions = self.report.block_instructions(dispatch);
        let jump = instructions.next_back()?;
        for operation in instructions {
            trace.observe(dispatch.address, operation)?;
        }
        let operand = ((word(jump)? >> 5) & 31) as u8;
        let Value::Destination {
            entry,
            base,
            option,
            shift,
        } = trace.get(operand)
        else {
            return None;
        };
        let table = entry.address;
        if table % u64::from(entry.bytes) != 0 {
            return None;
        }
        let size = count * usize::from(entry.bytes);
        let end = table.checked_add(size as u64)?;
        let bytes = match self.image.format {
            Format::Elf => self.image.arm64_readonly_data(table, size)?,
            Format::Raw => self.image.file_data_at(table, size)?,
            _ => return None,
        };
        if self
            .report
            .instructions
            .range(..end)
            .next_back()
            .is_some_and(|(_, instruction)| instruction.end() > table)
        {
            return None;
        }
        let mut decoder = Disassembler::new(self.image.mode, Syntax::Intel);
        let case_targets = bytes
            .chunks_exact(usize::from(entry.bytes))
            .map(|bytes| {
                let mut raw = [0; 8];
                raw[..bytes.len()].copy_from_slice(bytes);
                let value = entry.value(u64::from_le_bytes(raw));
                let offset = (extend(value, option) as i64).checked_mul(1 << shift)?;
                let target = base.checked_add_signed(offset)?;
                if target % 4 != 0
                    || (table..end).contains(&target)
                    || (guard.address..guard.end).contains(&target)
                    || (dispatch.address..dispatch.end).contains(&target)
                    || self.report.issues.contains_key(&target)
                {
                    return None;
                }
                self.image.decode_at(&mut decoder, target).ok()?;
                Some(target)
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Candidate {
            dispatch: dispatch.address,
            guard_block: guard.address,
            jump: jump.address,
            table: JumpTable {
                address: table,
                default_target,
                case_targets,
                selector: Some(selector),
                guard: None,
            },
        })
    }

    fn constant_before(&self, block: u64, before: u64, value: Location) -> Option<u64> {
        let mut pending = vec![(block, before, value, 0u64)];
        let mut seen = BTreeSet::new();
        let mut constant = None;
        'work: while let Some((block, before, mut location, mut offset)) = pending.pop() {
            if !seen.insert((block, before, location, offset)) {
                continue;
            }
            if seen.len() > 1024 {
                return None;
            }
            for (_, instruction) in self.report.instructions.range(block..before).rev() {
                let register = match location {
                    Location::Register(register) => register,
                    Location::Stack(slot) => {
                        location = stack_definition(instruction, slot)?;
                        continue;
                    }
                };
                match value_op(instruction) {
                    ValueOp::Constant { dst, value } if dst == register => {
                        let value = value.wrapping_add(offset);
                        if constant.is_some_and(|prior| value != prior) {
                            return None;
                        }
                        constant = Some(value);
                        continue 'work;
                    }
                    ValueOp::Copy {
                        dst,
                        src,
                        wide: true,
                    } if dst == register && src < 31 => location = Location::Register(src),
                    ValueOp::AddSub {
                        dst,
                        left,
                        right: Offset::Immediate(amount),
                        wide: true,
                        sub,
                        ..
                    } if dst == register && left < 31 => {
                        location = Location::Register(left);
                        let delta = if sub { -amount } else { amount };
                        offset = offset.wrapping_add_signed(delta);
                    }
                    op => {
                        if let Some((_, slot)) =
                            stack_reload(op).filter(|(dst, _)| *dst == register)
                        {
                            location = Location::Stack(slot);
                        } else if op.writes(register) {
                            return None;
                        }
                    }
                }
            }
            if self.report.functions.contains_key(&block) || self.case_entries.contains(&block) {
                return None;
            }
            for &(source, edge) in self.incoming.get(&block)? {
                if edge == EdgeKind::Recovery {
                    return None;
                }
                pending.push((source, self.report.blocks[&source].end, location, offset));
            }
        }
        constant
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Location {
    Register(u8),
    // Byte offset relative to SP at the instruction being traced.
    Stack(i64),
}

fn stack_reload(operation: ValueOp) -> Option<(u8, i64)> {
    match operation {
        ValueOp::Load {
            dst,
            base: SP,
            bytes: 8,
            wide: true,
            signed: false,
            offset: Offset::Immediate(slot),
            ..
        } if slot >= 0 => Some((dst, slot)),
        _ => None,
    }
}

fn stack_definition(instruction: &Instruction, slot: i64) -> Option<Location> {
    const POINTER_BYTES: i64 = 8;
    let adjust = match stack_effect(instruction) {
        StackEffect::Adjust(adjust) => adjust,
        StackEffect::Store {
            offset,
            adjust,
            bytes,
            first,
            second,
        } => {
            // Writeback occurs in the same instruction. Compare both offsets
            // from the old SP before deciding which bytes the store replaced.
            let slot = slot.checked_add(adjust)?;
            let end = slot.checked_add(POINTER_BYTES)?;
            let bytes = i64::from(bytes);
            for (start, source) in std::iter::once((offset, first))
                .chain(second.map(|source| (offset + bytes, source)))
            {
                if start < end && slot < start + bytes {
                    return (start == slot && bytes == POINTER_BYTES && source < 31)
                        .then_some(Location::Register(source));
                }
            }
            adjust
        }
        StackEffect::Unknown => return None,
    };
    let slot = slot.checked_add(adjust)?;
    (slot >= 0).then_some(Location::Stack(slot))
}

#[derive(Clone, Copy)]
struct TableEntry {
    address: u64,
    bytes: u8,
    signed: bool,
    wide: bool,
}

impl TableEntry {
    fn value(self, raw: u64) -> u64 {
        let value = if self.signed {
            extend(raw, self.bytes.trailing_zeros() as u8 + 4)
        } else {
            raw
        };
        if self.wide {
            value
        } else {
            u64::from(value as u32)
        }
    }
}

#[derive(Clone, Copy)]
enum Value {
    Incoming,
    Unknown,
    Index {
        zero: bool,
    },
    Constant(u64),
    Entry(TableEntry),
    Destination {
        entry: TableEntry,
        base: u64,
        option: u8,
        shift: u8,
    },
}

struct Dispatch<'a, 'image, 'data> {
    registers: [Value; 31],
    control: &'a Control<'image, 'data>,
    guard: u64,
    before: u64,
}

impl Dispatch<'_, '_, '_> {
    fn get(&mut self, register: u8) -> Value {
        let Some(value) = self.registers.get_mut(usize::from(register)) else {
            return Value::Unknown;
        };
        if matches!(*value, Value::Incoming) {
            *value = self
                .control
                .constant_before(self.guard, self.before, Location::Register(register))
                .map_or(Value::Unknown, Value::Constant);
        }
        *value
    }

    fn set(&mut self, register: u8, value: Value) {
        if let Some(slot) = self.registers.get_mut(usize::from(register)) {
            *slot = value;
        }
    }

    fn observe(&mut self, block: u64, instruction: &Instruction) -> Option<()> {
        let operation = value_op(instruction);
        if let Some((dst, slot)) = stack_reload(operation) {
            let value = self
                .control
                .constant_before(block, instruction.address, Location::Stack(slot))
                .map_or(Value::Unknown, Value::Constant);
            self.set(dst, value);
            return Some(());
        }
        let (dst, value) = match operation {
            ValueOp::Constant { dst, value } => (dst, Value::Constant(value)),
            ValueOp::Copy { dst, src, wide } => {
                let value = match (self.get(src), wide) {
                    (value, true) => value,
                    (Value::Index { .. }, false) => Value::Index { zero: true },
                    (Value::Constant(value), false) => Value::Constant(u64::from(value as u32)),
                    (Value::Entry(entry), false) => Value::Entry(TableEntry {
                        wide: false,
                        ..entry
                    }),
                    _ => Value::Unknown,
                };
                (dst, value)
            }
            ValueOp::AddSub {
                dst,
                left,
                right: Offset::Immediate(amount),
                wide,
                sub,
                flags: false,
            } => {
                let delta = if sub { -amount } else { amount };
                let value = match self.get(left) {
                    Value::Constant(value) => {
                        let value = value.wrapping_add_signed(delta);
                        Value::Constant(if wide { value } else { u64::from(value as u32) })
                    }
                    Value::Index { zero } if amount == 0 => Value::Index {
                        zero: zero || !wide,
                    },
                    _ => Value::Unknown,
                };
                (dst, value)
            }
            ValueOp::Load {
                dst,
                base,
                bytes,
                signed,
                wide,
                offset: Offset::Register { reg, option, shift },
                writeback: None,
            } => {
                let value = match (self.get(base), self.get(reg)) {
                    (Value::Constant(address), Value::Index { zero })
                        if shift == bytes.trailing_zeros() as u8
                            && (matches!(option, 2 | 6) || (zero && matches!(option, 3 | 7))) =>
                    {
                        Value::Entry(TableEntry {
                            address,
                            bytes,
                            signed,
                            wide,
                        })
                    }
                    _ => Value::Unknown,
                };
                (dst, value)
            }
            ValueOp::AddSub {
                dst,
                left,
                right: Offset::Register { reg, option, shift },
                wide: true,
                sub: false,
                flags: false,
            } => {
                let value = match (self.get(left), self.get(reg)) {
                    (Value::Constant(base), Value::Entry(entry)) => Value::Destination {
                        entry,
                        base,
                        option,
                        shift,
                    },
                    _ => Value::Unknown,
                };
                (dst, value)
            }
            ValueOp::Unknown => return None,
            op => {
                // Keep unrelated register effects, including compiler padding
                // and spills, without treating them as part of the address.
                for reg in 0..31 {
                    if op.writes(reg) {
                        self.set(reg, Value::Unknown);
                    }
                }
                return Some(());
            }
        };
        self.set(dst, value);
        Some(())
    }
}

fn zero_extending_write(operation: ValueOp, index: u8) -> bool {
    match operation {
        ValueOp::Constant { value, .. } => value <= u64::from(u32::MAX),
        ValueOp::Copy { wide, .. }
        | ValueOp::MovePart { wide, .. }
        | ValueOp::ShiftRight { wide, .. }
        | ValueOp::AddSub { wide, .. }
        | ValueOp::Logic { wide, .. } => !wide,
        ValueOp::Load {
            dst,
            base,
            writeback,
            wide,
            ..
        } => !wide && dst == index && (base != index || writeback.is_none()),
        _ => false,
    }
}

fn selector_label(
    compare: &Instruction,
    previous: Option<&Instruction>,
    index: u8,
    wide: bool,
) -> JumpTableSelector {
    let label = |register| format!("{}{register}", if wide { 'x' } else { 'w' });
    if let Some(previous) = previous.filter(|previous| previous.end() == compare.address) {
        if let ValueOp::AddSub {
            dst,
            left,
            right: Offset::Immediate(amount),
            wide: op_wide,
            sub,
            flags: false,
        } = value_op(previous)
        {
            if dst == index && left < 31 && op_wide == wide {
                return JumpTableSelector {
                    register: label(left),
                    before: previous.address,
                    first_case: if sub { amount } else { -amount },
                };
            }
        }
    }
    JumpTableSelector {
        register: label(index),
        before: compare.address,
        first_case: 0,
    }
}
