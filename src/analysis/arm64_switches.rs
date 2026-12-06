use super::{
    Analysis, Block, EdgeKind, JUMP_TABLE_BATCH_LIMIT, JumpTable, JumpTableSelector,
    jump_table::Candidate,
};
use crate::{
    decode::{
        Disassembler, Flow, Instruction, Syntax, arm64_unsigned_guard,
        arm64_values::{
            Offset, Product, SP, StackEffect, ValueOp, extend, stack_effect, value_op, word,
        },
    },
    image::{Format, Image},
};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound::Excluded;

const MAX_CASES: usize = 4096;

pub(super) fn find(
    image: &Image<'_>,
    report: &Analysis,
    case_entries: &BTreeSet<u64>,
    case_origins: &BTreeMap<u64, BTreeSet<u64>>,
) -> Vec<Candidate> {
    let dispatches: Vec<_> = report
        .blocks
        .values()
        .filter(|block| {
            (3..=12).contains(&block.instruction_count)
                && !report.functions.contains_key(&block.address)
                && report
                    .block_instructions(block)
                    .next_back()
                    .is_some_and(|instruction| branch_register(instruction).is_some())
                && case_entries
                    .range(block.address..block.end)
                    .next()
                    .is_none()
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
    let mut attributed_cases = BTreeSet::new();
    for (&target, jumps) in case_origins {
        if !report.blocks.contains_key(&target) {
            continue;
        }
        let sources = jumps
            .iter()
            .map(|&jump| {
                let (&start, block) = report.blocks.range(..=jump).next_back()?;
                let instruction = report.instructions.get(&jump)?;
                (instruction.end() == block.end && branch_register(instruction).is_some())
                    .then_some((start, EdgeKind::Case))
            })
            .collect::<Option<Vec<_>>>();
        if let Some(sources) = sources.filter(|sources| !sources.is_empty()) {
            attributed_cases.insert(target);
            incoming.entry(target).or_default().extend(sources);
        }
    }
    let control = Control {
        image,
        report,
        incoming,
        case_entries,
        attributed_cases,
    };
    dispatches
        .into_iter()
        .filter_map(|dispatch| control.recover(dispatch))
        .collect()
}

pub(super) fn branch_register(instruction: &Instruction) -> Option<u8> {
    let bits = word(instruction)?;
    let register = ((bits >> 5) & 31) as u8;
    (instruction.flow == (Flow::Jump { target: None })
        && bits & 0xffff_fc1f == 0xd61f_0000
        && register < 31)
        .then_some(register)
}

pub(super) fn verify(
    image: &Image<'_>,
    report: &Analysis,
    case_entries: &BTreeSet<u64>,
    case_origins: &BTreeMap<u64, BTreeSet<u64>>,
    mut candidates: Vec<Candidate>,
) -> Vec<Candidate> {
    // Keep an entry unattributed if even one of its possible origins can no
    // longer be proved. This also invalidates tables that depended on it.
    for _ in 0..JUMP_TABLE_BATCH_LIMIT {
        if candidates.is_empty() {
            return candidates;
        }
        let tables: BTreeMap<_, _> = candidates
            .iter()
            .map(|candidate| {
                (
                    candidate.jump,
                    candidate
                        .table
                        .case_targets
                        .iter()
                        .copied()
                        .collect::<BTreeSet<_>>(),
                )
            })
            .collect();
        let origins = case_origins
            .iter()
            .filter(|(target, sources)| {
                sources.iter().all(|source| {
                    tables
                        .get(source)
                        .is_some_and(|cases| cases.contains(target))
                })
            })
            .map(|(&target, sources)| (target, sources.clone()))
            .collect();
        let verified = find(image, report, case_entries, &origins);
        let count = candidates.len();
        retain_matches(&mut candidates, verified);
        if candidates.len() == count {
            return candidates;
        }
    }
    retain_matches(
        &mut candidates,
        find(image, report, case_entries, &BTreeMap::new()),
    );
    candidates
}

fn retain_matches(candidates: &mut Vec<Candidate>, verified: Vec<Candidate>) {
    let verified: BTreeMap<_, _> = verified
        .into_iter()
        .map(|candidate| (candidate.jump, candidate.table))
        .collect();
    candidates.retain(|candidate| {
        verified.get(&candidate.jump).is_some_and(|table| {
            table.address == candidate.table.address
                && table.default_target == candidate.table.default_target
                && table.case_targets == candidate.table.case_targets
        })
    });
}

struct Control<'a, 'data> {
    image: &'a Image<'data>,
    report: &'a Analysis,
    incoming: BTreeMap<u64, Vec<(u64, EdgeKind)>>,
    case_entries: &'a BTreeSet<u64>,
    attributed_cases: BTreeSet<u64>,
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
            .range((Excluded(guard.address), Excluded(guard.end)))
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
        let operand = branch_register(jump)?;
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
            Format::Elf | Format::Pe | Format::MachO => self.image.readonly_data(table, size)?,
            Format::Raw => self.image.file_data_at(table, size)?,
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
                    || (target > guard.address && target < guard.end)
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
            // A final case validation can meet an entry that has been found
            // but whose block has not yet been split by the decoder.
            let start = if before > block {
                self.case_entries
                    .range((Excluded(block), Excluded(before)))
                    .next_back()
                    .copied()
                    .unwrap_or(block)
            } else {
                block
            };
            for (_, instruction) in self.report.instructions.range(start..before).rev() {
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
            if start != block
                || self.report.functions.contains_key(&block)
                || (self.case_entries.contains(&block) && !self.attributed_cases.contains(&block))
            {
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
        ValueOp::Carry(op) => !op.wide,
        ValueOp::Copy { wide, .. }
        | ValueOp::MovePart { wide, .. }
        | ValueOp::ShiftRight { wide, .. }
        | ValueOp::Extract { wide, .. }
        | ValueOp::AddSub { wide, .. }
        | ValueOp::Logic { wide, .. }
        | ValueOp::Unary { wide, .. } => !wide,
        ValueOp::Bitfield { field, .. } => field.width == 32,
        ValueOp::Multiply(operation) => operation.product == Product::Word,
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
