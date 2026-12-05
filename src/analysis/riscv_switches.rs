use super::{Analysis, Block, EdgeKind, JumpTable, JumpTableSelector, jump_table::Candidate};
use crate::{
    decode::{
        Disassembler, Syntax,
        riscv::{SwitchOp, switch_guard_registers, switch_jump_operand, switch_op},
        riscv_gpr,
    },
    image::{Format, Image, Mode},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Bound::Excluded,
};

const MAX_CASES: usize = 4096;

pub(super) fn find(
    image: &Image<'_>,
    report: &Analysis,
    case_entries: &BTreeSet<u64>,
) -> Vec<Candidate> {
    if !matches!(image.format, Format::Elf | Format::Raw) {
        return Vec::new();
    }
    let mut dispatches: BTreeMap<_, _> = report
        .blocks
        .values()
        .filter(|block| {
            (4..=12).contains(&block.instruction_count)
                && !report.functions.contains_key(&block.address)
                && case_entries
                    .range(block.address..block.end)
                    .next()
                    .is_none()
        })
        .filter_map(|block| {
            let jump = report.block_instructions(block).next_back()?;
            Some((
                block.address,
                (block, jump, switch_jump_operand(jump)?, Vec::new()),
            ))
        })
        .collect();
    if dispatches.is_empty() {
        return Vec::new();
    }
    for block in report.blocks.values() {
        for edge in &block.successors {
            if let Some((_, _, _, incoming)) = dispatches.get_mut(&edge.target) {
                incoming.push((block, edge.kind));
            }
        }
    }
    dispatches
        .into_values()
        .filter_map(|(dispatch, jump, (register, immediate), incoming)| {
            let [(guard, kind)] = incoming.as_slice() else {
                return None;
            };
            let (index, count, default_target, selector) =
                guarded_index(image, report, guard, *kind, case_entries)?;
            if default_target == dispatch.address {
                return None;
            }
            let mut registers = Registers::new(image.mode);
            registers.set(index, Value::Affine { base: 0, stride: 1 });
            for instruction in report
                .block_instructions(dispatch)
                .take(dispatch.instruction_count - 1)
            {
                registers.apply(switch_op(instruction, image.mode)?);
            }
            let Value::Destination {
                table,
                base,
                signed,
            } = registers.get(register)
            else {
                return None;
            };
            let base = image.mode.wrap_address(base.wrapping_add_signed(immediate));
            let case_targets =
                read_cases(image, report, guard, dispatch, count, table, base, signed)?;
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
        })
        .collect()
}

fn guarded_index(
    image: &Image<'_>,
    report: &Analysis,
    guard: &Block,
    kind: EdgeKind,
    case_entries: &BTreeSet<u64>,
) -> Option<(u32, usize, u64, JumpTableSelector)> {
    let other = match kind {
        EdgeKind::Taken => EdgeKind::NotTaken,
        EdgeKind::NotTaken => EdgeKind::Taken,
        _ => return None,
    };
    let default = guard
        .successors
        .iter()
        .find(|edge| edge.kind == other)?
        .target;
    if image.code_at(default).is_none()
        || case_entries
            .range((Excluded(guard.address), Excluded(guard.end)))
            .next()
            .is_some()
    {
        return None;
    }
    let mut instructions = report.block_instructions(guard);
    let branch = instructions.next_back()?;
    let (index, limit, inclusive) = switch_guard_registers(branch, kind == EdgeKind::Taken)?;
    if index == 0 || index == limit {
        return None;
    }
    let mut registers = Registers::new(image.mode);
    let mut normalization = None;
    for instruction in instructions {
        if let Some(op) = switch_op(instruction, image.mode) {
            let destination = registers.apply(op);
            if destination == index {
                normalization = match op {
                    SwitchOp::AddImmediate(_, source, offset, _) if source != 0 => {
                        Some((source, instruction.address, -offset))
                    }
                    _ => None,
                };
            }
        } else {
            // A write we cannot model can invalidate the bound or selector.
            registers = Registers::new(image.mode);
            normalization = None;
        }
    }
    let Value::Affine { base, stride: 0 } = registers.get(limit) else {
        return None;
    };
    if !matches!(registers.get(index), Value::Unknown) {
        return None;
    }
    let count = usize::try_from(base.checked_add(u64::from(inclusive))?).ok()?;
    if !(2..=MAX_CASES).contains(&count) {
        return None;
    }
    let (source, before, first_case) = normalization.unwrap_or((index, branch.address, 0));
    let selector = JumpTableSelector {
        register: riscv_gpr(source).into(),
        before,
        first_case,
    };
    Some((index, count, default, selector))
}

fn read_cases(
    image: &Image<'_>,
    report: &Analysis,
    guard: &Block,
    dispatch: &Block,
    count: usize,
    table: u64,
    base: u64,
    signed: bool,
) -> Option<Vec<u64>> {
    let size = count * 4;
    let end = table.checked_add(size as u64)?;
    if table % 4 != 0
        || image.mode.wrap_address(end - 1) != end - 1
        || report
            .instructions
            .range(..end)
            .next_back()
            .is_some_and(|(_, instruction)| instruction.end() > table)
    {
        return None;
    }
    let bytes = if matches!(image.format, Format::Raw) {
        image.file_data_at(table, size)?
    } else {
        image.readonly_data(table, size)?
    };
    let mut decoder = Disassembler::new(image.mode, Syntax::Intel);
    bytes
        .chunks_exact(4)
        .map(|bytes| {
            let word = u32::from_le_bytes(bytes.try_into().ok()?);
            let offset = if signed {
                i64::from(word as i32)
            } else {
                i64::from(word)
            };
            // JALR wraps the sum at XLEN and clears bit zero.
            let target = image.mode.wrap_address(base.wrapping_add_signed(offset)) & !1;
            if (table..end).contains(&target)
                || (guard.address < target && target < guard.end)
                || (dispatch.address..dispatch.end).contains(&target)
                || report.issues.contains_key(&target)
                || report
                    .instructions
                    .range(..target)
                    .next_back()
                    .is_some_and(|(_, instruction)| instruction.end() > target)
            {
                return None;
            }
            image.decode_at(&mut decoder, target).ok()?;
            Some(target)
        })
        .collect()
}

#[derive(Clone, Copy)]
enum Value {
    Unknown,
    Affine { base: u64, stride: u64 },
    Entry { table: u64, signed: bool },
    Destination { table: u64, base: u64, signed: bool },
}

struct Registers {
    mode: Mode,
    values: [Value; 32],
}

impl Registers {
    fn new(mode: Mode) -> Self {
        let mut values = [Value::Unknown; 32];
        values[0] = Value::Affine { base: 0, stride: 0 };
        Self { mode, values }
    }

    fn get(&self, register: u32) -> Value {
        self.values[register as usize]
    }

    fn set(&mut self, register: u32, value: Value) {
        if register != 0 {
            self.values[register as usize] = value;
        }
    }

    fn affine(&self, base: u64, stride: Option<u64>) -> Value {
        stride.map_or(Value::Unknown, |stride| Value::Affine {
            base: self.mode.wrap_address(base),
            stride,
        })
    }

    fn apply(&mut self, op: SwitchOp) -> u32 {
        use Value::*;

        let (destination, value) = match op {
            SwitchOp::Constant(rd, base) => (rd, self.affine(base, Some(0))),
            SwitchOp::AddImmediate(rd, rs, offset, narrow) => {
                let value = match self.get(rs) {
                    Affine { base, stride } if !narrow || stride == 0 => {
                        let sum = base.wrapping_add_signed(offset);
                        let sum = if narrow {
                            i64::from(sum as i32) as u64
                        } else {
                            sum
                        };
                        self.affine(sum, Some(stride))
                    }
                    _ => Unknown,
                };
                (rd, value)
            }
            SwitchOp::Add(rd, lhs, rhs) => {
                let value = match (self.get(lhs), self.get(rhs)) {
                    (
                        Affine {
                            base: lhs,
                            stride: a,
                        },
                        Affine {
                            base: rhs,
                            stride: b,
                        },
                    ) => self.affine(lhs.wrapping_add(rhs), a.checked_add(b)),
                    (value, Affine { base: 0, stride: 0 })
                    | (Affine { base: 0, stride: 0 }, value) => value,
                    (Entry { table, signed }, Affine { base, stride: 0 })
                    | (Affine { base, stride: 0 }, Entry { table, signed }) => Destination {
                        table,
                        base,
                        signed,
                    },
                    _ => Unknown,
                };
                (rd, value)
            }
            SwitchOp::ShiftLeft(rd, rs, amount) => {
                let value = match self.get(rs) {
                    Affine { base, stride } => {
                        self.affine(base << amount, stride.checked_mul(1 << amount))
                    }
                    _ => Unknown,
                };
                (rd, value)
            }
            SwitchOp::LoadWord(rd, rs, offset, signed) => {
                let value = match self.get(rs) {
                    Affine { base, stride: 4 } => Entry {
                        table: self.mode.wrap_address(base.wrapping_add_signed(offset)),
                        signed,
                    },
                    _ => Unknown,
                };
                (rd, value)
            }
        };
        self.set(destination, value);
        destination
    }
}
