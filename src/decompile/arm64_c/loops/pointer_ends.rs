use super::{
    Arm64Effect, Arm64Operand, Block, IrBlock, IrOperation, Names, Printer, Register,
    bare_register,
    cursors::alignment,
    iteration::{Iteration, LoopTest},
    push,
    ranges::{nonempty_on_edge, nonempty_pair},
    register_mask, render_iteration, uses, writes, writes_flags,
};
use crate::decompile::Arm64Predicate;
use std::collections::BTreeMap;

pub(super) struct PointerTest {
    pub(super) address: u64,
    registers: [Register; 2],
}

impl PointerTest {
    pub(super) fn discover(latch: &IrBlock, repeats_on_taken: bool) -> Option<Self> {
        let Arm64Predicate::Flags { condition } = latch.terminator.arm64_condition? else {
            return None;
        };
        if condition != if repeats_on_taken { "ne" } else { "eq" } {
            return None;
        }
        let compare = latch.operations.iter().rev().find(|op| writes_flags(op))?;
        let Arm64Effect::Compute {
            destination: Register::Zero,
            operator: "sub",
            width: 64,
            operands,
            ..
        } = compare.arm64_effect.as_ref()?
        else {
            return None;
        };
        let [left, right] = operands.as_slice() else {
            return None;
        };
        let registers = [bare_register(left, 64)?, bare_register(right, 64)?];
        (registers[0] != registers[1]
            && registers
                .iter()
                .all(|reg| matches!(reg, Register::General { .. })))
        .then_some(Self {
            address: compare.address,
            registers,
        })
    }
}

impl Printer<'_> {
    pub(super) fn render_pointer_iteration(
        &mut self,
        iteration: &Iteration<'_>,
        entry: u64,
        incoming: &BTreeMap<u64, Vec<&IrBlock>>,
        blocks: &mut BTreeMap<u64, Block>,
        live_in: &BTreeMap<u64, u128>,
        live_after: u128,
        names: &mut Names,
        collapsed: &mut BTreeMap<u64, u64>,
    ) {
        let LoopTest::Pointer(test) = &iteration.test else {
            return;
        };
        let latch = &blocks[&iteration.latch.address];
        if latch.body.iter().any(|line| {
            line.address > Some(test.address)
                && uses(
                    line.text.strip_prefix("nzcv = ").unwrap_or(&line.text),
                    "nzcv",
                )
        }) {
            return;
        }
        let [left, right] = test.registers;
        let index = names.fresh("i");
        let plan = [(left, right), (right, left)]
            .into_iter()
            .find_map(|(cursor, limit)| {
                if live_after & register_mask(cursor) != 0
                    || iteration
                        .order
                        .iter()
                        .flat_map(|block| &block.operations)
                        .any(|op| writes(op, limit))
                    || iteration
                        .latch
                        .operations
                        .iter()
                        .any(|op| op.address > test.address && writes(op, cursor))
                {
                    return None;
                }
                let cursors = self.pointer_cursors(
                    iteration, blocks, live_in, live_after, &index, cursor, limit, entry, incoming,
                )?;
                Some((limit, cursors))
            });
        let Some((limit, mut plan)) = plan else {
            return;
        };
        let Some(iteration_body) = render_iteration(iteration, blocks, &plan.cursors) else {
            return;
        };
        let nonempty = nonempty_on_edge(iteration.preheader, iteration.header, test.registers)
            || nonempty_pair(
                iteration.preheader,
                test.registers,
                iteration.preheader.operations.len(),
                entry,
                incoming,
            );
        let unit = plan.unit as u64;
        let element_bound = nonempty
            && plan.advance == plan.unit
            && unit > 1
            && unit.is_power_of_two()
            && matching_residue(test.registers, iteration.preheader, entry, incoming, unit);
        let end = names.fresh(if plan.unit == 1 || element_bound {
            "end"
        } else {
            "end_bytes"
        });
        let mut distance = format!("{} - ({})", self.register(limit, 64), plan.start);
        if element_bound {
            distance = format!("({distance}) / {}", plan.unit);
        }
        let offset = if plan.unit == 1 || element_bound {
            index.clone()
        } else {
            format!("{index} * {}", plan.unit)
        };
        let step = plan.advance / plan.unit;
        let condition = if nonempty {
            format!("{offset} != {end}")
        } else {
            distance.push_str(&format!(" - {}", plan.advance));
            String::new()
        };
        let mut body = Vec::new();
        push(
            &mut body,
            iteration.header,
            format!(
                "for (uint64_t {index} = 0, {end} = {distance}; {condition}; {index} += {step}) {{"
            ),
        );
        body.extend(iteration_body);
        let origin = latch.exit_address;
        if !nonempty {
            push(
                &mut body,
                origin,
                format!("    if ({offset} == {end}) break;"),
            );
        }
        push(&mut body, origin, "}".into());
        let captures = plan
            .cursors
            .iter_mut()
            .filter_map(|cursor| cursor.capture.take())
            .collect();
        self.commit_iteration(
            iteration,
            blocks,
            body,
            &plan.cursors,
            captures,
            &plan.omitted,
            collapsed,
        );
    }
}

fn matching_residue(
    registers: [Register; 2],
    preheader: &IrBlock,
    entry: u64,
    incoming: &BTreeMap<u64, Vec<&IrBlock>>,
    unit: u64,
) -> bool {
    let mut budget = 64;
    let mut pending = vec![(preheader, registers.map(|register| (register, 0)))];
    while let Some((block, values)) = pending.pop() {
        if budget == 0 || block.recovered || block.terminator.arm64_call.is_some() {
            return false;
        }
        budget -= 1;
        let [left, right] =
            values.map(|(register, offset)| residue(register, offset, &block.operations, unit));
        if left == right {
            continue;
        }
        let ((left_reg, None, left_offset), (right_reg, None, right_offset)) = (left, right) else {
            return false;
        };
        let Some(sources) = incoming
            .get(&block.address)
            .filter(|_| block.address != entry)
        else {
            return false;
        };
        let values = [(left_reg, left_offset), (right_reg, right_offset)];
        pending.extend(sources.iter().map(|&source| (source, values)));
    }
    true
}

fn residue(
    mut register: Register,
    mut offset: u64,
    operations: &[IrOperation],
    unit: u64,
) -> (Register, Option<u64>, u64) {
    // Trace an address to a base register plus a displacement modulo the element size.
    for (index, operation) in operations.iter().enumerate().rev() {
        if !writes(operation, register) {
            continue;
        }
        let source = match operation.arm64_effect.as_ref() {
            Some(Arm64Effect::Compute {
                operator,
                operands,
                width: 64,
                ..
            }) => match (*operator, operands.as_slice()) {
                ("copy", [source]) => bare_register(source, 64).map(|base| (base, 0)),
                ("add" | "sub", [source, Arm64Operand::Immediate { value }]) => {
                    bare_register(source, 64).map(|base| {
                        let displacement = if *operator == "add" {
                            *value
                        } else {
                            value.wrapping_neg()
                        };
                        (base, displacement)
                    })
                }
                ("add" | "sub", [source, index_operand])
                    if alignment(index_operand, &operations[..index]) >= unit.trailing_zeros() =>
                {
                    bare_register(source, 64).map(|base| (base, 0))
                }
                _ => None,
            },
            _ => None,
        };
        let Some((base, displacement)) = source else {
            return (register, Some(operation.address), offset & (unit - 1));
        };
        register = base;
        offset = offset.wrapping_add(displacement);
    }
    (register, None, offset & (unit - 1))
}
