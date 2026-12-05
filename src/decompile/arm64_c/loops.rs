mod cursors;

use super::{
    Arm64Address, Arm64Effect, Arm64Operand, Block, Exit, IrBlock, IrExit, IrFunction, Line,
    Printer, Register, displacement, integer, machine_reads::FLAGS, push, register_index,
    word_offsets,
};
use crate::decompile::{Arm64FloatEffect, Arm64Predicate, Arm64VectorEffect};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn backedge(block: &IrBlock) -> Option<(u64, bool)> {
    let IrExit::Branch { taken, other, .. } = block.terminator.exit else {
        return None;
    };
    match (taken == block.address, other == block.address) {
        (true, false) => Some((other, true)),
        (false, true) => Some((taken, false)),
        _ => None,
    }
}

struct Counter {
    register: Register,
    width: u8,
    step: u64,
    subtract: bool,
    flags: bool,
    address: u64,
}

impl Counter {
    fn discover(block: &IrBlock, repeats_on_taken: bool) -> Option<Self> {
        let flags = match block.terminator.arm64_condition? {
            Arm64Predicate::Flags { condition }
                if condition == if repeats_on_taken { "ne" } else { "eq" } =>
            {
                true
            }
            Arm64Predicate::Zero { nonzero, .. } if repeats_on_taken == nonzero => false,
            _ => return None,
        };
        let operation = block.operations.iter().rev().find(|op| {
            if flags {
                matches!(
                    op.arm64_effect,
                    Some(Arm64Effect::Compute {
                        sets_flags: true,
                        ..
                    })
                ) || matches!(
                    op.arm64_float,
                    Some(
                        Arm64FloatEffect::Compare { .. }
                            | Arm64FloatEffect::ConditionalCompare { .. }
                    )
                )
            } else if let Some(Arm64Predicate::Zero { register, .. }) =
                block.terminator.arm64_condition
            {
                writes(op, register)
            } else {
                false
            }
        })?;
        let Arm64Effect::Compute {
            destination,
            width,
            operator,
            operands,
            sets_flags,
        } = operation.arm64_effect.as_ref()?
        else {
            return None;
        };
        let [source, Arm64Operand::Immediate { value: step }] = operands.as_slice() else {
            return None;
        };
        if !matches!(*operator, "add" | "sub")
            || *step == 0
            || flags != *sets_flags
            || bare_register(source, *width) != Some(*destination)
            || !matches!(destination, Register::General { .. })
        {
            return None;
        }
        if let Some(Arm64Predicate::Zero {
            width: branch_width,
            ..
        }) = block.terminator.arm64_condition
            && *width != branch_width
        {
            return None;
        }
        Some(Self {
            register: *destination,
            width: *width,
            step: *step,
            subtract: *operator == "sub",
            flags,
            address: operation.address,
        })
    }
}

#[derive(Clone, Copy)]
struct Memory {
    base: Register,
    offset: i64,
    indexed: bool,
    writeback: Option<i64>,
    register_post_index: bool,
}

use crate::decompile::IrOperation;

fn memory(op: &IrOperation) -> Option<Memory> {
    let converted;
    let (address, register_post_index) = match (&op.arm64_effect, op.arm64_float, op.arm64_vector) {
        (Some(Arm64Effect::Load { address, .. } | Arm64Effect::Store { address, .. }), _, _) => {
            (address, false)
        }
        (
            _,
            Some(Arm64FloatEffect::Load { address, .. } | Arm64FloatEffect::Store { address, .. }),
            _,
        ) => {
            converted = Arm64Address::from(address);
            (&converted, false)
        }
        (
            _,
            _,
            Some(Arm64VectorEffect::Memory {
                address,
                post_register,
                ..
            }),
        ) => {
            converted = Arm64Address::from(address);
            (&converted, post_register.is_some())
        }
        _ => return None,
    };
    let Arm64Address::Base {
        base,
        offset,
        index,
        writeback,
    } = *address
    else {
        return None;
    };
    Some(Memory {
        base,
        offset,
        indexed: index.is_some(),
        writeback,
        register_post_index,
    })
}

fn known(op: &IrOperation) -> bool {
    op.arm64_call.is_none()
        && (op.arm64_effect.is_some() || op.arm64_float.is_some() || op.arm64_vector.is_some())
}

fn writes(op: &IrOperation, reg: Register) -> bool {
    !known(op)
        || matches!(op.arm64_effect, Some(Arm64Effect::Compute { destination, .. }) if destination == reg)
        || matches!(op.arm64_effect, Some(Arm64Effect::Load { destination, second, .. }) if destination == reg || second == Some(reg))
        || matches!(op.arm64_float, Some(Arm64FloatEffect::ToInteger { destination, .. }) if Register::scalar_fp_gpr(destination, false) == reg)
        || matches!(op.arm64_vector, Some(Arm64VectorEffect::Extract { destination, .. }) if Register::scalar_fp_gpr(destination, false) == reg)
        || memory(op).is_some_and(|access| {
            access.base == reg && (access.writeback.is_some() || access.register_post_index)
        })
}

fn bare_register(operand: &Arm64Operand, bits: u8) -> Option<Register> {
    if let Arm64Operand::Register {
        register,
        width,
        extension: None,
        shift: None,
        inverted: false,
    } = *operand
        && width == bits
    {
        Some(register)
    } else {
        None
    }
}

fn targets(exit: &IrExit) -> impl Iterator<Item = u64> + '_ {
    let (first, second, cases) = match exit {
        IrExit::Jump { target } => (Some(*target), None, &[][..]),
        IrExit::Branch { taken, other, .. } => (Some(*taken), Some(*other), &[][..]),
        IrExit::Switch {
            default_target,
            case_targets,
            ..
        } => (Some(*default_target), None, &case_targets[..]),
        _ => (None, None, &[][..]),
    };
    first.into_iter().chain(second).chain(cases.iter().copied())
}

fn assignment<'a>(block: &'a Block, address: u64, name: &str) -> Option<&'a str> {
    block
        .body
        .iter()
        .filter(|line| line.address == Some(address))
        .find_map(|line| {
            let (target, expr) = line.text.strip_suffix(';')?.split_once(" = ")?;
            (target == name).then_some(expr)
        })
}

impl Printer<'_> {
    pub(super) fn render_counted_loops(
        &mut self,
        ir: &IrFunction,
        blocks: &mut BTreeMap<u64, Block>,
        live_in: &BTreeMap<u64, u128>,
    ) {
        if live_in.is_empty() {
            return;
        }
        let mut incoming = BTreeMap::<u64, Vec<&IrBlock>>::new();
        for block in &ir.blocks {
            for target in targets(&block.terminator.exit).collect::<BTreeSet<_>>() {
                if target != block.address {
                    incoming.entry(target).or_default().push(block);
                }
            }
        }
        let mut names = Names::new(self, blocks);
        for loop_ir in &ir.blocks {
            if loop_ir.address == ir.entry {
                continue;
            }
            let Some((follow, repeats_on_taken)) = backedge(loop_ir) else {
                continue;
            };
            let Some(counter) = Counter::discover(loop_ir, repeats_on_taken) else {
                continue;
            };
            let Some([preheader]) = incoming.get(&loop_ir.address).map(Vec::as_slice) else {
                continue;
            };
            let live_after = live_in.get(&follow).copied().unwrap_or(u128::MAX);
            if live_after
                & (register_mask(counter.register) | if counter.flags { FLAGS } else { 0 })
                != 0
                || !matches!(preheader.terminator.exit, IrExit::Jump { target } if target == loop_ir.address)
                || preheader.terminator.arm64_call.is_some()
                || loop_ir.operations.iter().any(|op| {
                    !known(op) || op.address != counter.address && writes(op, counter.register)
                })
            {
                continue;
            }
            let count_name = self.register_name(register_index(counter.register).unwrap());
            let before = &blocks[&preheader.address];
            let block = &blocks[&loop_ir.address];
            if assignment(block, counter.address, &count_name).is_none()
                || block.body.iter().any(|line| {
                    line.address != Some(counter.address) && uses(&line.text, &count_name)
                })
                || (counter.flags
                    && block.body.iter().any(|line| {
                        uses(&line.text, "nzcv")
                            && !(line.address == Some(counter.address)
                                || line.text.starts_with("nzcv = "))
                    }))
            {
                continue;
            }
            // A flag read on an assignment RHS (for example csel after subs) also
            // prevents moving the counter update to the loop header.
            if counter.flags
                && block.body.iter().any(|line| {
                    line.address != Some(counter.address)
                        && line
                            .text
                            .split_once(" = ")
                            .is_some_and(|(_, rhs)| uses(rhs, "nzcv"))
                })
            {
                continue;
            }

            let index = names.fresh("i");
            let end = names.fresh("end");
            let mut omit_before = BTreeSet::new();
            let span = self.loop_span(preheader, before, &counter, &count_name, &mut omit_before);
            let pred = match incoming.get(&preheader.address).map(Vec::as_slice) {
                Some([block]) if preheader.address != ir.entry => Some(*block),
                _ => None,
            };
            let has_nonzero_span = nonzero_count(preheader, pred, &counter);
            let cursors = self.loop_cursors(
                loop_ir,
                preheader,
                block,
                before,
                &counter,
                live_in.get(&loop_ir.address).copied().unwrap_or(u128::MAX),
                live_after,
                &index,
                &span,
                &mut omit_before,
            );
            let step = counter.step.to_string();
            let ty = integer(counter.width, false);
            let (limit, condition) = if has_nonzero_span {
                (span, format!("{index} != {end}"))
            } else {
                (format!("({span}) - {step}"), String::new())
            };
            let mut body = Vec::new();
            push(
                &mut body,
                loop_ir.address,
                format!(
                    "for ({ty} {index} = 0, {end} = {limit}; {condition}; {index} += {step}) {{"
                ),
            );
            for (row, line) in block.body.iter().enumerate() {
                if line.address == Some(counter.address) {
                    continue;
                }
                let rewritten = cursors.iter().find_map(|cursor| cursor.lines.get(&row));
                if let Some(text) =
                    rewritten.map_or(Some(line.text.as_str()), |text| text.as_deref())
                {
                    body.push(Line {
                        address: line.address,
                        text: format!("    {text}"),
                        decode_gap: None,
                    });
                }
            }
            if !has_nonzero_span {
                push(
                    &mut body,
                    block.exit_address,
                    format!("    if ({index} == {end}) break;"),
                );
            }
            push(&mut body, block.exit_address, "}".into());
            self.aliases.insert(counter.address, loop_ir.address);
            for cursor in &cursors {
                for &address in &cursor.updates {
                    if !body.iter().any(|line| line.address == Some(address)) {
                        self.aliases.insert(address, loop_ir.address);
                    }
                }
            }
            for &address in &omit_before {
                self.aliases.insert(address, loop_ir.address);
            }
            let mut captures: BTreeMap<_, _> = cursors
                .into_iter()
                .filter_map(|cursor| cursor.capture)
                .collect();
            blocks
                .get_mut(&preheader.address)
                .unwrap()
                .body
                .retain_mut(|line| {
                    let Some(address) = line.address else {
                        return true;
                    };
                    if let Some(replacement) = captures.remove(&address) {
                        line.text = replacement;
                    }
                    !omit_before.contains(&address)
                });
            let block = blocks.get_mut(&loop_ir.address).unwrap();
            block.body = body;
            block.exit = Exit::Goto(follow);
        }
    }

    fn loop_span(
        &self,
        preheader: &IrBlock,
        code: &Block,
        counter: &Counter,
        name: &str,
        omitted: &mut BTreeSet<u64>,
    ) -> String {
        let expression = preheader
            .operations
            .iter()
            .rev()
            .find(|op| writes(op, counter.register))
            .and_then(|op| {
                let Arm64Effect::Compute {
                    operator,
                    operands,
                    width,
                    sets_flags: false,
                    ..
                } = op.arm64_effect.as_ref()?
                else {
                    return None;
                };
                if !matches!(*operator, "add" | "sub" | "copy" | "const" | "and")
                    || code
                        .body
                        .iter()
                        .filter(|line| line.address == Some(op.address))
                        .count()
                        != 1
                {
                    return None;
                }
                let expression = assignment(code, op.address, name)?;
                let arguments: Vec<_> = operands
                    .iter()
                    .map(|operand| self.operand(operand, *width))
                    .collect();
                let expected = super::compute(operator, *width, &arguments);
                let index = register_index(counter.register)?;
                let expected = if *width == 32 && self.registers.widths[index] > 32 {
                    super::cast(32, false, &expected)
                } else {
                    expected
                };
                if expression != expected {
                    return None;
                }
                if code
                    .body
                    .iter()
                    .any(|line| line.address > Some(op.address) && uses(&line.text, name))
                {
                    return None;
                }
                // Do not move an expression past a write to one of its inputs.
                if operands
                    .iter()
                    .filter_map(|operand| match operand {
                        Arm64Operand::Register { register, .. } => Some(*register),
                        _ => None,
                    })
                    .any(|reg| {
                        preheader
                            .operations
                            .iter()
                            .any(|later| later.address > op.address && writes(later, reg))
                    })
                {
                    return None;
                }
                omitted.insert(op.address);
                Some(expression.to_owned())
            });
        let expression = expression.unwrap_or_else(|| name.to_owned());
        if counter.subtract {
            expression
        } else {
            format!("0 - ({expression})")
        }
    }
}

fn nonzero_count(preheader: &IrBlock, guard: Option<&IrBlock>, counter: &Counter) -> bool {
    let mut register = counter.register;
    let mut masked_minimum = 1;
    for (position, op) in preheader.operations.iter().enumerate().rev() {
        if !writes(op, register) {
            continue;
        }
        let Some(Arm64Effect::Compute {
            operator,
            operands,
            width,
            ..
        }) = &op.arm64_effect
        else {
            return false;
        };
        if *width != counter.width {
            return false;
        }
        match (*operator, operands.as_slice()) {
            ("copy", [source]) => {
                let Some(source) = bare_register(source, *width) else {
                    return false;
                };
                register = source;
            }
            ("const", [Arm64Operand::Immediate { value }]) => return *value >= masked_minimum,
            ("sub", [left, right]) if masked_minimum == 1 => {
                let Some(left) = bare_register(left, *width) else {
                    return false;
                };
                let Some(right) = bare_register(right, *width) else {
                    return false;
                };
                let Some(guard) = guard else { return false };
                return guarded_difference(
                    preheader,
                    guard,
                    &preheader.operations[..position],
                    left,
                    right,
                    *width,
                );
            }
            ("and", [source, Arm64Operand::Immediate { value }])
                if counter.step.is_power_of_two() =>
            {
                let width_mask = u64::MAX >> (64 - counter.width);
                if *value != width_mask & !(counter.step - 1) {
                    return false;
                }
                let Some(source) = bare_register(source, *width) else {
                    return false;
                };
                register = source;
                masked_minimum = counter.step;
            }
            _ => return false,
        }
    }
    let Some(guard) = guard else { return false };
    let IrExit::Branch { taken, other, .. } = guard.terminator.exit else {
        return false;
    };
    match (
        taken == preheader.address,
        other == preheader.address,
        guard.terminator.arm64_condition,
    ) {
        (
            true,
            false,
            Some(Arm64Predicate::Zero {
                register: tested,
                width,
                nonzero: true,
            }),
        )
        | (
            false,
            true,
            Some(Arm64Predicate::Zero {
                register: tested,
                width,
                nonzero: false,
            }),
        ) => register == tested && width == counter.width && masked_minimum == 1,
        (taken, other, Some(Arm64Predicate::Flags { condition })) if taken != other => {
            let Some(Arm64Effect::Compute {
                destination,
                width,
                operator: "sub",
                operands,
                sets_flags: true,
                ..
            }) = guard
                .operations
                .last()
                .and_then(|op| op.arm64_effect.as_ref())
            else {
                return false;
            };
            let [source, Arm64Operand::Immediate { value }] = operands.as_slice() else {
                return false;
            };
            if *destination == register
                || bare_register(source, *width) != Some(register)
                || *width != counter.width
            {
                return false;
            }
            match (taken, condition) {
                (true, "hs") | (false, "lo") => *value >= masked_minimum,
                (true, "hi") | (false, "ls") => *value >= masked_minimum - 1,
                (true, "ne") | (false, "eq") => *value == 0 && masked_minimum == 1,
                _ => false,
            }
        }
        _ => false,
    }
}

fn guarded_difference(
    preheader: &IrBlock,
    guard: &IrBlock,
    prior: &[IrOperation],
    left: Register,
    right: Register,
    width: u8,
) -> bool {
    let IrExit::Branch { taken, other, .. } = guard.terminator.exit else {
        return false;
    };
    let Some(Arm64Predicate::Flags { condition }) = guard.terminator.arm64_condition else {
        return false;
    };
    if taken == other
        || (if condition == "ne" {
            taken
        } else if condition == "eq" {
            other
        } else {
            return false;
        }) != preheader.address
    {
        return false;
    }
    let Some(Arm64Effect::Compute {
        destination: Register::Zero,
        operator: "sub",
        sets_flags: true,
        width: compare_width,
        operands,
    }) = guard
        .operations
        .last()
        .and_then(|op| op.arm64_effect.as_ref())
    else {
        return false;
    };
    let [first, second] = operands.as_slice() else {
        return false;
    };
    let first = bare_register(first, width);
    let second = bare_register(second, width);
    *compare_width == width
        && ((first, second) == (Some(left), Some(right))
            || (first, second) == (Some(right), Some(left)))
        && !prior.iter().any(|op| writes(op, left) || writes(op, right))
}

fn register_mask(register: Register) -> u128 {
    register_index(register).map_or(0, |index| 1u128 << index)
}

fn uses(text: &str, name: &str) -> bool {
    word_offsets(text, name).next().is_some()
}

struct Names(BTreeSet<String>);

impl Names {
    fn new(printer: &Printer<'_>, blocks: &BTreeMap<u64, Block>) -> Self {
        let mut names = BTreeSet::new();
        for text in printer
            .parameters
            .iter()
            .map(|param| param.name.as_str())
            .chain(
                blocks
                    .values()
                    .flat_map(|block| block.body.iter().map(|line| line.text.as_str())),
            )
        {
            names.extend(
                text.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
                    .filter(|word| {
                        *word == "i"
                            || *word == "end"
                            || word.starts_with("i_")
                            || word.starts_with("end_")
                    })
                    .map(str::to_owned),
            );
        }
        Self(names)
    }

    fn fresh(&mut self, base: &str) -> String {
        let mut names =
            std::iter::once(base.to_owned()).chain((2..).map(|suffix| format!("{base}_{suffix}")));
        names.find(|name| self.0.insert(name.clone())).unwrap()
    }
}
