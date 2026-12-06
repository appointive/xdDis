mod cursors;
mod iteration;
mod pointer_ends;
mod ranges;

use super::{
    Arm64Address, Arm64Effect, Arm64Operand, Block, Exit, IrBlock, IrExit, IrFunction, Line,
    Printer, Register, displacement, integer, machine_reads::FLAGS, push, register_index,
    word_offsets,
};
use crate::decompile::{Arm64FloatEffect, Arm64Predicate, Arm64VectorEffect};
use iteration::{Iteration, LoopTest};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn may_have_loops(block: &IrBlock) -> bool {
    targets(&block.terminator.exit).any(|target| target <= block.address)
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
                writes_flags(op)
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

    fn is_scaled_countdown(&self, preheader: &IrBlock) -> bool {
        if self.width != 64 || !self.subtract || self.step <= 1 || !self.step.is_power_of_two() {
            return false;
        }
        let definition = preheader
            .operations
            .iter()
            .rev()
            .find(|op| writes(op, self.register));
        matches!(
            definition.and_then(|op| op.arm64_effect.as_ref()),
            Some(Arm64Effect::Compute { operator: "lsl", operands, width: 64, .. })
                if matches!(operands.as_slice(), [source, Arm64Operand::Immediate { value }]
                    if bare_register(source, 64).is_some()
                        && *value >= u64::from(self.step.trailing_zeros())
                        && *value < 64)
        )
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

fn writes_flags(op: &IrOperation) -> bool {
    matches!(
        op.arm64_effect,
        Some(
            Arm64Effect::Compute {
                sets_flags: true,
                ..
            } | Arm64Effect::ConditionalCompare { .. }
        )
    ) || matches!(
        op.arm64_float,
        Some(Arm64FloatEffect::Compare { .. } | Arm64FloatEffect::ConditionalCompare { .. })
    )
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

struct InitialCount<'a> {
    operation: &'a IrOperation,
    operands: &'a [Arm64Operand],
    expression: &'a str,
}

impl Printer<'_> {
    pub(super) fn render_counted_loops(
        &mut self,
        ir: &IrFunction,
        blocks: &mut BTreeMap<u64, Block>,
        live_in: &BTreeMap<u64, u128>,
    ) -> BTreeMap<u64, u64> {
        let mut collapsed = BTreeMap::new();
        if live_in.is_empty() {
            return collapsed;
        }
        let incoming = iteration::predecessors(&ir.blocks);
        let mut names = Names::new(self, blocks);
        for iteration in iteration::discover(&ir.blocks, ir.entry, &incoming) {
            let header = iteration.header;
            let latch_address = iteration.latch.address;
            let live_after = live_in.get(&iteration.follow).copied().unwrap_or(u128::MAX);
            let live_at_header = live_in.get(&header).copied().unwrap_or(u128::MAX);
            if (iteration.test.sets_flags() && (live_after | live_at_header) & FLAGS != 0)
                || iteration.preheader.is_some_and(|preheader| {
                    !blocks.contains_key(&preheader.address)
                        || collapsed.contains_key(&preheader.address)
                })
                || iteration.order.iter().any(|block| {
                    collapsed.contains_key(&block.address) || !blocks.contains_key(&block.address)
                })
                || iteration
                    .order
                    .iter()
                    .flat_map(|block| &block.operations)
                    .any(|op| !known(op))
            {
                continue;
            }
            let LoopTest::Counted(counter) = &iteration.test else {
                self.render_pointer_iteration(
                    &iteration,
                    ir.entry,
                    &incoming,
                    blocks,
                    live_in,
                    live_after,
                    &mut names,
                    &mut collapsed,
                );
                continue;
            };
            let Some(preheader) = iteration.preheader else {
                continue;
            };
            if live_after & register_mask(counter.register) != 0
                || iteration
                    .order
                    .iter()
                    .flat_map(|block| &block.operations)
                    .any(|op| op.address != counter.address && writes(op, counter.register))
            {
                continue;
            }
            let count_name = self.register_name(register_index(counter.register).unwrap());
            let before = &blocks[&preheader.address];
            let latch = &blocks[&latch_address];
            if assignment(latch, counter.address, &count_name).is_none()
                || iteration.order.iter().any(|block| {
                    let code = &blocks[&block.address];
                    (block.address != latch_address && matches!(&code.exit, Exit::Branch { condition, .. } if uses(condition, &count_name)))
                        || code.body.iter().any(|line| line.address != Some(counter.address) && uses(&line.text, &count_name))
                })
            {
                continue;
            }
            // The latch update must be the last use of the old counter and
            // its flags may not be observed again before the next iteration.
            if counter.flags
                && latch.body.iter().any(|line| {
                    line.address > Some(counter.address)
                        && uses(
                            line.text.strip_prefix("nzcv = ").unwrap_or(&line.text),
                            "nzcv",
                        )
                })
            {
                continue;
            }

            let index = names.fresh("i");
            let end = names.fresh("end");
            let mut omit_before = BTreeSet::new();
            let init = self.initial_count(preheader, before, counter, &count_name);
            let pred = match incoming.get(&preheader.address).map(Vec::as_slice) {
                Some([block]) if preheader.address != ir.entry => Some(*block),
                _ => None,
            };
            let mut has_nonzero_span = nonzero_count(preheader, pred, counter);
            let mut range = self.absolute_range(preheader, counter, &count_name, init.as_ref());
            let mut cursors = Vec::new();
            if let Some(bounds) = &range {
                let protected = format!("{} {}", bounds.start, bounds.limit);
                cursors = self.loop_cursors(
                    &iteration,
                    blocks,
                    live_in,
                    live_after,
                    cursors::CountedIndex {
                        name: &index,
                        span: &protected,
                        absolute_start: Some(bounds.origin),
                        step: counter.step,
                    },
                    ir.entry,
                    &incoming,
                    &mut omit_before,
                );
                if cursors.is_empty() {
                    range = None;
                }
            }
            let mut start_capture = None;
            let absolute = range.is_some();
            let scaled = !absolute && counter.is_scaled_countdown(preheader);
            let index_step = if scaled { 1 } else { counter.step };
            let (start, stop) = if let Some(bounds) = range {
                has_nonzero_span |= bounds.nonempty(preheader, ir.entry, &incoming);
                if let Some(expression) = bounds.capture {
                    start_capture = Some((bounds.initializer, expression));
                } else {
                    omit_before.insert(bounds.initializer);
                }
                (bounds.start, bounds.limit)
            } else {
                let span = self.loop_span(
                    preheader,
                    counter,
                    &count_name,
                    init.as_ref(),
                    &mut omit_before,
                );
                cursors = self.loop_cursors(
                    &iteration,
                    blocks,
                    live_in,
                    live_after,
                    cursors::CountedIndex {
                        name: &index,
                        span: &span,
                        absolute_start: None,
                        step: index_step,
                    },
                    ir.entry,
                    &incoming,
                    &mut omit_before,
                );
                ("0".into(), span)
            };
            let step = index_step.to_string();
            let ty = integer(counter.width, false);
            let (limit, condition) = if scaled {
                // A zero byte count at entry wraps at the first decrement. Subtract
                // before dividing to include that full cycle in the iteration count.
                (
                    format!("({stop} - 1ULL) / {} + 1", counter.step),
                    format!("{index} < {end}"),
                )
            } else if has_nonzero_span {
                (stop, format!("{index} != {end}"))
            } else {
                (format!("({stop}) - {step}"), String::new())
            };
            let mut body = Vec::new();
            push(
                &mut body,
                header,
                format!(
                    "for ({ty} {index} = {start}, {end} = {limit}; {condition}; {index} += {step}) {{"
                ),
            );
            let Some(iteration_body) = render_iteration(&iteration, blocks, &cursors) else {
                continue;
            };
            body.extend(iteration_body);
            let origin = latch.exit_address;
            if !scaled && !has_nonzero_span {
                push(
                    &mut body,
                    origin,
                    format!("    if ({index} == {end}) break;"),
                );
            }
            push(&mut body, origin, "}".into());
            let captures: BTreeMap<_, _> = cursors
                .iter_mut()
                .filter_map(|cursor| cursor.capture.take())
                .chain(start_capture)
                .collect();
            if absolute {
                self.omit_unused_setup(
                    preheader,
                    before,
                    &body,
                    live_after,
                    &captures,
                    &mut omit_before,
                );
            }
            self.commit_iteration(
                &iteration,
                blocks,
                body,
                &cursors,
                captures,
                &omit_before,
                &mut collapsed,
            );
        }
        collapsed
    }

    fn commit_iteration(
        &mut self,
        iteration: &Iteration<'_>,
        blocks: &mut BTreeMap<u64, Block>,
        body: Vec<Line>,
        cursors: &[cursors::Cursor],
        mut captures: BTreeMap<u64, String>,
        omit_before: &BTreeSet<u64>,
        collapsed: &mut BTreeMap<u64, u64>,
    ) {
        let header = iteration.header;
        let origin = blocks[&iteration.latch.address].exit_address;
        self.aliases.insert(iteration.test.address(), header);
        for cursor in cursors {
            for &address in &cursor.updates {
                if !body.iter().any(|line| line.address == Some(address)) {
                    self.aliases.insert(address, header);
                }
            }
        }
        for &address in omit_before {
            self.aliases.insert(address, header);
        }
        if let Some(preheader) = iteration.preheader {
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
        }
        for block in &iteration.order {
            if block.address != header {
                blocks.remove(&block.address);
            }
            collapsed.insert(block.address, header);
        }
        blocks.insert(
            header,
            Block {
                body,
                exit: Exit::Goto(iteration.follow),
                exit_address: origin,
            },
        );
    }

    fn initial_count<'b>(
        &self,
        preheader: &'b IrBlock,
        code: &'b Block,
        counter: &Counter,
        name: &str,
    ) -> Option<InitialCount<'b>> {
        let op = preheader
            .operations
            .iter()
            .rev()
            .find(|op| writes(op, counter.register))?;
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
        if !matches!(*operator, "add" | "sub" | "copy" | "const" | "and" | "lsl")
            || code
                .body
                .iter()
                .filter(|line| line.address == Some(op.address))
                .count()
                != 1
            || code
                .body
                .iter()
                .any(|line| line.address > Some(op.address) && uses(&line.text, name))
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
        (expression == expected).then_some(InitialCount {
            operation: op,
            operands,
            expression,
        })
    }

    fn loop_span(
        &self,
        preheader: &IrBlock,
        counter: &Counter,
        name: &str,
        init: Option<&InitialCount<'_>>,
        omitted: &mut BTreeSet<u64>,
    ) -> String {
        let expression = init.and_then(|init| {
            // Do not move an expression past a write to one of its inputs.
            if init.operands.iter().any(|operand| {
                if let Arm64Operand::Register { register, .. } = *operand {
                    preheader.operations.iter().any(|later| {
                        later.address > init.operation.address && writes(later, register)
                    })
                } else {
                    false
                }
            }) {
                return None;
            }
            omitted.insert(init.operation.address);
            Some(init.expression)
        });
        let expression = expression.unwrap_or(name);
        if counter.subtract {
            expression.to_owned()
        } else {
            format!("0 - ({expression})")
        }
    }

    fn omit_unused_setup(
        &self,
        preheader: &IrBlock,
        before: &Block,
        body: &[Line],
        live_after: u128,
        captures: &BTreeMap<u64, String>,
        omitted: &mut BTreeSet<u64>,
    ) {
        if preheader.operations.iter().any(|op| !known(op)) {
            return;
        }
        for op in preheader.operations.iter().rev() {
            let Some(Arm64Effect::Compute {
                destination: Register::General { index },
                operator: "copy" | "const" | "lsl" | "add" | "sub" | "and",
                width: 64,
                sets_flags: false,
                ..
            }) = op.arm64_effect
            else {
                continue;
            };
            if live_after & (1 << index) != 0
                || omitted.contains(&op.address)
                || captures.contains_key(&op.address)
            {
                continue;
            }
            let name = self.register_name(usize::from(index));
            if body.iter().any(|line| uses(&line.text, &name)) {
                continue;
            }
            let mut at = before
                .body
                .iter()
                .filter(|line| line.address == Some(op.address));
            if !at.next().is_some_and(|line| {
                line.text
                    .strip_prefix(&name)
                    .is_some_and(|tail| tail.starts_with(" = "))
            }) || at.next().is_some()
            {
                continue;
            }
            let used = before
                .body
                .iter()
                .filter(|line| {
                    line.address
                        .is_some_and(|address| address > op.address && !omitted.contains(&address))
                })
                .any(|line| {
                    let text = line
                        .address
                        .and_then(|address| captures.get(&address))
                        .unwrap_or(&line.text);
                    uses(text, &name)
                });
            if !used {
                omitted.insert(op.address);
            }
        }
    }
}

fn render_iteration(
    iteration: &Iteration<'_>,
    blocks: &BTreeMap<u64, Block>,
    cursors: &[cursors::Cursor],
) -> Option<Vec<Line>> {
    let region = iteration
        .order
        .iter()
        .map(|ir| {
            let code = &blocks[&ir.address];
            let exit = if ir.address == iteration.latch.address {
                Exit::Return(String::new())
            } else {
                match &code.exit {
                    Exit::Branch {
                        condition,
                        taken,
                        other,
                    } => Exit::Branch {
                        condition: condition.clone(),
                        taken: *taken,
                        other: *other,
                    },
                    Exit::Goto(target) => Exit::Goto(*target),
                    _ => return None,
                }
            };
            let body = code
                .body
                .iter()
                .enumerate()
                .filter_map(|(row, line)| {
                    if line.address == Some(iteration.test.address()) {
                        return None;
                    }
                    let rewritten = cursors
                        .iter()
                        .find_map(|cursor| cursor.lines.get(&(ir.address, row)));
                    let text =
                        rewritten.map_or(Some(line.text.as_str()), |text| text.as_deref())?;
                    Some(Line {
                        address: line.address,
                        text: text.to_owned(),
                        decode_gap: None,
                    })
                })
                .collect();
            Some((
                ir.address,
                Block {
                    body,
                    exit,
                    exit_address: code.exit_address,
                },
            ))
        })
        .collect::<Option<BTreeMap<_, _>>>()?;
    super::super::structure::render_iteration(&region, iteration.header, iteration.latch.address)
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
