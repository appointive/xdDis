use super::{
    Arm64Effect, Arm64Operand, Block, Exit, IrBlock, IrExit, IrOperation, Printer, Register,
    assignment, bare_register, displacement,
    iteration::{Iteration, LoopTest},
    memory,
    ranges::Affine,
    register_index, register_mask, targets, uses, word_offsets, writes,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

pub(super) struct Cursor {
    pub(super) lines: BTreeMap<(u64, usize), Option<String>>,
    pub(super) updates: Vec<u64>,
    pub(super) capture: Option<(u64, String)>,
}

pub(super) struct PointerCursors {
    pub(super) start: String,
    pub(super) unit: i64,
    pub(super) advance: i64,
    pub(super) compare_offset: i64,
    pub(super) cursors: Vec<Cursor>,
    pub(super) omitted: BTreeSet<u64>,
}

pub(super) struct CountedIndex<'a> {
    pub(super) name: &'a str,
    pub(super) span: &'a str,
    pub(super) absolute_start: Option<Affine>,
    pub(super) step: u64,
}

struct Pointer<'a> {
    name: &'a str,
    base: String,
    element_size: Option<i64>,
    bias: i64,
    omitted: BTreeSet<u64>,
    capture: Option<OffsetCapture>,
    absolute: bool,
}

struct OffsetCapture {
    address: u64,
    expression: String,
    elements: bool,
    origin: Option<Affine>,
}

impl Printer<'_> {
    pub(super) fn pointer_cursors(
        &self,
        iteration: &Iteration<'_>,
        blocks: &BTreeMap<u64, Block>,
        live_in: &BTreeMap<u64, u128>,
        live_after: u128,
        index: &str,
        root: Register,
        limit: Register,
        entry: u64,
        incoming: &BTreeMap<u64, Vec<&IrBlock>>,
    ) -> Option<PointerCursors> {
        let root = general_index(root)?;
        let limit = general_index(limit)?;
        // A guarded preheader may have another use of the original pointer on
        // its bypass edge. Do not remove or repurpose address assignments there.
        let editable_setup = iteration
            .preheader
            .is_some_and(|block| matches!(block.terminator.exit, IrExit::Jump { .. }));
        let names = std::array::from_fn(|index| self.register_name(index));
        let live_on_boundary =
            live_in.get(&iteration.header).copied().unwrap_or(u128::MAX) | live_after;
        let proof =
            CursorProof::verify(iteration, blocks, root, &names, live_in, live_on_boundary)?;
        let mut omitted = BTreeSet::new();
        let mut pointer = self
            .pointer_seed(
                iteration.preheader,
                blocks,
                root,
                &names[root],
                entry,
                incoming,
            )
            .filter(|pointer| pointer.capture.is_none());
        let start = pointer.as_ref().map_or_else(
            || names[root].clone(),
            |pointer| displacement(pointer.base.clone(), pointer.bias),
        );
        let advance = proof.advance;
        let compare_offset = proof.compare_offset?;
        let unit = pointer
            .as_ref()
            .and_then(|pointer| pointer.element_size)
            .filter(|&size| advance % size == 0)
            .unwrap_or(1);
        let step = (advance / unit) as u64;
        let first = proof.render(blocks, &names[root], step, index, &mut pointer, None)?;
        if let Some(pointer) = pointer
            && editable_setup
        {
            omitted.extend(pointer.omitted);
        }
        let mut cursors = vec![first];
        for base in cursor_registers(iteration) {
            if base == root || base == limit || live_after & (1 << base) != 0 {
                continue;
            }
            let Some(proof) =
                CursorProof::verify(iteration, blocks, base, &names, live_in, live_on_boundary)
            else {
                continue;
            };
            let mut pointer = self
                .pointer_seed(
                    iteration.preheader,
                    blocks,
                    base,
                    &names[base],
                    entry,
                    incoming,
                )
                .filter(|pointer| editable_setup || pointer.capture.is_none());
            let Some(cursor) = proof.render(blocks, &names[base], step, index, &mut pointer, None)
            else {
                continue;
            };
            cursors.push(if editable_setup {
                with_setup(cursor, pointer, &names[base], &mut omitted)
            } else {
                cursor
            });
        }
        Some(PointerCursors {
            start,
            unit,
            advance,
            compare_offset,
            cursors,
            omitted,
        })
    }

    fn pointer_seed<'a>(
        &'a self,
        preheader: Option<&IrBlock>,
        blocks: &BTreeMap<u64, Block>,
        base: usize,
        name: &str,
        entry: u64,
        incoming: &BTreeMap<u64, Vec<&IrBlock>>,
    ) -> Option<Pointer<'a>> {
        let Some(preheader) = preheader else {
            return self.argument_pointer(base);
        };
        let reg = Register::General { index: base as u8 };
        if let Some(pointer) =
            self.initial_cursor(preheader, &blocks[&preheader.address], reg, name, true)
        {
            return Some(pointer);
        }
        self.parameter_cursor(preheader, base, entry, incoming)
    }

    fn parameter_cursor(
        &self,
        preheader: &IrBlock,
        base: usize,
        entry: u64,
        incoming: &BTreeMap<u64, Vec<&IrBlock>>,
    ) -> Option<Pointer<'_>> {
        let reg = Register::General { index: base as u8 };
        if !unchanged_on_entry(preheader, reg, entry, incoming) {
            return None;
        }
        self.argument_pointer(base)
    }

    fn argument_pointer(&self, base: usize) -> Option<Pointer<'_>> {
        let parameter = self.parameter(base)?;
        Some(Pointer {
            name: &parameter.name,
            base: super::super::parameter_value(parameter, 64),
            element_size: parameter
                .source_type
                .as_ref()
                .and_then(|ty| ty.pointee_size)
                .and_then(|size| i64::try_from(size).ok())
                .filter(|&size| size > 0),
            bias: 0,
            omitted: BTreeSet::new(),
            capture: None,
            absolute: false,
        })
    }

    pub(super) fn loop_cursors(
        &self,
        iteration: &Iteration<'_>,
        blocks: &BTreeMap<u64, Block>,
        live_in: &BTreeMap<u64, u128>,
        live_after: u128,
        index: CountedIndex<'_>,
        entry: u64,
        incoming: &BTreeMap<u64, Vec<&IrBlock>>,
        omitted: &mut BTreeSet<u64>,
    ) -> Vec<Cursor> {
        let LoopTest::Counted(counter) = &iteration.test else {
            return Vec::new();
        };
        let Some(preheader) = iteration.preheader else {
            return Vec::new();
        };
        if counter.width != 64 {
            return Vec::new();
        }
        let names = std::array::from_fn(|index| self.register_name(index));
        cursor_registers(iteration)
            .into_iter()
            .filter_map(|base| {
                let reg = Register::General { index: base as u8 };
                let name = self.register_name(base);
                if live_after & register_mask(reg) != 0 || reg == counter.register {
                    return None;
                }
                let mut pointer = (!uses(index.span, &name))
                    .then(|| {
                        self.initial_cursor(
                            preheader,
                            &blocks[&preheader.address],
                            reg,
                            &name,
                            index.absolute_start.is_some(),
                        )
                        .or_else(|| {
                            if index.absolute_start.is_some() {
                                return None;
                            }
                            self.parameter_cursor(preheader, base, entry, incoming)
                                .filter(|pointer| pointer.element_size.is_some())
                        })
                    })
                    .flatten();
                let proof = CursorProof::verify(
                    iteration,
                    blocks,
                    base,
                    &names,
                    live_in,
                    live_in.get(&iteration.header).copied().unwrap_or(u128::MAX) | live_after,
                )?;
                let cursor = proof.render(
                    blocks,
                    &name,
                    index.step,
                    index.name,
                    &mut pointer,
                    index.absolute_start,
                )?;
                Some(with_setup(cursor, pointer, &name, omitted))
            })
            .collect()
    }

    fn initial_cursor<'a>(
        &'a self,
        preheader: &IrBlock,
        before: &Block,
        reg: Register,
        name: &str,
        allow_untyped: bool,
    ) -> Option<Pointer<'a>> {
        let mut definitions = preheader
            .operations
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, op)| writes(op, reg));
        let mut bias = 0i64;
        let mut omitted = BTreeSet::new();
        let (position, initializer) = loop {
            let (position, definition) = definitions.next()?;
            if let Some(copy) = AffineCopy::from_operation(definition)
                && copy.destination == copy.source
            {
                let expected = displacement(name.to_owned(), copy.offset);
                if assignment(before, definition.address, name)? != expected
                    || before
                        .body
                        .iter()
                        .filter(|line| line.address == Some(definition.address))
                        .count()
                        != 1
                {
                    return None;
                }
                bias = bias.checked_add(copy.offset)?;
                omitted.insert(definition.address);
            } else {
                break (position, definition);
            }
        };
        let Arm64Effect::Compute {
            operator,
            operands,
            width: 64,
            sets_flags: false,
            ..
        } = initializer.arm64_effect.as_ref()?
        else {
            return None;
        };
        let (root, constant, offset) = match (*operator, operands.as_slice()) {
            ("copy", [root]) => (root, 0, None),
            ("add", [root, Arm64Operand::Immediate { value }]) => {
                (root, i64::try_from(*value).ok()?, None)
            }
            ("sub", [root, Arm64Operand::Immediate { value }]) => {
                (root, -i64::try_from(*value).ok()?, None)
            }
            ("add", [root, offset @ Arm64Operand::Register { .. }]) => (root, 0, Some(offset)),
            _ => return None,
        };
        let bias = bias.checked_add(constant)?;
        let root = register_index(bare_register(root, 64)?)?;
        if self.registers.written & (1 << root) != 0 {
            return None;
        }
        let parameter = self.parameter(root)?;
        let element_size = parameter
            .source_type
            .as_ref()
            .and_then(|ty| ty.pointee_size)
            .and_then(|size| i64::try_from(size).ok())
            .filter(|&size| size > 0);
        if !allow_untyped && element_size.is_none() {
            return None;
        }
        let root_expression = super::super::parameter_value(parameter, 64);
        let (expected, capture) = if let Some(offset) = offset {
            let expression = self.operand(offset, 64);
            let aligned = element_size.filter(|&size| {
                size == 1
                    || (size as u64).is_power_of_two()
                        && alignment(offset, &preheader.operations[..position])
                            >= (size as u64).trailing_zeros()
            });
            let capture = OffsetCapture {
                address: initializer.address,
                expression: if let Some(size) = aligned.filter(|&size| size != 1) {
                    let term = if matches!(offset, Arm64Operand::Register { shift: Some(shift), .. } if shift.operation == "lsl")
                    {
                        expression.clone()
                    } else {
                        format!("({expression})")
                    };
                    format!("(int64_t){term} / {size}")
                } else {
                    expression.clone()
                },
                elements: aligned.is_some(),
                origin: Affine::before(offset, &preheader.operations[..position]),
            };
            (format!("{root_expression} + {expression}"), Some(capture))
        } else {
            omitted.insert(initializer.address);
            (displacement(root_expression.clone(), constant), None)
        };
        if assignment(before, initializer.address, name)? != expected
            || before
                .body
                .iter()
                .filter(|line| line.address == Some(initializer.address))
                .count()
                != 1
            || matches!(preheader.terminator.exit, IrExit::Jump { .. })
                && before.body.iter().any(|line| {
                    line.address > Some(initializer.address)
                        && !line
                            .address
                            .is_some_and(|address| omitted.contains(&address))
                        && uses(&line.text, name)
                })
        {
            return None;
        }
        Some(Pointer {
            name: &parameter.name,
            base: root_expression,
            element_size,
            bias,
            omitted,
            capture,
            absolute: false,
        })
    }
}

fn with_setup(
    mut cursor: Cursor,
    pointer: Option<Pointer<'_>>,
    name: &str,
    omitted: &mut BTreeSet<u64>,
) -> Cursor {
    if let Some(pointer) = pointer {
        omitted.extend(pointer.omitted);
        if let Some(capture) = pointer.capture {
            if capture.expression == name {
                omitted.insert(capture.address);
            } else {
                cursor.capture =
                    Some((capture.address, format!("{name} = {};", capture.expression)));
            }
        }
    }
    cursor
}

fn unchanged_on_entry(
    preheader: &IrBlock,
    register: Register,
    entry: u64,
    incoming: &BTreeMap<u64, Vec<&IrBlock>>,
) -> bool {
    let mut pending = vec![preheader];
    let mut visited = BTreeSet::new();
    while let Some(block) = pending.pop() {
        if !visited.insert(block.address) {
            continue;
        }
        if visited.len() > 64
            || block.recovered
            || block.terminator.arm64_call.is_some()
            || block.operations.iter().any(|op| writes(op, register))
        {
            return false;
        }
        if let Some(sources) = incoming.get(&block.address) {
            pending.extend(sources.iter().copied());
        } else if block.address != entry {
            return false;
        }
    }
    visited.contains(&entry)
}

fn cursor_registers(iteration: &Iteration<'_>) -> BTreeSet<usize> {
    let operations = iteration.order.iter().flat_map(|block| &block.operations);
    operations
        .clone()
        .filter_map(memory)
        .filter_map(|memory| general_index(memory.base))
        .chain(operations.filter_map(|op| {
            let update = AffineCopy::from_operation(op)?;
            (update.destination == update.source).then_some(update.source)
        }))
        .collect()
}

pub(super) fn alignment(operand: &Arm64Operand, earlier: &[IrOperation]) -> u32 {
    let Arm64Operand::Register {
        mut register,
        width: 64,
        extension: None,
        shift,
        inverted: false,
    } = *operand
    else {
        return 0;
    };
    let mut low_zeros = match shift {
        Some(shift) if shift.operation == "lsl" => u32::from(shift.amount),
        None => 0,
        _ => return 0,
    };
    for op in earlier.iter().rev() {
        if !writes(op, register) {
            continue;
        }
        let Some(Arm64Effect::Compute {
            operator,
            operands,
            width: 64,
            ..
        }) = &op.arm64_effect
        else {
            break;
        };
        match (*operator, operands.as_slice()) {
            ("const", [Arm64Operand::Immediate { value }]) => {
                return (low_zeros + value.trailing_zeros()).min(64);
            }
            ("and", [_, Arm64Operand::Immediate { value }]) => {
                return (low_zeros + value.trailing_zeros()).min(64);
            }
            ("copy", [source]) | ("lsl", [source, Arm64Operand::Immediate { .. }]) => {
                let Some(source) = bare_register(source, 64) else {
                    break;
                };
                register = source;
                if let [_, Arm64Operand::Immediate { value }] = operands.as_slice() {
                    low_zeros = (low_zeros + *value as u32).min(64);
                }
            }
            _ => break,
        }
    }
    low_zeros
}

fn general_index(register: Register) -> Option<usize> {
    match register {
        Register::General { index } => Some(usize::from(index)),
        _ => None,
    }
}

struct AffineCopy {
    destination: usize,
    source: usize,
    offset: i64,
}

impl AffineCopy {
    fn from_operation(op: &IrOperation) -> Option<Self> {
        let Arm64Effect::Compute {
            operator,
            destination,
            operands,
            width: 64,
            sets_flags: false,
        } = op.arm64_effect.as_ref()?
        else {
            return None;
        };
        let (source, offset) = match (*operator, operands.as_slice()) {
            ("copy", [source]) => (source, 0),
            ("add", [source, Arm64Operand::Immediate { value }]) => {
                (source, i64::try_from(*value).ok()?)
            }
            ("sub", [source, Arm64Operand::Immediate { value }]) => {
                (source, -i64::try_from(*value).ok()?)
            }
            _ => return None,
        };
        Some(Self {
            destination: general_index(*destination)?,
            source: general_index(bare_register(source, 64)?)?,
            offset,
        })
    }

    fn assignment(&self, names: &[String; 31]) -> String {
        format!(
            "{} = {};",
            names[self.destination],
            displacement(names[self.source].clone(), self.offset)
        )
    }
}

struct Access {
    block: u64,
    row: usize,
    argument: Range<usize>,
    offset: i64,
}

struct CursorProof {
    lines: BTreeMap<(u64, usize), Option<String>>,
    updates: Vec<u64>,
    accesses: Vec<Access>,
    advance: i64,
    compare_offset: Option<i64>,
}

impl CursorProof {
    fn verify(
        iteration: &Iteration<'_>,
        blocks: &BTreeMap<u64, Block>,
        root: usize,
        names: &[String; 31],
        live_in: &BTreeMap<u64, u128>,
        live_on_boundary: u128,
    ) -> Option<Self> {
        let mut phases = [None; 31];
        phases[root] = Some(0i64);
        let mut incoming = BTreeMap::from([(iteration.header, phases)]);
        let mut lines = BTreeMap::new();
        let mut updates = Vec::new();
        let mut accesses = Vec::new();
        let mut last_delta = None;
        let mut compare_offset = None;
        for ir in &iteration.order {
            let block = &blocks[&ir.address];
            let mut phases = incoming.remove(&ir.address)?;
            let mut start = 0;
            for op in &ir.operations {
                let end = start
                    + block.body[start..].partition_point(|line| line.address <= Some(op.address));
                let rows = start..end;
                start = end;
                if matches!(&iteration.test, LoopTest::Pointer(test) if test.address == op.address)
                {
                    // The loop test observes the cursor before subsequent updates.
                    compare_offset = phases[root];
                    continue;
                }
                let copy =
                    AffineCopy::from_operation(op).filter(|copy| phases[copy.source].is_some());
                let transfer = memory(op).and_then(|memory| {
                    let base = general_index(memory.base)?;
                    Some((memory, base, phases[base]?))
                });
                let update = if let Some(copy) = copy {
                    if copy.destination != root && live_on_boundary & (1 << copy.destination) != 0 {
                        return None;
                    }
                    let phase = phases[copy.source]?.checked_add(copy.offset)?;
                    Some((copy.destination, phase, copy.assignment(names)))
                } else if let Some((memory, base, phase)) = transfer {
                    if memory.indexed
                        || memory.register_post_index
                        || matches!(op.arm64_effect, Some(Arm64Effect::Load { destination, second, .. })
                        if destination == memory.base || second == Some(memory.base))
                    {
                        return None;
                    }
                    if let Some(delta) = memory.writeback {
                        let name = &names[base];
                        Some((
                            base,
                            phase.checked_add(delta)?,
                            format!("{name} = {};", displacement(name.clone(), delta)),
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                };
                let mut found_update = false;
                for row in rows {
                    let line = &block.body[row];
                    if line.address != Some(op.address) {
                        return None;
                    }
                    if update
                        .as_ref()
                        .is_some_and(|(_, _, expected)| line.text == *expected)
                    {
                        if std::mem::replace(&mut found_update, true) {
                            return None;
                        }
                        lines.insert((ir.address, row), None);
                        updates.push(op.address);
                        continue;
                    }
                    let rhs_start = line.text.find(" = ").map_or(0, |position| position + 3);
                    let mut references = phases
                        .iter()
                        .enumerate()
                        .filter(|(_, phase)| phase.is_some())
                        .flat_map(|(reg, _)| {
                            word_offsets(&line.text[rhs_start..], &names[reg])
                                .map(move |start| (reg, rhs_start + start))
                        });
                    if let Some((reg, location)) = references.next() {
                        let (memory, base, phase) = transfer?;
                        if base != reg || references.next().is_some() {
                            return None;
                        }
                        accesses.push(Access::identify(
                            ir.address,
                            row,
                            &line.text,
                            location,
                            &names[reg],
                            phase,
                            memory.offset,
                        )?);
                    }
                }
                // Kill an older alias when the register is reused, then apply the
                // assignment using the source phase captured before this instruction.
                for (reg, phase) in phases
                    .iter_mut()
                    .enumerate()
                    .filter(|(_, phase)| phase.is_some())
                {
                    if writes(op, Register::General { index: reg as u8 }) {
                        *phase = None;
                    }
                }
                if let Some((destination, phase, _)) = update {
                    if !found_update {
                        return None;
                    }
                    phases[destination] = Some(phase);
                }
                phases[root]?;
            }
            if start != block.body.len() {
                return None;
            }
            if ir.address == iteration.latch.address {
                last_delta = phases[root];
                continue;
            }
            if let Exit::Branch { condition, .. } = &block.exit
                && phases
                    .iter()
                    .enumerate()
                    .any(|(reg, phase)| phase.is_some() && uses(condition, &names[reg]))
            {
                return None;
            }
            for target in targets(&ir.terminator.exit) {
                let saved = incoming.entry(target).or_insert(phases);
                let live = live_in.get(&target).copied().unwrap_or(u128::MAX);
                for (reg, (existing, next)) in saved.iter_mut().zip(phases).enumerate() {
                    if *existing != next {
                        if reg == root || live & (1 << reg) != 0 {
                            return None;
                        }
                        *existing = None;
                    }
                }
            }
        }
        let advance = last_delta?;
        if accesses.is_empty() || advance <= 0 {
            return None;
        }
        Some(Self {
            lines,
            updates,
            accesses,
            advance,
            compare_offset,
        })
    }

    fn render(
        self,
        blocks: &BTreeMap<u64, Block>,
        root: &str,
        step: u64,
        index: &str,
        pointer: &mut Option<Pointer<'_>>,
        absolute_start: Option<Affine>,
    ) -> Option<Cursor> {
        let step = i64::try_from(step).ok()?;
        if step == 0 || self.advance % step != 0 {
            return None;
        }
        let scale = self.advance / step;
        if let Some(start) = absolute_start {
            let pointer = pointer.as_mut()?;
            let capture = pointer.capture.take()?;
            pointer.bias = pointer
                .bias
                .wrapping_add(capture.origin?.rebase(start, scale)?);
            pointer.omitted.insert(capture.address);
            pointer.absolute = true;
        }
        let mut lines = self.lines;
        for access in self.accesses {
            let address = render_address(root, index, scale, access.offset, pointer.as_ref())?;
            let mut text = blocks[&access.block].body[access.row].text.clone();
            text.replace_range(access.argument, &address);
            lines.insert((access.block, access.row), Some(text));
        }
        Some(Cursor {
            lines,
            updates: self.updates,
            capture: None,
        })
    }
}

impl Access {
    fn identify(
        block: u64,
        row: usize,
        text: &str,
        start: usize,
        name: &str,
        phase: i64,
        base_offset: i64,
    ) -> Option<Self> {
        // The only permitted read is the first argument of the lifted transfer.
        if !text[..start].ends_with('(') {
            return None;
        }
        let end = start + text[start..].find([',', ')'])?;
        let suffix = &text[start + name.len()..end];
        let offset = match suffix.as_bytes() {
            [] => 0,
            [b' ', b'+', b' ', ..] => parse_offset(&suffix[3..])?,
            [b' ', b'-', b' ', ..] => -parse_offset(&suffix[3..])?,
            _ => return None,
        };
        (offset >= base_offset).then_some(Self {
            block,
            row,
            argument: start..end,
            offset: offset.checked_add(phase)?,
        })
    }
}

fn render_address(
    name: &str,
    index: &str,
    scale: i64,
    bias: i64,
    pointer: Option<&Pointer<'_>>,
) -> Option<String> {
    if let Some(pointer) = pointer {
        let bias = bias.checked_add(pointer.bias)?;
        if let Some(size) = pointer
            .element_size
            .filter(|size| scale % size == 0 && bias % size == 0)
        {
            let index = scaled(index, scale / size, bias / size);
            match &pointer.capture {
                Some(capture) if capture.elements => {
                    return Some(format!(
                        "(uintptr_t)&{}[(int64_t)({name} + {index})]",
                        pointer.name
                    ));
                }
                None => {
                    let index = if bias < 0 || pointer.absolute {
                        format!("(int64_t)({index})")
                    } else {
                        index
                    };
                    return Some(format!("(uintptr_t)&{}[{index}]", pointer.name));
                }
                _ => {}
            }
        }
        let index = scaled(index, scale, bias);
        return Some(match &pointer.capture {
            Some(capture) if capture.elements => format!(
                "{} + {name} * {} + {index}",
                pointer.base,
                pointer
                    .element_size
                    .expect("known element size for a typed capture")
            ),
            Some(_) => format!("{} + {name} + {index}", pointer.base),
            None => format!("{} + {index}", pointer.base),
        });
    }
    Some(format!("{name} + {}", scaled(index, scale, bias)))
}

fn parse_offset(text: &str) -> Option<i64> {
    if let Some(hex) = text.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}

fn scaled(index: &str, scale: i64, bias: i64) -> String {
    let expression = if scale == 1 {
        index.to_owned()
    } else {
        format!("{index} * {scale}")
    };
    displacement(expression, bias)
}
