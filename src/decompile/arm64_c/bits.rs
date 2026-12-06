use super::{
    Arm64Effect, Arm64Operand, Arm64Predicate, Flow, IrBlock, IrExit, IrOperation, Line, Printer,
    Register, ValueType, cast, cpu, literal, ordinary_return, register_index, word_offsets,
};
use crate::debug::BitfieldAccess;
use cpu::{BitfieldKind, BitfieldMove, LogicOperand, ValueOp, low_bits};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn bitfield(operator: &str, width: u8, operands: &[String]) -> Option<String> {
    let kind = BitfieldKind::from_operator(operator)?;
    let (old_destination, source, rotate, end) = match operands {
        [old, source, rotate, end] if kind == BitfieldKind::Insert => {
            (old.as_str(), source, rotate, end)
        }
        [source, rotate, end] if kind != BitfieldKind::Insert => ("0", source, rotate, end),
        _ => return None,
    };
    let field = BitfieldMove::new(kind, width, immediate(rotate)?, immediate(end)?)?;
    let range = field.range();
    let word_mask = low_bits(width);
    let field_mask = low_bits(range.count);
    let start = range.destination_lsb;
    let preserved = word_mask & !(field_mask << start);

    if source == "0" {
        return Some(if field.reads_destination() && old_destination != "0" {
            format!("({old_destination} & {preserved:#x})")
        } else {
            "0".into()
        });
    }

    let mut value = if range.source_lsb == 0 {
        source.clone()
    } else {
        format!("({source} >> {})", range.source_lsb)
    };
    // Bits shifted out of the word don't need masking.
    if range.source_lsb + range.count + start < width {
        value = format!("({value} & {field_mask:#x})");
    }
    if kind == BitfieldKind::Signed && range.count + start < width {
        if range.count == 1 {
            let set_mask = word_mask & (u64::MAX << start);
            return Some(format!("({value} ? {set_mask:#x} : 0)"));
        }
        let sign = 1u64 << (range.count - 1);
        value = format!("(({value} ^ {sign:#x}) - {sign:#x})");
    }
    if start != 0 {
        value = format!("({value} << {start})");
    }
    if field.reads_destination() && old_destination != "0" {
        value = format!("(({old_destination} & {preserved:#x}) | {value})");
    }
    Some(value)
}

pub(super) fn extract_pair(width: u8, left: &str, right: &str, shift: &str) -> Option<String> {
    let shift = immediate(shift)?;
    if shift >= width {
        return None;
    }
    if shift == 0 {
        return Some(right.to_owned());
    }
    let joined = match (left, right) {
        ("0", "0") => "0".into(),
        ("0", right) => format!("({} >> {shift})", cast(width, false, right)),
        (left, "0") => format!("({} << {})", cast(width, false, left), width - shift),
        (left, right) => format!(
            "(({} << {}) | ({} >> {shift}))",
            cast(width, false, left),
            width - shift,
            cast(width, false, right),
        ),
    };
    Some(joined)
}

pub(super) fn immediate(text: &str) -> Option<u8> {
    if let Some(hex) = text.strip_prefix("0x") {
        u8::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}

#[derive(Clone, Copy)]
enum FieldValue {
    Register { index: u8, width: u8, shift: u8 },
    Constant(u64),
}

struct FieldStore<'a> {
    load: &'a IrOperation,
    sequence: &'a [IrOperation],
    fields: Vec<FieldInsertion>,
    temporaries: u32,
}

#[derive(Clone, Copy)]
struct FieldInsertion {
    lsb: u8,
    width: u8,
    value: FieldValue,
}

impl FieldInsertion {
    fn mask(self) -> u64 {
        low_bits(self.width) << self.lsb
    }
}

#[derive(Clone, Default)]
struct PackedWord {
    // Bits copied at the same positions from the one original load.
    preserved: u64,
    fields: Vec<FieldInsertion>,
}

impl PackedWord {
    fn field_mask(&self) -> u64 {
        self.fields
            .iter()
            .fold(0, |mask, field| mask | field.mask())
    }

    fn occupied(&self) -> u64 {
        self.preserved | self.field_mask()
    }

    fn insert(&mut self, field: FieldInsertion) -> Option<()> {
        let mask = field.mask();
        if self.field_mask() & mask != 0 {
            return None;
        }
        self.preserved &= !mask;
        self.fields.push(field);
        Some(())
    }
}

fn contiguous_bits(mask: u64) -> Option<(u8, u8)> {
    if mask == 0 {
        return None;
    }
    let start = mask.trailing_zeros() as u8;
    let bits = mask >> start;
    let width = bits.trailing_ones() as u8;
    (bits == low_bits(width)).then_some((start, width))
}

fn field_update(
    operation: ValueOp,
    storage: u8,
    access_width: u8,
    constant: Option<(u8, u64)>,
) -> Option<FieldInsertion> {
    match operation {
        ValueOp::Bitfield { dst, src, field }
            if dst == storage
                && src != storage
                && field.kind == BitfieldKind::Insert
                && field.width >= access_width =>
        {
            let range = field.range();
            if range.destination_lsb + range.count > access_width {
                return None;
            }
            let value = match constant {
                Some((reg, value)) if reg == src => {
                    FieldValue::Constant((value >> range.source_lsb) & low_bits(range.count))
                }
                None if src == 31 => FieldValue::Constant(0),
                None => FieldValue::Register {
                    index: src,
                    width: field.width,
                    shift: range.source_lsb,
                },
                _ => return None,
            };
            Some(FieldInsertion {
                lsb: range.destination_lsb,
                width: range.count,
                value,
            })
        }
        ValueOp::Logic {
            dst,
            src,
            op,
            value: LogicOperand::Immediate(immediate),
            wide,
        } if dst == storage
            && src == storage
            && (wide || access_width <= 32)
            && constant.is_none() =>
        {
            let mask = low_bits(access_width);
            let (changed, value) = match op {
                0 => (mask & !immediate, 0),               // AND clears bits.
                1 => (mask & immediate, mask & immediate), // ORR sets bits.
                _ => return None,
            };
            let (start, width) = contiguous_bits(changed)?;
            Some(FieldInsertion {
                lsb: start,
                width,
                value: FieldValue::Constant(value >> start),
            })
        }
        _ => None,
    }
}

fn packed_field_store<'a>(
    sequence: &'a [IrOperation],
    operations: &[ValueOp],
    storage: u8,
    access_width: u8,
) -> Option<FieldStore<'a>> {
    let access_mask = low_bits(access_width);
    let temporaries = operations
        .iter()
        .fold(0, |mask, op| mask | op.writes_mask());
    let mut load = None;
    let mut words = BTreeMap::<u8, PackedWord>::new();
    let mut constants = BTreeMap::<u8, u64>::new();
    for (instruction, operation) in sequence.iter().zip(operations) {
        let (destination, word) = match *operation {
            ValueOp::Load {
                dst,
                bytes,
                signed: false,
                writeback: None,
                ..
            } if load.is_none() && bytes * 8 == access_width => {
                load = Some(instruction);
                (
                    dst,
                    PackedWord {
                        preserved: access_mask,
                        fields: Vec::new(),
                    },
                )
            }
            ValueOp::Constant { dst, value } if dst < 31 => {
                words.remove(&dst);
                constants.insert(dst, value);
                continue;
            }
            ValueOp::MovePart {
                dst,
                mask,
                value,
                wide,
            } => {
                let register = constants.get_mut(&dst)?;
                let width = if wide { 64 } else { 32 };
                *register = ((*register & !mask) | value) & low_bits(width);
                continue;
            }
            ValueOp::Bitfield { dst, src, field } => {
                let range = field.range();
                if range.destination_lsb + range.count > access_width {
                    return None;
                }
                let constant = if src == 31 {
                    Some(0)
                } else {
                    constants.get(&src).copied()
                };
                let value = if let Some(value) = constant {
                    FieldValue::Constant((value >> range.source_lsb) & low_bits(range.count))
                } else if cpu::register_mask(src) & temporaries == 0 {
                    FieldValue::Register {
                        index: src,
                        width: field.width,
                        shift: range.source_lsb,
                    }
                } else {
                    return None;
                };
                let mut word = match field.kind {
                    BitfieldKind::Unsigned => PackedWord::default(),
                    BitfieldKind::Insert if field.width >= access_width => words.get(&dst)?.clone(),
                    _ => return None,
                };
                word.insert(FieldInsertion {
                    lsb: range.destination_lsb,
                    width: range.count,
                    value,
                })?;
                (dst, word)
            }
            ValueOp::Logic {
                dst,
                src,
                op: 0,
                value: LogicOperand::Immediate(mask),
                wide,
            } if wide || access_width <= 32 => {
                let word = if let Some(word) = words.get(&src) {
                    let mut word = word.clone();
                    if word.field_mask() & !mask != 0 {
                        return None;
                    }
                    word.preserved &= mask;
                    word
                } else {
                    if cpu::register_mask(src) & temporaries != 0 || src == 31 {
                        return None;
                    }
                    let (lsb, width) = contiguous_bits(mask & access_mask)?;
                    let value = FieldValue::Register {
                        index: src,
                        width: if wide { 64 } else { 32 },
                        shift: lsb,
                    };
                    PackedWord {
                        preserved: 0,
                        fields: vec![FieldInsertion { lsb, width, value }],
                    }
                };
                (dst, word)
            }
            ValueOp::Logic {
                dst,
                src,
                op: 1,
                value: LogicOperand::Register(other),
                wide,
            } if (wide || access_width <= 32) && !other.invert => {
                let mut left = words.get(&src)?.clone();
                if let Some(right) = words.get(&other.register) {
                    if other.amount != 0 || left.occupied() & right.occupied() != 0 {
                        return None;
                    }
                    left.preserved |= right.preserved;
                    left.fields.extend(&right.fields);
                } else if other.amount == 0
                    && let Some(value) = constants.get(&other.register)
                {
                    merge_constant(&mut left, *value & access_mask, access_mask)?;
                } else {
                    let lsb = u8::try_from(other.amount).ok()?;
                    if cpu::register_mask(other.register) & temporaries != 0
                        || other.register == 31
                        || other.shift != cpu::Shift::Lsl
                        || lsb >= access_width
                    {
                        return None;
                    }
                    let value = FieldValue::Register {
                        index: other.register,
                        width: if wide { 64 } else { 32 },
                        shift: 0,
                    };
                    let field = FieldInsertion {
                        lsb,
                        width: access_width - lsb,
                        value,
                    };
                    if left.occupied() & field.mask() != 0 {
                        return None;
                    }
                    left.insert(field)?;
                }
                (dst, left)
            }
            ValueOp::Logic {
                dst,
                src,
                op: 1,
                value: LogicOperand::Immediate(value),
                wide,
            } if wide || access_width <= 32 => {
                let mut left = words.get(&src)?.clone();
                merge_constant(&mut left, value & access_mask, access_mask)?;
                (dst, left)
            }
            _ => return None,
        };
        if destination >= 31 {
            return None;
        }
        constants.remove(&destination);
        words.insert(destination, word);
    }
    let mut word = words.remove(&storage)?;
    if word.fields.is_empty() || word.occupied() != access_mask {
        return None;
    }
    word.fields.sort_unstable_by_key(|field| field.lsb);
    Some(FieldStore {
        load: load?,
        sequence,
        fields: word.fields,
        temporaries,
    })
}

fn merge_constant(word: &mut PackedWord, value: u64, access_mask: u64) -> Option<()> {
    let empty = access_mask & !word.occupied();
    if value & !empty != 0 {
        return None;
    }
    let (lsb, width) = contiguous_bits(empty)?;
    word.insert(FieldInsertion {
        lsb,
        width,
        value: FieldValue::Constant(value >> lsb),
    })
}

impl Printer<'_> {
    pub(super) fn fold_bitfield_read(
        &self,
        blocks: &[IrBlock],
        block: &IrBlock,
        index: usize,
        body: &mut Vec<Line>,
    ) -> Option<String> {
        let load = &block.operations[index.checked_sub(1)?];
        let Arm64Effect::Load {
            destination:
                source @ Register::General {
                    index: source_index,
                },
            second: None,
            address,
            access_width,
            signed: false,
            unprivileged: false,
            ..
        } = load.arm64_effect.as_ref()?
        else {
            return None;
        };
        let Arm64Effect::Compute {
            destination: destination @ Register::General { .. },
            width,
            operator,
            operands,
            sets_flags: false,
        } = block.operations[index].arm64_effect.as_ref()?
        else {
            return None;
        };
        let [
            Arm64Operand::Register {
                register,
                shift: None,
                extension: None,
                inverted: false,
                ..
            },
            rest @ ..,
        ] = operands.as_slice()
        else {
            return None;
        };
        if register != source || body.last()?.address != Some(load.address) {
            return None;
        }
        let available = u64::from((*access_width).min(*width));
        let (lsb, bits, signed) = match (*operator, rest) {
            ("and", [Arm64Operand::Immediate { value }])
                if *value != 0 && *value == low_bits(value.trailing_ones() as u8) =>
            {
                (0, u64::from(value.trailing_ones()), false)
            }
            (
                "ubfm" | "sbfm",
                [
                    Arm64Operand::Immediate { value: start },
                    Arm64Operand::Immediate { value: end },
                ],
            ) if start <= end && *end < available => (*start, end - start + 1, *operator == "sbfm"),
            ("lsr" | "asr", [Arm64Operand::Immediate { value: shift }])
                if *shift < available && (*operator == "lsr" || available == u64::from(*width)) =>
            {
                (*shift, available - shift, *operator == "asr")
            }
            _ => return None,
        };
        if lsb + bits > available {
            return None;
        }
        let (member, _) = self.bitfield_memory(
            load,
            address,
            *access_width,
            lsb as u8,
            bits as u8,
            BitfieldAccess::Read { signed },
        )?;
        if source != destination
            && !self.bitfield_register_dead(blocks, block, index + 1, *source_index)
        {
            return None;
        }
        body.pop();
        Some(if signed {
            cast(*width, false, &member)
        } else {
            member
        })
    }

    pub(super) fn fold_bitfield_store(
        &self,
        blocks: &[IrBlock],
        block: &IrBlock,
        index: usize,
        body: &mut Vec<Line>,
    ) -> Option<Vec<String>> {
        let store = &block.operations[index];
        let Arm64Effect::Store {
            source: Register::General { index: storage },
            second: None,
            address,
            access_width,
            unprivileged: false,
        } = store.arm64_effect.as_ref()?
        else {
            return None;
        };
        let pointer = store.arm64_argument_address?;
        self.parameter(usize::from(pointer.register))?
            .source_type
            .as_ref()?
            .nonvolatile_record(true)?;
        let FieldStore {
            load,
            sequence,
            fields,
            temporaries,
        } = self.bitfield_store_ops(&block.operations[..index], *storage, *access_width)?;
        let Arm64Effect::Load {
            destination: Register::General { .. },
            second: None,
            address: original_address,
            access_width: original_width,
            signed: false,
            unprivileged: false,
            ..
        } = load.arm64_effect.as_ref()?
        else {
            return None;
        };
        if original_address != address || original_width != access_width {
            return None;
        }
        if cpu::value_op(&self.report.instructions[&load.address]).reads_mask() & temporaries != 0 {
            return None;
        }
        let line_start = body.len().checked_sub(sequence.len())?;
        if body[line_start..]
            .iter()
            .zip(sequence)
            .any(|(line, operation)| line.address != Some(operation.address))
            || (0..31).any(|register| {
                temporaries & cpu::register_mask(register) != 0
                    && !self.bitfield_register_dead(blocks, block, index + 1, register)
            })
        {
            return None;
        }
        let statements = fields
            .into_iter()
            .map(|field| {
                let (member, signed) = self.bitfield_memory(
                    load,
                    address,
                    *access_width,
                    field.lsb,
                    field.width,
                    BitfieldAccess::Write,
                )?;
                let value = self.bitfield_value(field.value, field.width, signed);
                Some(format!("{member} = {value};"))
            })
            .collect::<Option<_>>()?;
        body.truncate(line_start);
        Some(statements)
    }

    fn bitfield_store_ops<'a>(
        &self,
        operations: &'a [IrOperation],
        storage: u8,
        width: u8,
    ) -> Option<FieldStore<'a>> {
        let [.., preceding, update] = operations else {
            return None;
        };
        let decoded =
            |operation: &IrOperation| cpu::value_op(&self.report.instructions[&operation.address]);
        let (sequence, constant) = match decoded(preceding) {
            ValueOp::Constant { dst, value } if dst != storage => (
                operations.get(operations.len().checked_sub(3)?..)?,
                Some((dst, value)),
            ),
            _ => (&operations[operations.len() - 2..], None),
        };
        let update = decoded(update);
        if let Some(field) = field_update(update, storage, width, constant)
            && matches!(decoded(&sequence[0]), ValueOp::Load { dst, .. } if dst == storage)
        {
            return Some(FieldStore {
                load: &sequence[0],
                sequence,
                fields: vec![field],
                temporaries: cpu::register_mask(storage)
                    | constant.map_or(0, |(register, _)| cpu::register_mask(register)),
            });
        }

        if !matches!(
            update,
            ValueOp::Bitfield { .. } | ValueOp::Logic { op: 1, .. }
        ) {
            return None;
        }
        // Look only at the last few adjacent operations in this block.
        let window = &operations[operations.len().saturating_sub(8)..];
        let decoded: Vec<_> = window.iter().map(decoded).collect();
        (0..window.len().saturating_sub(2)).rev().find_map(|start| {
            packed_field_store(&window[start..], &decoded[start..], storage, width)
        })
    }

    fn bitfield_value(&self, value: FieldValue, bits: u8, signed: bool) -> String {
        match value {
            FieldValue::Register {
                index,
                width,
                shift,
            } => {
                if shift == 0
                    && self.registers.written & cpu::register_mask(index) == 0
                    && let Some(parameter) = self.parameter(usize::from(index))
                    && matches!(
                        parameter.value_type,
                        ValueType::Signed(_) | ValueType::Unsigned(_)
                    )
                    && parameter.value_type.bits(64) >= u32::from(bits)
                {
                    return parameter.name.clone();
                }
                let value = self.register(Register::General { index }, width);
                if shift == 0 {
                    value
                } else {
                    format!("({value}) >> {shift}")
                }
            }
            FieldValue::Constant(value) => {
                let shift = 64 - bits;
                let extended = ((value << shift) as i64) >> shift;
                if signed && extended < 0 {
                    extended.to_string()
                } else {
                    literal(value)
                }
            }
        }
    }

    fn bitfield_register_dead(
        &self,
        blocks: &[IrBlock],
        block: &IrBlock,
        start: usize,
        source: u8,
    ) -> bool {
        let mask = cpu::register_mask(source);
        let mut pending = vec![(block, start)];
        let mut visited = BTreeSet::new();
        let mut budget = 128usize;
        'path: while let Some((block, start)) = pending.pop() {
            if budget == 0 {
                return false;
            }
            budget -= 1;
            for operation in &block.operations[start..] {
                if budget == 0 {
                    return false;
                }
                budget -= 1;
                let instruction = &self.report.instructions[&operation.address];
                if instruction.flow != Flow::Next {
                    return false;
                }
                let effect = cpu::value_op(instruction);
                if effect.reads_mask() & mask != 0 {
                    return false;
                }
                if effect.writes_mask() & mask != 0 {
                    continue 'path;
                }
            }
            let terminal = &block.terminator;
            if terminal.arm64_call.is_some() {
                return false;
            }
            let edges = match &terminal.exit {
                IrExit::Return { .. }
                    if (2..18).contains(&source)
                        && ordinary_return(self.report, terminal.address) =>
                {
                    continue;
                }
                IrExit::Jump { target } => [Some(*target), None],
                IrExit::Branch { taken, other, .. } => {
                    match terminal.arm64_condition {
                        Some(Arm64Predicate::Flags { .. }) => {}
                        Some(
                            Arm64Predicate::Zero { register, .. }
                            | Arm64Predicate::Bit { register, .. },
                        ) if register_index(register) != Some(usize::from(source)) => {}
                        _ => return false,
                    }
                    [Some(*taken), Some(*other)]
                }
                _ => return false,
            };
            for edge in edges.into_iter().flatten() {
                if visited.insert(edge) {
                    let Ok(index) = blocks.binary_search_by_key(&edge, |block| block.address)
                    else {
                        return false;
                    };
                    pending.push((&blocks[index], 0));
                }
            }
        }
        true
    }

    pub(super) fn fold_boolean_mask(
        &mut self,
        previous: &IrOperation,
        operation: &IrOperation,
        body: &mut Vec<Line>,
    ) -> Option<String> {
        let Arm64Effect::Compute {
            destination,
            width: boolean_width,
            operator: "csinc",
            operands,
            ..
        } = previous.arm64_effect.as_ref()?
        else {
            return None;
        };
        let [
            Arm64Operand::Register {
                register: Register::Zero,
                ..
            },
            Arm64Operand::Register {
                register: Register::Zero,
                ..
            },
            Arm64Operand::Condition { .. },
        ] = operands.as_slice()
        else {
            return None;
        };
        let Arm64Effect::Compute {
            destination: mask_destination,
            width,
            operator: "sbfm",
            operands,
            ..
        } = operation.arm64_effect.as_ref()?
        else {
            return None;
        };
        let [
            Arm64Operand::Register {
                register: source, ..
            },
            Arm64Operand::Immediate { value: 0 },
            Arm64Operand::Immediate { value: 0 },
        ] = operands.as_slice()
        else {
            return None;
        };
        if source != destination || *mask_destination == Register::Zero {
            return None;
        }
        let line = body.last()?;
        if line.address != Some(previous.address) {
            return None;
        }
        let (name, value) = line.text.strip_suffix(';')?.split_once(" = ")?;
        let index = register_index(*destination)?;
        if name != self.register_name(index) {
            return None;
        }
        let value = if *boolean_width == 32 && self.registers.widths[index] > 32 {
            value.strip_prefix("(uint32_t)(")?.strip_suffix(')')?
        } else {
            value
        };
        if mask_destination != destination && word_offsets(value, name).next().is_some() {
            return None;
        }
        let mask = format!("({value} ? {:#x} : 0)", low_bits(*width));
        if mask_destination == destination {
            body.pop();
        } else {
            self.folded_assignments.insert(previous.address);
        }
        Some(mask)
    }
}
