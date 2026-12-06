use super::{
    Arm64Effect, Arm64Operand, Arm64Predicate, Flow, IrBlock, IrExit, IrOperation, Line, Printer,
    Register, cast, cpu, ordinary_return, register_index, word_offsets,
};
use cpu::{BitfieldKind, BitfieldMove, low_bits};
use std::collections::BTreeSet;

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
        let member =
            self.bitfield_memory(load, address, *access_width, lsb as u8, bits as u8, signed)?;
        if source != destination
            && !self.bitfield_source_dead(blocks, block, index + 1, *source_index)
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

    fn bitfield_source_dead(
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
