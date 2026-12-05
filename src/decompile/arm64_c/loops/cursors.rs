use super::{
    Arm64Effect, Arm64Operand, Block, Counter, IrBlock, Printer, Register, assignment,
    bare_register, displacement, memory, register_index, register_mask, uses, word_offsets, writes,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Cursor {
    pub(super) lines: BTreeMap<usize, Option<String>>,
    pub(super) updates: Vec<u64>,
}

struct Pointer<'a> {
    name: &'a str,
    element_size: i64,
    bias: i64,
    initializer: u64,
}

impl Printer<'_> {
    pub(super) fn loop_cursors(
        &self,
        ir: &IrBlock,
        preheader: &IrBlock,
        code: &Block,
        before: &Block,
        counter: &Counter,
        live_after: u128,
        index: &str,
        span: &str,
        omitted: &mut BTreeSet<u64>,
    ) -> Vec<Cursor> {
        if counter.width != 64 {
            return Vec::new();
        }
        let bases: BTreeSet<_> = ir
            .operations
            .iter()
            .filter_map(memory)
            .filter_map(|mem| {
                matches!(mem.base, Register::General { .. })
                    .then_some(register_index(mem.base).unwrap())
            })
            .collect();
        bases
            .into_iter()
            .filter_map(|base| {
                let reg = Register::General { index: base as u8 };
                let name = self.register_name(base);
                if live_after & register_mask(reg) != 0 || reg == counter.register {
                    return None;
                }
                let pointer = (!uses(span, &name))
                    .then(|| self.typed_cursor(preheader, before, reg, &name))
                    .flatten();
                let cursor = cursor(ir, code, reg, &name, &counter.step, index, pointer.as_ref())?;
                if let Some(pointer) = pointer {
                    omitted.insert(pointer.initializer);
                }
                Some(cursor)
            })
            .collect()
    }

    fn typed_cursor<'a>(
        &'a self,
        preheader: &IrBlock,
        before: &Block,
        reg: Register,
        name: &str,
    ) -> Option<Pointer<'a>> {
        let initializer = preheader
            .operations
            .iter()
            .rev()
            .find(|op| writes(op, reg))?;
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
        let (root, bias) = match (*operator, operands.as_slice()) {
            ("copy", [root]) => (root, 0),
            ("add", [root, Arm64Operand::Immediate { value }]) => {
                (root, i64::try_from(*value).ok()?)
            }
            ("sub", [root, Arm64Operand::Immediate { value }]) => {
                (root, -i64::try_from(*value).ok()?)
            }
            _ => return None,
        };
        let root = register_index(bare_register(root, 64)?)?;
        if self.registers.written & (1 << root) != 0 {
            return None;
        }
        let parameter = self.parameter(root)?;
        let element_size = i64::try_from(parameter.source_type.as_ref()?.pointee_size?).ok()?;
        if element_size <= 0
            || assignment(before, initializer.address, name).is_none()
            || before
                .body
                .iter()
                .filter(|line| line.address == Some(initializer.address))
                .count()
                != 1
            || before
                .body
                .iter()
                .any(|line| line.address > Some(initializer.address) && uses(&line.text, name))
        {
            return None;
        }
        Some(Pointer {
            name: &parameter.name,
            element_size,
            bias,
            initializer: initializer.address,
        })
    }
}

fn cursor(
    ir: &IrBlock,
    block: &Block,
    reg: Register,
    name: &str,
    step: &u64,
    index: &str,
    pointer: Option<&Pointer<'_>>,
) -> Option<Cursor> {
    let mut delta = 0i64;
    let mut transfers = BTreeMap::new();
    let mut increments = BTreeMap::new();
    for op in &ir.operations {
        let advance = if let Some(access) = memory(op).filter(|access| access.base == reg) {
            if access.indexed || access.register_post_index {
                return None;
            }
            if matches!(op.arm64_effect, Some(Arm64Effect::Load { destination, second, .. }) if destination == reg || second == Some(reg))
            {
                return None;
            }
            transfers.insert(op.address, (delta, access.offset));
            access.writeback
        } else if writes(op, reg) {
            let Some(Arm64Effect::Compute {
                operator,
                width: 64,
                operands,
                sets_flags: false,
                ..
            }) = &op.arm64_effect
            else {
                return None;
            };
            let [source, Arm64Operand::Immediate { value }] = operands.as_slice() else {
                return None;
            };
            if bare_register(source, 64) != Some(reg) {
                return None;
            }
            let value = i64::try_from(*value).ok()?;
            Some(match *operator {
                "add" => value,
                "sub" => -value,
                _ => return None,
            })
        } else {
            None
        };
        if let Some(advance) = advance {
            increments.insert(op.address, advance);
            delta = delta.checked_add(advance)?;
        }
    }
    let step = i64::try_from(*step).ok()?;
    if delta <= 0 || delta % step != 0 {
        return None;
    }
    let scale = delta / step;
    let mut lines = BTreeMap::new();
    let mut memory_seen = false;
    for (row, line) in block.body.iter().enumerate() {
        let mut references = word_offsets(&line.text, name);
        let Some(start) = references.next() else {
            continue;
        };
        let address = line.address?;
        if increments.get(&address).is_some_and(|&advance| {
            line.text == format!("{name} = {};", displacement(name.to_owned(), advance))
        }) {
            lines.insert(row, None);
            continue;
        }
        let &(phase, static_offset) = transfers.get(&address)?;
        // A cursor may occur only as the first argument of this transfer.
        if references.next().is_some() || !line.text[..start].ends_with('(') {
            return None;
        }
        let end = start + line.text[start..].find([',', ')'])?;
        let suffix = &line.text[start + name.len()..end];
        let offset = match suffix.as_bytes() {
            [] => 0,
            [b' ', b'+', b' ', ..] => parse_offset(&suffix[3..])?,
            [b' ', b'-', b' ', ..] => -parse_offset(&suffix[3..])?,
            _ => return None,
        };
        if offset < static_offset {
            return None;
        }
        let bias = offset.checked_add(phase)?;
        let replacement = if let Some(pointer) = pointer {
            let bias = bias.checked_add(pointer.bias)?;
            if scale % pointer.element_size == 0 && bias % pointer.element_size == 0 {
                let index = scaled(
                    index,
                    scale / pointer.element_size,
                    bias / pointer.element_size,
                );
                format!("(uintptr_t)&{}[{index}]", pointer.name)
            } else {
                format!(
                    "(uintptr_t){} + {}",
                    pointer.name,
                    scaled(index, scale, bias)
                )
            }
        } else {
            format!("{name} + {}", scaled(index, scale, bias))
        };
        let mut text = line.text.clone();
        text.replace_range(start..end, &replacement);
        lines.insert(row, Some(text));
        memory_seen = true;
    }
    memory_seen.then(|| Cursor {
        lines,
        updates: increments.into_keys().collect(),
    })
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
