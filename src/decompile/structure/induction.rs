use super::{Exit, FlowGraph, NaturalLoop, invert};
use crate::decompile::{Line, ValueType, Variable, Writer, X86Mode, word_offsets};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

pub(super) struct CounterLoop {
    pub name: String,
    pub start: u64,
    pub guard_exit: usize,
    pub condition: String,
    pub test_address: u64,
    pub post_tested: bool,
    pub latch: u64,
    pub step_start: usize,
    pub step: String,
}

impl CounterLoop {
    pub fn discover(graph: &FlowGraph<'_>, natural_loop: &NaturalLoop) -> Option<Self> {
        let latch = natural_loop.latch?;
        let post_tested =
            !matches!(graph.exit(latch), Exit::Goto(target) if *target == natural_loop.header);
        let test = if post_tested {
            latch
        } else {
            natural_loop.header
        };
        let Exit::Branch {
            condition,
            taken,
            other,
        } = graph.exit(test)
        else {
            return None;
        };
        let (condition, start, guard_exit) =
            if let Ok(index) = natural_loop.exits.binary_search(taken) {
                (invert(condition), *other, index)
            } else {
                (
                    condition.clone(),
                    *taken,
                    natural_loop.exits.binary_search(other).ok()?,
                )
            };
        if (start == natural_loop.header) != post_tested || !natural_loop.members.contains(&start) {
            return None;
        }

        let latch_body = &graph.blocks[&latch].body;
        let test_body = if post_tested {
            &[][..]
        } else {
            &graph.blocks[&test].body
        };
        let mut end = latch_body.len();
        let (name, step_start, compare) = loop {
            let (name, start) = counter_step(&latch_body[..end])?;
            if let Some(compare) = counter_condition(test_body, &condition, name) {
                break (name, start, compare);
            }
            // Optimized loops may step an address register after the index.
            // Move both updates together, in their original order.
            end = start;
        };
        let step = latch_body[step_start..]
            .iter()
            .map(|line| line.text.trim_end_matches(';'))
            .collect::<Vec<_>>()
            .join(", ");
        Some(Self {
            name: name.to_owned(),
            start,
            guard_exit,
            condition: compare,
            test_address: graph.blocks[&test].exit_address,
            post_tested,
            latch,
            step_start,
            step,
        })
    }

    pub fn initializer<'a>(
        &self,
        graph: &'a FlowGraph<'_>,
        natural_loop: &NaturalLoop,
    ) -> Option<(&'a Line, &'a [Line])> {
        let preheader = natural_loop.preheader?;
        if !matches!(graph.exit(preheader), Exit::Goto(target) if *target == natural_loop.header) {
            return None;
        }
        let lines = &graph.blocks[&preheader].body;
        let position = lines
            .iter()
            .rposition(|line| assignment(&line.text).is_some_and(|(name, _)| name == self.name))?;
        let (name, expression) = assignment(&lines[position].text)?;
        let source = operand_name(expression);
        if (source.is_none() && nonzero_integer(expression).is_none()) || source == Some(name) {
            return None;
        }
        let tail = &lines[position + 1..];
        if !tail.iter().all(|line| {
            assignment(&line.text).is_some_and(|(destination, value)| {
                let value_name = operand_name(value);
                Some(destination) != source
                    && value_name != Some(name)
                    && (value_name.is_some() || nonzero_integer(value).is_some())
            })
        }) {
            return None;
        }
        Some((&lines[position], tail))
    }
}

fn counter_condition(body: &[Line], condition: &str, index: &str) -> Option<String> {
    match body {
        [] if compares(condition, index) => Some(condition.to_owned()),
        [copy] => {
            // Keep the temporary write even on the final test.
            let (temporary, value) = assignment(&copy.text)?;
            let source = operand_name(value)?;
            if temporary != index
                && (compares(condition, index) || source == index && compares(condition, temporary))
            {
                Some(format!("({}, {condition})", copy.text.strip_suffix(';')?))
            } else {
                None
            }
        }
        _ => None,
    }
}

#[derive(Debug)]
pub(in crate::decompile) struct Index {
    pub name: String,
    pub lines: Range<usize>,
    pub has_initializer: bool,
    pub unrolled: bool,
}

pub(in crate::decompile) fn name_indices(
    mut indices: Vec<Index>,
    text: &mut Writer,
    locals: &mut Vec<Variable>,
    mode: X86Mode,
) {
    if indices.is_empty() {
        return;
    }
    indices.sort_by_key(|index| index.lines.start);
    let has_opaque_code = text.lines.iter().any(|line| {
        [
            "__call(",
            "__jump(",
            "__asm(",
            "__read_",
            "__x86_condition(",
        ]
        .iter()
        .any(|word| line.text.contains(word))
    });
    if has_opaque_code {
        return;
    }
    let mut occupied = BTreeSet::new();
    let mut occurrences: BTreeMap<_, Vec<usize>> = indices
        .iter()
        .map(|index| (index.name.clone(), Vec::new()))
        .collect();
    for (row, line) in text.lines.iter().enumerate() {
        for word in line
            .text
            .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
        {
            if matches!(word, "i" | "j" | "k") || word.starts_with("index_") {
                occupied.insert(word.to_owned());
            }
            if let Some(rows) = occurrences.get_mut(word) {
                if rows.last() != Some(&row) {
                    rows.push(row);
                }
            }
        }
    }
    let mut names = ["i", "j", "k"]
        .into_iter()
        .map(str::to_owned)
        .chain((1..).map(|n| format!("index_{n}")));
    let mut renamed = BTreeSet::new();
    let mut declarations = Vec::new();
    let mut aliases = Vec::new();
    let register_value = ValueType::Unsigned(mode.bitness());
    let register_type = register_value.c_name();
    for index in indices {
        if renamed.contains(&index.name) {
            continue;
        }
        let rows = &occurrences[&index.name];
        if rows.is_empty() || rows.iter().any(|&row| text.lines[row].text.contains('"')) {
            continue;
        }
        if let Some(variable) = locals.iter_mut().find(|var| var.name == index.name) {
            if !variable.name.starts_with("local_")
                || variable.source_name.is_some()
                || variable.source_type.is_some()
            {
                continue;
            }
            let Some(name) = names.find(|name| occupied.insert(name.clone())) else {
                return;
            };
            for &row in rows {
                rename(&mut text.lines[row].text, &index.name, &name);
            }
            variable.name = name;
            renamed.insert(index.name);
        } else if machine_register(&index.name, mode) {
            let confined = index.has_initializer
                && rows.first().is_some_and(|row| index.lines.contains(row))
                && rows.last().is_some_and(|row| index.lines.contains(row));
            let before = rows.partition_point(|&row| row < index.lines.start);
            let after = rows.partition_point(|&row| row < index.lines.end);
            let initialized_in_function = !index.has_initializer
                && before == 1
                && text.lines[rows[0]]
                    .text
                    .strip_prefix("    ")
                    .and_then(assignment)
                    .is_some_and(|(name, value)| {
                        name == index.name
                            && (operand_name(value).is_some() || nonzero_integer(value).is_some())
                            && operand_name(value) != Some(name)
                    })
                && rows[after..]
                    .iter()
                    .all(|&row| !writes_name(&text.lines[row].text, &index.name));
            let scoped_alias = index.unrolled && !confined && !initialized_in_function;
            if !confined && !initialized_in_function && !scoped_alias {
                continue;
            }
            let Some(name) = names.find(|name| occupied.insert(name.clone())) else {
                return;
            };
            for &row in rows
                .iter()
                .filter(|&&row| !scoped_alias || index.lines.contains(&row))
            {
                rename(&mut text.lines[row].text, &index.name, &name);
            }
            if confined {
                let header = &mut text.lines[index.lines.start].text;
                if let Some(start) = header.find("for (") {
                    header.insert_str(start + 5, &format!("{register_type} "));
                }
            } else if scoped_alias {
                let line = &text.lines[index.lines.start].text;
                let padding = &line[..line.len() - line.trim_start().len()];
                let init = if index.has_initializer {
                    String::new()
                } else {
                    format!(" = {}", index.name)
                };
                for (row, statement) in [
                    (
                        index.lines.start,
                        format!("{padding}{register_type} {name}{init};"),
                    ),
                    (
                        index.lines.end,
                        format!("{padding}{} = {name};", index.name),
                    ),
                ] {
                    aliases.push((
                        row,
                        Line {
                            address: None,
                            text: statement,
                            decode_gap: None,
                        },
                    ));
                }
            } else {
                declarations.push(Line {
                    address: None,
                    text: format!("    {register_type} {name};"),
                    decode_gap: None,
                });
            }
            locals.push(Variable {
                name,
                value_type: register_value,
                location: format!("{} (loop index)", index.name),
                source_type: None,
                source_name: None,
            });
            renamed.insert(index.name);
        }
    }
    aliases.sort_by_key(|(row, _)| *row);
    for (row, line) in aliases.into_iter().rev() {
        text.lines.insert(row, line);
    }
    text.lines.splice(1..1, declarations);
}

fn writes_name(text: &str, name: &str) -> bool {
    word_offsets(text, name).any(|offset| text[offset + name.len()..].starts_with(" = "))
}

fn rename(text: &mut String, from: &str, to: &str) {
    let positions: Vec<_> = word_offsets(text, from).collect();
    for offset in positions.into_iter().rev() {
        text.replace_range(offset..offset + from.len(), to);
    }
}

fn machine_register(name: &str, mode: X86Mode) -> bool {
    match mode {
        X86Mode::X64 => matches!(
            name,
            "rax"
                | "rbx"
                | "rcx"
                | "rdx"
                | "rsi"
                | "rdi"
                | "r8"
                | "r9"
                | "r10"
                | "r11"
                | "r12"
                | "r13"
                | "r14"
                | "r15"
        ),
        X86Mode::X86 => matches!(name, "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi"),
    }
}

fn counter_step(lines: &[Line]) -> Option<(&str, usize)> {
    let (name, rhs) = assignment(&lines.last()?.text)?;
    if increment(rhs, name) {
        return Some((name, lines.len() - 1));
    }
    // Load, update and store of a stack counter via a machine temporary.
    let prefix = lines.len().checked_sub(3)?;
    let (temporary, initial) = assignment(&lines[prefix].text)?;
    let (updated, update) = assignment(&lines[prefix + 1].text)?;
    (name != temporary
        && updated == temporary
        && operand_name(initial) == Some(name)
        && operand_name(rhs) == Some(temporary)
        && increment(update, temporary))
    .then_some((name, prefix))
}

fn increment(rhs: &str, name: &str) -> bool {
    let rhs = unwrap(rhs);
    rhs.split_once(" + ")
        .or_else(|| rhs.split_once(" - "))
        .is_some_and(|(left, right)| {
            operand_name(left) == Some(name)
                && nonzero_integer(right).is_some_and(|nonzero| nonzero)
        })
}

fn compares(expr: &str, name: &str) -> bool {
    [" < ", " > ", " <= ", " >= ", " != ", " == "]
        .into_iter()
        .filter_map(|op| expr.split_once(op))
        .any(|(left, right)| {
            let scalar = |value| operand_name(value).is_some() || nonzero_integer(value).is_some();
            (operand_name(left) == Some(name) && scalar(right))
                || (operand_name(right) == Some(name) && scalar(left))
        })
}

fn assignment(line: &str) -> Option<(&str, &str)> {
    let (name, rhs) = line.strip_suffix(';')?.split_once(" = ")?;
    identifier(name).then_some((name, rhs))
}

fn operand_name(expr: &str) -> Option<&str> {
    let value = unwrap(expr);
    identifier(value).then_some(value)
}

fn identifier(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes
        .next()
        .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == b'_')
        && bytes.all(|ch| ch.is_ascii_alphanumeric() || ch == b'_')
}

fn nonzero_integer(expr: &str) -> Option<bool> {
    let value = unwrap(expr);
    let number = if let Some(hex) = value.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()?
    } else {
        value.parse::<u64>().ok()?
    };
    Some(number != 0)
}

fn unwrap(mut expr: &str) -> &str {
    while expr.starts_with('(') {
        let mut depth = 0;
        let Some(end) = expr.bytes().position(|ch| {
            if ch == b'(' {
                depth += 1;
            }
            if ch == b')' {
                depth -= 1;
            }
            depth == 0
        }) else {
            break;
        };
        let inner = &expr[1..end];
        if end + 1 == expr.len() {
            expr = inner;
        } else if matches!(
            inner,
            "uint8_t"
                | "int8_t"
                | "uint16_t"
                | "int16_t"
                | "uint32_t"
                | "int32_t"
                | "uint64_t"
                | "int64_t"
        ) {
            expr = &expr[end + 1..];
        } else {
            break;
        }
    }
    expr
}
