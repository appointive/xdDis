use super::{Line, ValueType, Variable, X86Mode};
use std::collections::BTreeMap;

pub(super) fn simplify<'a>(
    lines: &mut [Line],
    mode: X86Mode,
    variables: impl Iterator<Item = (&'a str, &'a Variable)>,
    machine_result: Option<&str>,
) {
    let native = ValueType::Unsigned(mode.bitness());
    let registers: &[&str] = match mode {
        X86Mode::X86 => &["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"],
        X86Mode::X64 => &[
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11",
            "r12", "r13", "r14", "r15",
        ],
    };
    let mut types: BTreeMap<_, _> = registers.iter().map(|&name| (name, native)).collect();
    for (name, variable) in variables {
        if variable.source_type.is_none() && !variable.value_type.is_pointer() {
            types.insert(name, variable.value_type);
        } else {
            types.remove(name);
        }
    }
    if let Some(register) = machine_result {
        types.insert(register, native);
    }
    for line in lines {
        if line.text.contains('"') || line.text.trim_start().starts_with("/*") {
            continue;
        }
        remove_identity_casts(&mut line.text, &types);
        simplify_assignments(&mut line.text, &types);
    }
}

fn remove_identity_casts(text: &mut String, types: &BTreeMap<&str, ValueType>) {
    let mut from = 0;
    while let Some(relative) = text[from..].find('(') {
        let start = from + relative;
        from = start + 1;
        let tail = &text[from..];
        if !tail.starts_with("uint") && !tail.starts_with("int") {
            continue;
        }
        let Some(end) = tail.find(')') else { break };
        let ty = &tail[..end];
        let operand = from + end + 1;
        let rest = &text[operand..];
        let wrapped = rest.starts_with('(');
        let atom = rest.strip_prefix('(').unwrap_or(rest);
        let length = atom.bytes().take_while(|&byte| identifier(byte)).count();
        let symbol = &atom[..length];
        let suffix = &atom[length..];
        if types.get(symbol).is_some_and(|value| value.c_name() == ty)
            && if wrapped {
                suffix.starts_with(')')
            } else {
                !matches!(suffix.as_bytes().first(), Some(b'[' | b'.' | b'('))
                    && !suffix.starts_with("->")
            }
        {
            let end = operand + length + if wrapped { 2 } else { 0 };
            let keep = symbol.to_owned();
            text.replace_range(start..end, &keep);
            from = start + keep.len();
        } else if wrapped && matches!(ty, "uint8_t" | "uint16_t" | "uint32_t" | "uint64_t") {
            let load = format!("*({ty} *)(");
            if let Some(address) = rest.strip_prefix('(').and_then(|s| s.strip_prefix(&load)) {
                // The dereference already has the requested unsigned type.
                if let Some(end) = matching_paren(address) {
                    if address.as_bytes().get(end + 1) == Some(&b')') {
                        let stop = operand + 1 + load.len() + end + 2;
                        let inner = text[operand + 1..stop - 1].to_owned();
                        text.replace_range(start..stop, &inner);
                        from = start + 1;
                    }
                }
            }
        }
    }
}

fn simplify_assignments(text: &mut String, types: &BTreeMap<&str, ValueType>) {
    let mut from = 0;
    while let Some(relative) = text[from..].find(" = ") {
        let equals = from + relative;
        from = equals + 3;
        let length = text[..equals]
            .bytes()
            .rev()
            .take_while(|&byte| identifier(byte))
            .count();
        let start = equals - length;
        let name = &text[start..equals];
        let prefix = text[..start].trim_end();
        if prefix.ends_with('.') || prefix.ends_with("->") || prefix.ends_with(['*', '&']) {
            continue;
        }
        let Some(&ValueType::Unsigned(bits @ (32 | 64))) = types.get(name) else {
            continue;
        };
        let value = &text[from..];
        let stop = value_end(value);
        let rhs = &value[..stop];
        let Some((cast, inner)) = integer_cast(rhs) else {
            continue;
        };
        if let Some(number) = integer(inner) {
            if number <= mask(cast) {
                let shorter = inner.to_owned();
                text.replace_range(from..from + stop, &shorter);
                from += shorter.len();
            }
            continue;
        }
        if cast != bits {
            continue;
        }
        let Some(rest) = inner.strip_prefix(name) else {
            continue;
        };
        let (subtract, amount) = if let Some(value) = rest.strip_prefix(" + ") {
            (false, integer(value))
        } else {
            (true, rest.strip_prefix(" - ").and_then(integer))
        };
        let Some(amount) = amount.filter(|&amount| amount != 0 && amount <= mask(bits)) else {
            continue;
        };
        let signed = match bits {
            32 => i64::from(amount as i32),
            _ => amount as i64,
        };
        let decrement = signed.is_negative() ^ subtract;
        let magnitude = signed.unsigned_abs();
        let replacement = if magnitude == 1 {
            format!("{}{name}", if decrement { "--" } else { "++" })
        } else {
            let magnitude = if magnitude <= i64::MAX as u64 {
                magnitude.to_string()
            } else {
                format!("{magnitude:#x}")
            };
            format!("{name} {}= {magnitude}", if decrement { "-" } else { "+" })
        };
        text.replace_range(start..from + stop, &replacement);
        from = start + replacement.len();
    }
}

fn value_end(text: &str) -> usize {
    let mut depth = 0;
    for (index, byte) in text.bytes().enumerate() {
        match byte {
            b'(' => depth += 1,
            b';' | b',' | b')' if depth == 0 => return index,
            b')' => depth -= 1,
            _ => {}
        }
    }
    text.len()
}

fn matching_paren(text: &str) -> Option<usize> {
    let mut depth = 0;
    text.bytes().position(|byte| match byte {
        b'(' => {
            depth += 1;
            false
        }
        b')' if depth == 0 => true,
        b')' => {
            depth -= 1;
            false
        }
        _ => false,
    })
}

fn integer_cast(value: &str) -> Option<(u32, &str)> {
    let (bits, operand) = value.strip_prefix("(uint")?.split_once("_t)")?;
    let bits = match bits {
        "8" => 8,
        "16" => 16,
        "32" => 32,
        "64" => 64,
        _ => return None,
    };
    let operand = if let Some(inner) = operand.strip_prefix('(') {
        let end = matching_paren(inner)?;
        if end + 1 != inner.len() {
            return None;
        }
        &inner[..end]
    } else {
        operand
    };
    Some((bits, operand))
}

fn mask(bits: u32) -> u64 {
    u64::MAX >> (64 - bits)
}

fn integer(value: &str) -> Option<u64> {
    if let Some(hex) = value.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()
    } else {
        value.parse().ok()
    }
}

fn identifier(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}
