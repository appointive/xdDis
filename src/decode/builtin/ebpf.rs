use super::{Decoded, Flow};

pub(crate) fn ebpf_lddw_hint(source: u8) -> Option<&'static str> {
    Some(match source {
        0 => "",
        1 => "map_fd ",
        2 => "map_value ",
        3 => "btf_id ",
        4 => "function ",
        5 => "map_index ",
        6 => "map_index_value ",
        _ => return None,
    })
}

pub(super) fn decode(bytes: &[u8], address: u64) -> Option<Decoded> {
    let &[opcode, regs, a, b, c, d, e, f] = bytes.get(..8)? else {
        return None;
    };
    let dst = regs & 15;
    let src = regs >> 4;
    let offset = i16::from_le_bytes([a, b]);
    let imm = i32::from_le_bytes([c, d, e, f]);
    let r = |index| format!("r{index}");
    let next = |text| Decoded::new(8, text, Flow::Next);
    if opcode == 0x18 && dst <= 9 && offset == 0 {
        let upper = bytes.get(8..16)?;
        if upper[..4] != [0; 4] {
            return None;
        }
        let high = u32::from_le_bytes(upper[4..].try_into().ok()?);
        let value = (u64::from(high) << 32) | u64::from(imm as u32);
        let hint = ebpf_lddw_hint(src)?;
        return Some(Decoded::new(
            16,
            format!("lddw r{dst}, {hint}{value:#x}"),
            Flow::Next,
        ));
    }
    if dst > 10 || src > 10 {
        return None;
    }
    let class = opcode & 7;
    let operation = opcode >> 4;
    if matches!(class, 4 | 7) && dst < 10 && offset == 0 {
        let register = |index| format!("{}{index}", if class == 4 { 'w' } else { 'r' });
        let lhs = register(dst);
        if operation == 13 && src == 0 && matches!(imm, 16 | 32 | 64) {
            let order = match (class, opcode & 8 != 0) {
                (4, false) => "le",
                (4, true) => "be",
                (7, false) => "bswap",
                _ => return None,
            };
            return Some(next(format!("{order}{imm} {lhs}")));
        }
        if operation == 8 {
            return (opcode & 8 == 0 && src == 0 && imm == 0).then(|| next(format!("neg {lhs}")));
        }
        let name = match operation {
            0 => "add",
            1 => "sub",
            2 => "mul",
            3 => "div",
            4 => "or",
            5 => "and",
            6 => "lsh",
            7 => "rsh",
            9 => "mod",
            10 => "xor",
            11 => "mov",
            12 => "arsh",
            _ => return None,
        };
        let rhs = if opcode & 8 != 0 && imm == 0 {
            register(src)
        } else if opcode & 8 == 0 && src == 0 {
            imm.to_string()
        } else {
            return None;
        };
        return Some(next(format!("{name} {lhs}, {rhs}")));
    }
    if matches!(class, 1..=3) && opcode & 0xe0 == 0x60 {
        let width = ["w", "h", "b", "dw"][usize::from(opcode >> 3 & 3)];
        let mem = |index| format!("[r{index}{offset:+}]");
        let text = match class {
            1 if dst < 10 && imm == 0 => format!("ldx{width} r{dst}, {}", mem(src)),
            2 if src == 0 => format!("st{width} {}, {imm}", mem(dst)),
            3 if imm == 0 => format!("stx{width} {}, r{src}", mem(dst)),
            _ => return None,
        };
        return Some(next(text));
    }
    if !matches!(class, 5 | 6) {
        return None;
    }
    let target = |delta: i64| address.checked_add(8)?.checked_add_signed(delta * 8);
    match opcode {
        0x95 if regs == 0 && offset == 0 && imm == 0 => Some(Decoded::new(8, "exit", Flow::Return)),
        0x85 if dst == 0 && offset == 0 => {
            let (text, destination) = match src {
                0 => (format!("call helper {imm}"), None),
                1 => {
                    let location = target(i64::from(imm))?;
                    (format!("call {location:#x}"), Some(location))
                }
                2 => (format!("call kfunc {imm}"), None),
                _ => return None,
            };
            Some(Decoded::new(
                8,
                text,
                Flow::Call {
                    target: destination,
                },
            ))
        }
        0x05 | 0x06 if regs == 0 => {
            let delta = if opcode == 0x05 && imm == 0 {
                i64::from(offset)
            } else if opcode == 0x06 && offset == 0 {
                i64::from(imm)
            } else {
                return None;
            };
            let destination = target(delta)?;
            Some(Decoded::new(
                8,
                format!("ja {destination:#x}"),
                Flow::Jump {
                    target: Some(destination),
                },
            ))
        }
        _ => {
            let name = match operation {
                1 => "jeq",
                2 => "jgt",
                3 => "jge",
                4 => "jset",
                5 => "jne",
                6 => "jsgt",
                7 => "jsge",
                10 => "jlt",
                11 => "jle",
                12 => "jslt",
                13 => "jsle",
                _ => return None,
            };
            let reg = |index| {
                if class == 5 {
                    r(index)
                } else {
                    format!("w{index}")
                }
            };
            let rhs = if opcode & 8 != 0 && imm == 0 {
                reg(src)
            } else if opcode & 8 == 0 && src == 0 {
                imm.to_string()
            } else {
                return None;
            };
            let target = target(i64::from(offset))?;
            Some(Decoded::new(
                8,
                format!("{name} {}, {rhs}, {target:#x}", reg(dst)),
                Flow::Conditional { target },
            ))
        }
    }
}
