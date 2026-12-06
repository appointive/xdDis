use super::{Decoded, bits, immediate, signed, signed_immediate};
use crate::decode::{
    Flow,
    arm64_values::{
        CONDITIONS, CarryArithmetic, CompareOperand, ConditionalCompare, Multiply, Product, Shift,
        Unary, logical_register, multiply, register_binary, shifted_add_sub,
    },
    native::arm64 as semantics,
    render::arm64::system,
};

mod bitfield;
mod scalable;

pub(super) fn decode(bytes: &[u8], address: u64) -> Option<Decoded> {
    let word = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
    let wide = word >> 31 != 0;
    let rd = bits(word, 0, 5);
    let rn = bits(word, 5, 5);
    let next = |text| Decoded::new(4, text, Flow::Next);
    if let Some(effect) = crate::decode::arm64_vector::decode(word, address) {
        return Some(next(effect.to_string()).memory(effect.memory_target()));
    }
    if let Some(effect) = crate::decode::arm64_float::decode(word, address) {
        let target = match effect {
            crate::decode::arm64_float::Arm64FloatEffect::Load {
                address: crate::decode::arm64_float::Arm64FloatAddress::Literal { address },
                ..
            } => Some(address),
            _ => None,
        };
        return Some(next(effect.to_string()).memory(target));
    }
    if let Some(text) = scalable::decode(word)
        .or_else(|| system(word))
        .or_else(|| bitfield::render(word))
    {
        return Some(next(text));
    }
    if let Some(operation) = Unary::decode(word) {
        return Some(next(format!(
            "{} {}, {}",
            operation.label(),
            reg(rd, wide, false),
            reg(rn, wide, false)
        )));
    }
    if let Some(name) = register_binary(word) {
        let rm = bits(word, 16, 5);
        return Some(next(format!(
            "{name} {}, {}, {}",
            reg(rd, wide, false),
            reg(rn, wide, false),
            reg(rm, wide, false)
        )));
    }
    if let Some(operation) = multiply(word) {
        return Some(next(render_multiply(operation)));
    }
    let branch = |name: &str, operands: &str| {
        let flow = semantics::flow(word, address, name);
        let target = flow.target()?;
        Some(Decoded::new(
            4,
            format!("{name} {operands}#{target:#x}"),
            flow,
        ))
    };
    if word & 0x7c00_0000 == 0x1400_0000 {
        return branch(if wide { "bl" } else { "b" }, "");
    }
    if word & 0xff00_0000 == 0x5400_0000 {
        let name = if word & 0x10 == 0 { "b" } else { "bc" };
        return branch(&format!("{name}.{}", CONDITIONS[(word & 15) as usize]), "");
    }
    match word & 0x7e00_0000 {
        0x3400_0000 => {
            let name = if bits(word, 24, 1) == 0 {
                "cbz"
            } else {
                "cbnz"
            };
            return branch(name, &format!("{}, ", reg(rd, wide, false)));
        }
        0x3600_0000 => {
            let name = if bits(word, 24, 1) == 0 {
                "tbz"
            } else {
                "tbnz"
            };
            let bit = bits(word, 19, 5) | (u32::from(wide) << 5);
            return branch(
                name,
                &format!("{}, #{}, ", reg(rd, wide, false), immediate(u64::from(bit))),
            );
        }
        _ => {}
    }
    let indirect = match word & 0xffff_fc1f {
        0xd61f_0000 => Some("br"),
        0xd63f_0000 => Some("blr"),
        0xd65f_0000 => Some("ret"),
        _ => None,
    };
    if let Some(name) = indirect {
        let text = if name == "ret" && rn == 30 {
            name.to_owned()
        } else {
            format!("{name} {}", reg(rn, true, false))
        };
        return Some(Decoded::new(4, text, semantics::flow(word, address, name)));
    }
    if let Some(name) = match word {
        0xd65f_0bff => Some("retaa"),
        0xd65f_0fff => Some("retab"),
        0xd69f_03e0 => Some("eret"),
        0xd69f_0bff => Some("eretaa"),
        0xd69f_0fff => Some("eretab"),
        0xd6bf_03e0 => Some("drps"),
        _ => None,
    } {
        return Some(Decoded::new(4, name, Flow::Return));
    }
    if word & 0xffe0_001f == 0xd420_0000 {
        return Some(Decoded::new(
            4,
            format!("brk #{}", immediate(u64::from(bits(word, 5, 16)))),
            Flow::Stop,
        ));
    }
    let pc_kind = word & 0x9f00_0000;
    if matches!(pc_kind, 0x1000_0000 | 0x9000_0000) {
        let offset = semantics::adr_offset(word);
        let (name, target) = if pc_kind == 0x9000_0000 {
            (
                "adrp",
                (address & !0xfff).wrapping_add_signed(offset * 4096),
            )
        } else {
            ("adr", address.wrapping_add_signed(offset))
        };
        return Some(
            next(format!("{name} {}, #{target:#x}", reg(rd, true, false)))
                .memory(semantics::memory_target(word, address)),
        );
    }
    if word & 0x3f00_0000 == 0x1800_0000 {
        let op = bits(word, 30, 2);
        let name = match op {
            0 | 1 => "ldr",
            2 => "ldrsw",
            _ => return None,
        };
        let target = semantics::memory_target(word, address)?;
        return Some(
            next(format!("{name} {}, #{target:#x}", reg(rd, op != 0, false))).memory(Some(target)),
        );
    }
    if let Some(text) = load_store(word, rd, rn) {
        return Some(next(text));
    }
    if word & 0x1fe0_0000 == 0x0b20_0000 {
        let sub = bits(word, 30, 1) != 0;
        let flags = bits(word, 29, 1) != 0;
        let option = bits(word, 13, 3) as usize;
        let shift = bits(word, 10, 3);
        if shift > 4 {
            return None;
        }
        let operations = [
            "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx",
        ];
        let rm = reg(bits(word, 16, 5), wide && option & 3 == 3, false);
        let rn = reg(rn, wide, true);
        let rd_text = reg(rd, wide, !flags);
        let modifier = if shift == 0 {
            operations[option].to_owned()
        } else {
            format!("{} #{shift}", operations[option])
        };
        let text = if flags && rd == 31 {
            format!("{} {rn}, {rm}, {modifier}", if sub { "cmp" } else { "cmn" })
        } else {
            let name = ["add", "adds", "sub", "subs"][(usize::from(sub) << 1) | usize::from(flags)];
            format!("{name} {rd_text}, {rn}, {rm}, {modifier}")
        };
        return Some(next(text));
    }
    if word & 0x3fe0_0800 == 0x1a80_0000 {
        let op = (bits(word, 30, 1) << 1) | bits(word, 10, 1);
        let rm = bits(word, 16, 5);
        let condition = bits(word, 12, 4) as usize;
        if rn == rm && condition < 14 {
            let destination = reg(rd, wide, false);
            let source = reg(rn, wide, false);
            let inverse = CONDITIONS[condition ^ 1];
            let alias = match (op, rn) {
                (1, 31) => Some(format!("cset {destination}, {inverse}")),
                (2, 31) => Some(format!("csetm {destination}, {inverse}")),
                (1, _) => Some(format!("cinc {destination}, {source}, {inverse}")),
                (2, _) => Some(format!("cinv {destination}, {source}, {inverse}")),
                (3, _) => Some(format!("cneg {destination}, {source}, {inverse}")),
                _ => None,
            };
            if let Some(alias) = alias {
                return Some(next(alias));
            }
        }
        let name = ["csel", "csinc", "csinv", "csneg"][op as usize];
        let condition = CONDITIONS[condition];
        return Some(next(format!(
            "{name} {}, {}, {}, {condition}",
            reg(rd, wide, false),
            reg(rn, wide, false),
            reg(rm, wide, false)
        )));
    }
    if let Some(op) = CarryArithmetic::decode(word) {
        let destination = reg(u32::from(op.dst), op.wide, false);
        let right = reg(u32::from(op.right), op.wide, false);
        let suffix = if op.flags { "s" } else { "" };
        if op.subtract && op.left == 31 {
            return Some(next(format!("ngc{suffix} {destination}, {right}")));
        }
        let name = if op.subtract { "sbc" } else { "adc" };
        let left = reg(u32::from(op.left), op.wide, false);
        return Some(next(format!(
            "{name}{suffix} {destination}, {left}, {right}"
        )));
    }
    if let Some(compare) = ConditionalCompare::decode(word) {
        let name = if compare.subtract { "ccmp" } else { "ccmn" };
        let left = reg(u32::from(compare.left), compare.wide, false);
        let right = match compare.right {
            CompareOperand::Register(register) => reg(u32::from(register), compare.wide, false),
            CompareOperand::Immediate(value) => format!("#{}", immediate(u64::from(value))),
        };
        let condition = CONDITIONS[usize::from(compare.condition)];
        return Some(next(format!(
            "{name} {left}, {right}, #{}, {condition}",
            immediate(u64::from(compare.else_nzcv))
        )));
    }
    if let Some(text) = shifted_register(word, rd, rn, wide) {
        return Some(next(text));
    }
    if let Some(value) = semantics::logical_immediate(word) {
        let op = bits(word, 29, 2) as usize;
        let source = reg(rn, wide, false);
        let value = immediate(value);
        let text = if op == 3 && rd == 31 {
            format!("tst {source}, #{value}")
        } else {
            let name = ["and", "orr", "eor", "ands"][op];
            format!("{name} {}, {source}, #{value}", reg(rd, wide, op != 3))
        };
        return Some(next(text));
    }
    if word & 0x1f80_0000 == 0x1100_0000 {
        let subtract = bits(word, 30, 1) != 0;
        let flags = bits(word, 29, 1) != 0;
        let value = immediate(u64::from(bits(word, 10, 12)));
        let shift = if bits(word, 22, 1) == 0 {
            ""
        } else {
            ", lsl #12"
        };
        let source = reg(rn, wide, true);
        let text = if flags && rd == 31 {
            let name = if subtract { "cmp" } else { "cmn" };
            format!("{name} {source}, #{value}{shift}")
        } else {
            let name = match (subtract, flags) {
                (false, false) => "add",
                (false, true) => "adds",
                (true, false) => "sub",
                (true, true) => "subs",
            };
            format!(
                "{name} {}, {source}, #{value}{shift}",
                reg(rd, wide, !flags)
            )
        };
        return Some(next(text));
    }
    let name = match word & 0x7f80_0000 {
        0x1280_0000 => "movn",
        0x5280_0000 => "movz",
        0x7280_0000 => "movk",
        _ => return None,
    };
    let shift = 16 * bits(word, 21, 2);
    if !wide && shift >= 32 {
        return None;
    }
    let immediate = immediate(u64::from(bits(word, 5, 16)));
    let mut text = format!("{name} {}, #{immediate}", reg(rd, wide, false));
    if shift != 0 {
        text.push_str(&format!(", lsl #{shift}"));
    }
    Some(next(text))
}

fn load_store(word: u32, rt: u32, rn: u32) -> Option<String> {
    let base = reg(rn, true, true);
    let form = word & 0x3f20_0000;
    if word & 0x3f00_0000 == 0x3900_0000
        || form == 0x3800_0000
        || (form == 0x3820_0000 && bits(word, 10, 2) == 2)
    {
        let size = bits(word, 30, 2);
        let operation = bits(word, 22, 2);
        let (name, wide) = match (operation, size) {
            (0, 0) => ("strb", false),
            (0, 1) => ("strh", false),
            (0, 2 | 3) => ("str", size == 3),
            (1, 0) => ("ldrb", false),
            (1, 1) => ("ldrh", false),
            (1, 2 | 3) => ("ldr", size == 3),
            (2 | 3, 0) => ("ldrsb", operation == 2),
            (2 | 3, 1) => ("ldrsh", operation == 2),
            (2, 2) => ("ldrsw", true),
            _ => return None,
        };
        let rt = reg(rt, wide, false);
        if word & 0x3f00_0000 == 0x3900_0000 {
            let offset = bits(word, 10, 12) << size;
            let address = if offset == 0 {
                format!("[{base}]")
            } else {
                format!("[{base}, #{}]", immediate(u64::from(offset)))
            };
            return Some(format!("{name} {rt}, {address}"));
        }
        if form == 0x3820_0000 {
            let option = bits(word, 13, 3);
            let index = reg(bits(word, 16, 5), option & 1 != 0, false);
            let shifted = bits(word, 12, 1) != 0;
            let modifier = match option {
                2 => "uxtw",
                3 => "lsl",
                6 => "sxtw",
                7 => "sxtx",
                _ => return None,
            };
            let suffix = if shifted {
                format!(", {modifier} #{size}")
            } else if option == 3 {
                String::new()
            } else {
                format!(", {modifier}")
            };
            return Some(format!("{name} {rt}, [{base}, {index}{suffix}]"));
        }
        let offset = signed_immediate(i64::from(signed(bits(word, 12, 9), 9)));
        let variant = bits(word, 10, 2);
        let text = match variant {
            1 => format!("{name} {rt}, [{base}], #{offset}"),
            3 => format!("{name} {rt}, [{base}, #{offset}]!"),
            _ => {
                let tail = &name[3..];
                let root = match (operation == 0, variant) {
                    (true, 0) => "stur",
                    (false, 0) => "ldur",
                    (true, _) => "sttr",
                    (false, _) => "ldtr",
                };
                if offset == "0" {
                    format!("{root}{tail} {rt}, [{base}]")
                } else {
                    format!("{root}{tail} {rt}, [{base}, #{offset}]")
                }
            }
        };
        return Some(text);
    }
    if word & 0x3e00_0000 != 0x2800_0000 {
        return None;
    }
    let load = bits(word, 22, 1) != 0;
    let (name, wide, scale) = match (load, bits(word, 30, 2)) {
        (false, 0) => ("stp", false, 4),
        (true, 0) => ("ldp", false, 4),
        (false, 2) => ("stp", true, 8),
        (true, 2) => ("ldp", true, 8),
        (true, 1) => ("ldpsw", true, 4),
        _ => return None,
    };
    let offset = signed(bits(word, 15, 7), 7) * scale;
    let text = signed_immediate(i64::from(offset));
    let address = match bits(word, 23, 2) {
        1 => format!("[{base}], #{text}"),
        2 if offset == 0 => format!("[{base}]"),
        2 => format!("[{base}, #{text}]"),
        3 => format!("[{base}, #{text}]!"),
        _ => return None,
    };
    Some(format!(
        "{name} {}, {}, {address}",
        reg(rt, wide, false),
        reg(bits(word, 10, 5), wide, false)
    ))
}

fn shifted_register(word: u32, rd: u32, rn: u32, wide: bool) -> Option<String> {
    let (name, shift, count, rm) = if let Some((op, operand)) = logical_register(word) {
        let names = if operand.invert {
            ["bic", "orn", "eon", "bics"]
        } else {
            ["and", "orr", "eor", "ands"]
        };
        (
            names[usize::from(op)],
            operand.shift,
            operand.amount,
            u32::from(operand.register),
        )
    } else {
        let operand = shifted_add_sub(word)?;
        let name = ["add", "adds", "sub", "subs"][bits(word, 29, 2) as usize];
        (
            name,
            operand.shift,
            operand.amount,
            u32::from(operand.register),
        )
    };
    let dest = reg(rd, wide, false);
    let left = reg(rn, wide, false);
    let right = reg(rm, wide, false);
    if name == "orr" && rn == 31 && shift == Shift::Lsl && count == 0 {
        return Some(format!("mov {dest}, {right}"));
    }
    let suffix = if shift == Shift::Lsl && count == 0 {
        String::new()
    } else {
        format!(", {} #{}", shift.label(), immediate(u64::from(count)))
    };
    Some(format!("{name} {dest}, {left}, {right}{suffix}"))
}

fn render_multiply(operation: Multiply) -> String {
    let accumulator = operation.accumulator.filter(|&register| register != 31);
    let index = 2 * usize::from(operation.subtract) + usize::from(accumulator.is_none());
    let (name, inputs_wide) = match operation.product {
        Product::Word | Product::Doubleword => (
            ["madd", "mul", "msub", "mneg"][index],
            operation.product == Product::Doubleword,
        ),
        Product::SignedLong => (["smaddl", "smull", "smsubl", "smnegl"][index], false),
        Product::UnsignedLong => (["umaddl", "umull", "umsubl", "umnegl"][index], false),
        Product::SignedHigh => ("smulh", true),
        Product::UnsignedHigh => ("umulh", true),
    };
    let wide = operation.product != Product::Word;
    let mut text = format!(
        "{name} {}, {}, {}",
        reg(u32::from(operation.dst), wide, false),
        reg(u32::from(operation.left), inputs_wide, false),
        reg(u32::from(operation.right), inputs_wide, false),
    );
    if let Some(accumulator) = accumulator {
        text.push_str(&format!(", {}", reg(u32::from(accumulator), wide, false)));
    }
    text
}

fn reg(index: u32, wide: bool, stack: bool) -> String {
    let prefix = if wide { 'x' } else { 'w' };
    if index == 31 {
        match (wide, stack) {
            (true, true) => "sp",
            (false, true) => "wsp",
            (true, false) => "xzr",
            (false, false) => "wzr",
        }
        .to_owned()
    } else {
        format!("{prefix}{index}")
    }
}
