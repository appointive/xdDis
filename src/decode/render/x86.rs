use super::{Instruction, Memory, Mnemonic, OpKind, Operand, Register};
use crate::decode::{
    Syntax,
    render::{immediate, line, signed_immediate},
};
use std::fmt::Write as _;

pub(in crate::decode) fn format(decoded: &Instruction, syntax: Syntax) -> String {
    let att = matches!(syntax, Syntax::Att);
    let indirect = matches!(decoded.mnemonic, Mnemonic::Call | Mnemonic::Jmp)
        && matches!(decoded.op0_kind(), OpKind::Register | OpKind::Memory);
    let notrack = indirect && !decoded.far && decoded.prefix.segment == Register::DS;
    let mut name = if decoded.name.is_empty() || !att && decoded.name == "movabs" {
        format!("{:?}", decoded.mnemonic).to_ascii_lowercase()
    } else {
        decoded.name.to_owned()
    };
    if decoded.vector_encoding {
        name.insert(0, 'v');
    }
    if att {
        name = att_name(decoded, &name);
    }
    let mut head = String::new();
    if notrack {
        head.push_str("notrack ");
    }
    match decoded.prefix.repeat {
        0xf2 if decoded.prefix.lock => head.push_str("xacquire "),
        0xf3 if decoded.prefix.lock => head.push_str("xrelease "),
        0xf2 => head.push_str("repne "),
        0xf3 if name.starts_with("scas") || name.starts_with("cmps") => head.push_str("repe "),
        0xf3 => head.push_str("rep "),
        _ => {}
    }
    if decoded.prefix.lock {
        head.push_str("lock ");
    }
    head.push_str(&name);
    if !att {
        if decoded.short {
            head.push_str(" short");
        }
        if indirect && decoded.far {
            head.push_str(" far");
        }
    }
    let mut operands = Vec::with_capacity(decoded.count as usize + 1);
    for (i, op) in decoded.operands[..decoded.count as usize]
        .iter()
        .enumerate()
    {
        let mut text = match *op {
            Operand::Reg(reg) => register(reg, att),
            Operand::Imm(kind, value) => {
                let signed = matches!(
                    kind,
                    OpKind::Immediate8to16
                        | OpKind::Immediate8to32
                        | OpKind::Immediate8to64
                        | OpKind::Immediate32to64
                );
                if att {
                    let number = if signed {
                        signed_immediate(value as i64)
                    } else {
                        immediate(value)
                    };
                    format!("${number}")
                } else {
                    immediate(match kind {
                        OpKind::Immediate8to16 => u64::from(value as u16),
                        OpKind::Immediate8to32 => u64::from(value as u32),
                        _ => value,
                    })
                }
            }
            Operand::Near(target) => {
                let digits = match decoded.op_kind(i as u32) {
                    OpKind::NearBranch16 => 6,
                    OpKind::NearBranch32 => 10,
                    _ => 18,
                };
                format!("{target:#0digits$x}")
            }
            Operand::Far(segment, offset) if att => format!("${segment:#x}, ${offset:#x}"),
            Operand::Far(segment, offset) => format!("far {segment:#x}:{offset:#x}"),
            Operand::Mem(mem) => memory(decoded, mem, att, notrack),
            Operand::Absent => unreachable!("decoded operand count"),
        };
        if i == 0 {
            if att && indirect {
                text.insert(0, '*');
            }
            if decoded.mask != 0 {
                let mark = if att { "%" } else { "" };
                let _ = write!(text, "{{{mark}k{}}}", decoded.mask);
            }
            if decoded.zeroing {
                text.push_str("{z}");
            }
        }
        operands.push(text);
    }
    if !decoded.rounding.is_empty() {
        let trailing_immediate = matches!(
            decoded
                .operands
                .get(decoded.count.saturating_sub(1) as usize),
            Some(Operand::Imm(..))
        );
        let index = operands.len() - usize::from(trailing_immediate);
        operands.insert(index, format!("{{{}}}", decoded.rounding));
    }
    if att && decoded.mnemonic != Mnemonic::Enter {
        operands.reverse();
    }
    line(&head, operands)
}

fn register(reg: Register, att: bool) -> String {
    let prefix = if att { "%" } else { "" };
    if let Some(index) = reg.st_index() {
        return format!("{prefix}st({index})");
    }
    format!("{prefix}{reg:?}").to_ascii_lowercase()
}

fn memory(decoded: &Instruction, mut mem: Memory, att: bool, notrack: bool) -> String {
    let mut text = String::new();
    if notrack {
        mem.segment = Register::None;
    }
    if !att && decoded.mnemonic != Mnemonic::Lea {
        let size = match mem.width {
            1 => "byte",
            2 => "word",
            4 => "dword",
            6 => "fword",
            8 => "qword",
            10 => "tbyte",
            16 => "xmmword",
            32 => "ymmword",
            64 => "zmmword",
            _ => "",
        };
        if !size.is_empty() {
            let _ = write!(text, "{size} ptr ");
        }
    }
    if mem.segment != Register::None {
        let _ = write!(text, "{}:", register(mem.segment, att));
    }
    if !att && matches!(mem.base, Register::EIP | Register::RIP) {
        mem.displacement = decoded.ip_rel_memory_address() as i64;
        mem.base = Register::None;
    }
    let base = mem.base != Register::None;
    let index = mem.index != Register::None;
    let disp = mem.displacement;
    if att {
        if !base && !index {
            let _ = write!(text, "{:#x}", disp as u64);
        } else {
            if disp != 0 {
                text.push_str(&signed_immediate(disp));
            }
            text.push('(');
            if base {
                text.push_str(&register(mem.base, true));
            }
            if index {
                let _ = write!(text, ",{},{}", register(mem.index, true), mem.scale);
            }
            text.push(')');
        }
    } else {
        text.push('[');
        if base {
            text.push_str(&register(mem.base, false));
        }
        if index {
            if base {
                text.push('+');
            }
            text.push_str(&register(mem.index, false));
            if mem.scale != 1 {
                let _ = write!(text, "*{}", mem.scale);
            }
        }
        if !base && !index {
            let _ = write!(text, "{:#x}", disp as u64);
        } else if disp != 0 {
            let _ = write!(
                text,
                "{}{:#x}",
                if disp < 0 { '-' } else { '+' },
                disp.unsigned_abs()
            );
        }
        text.push(']');
    }
    if decoded.broadcast > 1 {
        let _ = write!(text, "{{1to{}}}", decoded.broadcast);
    }
    text
}

fn att_name(decoded: &Instruction, name: &str) -> String {
    use Mnemonic::*;
    let suffix = |width| match width {
        1 => "b",
        2 => "w",
        4 => "l",
        8 => "q",
        _ => "",
    };
    if let Operand::Mem(mem) = decoded.operands[0] {
        let suffix = match (name, mem.width) {
            (
                "fld" | "fst" | "fstp" | "fadd" | "fmul" | "fcom" | "fcomp" | "fsub" | "fsubr"
                | "fdiv" | "fdivr",
                size,
            ) => match size {
                4 => "s",
                8 => "l",
                10 => "t",
                _ => "",
            },
            (
                "fild" | "fist" | "fistp" | "fisttp" | "fiadd" | "fimul" | "ficom" | "ficomp"
                | "fisub" | "fisubr" | "fidiv" | "fidivr",
                size,
            ) => match size {
                2 => "s",
                4 => "l",
                8 => "ll",
                _ => "",
            },
            _ => "",
        };
        if !suffix.is_empty() {
            return format!("{name}{suffix}");
        }
    }
    match decoded.mnemonic {
        Cbw => "cbtw".into(),
        Cwde => "cwtl".into(),
        Cdqe => "cltq".into(),
        Cwd => "cwtd".into(),
        Cdq => "cltd".into(),
        Cqo => "cqto".into(),
        Movsx | Movsxd | Movzx => {
            let source = match decoded.operands[1] {
                Operand::Mem(mem) => mem.width,
                Operand::Reg(reg) => reg.size(),
                _ => 0,
            };
            format!(
                "mov{}{}{}",
                if decoded.mnemonic == Movzx { 'z' } else { 's' },
                suffix(source),
                suffix(decoded.width)
            )
        }
        Call if decoded.far => "lcall".into(),
        Jmp if decoded.far => "ljmp".into(),
        Retf => "lret".into(),
        Movsd => "movsl".into(),
        Adc | Add | And | Bswap | Bt | Btc | Btr | Bts | Cmp | Cmpxchg | Dec | Div | Idiv
        | Imul | Inc | Lea | Mov | Mul | Neg | Not | Or | Pop | Push | Rol | Ror | Sar | Sbb
        | Shl | Shld | Shr | Shrd | Sub | Test | Xadd | Xchg | Xor => {
            format!("{name}{}", suffix(decoded.width))
        }
        _ if name.starts_with("cmov") => format!("{name}{}", suffix(decoded.width)),
        _ if decoded.count == 0
            && name.ends_with('d')
            && ["scas", "stos", "lods", "cmps"]
                .iter()
                .any(|start| name.starts_with(start)) =>
        {
            format!("{}l", &name[..name.len() - 1])
        }
        _ => name.to_owned(),
    }
}
