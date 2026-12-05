use crate::decode::{
    riscv::{IntegerEffect, IntegerOperand, IntegerOperator},
    riscv_gpr as reg,
};

pub(super) fn render(effect: &IntegerEffect, xlen: u32) -> String {
    use IntegerEffect::*;

    match *effect {
        Constant { destination: 0, .. }
        | Address { destination: 0, .. }
        | Binary { destination: 0, .. } => "nop".into(),
        Constant { destination, value } => {
            format!("{} = const.{xlen} {value:#x}", reg(destination))
        }
        Address {
            destination,
            address,
        } => format!("{} = addr.{xlen} {address:#x}", reg(destination)),
        Binary {
            destination,
            operator,
            left,
            right,
            width,
        } => {
            let expression = binary(operator, left, right, width);
            let value = widen(expression, width, xlen, true);
            format!("{} = {value}", reg(destination))
        }
        Load {
            destination,
            base,
            offset,
            width,
            signed,
        } => {
            let expression = format!("load.{width} {}", memory(base, offset));
            if destination == 0 {
                return expression;
            }
            let value = widen(expression, width, xlen, signed);
            format!("{} = {value}", reg(destination))
        }
        Store {
            source,
            base,
            offset,
            width,
        } => format!("store.{width} {}, {}", memory(base, offset), reg(source)),
    }
}

fn binary(operator: IntegerOperator, left: u32, right: IntegerOperand, width: u32) -> String {
    use IntegerOperand::{Immediate, Register};
    use IntegerOperator::*;

    match (operator, left, right) {
        (Add, 0, Immediate(value)) => return format!("const.{width} {}", immediate(value)),
        (Add, left, Immediate(0) | Register(0)) => return format!("mov.{width} {}", reg(left)),
        (Add, 0, Register(right)) => return format!("mov.{width} {}", reg(right)),
        _ => {}
    }
    let operator_name = match operator {
        Add => "add",
        Sub => "sub",
        And => "and",
        Or => "or",
        Xor => "xor",
        Slt => "slt",
        Ult => "ult",
        Shl => "shl",
        Lshr => "lshr",
        Ashr => "ashr",
        Mul => "mul",
        Mulh => "mulh",
        Mulhsu => "mulhsu",
        Mulhu => "mulhu",
        Sdiv => "sdiv",
        Udiv => "udiv",
        Srem => "srem",
        Urem => "urem",
    };
    let right = match right {
        Register(number) if matches!(operator, Shl | Lshr | Ashr) => {
            format!("({} & {:#x})", reg(number), width - 1)
        }
        Register(number) => reg(number).into(),
        Immediate(value) => immediate(value),
    };
    format!("{operator_name}.{width} {}, {right}", reg(left))
}

fn memory(base: u32, offset: i64) -> String {
    let base = reg(base);
    match offset.cmp(&0) {
        std::cmp::Ordering::Less => format!("[{base} - {:#x}]", offset.unsigned_abs()),
        std::cmp::Ordering::Equal => format!("[{base}]"),
        std::cmp::Ordering::Greater => format!("[{base} + {offset:#x}]"),
    }
}

fn immediate(value: i64) -> String {
    if value < 0 {
        format!("-{:#x}", value.unsigned_abs())
    } else {
        format!("{value:#x}")
    }
}

fn widen(value: String, from: u32, to: u32, signed: bool) -> String {
    if from == to {
        value
    } else {
        let op = if signed { "sext" } else { "zext" };
        format!("{op}.{from}->{to}({value})")
    }
}
