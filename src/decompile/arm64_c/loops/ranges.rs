use super::{
    Arm64Effect, Arm64Operand, Counter, InitialCount, IrBlock, IrExit, IrOperation, Printer,
    Register, bare_register, writes,
};
use crate::decompile::Arm64Predicate;
use std::collections::BTreeMap;

/// A preheader register at entry or immediately after a particular write.
/// Two physical registers are interchangeable only when their expressions
/// refer to the same value version.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Version {
    register: Register,
    definition: Option<u64>,
}

#[derive(Clone, Copy)]
pub(super) struct Affine {
    version: Version,
    scale: u64,
    bias: i64,
}

impl Affine {
    pub(super) fn before(operand: &Arm64Operand, earlier: &[IrOperation]) -> Option<Self> {
        let Arm64Operand::Register {
            mut register,
            width: 64,
            extension: None,
            shift,
            inverted: false,
        } = *operand
        else {
            return None;
        };
        let mut scale = match shift {
            None => 1u64,
            Some(shift) if shift.operation == "lsl" => 1u64.checked_shl(u32::from(shift.amount))?,
            _ => return None,
        };
        let mut bias = 0i64;
        let mut definition = None;
        for operation in earlier.iter().rev() {
            if !writes(operation, register) {
                continue;
            }
            let Some(Arm64Effect::Compute {
                operator,
                operands,
                width: 64,
                ..
            }) = &operation.arm64_effect
            else {
                definition = Some(operation.address);
                break;
            };
            let (source, factor, constant) = match (*operator, operands.as_slice()) {
                ("copy", [source]) => (source, 1, 0),
                ("add", [source, Arm64Operand::Immediate { value }]) => (source, 1, *value as i64),
                ("sub", [source, Arm64Operand::Immediate { value }]) => {
                    (source, 1, (*value as i64).wrapping_neg())
                }
                ("lsl", [source, Arm64Operand::Immediate { value }]) => {
                    (source, 1u64.checked_shl(u32::try_from(*value).ok()?)?, 0)
                }
                _ => {
                    definition = Some(operation.address);
                    break;
                }
            };
            let Some(source) = bare_register(source, 64) else {
                definition = Some(operation.address);
                break;
            };
            bias = bias.wrapping_add(constant.wrapping_mul(scale as i64));
            scale = scale.checked_mul(factor)?;
            register = source;
        }
        matches!(register, Register::General { .. }).then_some(Self {
            version: Version {
                register,
                definition,
            },
            scale,
            bias,
        })
    }

    /// Given an induction value and a cursor stride per element, identify
    /// the constant displacement left after replacing the relative index.
    pub(super) fn rebase(self, start: Self, stride: i64) -> Option<i64> {
        let factor = u64::try_from(stride).ok()?;
        (self.version == start.version && self.scale == start.scale.checked_mul(factor)?)
            .then(|| self.bias.wrapping_sub(start.bias.wrapping_mul(stride)))
    }
}

pub(super) struct AbsoluteRange {
    pub(super) origin: Affine,
    pub(super) start: String,
    pub(super) limit: String,
    pub(super) initializer: u64,
    pub(super) capture: Option<String>,
    registers: [Register; 2],
}

impl Printer<'_> {
    pub(super) fn absolute_range(
        &self,
        preheader: &IrBlock,
        counter: &Counter,
        name: &str,
        init: Option<&InitialCount<'_>>,
    ) -> Option<AbsoluteRange> {
        let init = init?;
        let Arm64Effect::Compute {
            operator: "sub",
            width: 64,
            ..
        } = init.operation.arm64_effect.as_ref()?
        else {
            return None;
        };
        if counter.width != 64 {
            return None;
        }
        let [left, right] = init.operands else {
            return None;
        };
        // A countdown starts with limit - start. A counter approaching zero
        // from the other direction starts with start - limit.
        let (start, limit) = if counter.subtract {
            (right, left)
        } else {
            (left, right)
        };
        let start_register = bare_register(start, 64)?;
        let limit_register = bare_register(limit, 64)?;
        let (earlier, from_init) = preheader.operations.split_at(
            preheader
                .operations
                .partition_point(|op| op.address < init.operation.address),
        );
        let later = from_init.get(1..)?;
        if later.iter().any(|op| writes(op, limit_register)) {
            return None;
        }
        let origin = Affine::before(start, earlier)?;
        let start = self.operand(start, 64);
        let capture = later.iter().any(|op| writes(op, start_register));
        if capture && limit_register == counter.register {
            return None;
        }
        Some(AbsoluteRange {
            origin,
            start: if capture {
                name.to_owned()
            } else {
                start.clone()
            },
            limit: self.operand(limit, 64),
            initializer: init.operation.address,
            capture: capture.then(|| format!("{name} = {start};")),
            registers: [start_register, limit_register],
        })
    }
}

impl AbsoluteRange {
    /// Check every supported entry path before moving a post-test to the
    /// header. One arm may set the start to zero while another tests it against
    /// the limit, as happens when a vector loop is skipped for a small input.
    pub(super) fn nonempty(
        &self,
        preheader: &IrBlock,
        entry: u64,
        incoming: &BTreeMap<u64, Vec<&IrBlock>>,
    ) -> bool {
        let earlier = preheader
            .operations
            .partition_point(|op| op.address < self.initializer);
        nonempty_pair(preheader, self.registers, earlier, entry, incoming)
    }
}

pub(super) fn nonempty_pair(
    preheader: &IrBlock,
    registers: [Register; 2],
    earlier: usize,
    entry: u64,
    incoming: &BTreeMap<u64, Vec<&IrBlock>>,
) -> bool {
    let mut budget = 64;
    rewind(
        registers.map(Value::register),
        &preheader.operations[..earlier],
    )
    .is_some_and(|values| guarded_on_entry(preheader.address, values, entry, incoming, &mut budget))
}

pub(super) fn nonempty_on_edge(
    preheader: &IrBlock,
    successor: u64,
    registers: [Register; 2],
) -> bool {
    edge_compares_unequal(preheader, successor, registers.map(Value::register))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    Register(Register),
    Constant(u64),
}

impl Value {
    fn register(register: Register) -> Self {
        if register == Register::Zero {
            Self::Constant(0)
        } else {
            Self::Register(register)
        }
    }

    fn operand(operand: &Arm64Operand) -> Option<Self> {
        match *operand {
            Arm64Operand::Immediate { value } => Some(Self::Constant(value)),
            _ => bare_register(operand, 64).map(Self::register),
        }
    }
}

fn rewind(mut values: [Value; 2], operations: &[IrOperation]) -> Option<[Value; 2]> {
    for op in operations.iter().rev() {
        for value in &mut values {
            let Value::Register(register) = *value else {
                continue;
            };
            if !writes(op, register) {
                continue;
            }
            let Some(Arm64Effect::Compute {
                operator: "copy" | "const",
                width: 64,
                operands,
                ..
            }) = &op.arm64_effect
            else {
                return None;
            };
            let [source] = operands.as_slice() else {
                return None;
            };
            *value = Value::operand(source)?;
        }
    }
    Some(values)
}

fn guarded_on_entry(
    address: u64,
    values: [Value; 2],
    entry: u64,
    incoming: &BTreeMap<u64, Vec<&IrBlock>>,
    budget: &mut usize,
) -> bool {
    if let [Value::Constant(start), Value::Constant(limit)] = values {
        return start != limit;
    }
    let Some(sources) = incoming.get(&address).filter(|_| address != entry) else {
        return false;
    };
    sources.iter().all(|block| {
        let Some(remaining) = budget.checked_sub(1) else {
            return false;
        };
        *budget = remaining;
        edge_compares_unequal(block, address, values)
            || matches!(
                block.terminator.exit,
                IrExit::Jump { .. } | IrExit::Branch { .. }
            ) && block.terminator.arm64_call.is_none()
                && rewind(values, &block.operations).is_some_and(|values| {
                    guarded_on_entry(block.address, values, entry, incoming, budget)
                })
    })
}

fn edge_compares_unequal(block: &IrBlock, address: u64, values: [Value; 2]) -> bool {
    let IrExit::Branch { taken, other, .. } = block.terminator.exit else {
        return false;
    };
    if taken == other {
        return false;
    }
    let tested = match block.terminator.arm64_condition {
        Some(Arm64Predicate::Zero {
            register,
            width: 64,
            nonzero,
        }) if address == if nonzero { taken } else { other } => {
            [Value::register(register), Value::Constant(0)]
        }
        Some(Arm64Predicate::Flags { condition })
            if (condition == "ne" && address == taken)
                || (condition == "eq" && address == other) =>
        {
            let Some(Arm64Effect::Compute {
                destination: Register::Zero,
                operator: "sub",
                width: 64,
                sets_flags: true,
                operands,
            }) = block
                .operations
                .last()
                .and_then(|op| op.arm64_effect.as_ref())
            else {
                return false;
            };
            let [left, right] = operands.as_slice() else {
                return false;
            };
            let (Some(left), Some(right)) = (Value::operand(left), Value::operand(right)) else {
                return false;
            };
            [left, right]
        }
        _ => return false,
    };
    let same_pair =
        |left: [Value; 2], right: [Value; 2]| left == right || left == [right[1], right[0]];
    same_pair(tested, values)
        || rewind(tested, &block.operations)
            .zip(rewind(values, &block.operations))
            .is_some_and(|(tested, values)| same_pair(tested, values))
}
