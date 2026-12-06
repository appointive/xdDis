use super::{
    Arm64Address, Arm64Effect, Arm64Operand, IrBlock, IrExit, IrFunction, IrOperation, Printer,
    Register, cpu, flag_test, register_index, subtract_relation,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Conditions<'a> {
    entry: u64,
    pub(super) incoming: BTreeMap<u64, Vec<&'a IrBlock>>,
    complete_edges: bool,
}

pub(super) struct Predicate {
    pub(super) expression: String,
    pub(super) sources: BTreeSet<u64>,
}

impl<'a> Conditions<'a> {
    pub(super) fn new(ir: &'a IrFunction) -> Self {
        let complete_edges = !ir.blocks.iter().any(|block| {
            block.recovered
                || matches!(
                    block.terminator.exit,
                    IrExit::IndirectJump { .. } | IrExit::DecodeGap { .. }
                )
        });
        Self {
            entry: ir.entry,
            incoming: super::predecessors(&ir.blocks),
            complete_edges,
        }
    }

    pub(super) fn recover(
        &self,
        printer: &Printer<'_>,
        block: &IrBlock,
        before: usize,
        condition: &'static str,
    ) -> Option<Predicate> {
        Search {
            printer,
            graph: self,
            // Bound the walk through joins and cycles for each use.
            remaining: 128,
        }
        .before(
            block,
            &block.operations[..before],
            condition,
            if printer.frame.hide_sp {
                register_mask(Register::StackPointer)
            } else {
                0
            },
        )
    }
}

struct Search<'a, 'ir, 'report> {
    printer: &'a Printer<'report>,
    graph: &'a Conditions<'ir>,
    remaining: usize,
}

impl Search<'_, '_, '_> {
    fn before(
        &mut self,
        block: &IrBlock,
        operations: &[IrOperation],
        mut condition: &'static str,
        mut overwritten: u32,
    ) -> Option<Predicate> {
        self.remaining = self.remaining.checked_sub(1)?;
        let mut comparisons = Vec::new();
        let mut base = None;
        for (index, operation) in operations.iter().enumerate().rev() {
            self.remaining = self.remaining.checked_sub(1)?;
            match operation.arm64_effect.as_ref()? {
                Arm64Effect::ConditionalCompare {
                    width,
                    subtract,
                    left,
                    right,
                    condition: gate,
                    else_nzcv,
                } => {
                    if (operand_mask(left) | operand_mask(right)) & overwritten != 0 {
                        return None;
                    }
                    let operator = if *subtract { "sub" } else { "add" };
                    let expression = self
                        .printer
                        .comparison_test(*width, operator, left, right, condition);
                    let gate = condition_code(gate)?;
                    if gate >= 14 {
                        base = Some(Predicate {
                            expression,
                            sources: BTreeSet::from([operation.address]),
                        });
                        break;
                    }
                    let fallback = cpu::condition_holds(condition_code(condition)?, *else_nzcv);
                    comparisons.push((operation.address, expression, fallback));
                    condition = cpu::CONDITIONS[usize::from(gate ^ u8::from(fallback))];
                }
                Arm64Effect::Compute {
                    destination: Register::Zero,
                    width,
                    operator: operator @ ("sub" | "add" | "and"),
                    operands,
                    sets_flags: true,
                } => {
                    let [left, right] = operands.as_slice() else {
                        return None;
                    };
                    if (operand_mask(left) | operand_mask(right)) & overwritten != 0 {
                        return None;
                    }
                    base = Some(Predicate {
                        expression: self
                            .printer
                            .comparison_test(*width, operator, left, right, condition),
                        sources: BTreeSet::from([operation.address]),
                    });
                    break;
                }
                Arm64Effect::Compute {
                    destination,
                    width,
                    operator: "sbc",
                    operands,
                    sets_flags: true,
                } => {
                    // SBCS describes the ordering of the high words with the incoming
                    // borrow as a tiebreaker. Z only describes this instruction's result.
                    let (relation, signed, low_condition) = match condition {
                        "lo" => ("<", false, "lo"),
                        "hs" => (">", false, "hs"),
                        "lt" => ("<", true, "lo"),
                        "ge" => (">", true, "hs"),
                        _ => return None,
                    };
                    let [left, right, Arm64Operand::Condition { condition: "hs" }] =
                        operands.as_slice()
                    else {
                        return None;
                    };
                    let changed = overwritten | register_mask(*destination);
                    if (operand_mask(left) | operand_mask(right)) & changed != 0 {
                        return None;
                    }
                    let mut low =
                        self.before(block, &operations[..index], low_condition, changed)?;
                    let high = self
                        .printer
                        .subtract_test(*width, left, right, relation, signed);
                    let equal = self.printer.subtract_test(*width, left, right, "==", false);
                    low.expression = format!("({high}) || (({equal}) && ({}))", low.expression);
                    low.sources.insert(operation.address);
                    base = Some(low);
                    break;
                }
                Arm64Effect::Compute {
                    destination,
                    width,
                    operator: operator @ ("add" | "sub"),
                    operands,
                    sets_flags: true,
                } if matches!(condition, "hs" | "lo") => {
                    let [left, right] = operands.as_slice() else {
                        return None;
                    };
                    let changed = overwritten | register_mask(*destination);
                    let expression = if *operator == "sub" {
                        if (operand_mask(left) | operand_mask(right)) & changed != 0 {
                            return None;
                        }
                        self.printer
                            .comparison_test(*width, "sub", left, right, condition)
                    } else {
                        if register_mask(*destination) & overwritten != 0 {
                            return None;
                        }
                        // Unsigned addition carries when the wrapped sum is below either input.
                        let operand = [left, right]
                            .into_iter()
                            .find(|op| operand_mask(op) & changed == 0)?;
                        let sum = self.printer.register(*destination, *width);
                        let input = self.printer.operand(operand, *width);
                        let relation = if condition == "hs" { "<" } else { ">=" };
                        format!("{sum} {relation} {input}")
                    };
                    base = Some(Predicate {
                        expression,
                        sources: BTreeSet::from([operation.address]),
                    });
                    break;
                }
                Arm64Effect::Compute {
                    destination,
                    sets_flags: false,
                    ..
                } => {
                    overwritten |= register_mask(*destination);
                }
                Arm64Effect::Load {
                    destination,
                    second,
                    address,
                    ..
                } => {
                    overwritten |= register_mask(*destination)
                        | second.map_or(0, register_mask)
                        | writeback_mask(address);
                }
                Arm64Effect::Store { address, .. } => overwritten |= writeback_mask(address),
                Arm64Effect::Nop => {}
                _ => return None,
            }
        }
        let mut result = match base {
            Some(predicate) => predicate,
            None => self.join(block, condition, overwritten)?,
        };
        for (address, comparison, fallback) in comparisons.into_iter().rev() {
            let operator = if fallback { "||" } else { "&&" };
            result.expression = format!("({}) {operator} ({comparison})", result.expression);
            result.sources.insert(address);
        }
        Some(result)
    }

    fn join(
        &mut self,
        block: &IrBlock,
        condition: &'static str,
        overwritten: u32,
    ) -> Option<Predicate> {
        if block.address == self.graph.entry || !self.graph.complete_edges {
            return None;
        }
        let mut merged: Option<Predicate> = None;
        for predecessor in self.graph.incoming.get(&block.address)? {
            if predecessor.terminator.arm64_call.is_some() {
                return None;
            }
            let predicate =
                self.before(predecessor, &predecessor.operations, condition, overwritten)?;
            if let Some(result) = &mut merged {
                if result.expression != predicate.expression {
                    return None;
                }
                result.sources.extend(predicate.sources);
            } else {
                merged = Some(predicate);
            }
        }
        merged
    }
}

impl Printer<'_> {
    pub(super) fn carry_value(
        &mut self,
        graph: &Conditions<'_>,
        block: &IrBlock,
        index: usize,
    ) -> Option<String> {
        let Arm64Effect::Compute {
            operator: operator @ ("adc" | "sbc"),
            operands,
            width,
            sets_flags: false,
            ..
        } = block.operations[index].arm64_effect.as_ref()?
        else {
            return None;
        };
        let [left, right, _] = operands.as_slice() else {
            return None;
        };
        let condition = if *operator == "adc" { "hs" } else { "lo" };
        let predicate = graph.recover(self, block, index, condition)?;
        self.folded_assignments.extend(predicate.sources);
        Some(super::carry_expression(
            operator,
            &self.operand(left, *width),
            &self.operand(right, *width),
            &format!("({})", predicate.expression),
        ))
    }

    pub(super) fn conditional_value(
        &mut self,
        graph: &Conditions<'_>,
        block: &IrBlock,
        index: usize,
    ) -> Option<String> {
        let Arm64Effect::Compute {
            destination,
            width,
            operator: operator @ ("csel" | "csinc" | "csinv" | "csneg"),
            operands,
            ..
        } = block.operations[index].arm64_effect.as_ref()?
        else {
            return None;
        };
        if *destination == Register::Zero {
            return None;
        }
        let [left, right, Arm64Operand::Condition { condition }] = operands.as_slice() else {
            return None;
        };
        let left = self.operand(left, *width);
        let right = self.operand(right, *width);
        if matches!(*condition, "al" | "nv") || (left == right && *operator == "csel") {
            return Some(left);
        }
        let set = left == "0" && right == "0" && matches!(*operator, "csinc" | "csinv");
        let condition = if set {
            cpu::CONDITIONS[usize::from(condition_code(condition)? ^ 1)]
        } else {
            condition
        };
        let expression = graph.recover(self, block, index, condition).map_or_else(
            || flag_test(condition),
            |predicate| {
                self.folded_assignments.extend(predicate.sources);
                predicate.expression
            },
        );
        if set {
            return Some(if *operator == "csinc" {
                expression
            } else {
                let mask = u64::MAX >> (64 - width);
                format!("{expression} ? {mask:#x} : 0")
            });
        }
        Some(super::compute(operator, *width, &[left, right, expression]))
    }

    fn comparison_test(
        &self,
        width: u8,
        operator: &str,
        left: &Arm64Operand,
        right: &Arm64Operand,
        condition: &str,
    ) -> String {
        if operator == "sub"
            && let Some((relation, signed)) = subtract_relation(condition)
        {
            return self.subtract_test(width, left, right, relation, signed);
        }
        let left = self.operand(left, width);
        let right = self.operand(right, width);
        if operator == "and" {
            match condition {
                "eq" => return format!("({left} & {right}) == 0"),
                "ne" => return format!("({left} & {right}) != 0"),
                _ => {}
            }
        }
        format!("__nzcv_{condition}(__{operator}_flags{width}({left}, {right}))")
    }
}

fn condition_code(condition: &str) -> Option<u8> {
    cpu::CONDITIONS
        .iter()
        .position(|&name| name == condition)
        .map(|index| index as u8)
}

fn operand_mask(operand: &Arm64Operand) -> u32 {
    match *operand {
        Arm64Operand::Register { register, .. } => register_mask(register),
        _ => 0,
    }
}

fn register_mask(register: Register) -> u32 {
    register_index(register).map_or(0, |index| 1 << index)
}

fn writeback_mask(address: &Arm64Address) -> u32 {
    match *address {
        Arm64Address::Base {
            base,
            writeback: Some(_),
            ..
        } => register_mask(base),
        _ => 0,
    }
}
