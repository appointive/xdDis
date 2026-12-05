use super::{Register, special_hint};
use crate::{
    analysis::Analysis,
    decompile::{Arm64Effect, Arm64Input, Arm64Operand, Arm64StackAccess, IrExit, IrFunction},
};
use std::collections::{BTreeMap, BTreeSet};

/// A leaf frame whose storage can be represented by independent C variables.
/// Keep machine memory and SP when the function may use aliases of its slots.
#[derive(Default)]
pub(super) struct Frame {
    pub slots: BTreeMap<(i64, u8), String>,
    pub local_slots: BTreeSet<(i64, u8)>,
    pub hide_sp: bool,
}

impl Frame {
    pub fn from_ir(report: &Analysis, ir: &IrFunction) -> Self {
        Self::inspect(report, ir).unwrap_or_default()
    }

    fn inspect(report: &Analysis, ir: &IrFunction) -> Option<Self> {
        let mut accesses = BTreeMap::<(i64, u8), bool>::new();
        let mut has_return = false;
        let local = |address| {
            ir.blocks
                .binary_search_by_key(&address, |block| block.address)
                .is_ok()
        };
        for block in &ir.blocks {
            if block.recovered {
                return None;
            }
            match block.terminator.exit {
                IrExit::Return { .. } if block.terminator.arm64_return_sp_offset == Some(0) => {
                    has_return = true
                }
                IrExit::Branch { taken, other, .. } if local(taken) && local(other) => {}
                IrExit::Jump { target } if local(target) => {}
                _ => return None,
            }
            for operation in &block.operations {
                match &operation.arm64_effect {
                    Some(Arm64Effect::Compute {
                        destination,
                        width,
                        operator,
                        operands,
                        sets_flags,
                    }) => {
                        if !*sets_flags
                            && *destination == Register::StackPointer
                            && is_sp_adjustment(operator, *width, operands)
                        {
                            continue;
                        }
                        if *destination == Register::StackPointer
                            || operands.iter().any(|operand| {
                                matches!(
                                    operand,
                                    Arm64Operand::Register {
                                        register: Register::StackPointer,
                                        ..
                                    }
                                )
                            })
                        {
                            return None;
                        }
                    }
                    Some(
                        Arm64Effect::Load {
                            unprivileged: true, ..
                        }
                        | Arm64Effect::Store {
                            unprivileged: true, ..
                        },
                    ) => return None,
                    Some(effect @ (Arm64Effect::Load { .. } | Arm64Effect::Store { .. })) => {
                        let Arm64StackAccess {
                            offset,
                            width,
                            count,
                        } = operation.arm64_stack_access?;
                        let write = matches!(effect, Arm64Effect::Store { .. });
                        for lane in 0..count {
                            let address =
                                offset.checked_add(i64::from(lane) * i64::from(width / 8))?;
                            *accesses.entry((address, width)).or_default() |= write;
                        }
                    }
                    Some(Arm64Effect::Nop) => {}
                    None if special_hint(&report.instructions[&operation.address]) => {}
                    None => return None,
                }
            }
        }
        if !has_return {
            return None;
        }
        let mut frame = Self {
            hide_sp: true,
            ..Self::default()
        };
        let mut previous_end = i64::MIN;
        for ((offset, width), written) in accesses {
            if offset < previous_end {
                return None;
            }
            previous_end = offset.checked_add(i64::from(width / 8))?;
            let name = if offset < 0 && previous_end <= 0 {
                frame.local_slots.insert((offset, width));
                format!("local_{:x}", offset.unsigned_abs())
            } else if !written && ir.arm64_inputs.iter().any(|input| {
                matches!(input, Arm64Input::Stack { offset: at, width: bits, .. } if *at == offset && *bits == width)
            }) {
                stack_argument(offset, width)
            } else {
                return None;
            };
            frame.slots.insert((offset, width), name);
        }
        Some(frame)
    }
}

pub(super) fn stack_argument(offset: i64, width: u8) -> String {
    format!("arg_stack_{offset:x}_{width}")
}

pub(super) fn is_sp_adjustment(operator: &str, width: u8, operands: &[Arm64Operand]) -> bool {
    matches!(
        (operator, width, operands),
        (
            "add" | "sub",
            64,
            [
                Arm64Operand::Register {
                    register: Register::StackPointer,
                    ..
                },
                Arm64Operand::Immediate { .. }
            ]
        )
    )
}
