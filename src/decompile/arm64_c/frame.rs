use super::{Register, special_hint};
use crate::{
    analysis::Analysis,
    decode::{Instruction, arm64_values as cpu},
    decompile::{
        Arm64Address, Arm64Call, Arm64CallLocation, Arm64Effect, Arm64FloatEffect, Arm64FloatWidth,
        Arm64Input, Arm64Operand, Arm64Predicate, Arm64StackAccess, Arm64VectorEffect,
        Arm64VectorSource, IrExit, IrFunction, IrOperation,
    },
};
use std::collections::{BTreeMap, BTreeSet};

const FP: Register = Register::General { index: 29 };
const LINK: u32 = 1 << 30;

/// A fixed frame with no address that escapes into machine code or a callee.
/// An access without a variable name belongs to a verified save or a constant
/// outgoing argument already represented by the call expression.
#[derive(Default)]
pub(super) struct Frame {
    pub slots: BTreeMap<(i64, u8), String>,
    pub local_slots: BTreeSet<(i64, u8)>,
    pub float_slots: BTreeMap<(i64, u8), Arm64FloatWidth>,
    pub omit_instructions: BTreeSet<u64>,
    pub hide_sp: bool,
}

#[derive(Default)]
struct Slot {
    load: bool,
    store: bool,
    register: Option<u8>,
    passed: bool,
    passed_as_variable: bool,
    float_width: Option<Arm64FloatWidth>,
}

impl Frame {
    pub fn from_ir(report: &Analysis, ir: &IrFunction) -> Self {
        Self::inspect(report, ir).unwrap_or_default()
    }

    pub fn stack_access(&self, operation: &IrOperation) -> Option<Arm64StackAccess> {
        operation.arm64_stack_access.filter(|_| self.hide_sp)
    }

    pub fn variable(&self, access: Arm64StackAccess, lane: usize) -> Option<&str> {
        let offset = access.offset + (lane as i64) * i64::from(access.width / 8);
        self.slots.get(&(offset, access.width)).map(String::as_str)
    }

    fn inspect(report: &Analysis, ir: &IrFunction) -> Option<Self> {
        let operations = ir.blocks.iter().flat_map(|block| &block.operations);
        let has_fp = operations.clone().any(frame_setup);
        let has_auth = operations
            .clone()
            .any(|op| link_authentication(&report.instructions[&op.address]));
        let non_leaf = operations.clone().any(|op| op.arm64_call.is_some());
        let protected =
            (if has_fp { 1 << 29 } else { 0 }) | (if non_leaf || has_auth { LINK } else { 0 });
        let mut frame = Self {
            hide_sp: true,
            ..Self::default()
        };
        let mut slots = BTreeMap::<(i64, u8), Slot>::new();
        let mut required_saves = BTreeSet::<(i64, u8)>::new();
        let mut calls = Vec::new();
        let mut restored = u32::MAX;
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
            let terminal = &block.terminator;
            match terminal.arm64_condition {
                Some(
                    Arm64Predicate::Zero { register, .. } | Arm64Predicate::Bit { register, .. },
                ) if register_bit(register) & protected != 0 => return None,
                _ => {}
            }
            if let Some(call) = &terminal.arm64_call {
                calls.push((call, None));
                has_return = true;
                restored &= terminal.arm64_restored_registers;
            } else {
                match &terminal.exit {
                    IrExit::Return { .. } if terminal.arm64_return_sp_offset == Some(0) => {
                        has_return = true;
                        restored &= terminal.arm64_restored_registers;
                    }
                    IrExit::Branch { taken, other, .. } if local(*taken) && local(*other) => {}
                    IrExit::Jump { target } if local(*target) => {}
                    _ => return None,
                }
            }
        }
        if !has_return || restored & protected != protected {
            return None;
        }

        for operation in operations {
            if let Some(effect) = operation.arm64_vector {
                let general = match effect {
                    Arm64VectorEffect::Memory { .. } => return None,
                    Arm64VectorEffect::Broadcast {
                        source: Arm64VectorSource::General { index },
                        ..
                    }
                    | Arm64VectorEffect::Insert {
                        source: Arm64VectorSource::General { index },
                        ..
                    }
                    | Arm64VectorEffect::Extract {
                        destination: index, ..
                    } => Some(index),
                    _ => None,
                };
                if general.is_some_and(|index| {
                    register_bit(Register::scalar_fp_gpr(index, false)) & protected != 0
                }) {
                    return None;
                }
                continue;
            }
            if operation.arm64_redundant_float_store {
                frame.omit_instructions.insert(operation.address);
                continue;
            }
            if let Some(effect) = operation.arm64_float {
                match effect {
                    Arm64FloatEffect::Load {
                        second, address, ..
                    }
                    | Arm64FloatEffect::Store {
                        second, address, ..
                    } => {
                        record_access(
                            operation,
                            Register::Zero,
                            second.map(|_| Register::Zero),
                            &address.into(),
                            matches!(effect, Arm64FloatEffect::Load { .. }),
                            non_leaf,
                            protected,
                            &mut slots,
                            &mut required_saves,
                        )?;
                    }
                    Arm64FloatEffect::FromInteger { source: index, .. }
                    | Arm64FloatEffect::ToInteger {
                        destination: index, ..
                    } if register_bit(Register::scalar_fp_gpr(index, false)) & protected != 0 => {
                        return None;
                    }
                    _ => {}
                }
                continue;
            }
            match &operation.arm64_effect {
                Some(Arm64Effect::Compute {
                    destination,
                    width,
                    operator,
                    operands,
                    sets_flags,
                }) => {
                    if !*sets_flags && *destination == Register::StackPointer && is_sp_adjustment(operator, *width, operands) {
                        let sp = operation.arm64_sp_offset?;
                        let candidate = sp.checked_add(sp_adjustment(operator, operands)?)?;
                        if sp > 0 || candidate > 0 { return None; }
                    } else if frame_setup(operation) {
                        frame.omit_instructions.insert(operation.address);
                    } else if *destination == Register::StackPointer || register_bit(*destination) & protected != 0
                        || operands.iter().any(|operand| matches!(operand, Arm64Operand::Register { register, .. }
                            if *register == Register::StackPointer || register_bit(*register) & protected != 0))
                    {
                        return None;
                    }
                }
                Some(Arm64Effect::Load {
                    destination,
                    second,
                    address,
                    unprivileged: false,
                    ..
                }) => {
                    record_access(
                        operation,
                        *destination,
                        *second,
                        address,
                        true,
                        non_leaf,
                        protected,
                        &mut slots,
                        &mut required_saves,
                    )?;
                }
                Some(Arm64Effect::Store {
                    source,
                    second,
                    address,
                    unprivileged: false,
                    ..
                }) => {
                    record_access(
                        operation,
                        *source,
                        *second,
                        address,
                        false,
                        non_leaf,
                        protected,
                        &mut slots,
                        &mut required_saves,
                    )?;
                }
                Some(Arm64Effect::Nop | Arm64Effect::ConditionalCompare { .. }) => {}
                Some(_) => return None,
                None if special_hint(&report.instructions[&operation.address]) => {}
                None if link_authentication(&report.instructions[&operation.address]) => {
                    frame.omit_instructions.insert(operation.address);
                }
                None => {
                    let call = operation.arm64_call.as_ref()?;
                    let sp = operation.arm64_sp_offset?;
                    if sp > 0 || sp % 16 != 0 {
                        return None;
                    }
                    calls.push((call, Some(sp)));
                }
            }
        }

        let mut previous_end = i64::MIN;
        for &(offset, width) in slots.keys() {
            if offset < previous_end {
                return None;
            }
            previous_end = offset.checked_add(i64::from(width / 8))?;
            if offset < 0 && previous_end > 0 {
                return None;
            }
        }
        for (call, sp) in calls {
            match_arguments(call, sp, &mut slots)?;
        }
        let mut saved_registers = 0;
        for ((offset, width), slot) in slots {
            let key = (offset, width);
            if offset < 0 {
                let saved = slot.register.map_or(0, |index| 1u32 << index);
                if saved & restored != 0 && slot.load && slot.store && !slot.passed {
                    saved_registers |= saved;
                    required_saves.remove(&key);
                } else if slot.load || slot.passed_as_variable || !slot.passed {
                    frame.local_slots.insert(key);
                    frame
                        .slots
                        .insert(key, format!("local_{:x}", offset.unsigned_abs()));
                    if let Some(width) = slot.float_width {
                        frame.float_slots.insert(key, width);
                    }
                }
            } else if !slot.store
                && ir.arm64_inputs.iter().any(|input| match *input {
                    Arm64Input::Stack {
                        offset: at,
                        width: bits,
                        ..
                    } => at == offset && bits == width && slot.float_width.is_none(),
                    Arm64Input::FloatStack {
                        offset: at,
                        width: bits,
                        ..
                    } => at == offset && bits.bits() == width && slot.float_width == Some(bits),
                    _ => false,
                })
            {
                frame.slots.insert(
                    key,
                    stack_argument(offset, width, slot.float_width.is_some()),
                );
            } else {
                return None;
            }
        }
        let frame_record = protected & (if non_leaf { u32::MAX } else { !LINK });
        if !required_saves.is_empty() || saved_registers & frame_record != frame_record {
            return None;
        }
        Some(frame)
    }
}

fn match_arguments(
    call: &Arm64Call,
    sp: Option<i64>,
    slots: &mut BTreeMap<(i64, u8), Slot>,
) -> Option<()> {
    if let Some(sp) = sp {
        let end = sp.checked_add(call.stack_size()?)?;
        // The callee may overwrite its parameter area. A read of any of its
        // bytes would need memory effects, not a local kept across the call.
        if end > sp
            && slots
                .range(..(end, 0))
                .rev()
                .take_while(|&(&(offset, width), _)| offset + i64::from(width / 8) > sp)
                .any(|(_, slot)| slot.load)
        {
            return None;
        }
    }
    for argument in &call.arguments {
        if argument.value_type.is_pointer() {
            // Until the frame pass models pointer aliases, keep the machine
            // frame around any call that could access it through an argument.
            return None;
        }
        if let Arm64CallLocation::Stack { .. } = argument.location {
            let offset = argument.entry_sp_offset?;
            let width = argument.value_type.width;
            if offset >= 0 {
                if argument.incoming_stack_offset != Some(offset) {
                    return None;
                }
                continue;
            }
            let (&(start, bits), slot) = slots.range_mut(..=(offset, u8::MAX)).next_back()?;
            let end = offset.checked_add(i64::from(width / 8))?;
            if !argument.stack_initialized || end > start.checked_add(i64::from(bits / 8))? {
                return None;
            }
            slot.passed = true;
            if argument.constant.is_none() {
                if (start, bits) != (offset, width)
                    || slot.float_width != argument.value_type.float_width
                {
                    return None;
                }
                slot.passed_as_variable = true;
            }
        }
    }
    Some(())
}

fn record_access(
    operation: &IrOperation,
    first: Register,
    second: Option<Register>,
    address: &Arm64Address,
    load: bool,
    non_leaf: bool,
    protected: u32,
    slots: &mut BTreeMap<(i64, u8), Slot>,
    required_saves: &mut BTreeSet<(i64, u8)>,
) -> Option<()> {
    let access = operation.arm64_stack_access?;
    let float_width = match operation.arm64_float {
        Some(Arm64FloatEffect::Load { destination, .. })
        | Some(Arm64FloatEffect::Store {
            source: destination,
            ..
        }) => Some(destination.width),
        _ => None,
    };
    let Arm64Address::Base {
        base, writeback, ..
    } = address
    else {
        return None;
    };
    if let Some(increment) = writeback {
        if *base != Register::StackPointer
            || operation.arm64_sp_offset?.checked_add(*increment)? > 0
        {
            return None;
        }
    }
    if non_leaf {
        let sp = operation.arm64_sp_offset?;
        let updated_sp = sp.checked_add(writeback.unwrap_or(0))?;
        if access.offset < sp.min(updated_sp) {
            return None;
        }
    }
    for (lane, register) in std::iter::once(first).chain(second).enumerate() {
        let offset = access
            .offset
            .checked_add((lane as i64) * i64::from(access.width / 8))?;
        let key = (offset, access.width);
        let bit = register_bit(register);
        let known_save = if offset < 0 && operation.arm64_frame_registers & bit != 0 {
            Some(bit.trailing_zeros() as u8)
        } else {
            None
        };
        if bit & protected != 0 {
            known_save?;
            required_saves.insert(key);
        }
        let slot = slots.entry(key).or_insert_with(|| Slot {
            register: known_save,
            float_width,
            ..Slot::default()
        });
        if slot.float_width != float_width {
            return None;
        }
        slot.load |= load;
        slot.store |= !load;
        if slot.register != known_save {
            slot.register = None;
        }
    }
    Some(())
}

fn frame_setup(operation: &IrOperation) -> bool {
    matches!(&operation.arm64_effect, Some(Arm64Effect::Compute { destination: FP, width: 64, operator, operands, sets_flags: false })
        if is_sp_adjustment(operator, 64, operands))
}

fn register_bit(register: Register) -> u32 {
    match register {
        Register::General { index } => 1 << index,
        _ => 0,
    }
}

pub(super) fn link_authentication(instruction: &Instruction) -> bool {
    matches!(
        cpu::word(instruction),
        Some(0xd503_233f | 0xd503_237f | 0xd503_23bf | 0xd503_23ff)
    )
}

pub(super) fn stack_argument(offset: i64, width: u8, float: bool) -> String {
    let kind = if float { "f" } else { "" };
    format!("arg_stack_{offset:x}_{kind}{width}")
}

fn sp_adjustment(operator: &str, operands: &[Arm64Operand]) -> Option<i64> {
    if let [
        Arm64Operand::Register {
            register: Register::StackPointer,
            ..
        },
        Arm64Operand::Immediate { value },
    ] = operands
    {
        let value = i64::try_from(*value).ok()?;
        match operator {
            "add" => Some(value),
            "sub" => Some(-value),
            _ => None,
        }
    } else {
        None
    }
}

fn is_sp_adjustment(operator: &str, width: u8, operands: &[Arm64Operand]) -> bool {
    width == 64 && sp_adjustment(operator, operands).is_some()
}
