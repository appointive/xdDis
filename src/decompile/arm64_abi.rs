use super::{
    Arm64Address, Arm64Call, Arm64CallLocation, Arm64Effect, Arm64FloatEffect, Arm64FloatRegister,
    Arm64FloatWidth, Arm64Operand, Arm64Predicate, Arm64Register, Arm64VectorEffect,
    Arm64VectorKind, Arm64VectorLayout, Arm64VectorSource, IrBlock, IrExit, IrOperation,
    stack_writes::StackWrites,
};
use crate::{
    analysis::{Analysis, EdgeKind},
    decode::{Flow, Instruction, arm64_values as cpu},
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
};

const STACK_POINTER: usize = 31;

/// A read of an incoming AArch64 integer location. Width describes the access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Arm64Input {
    Register {
        register: u8,
        width: u8,
        first_use: u64,
    },
    Stack {
        offset: i64,
        width: u8,
        first_use: u64,
    },
    FloatRegister {
        register: u8,
        width: Arm64FloatWidth,
        first_use: u64,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        raw_bits: bool,
    },
    FloatStack {
        offset: i64,
        width: Arm64FloatWidth,
        first_use: u64,
    },
    VectorRegister {
        register: u8,
        first_use: u64,
    },
}

impl fmt::Display for Arm64Input {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Register {
                register, width, ..
            } => out.write_str(&Arm64Register::General { index: register }.name(width)),
            Self::Stack { offset, width, .. } => write!(out, "stack[{offset:#x}].{width}"),
            Self::FloatRegister {
                register,
                width,
                raw_bits,
                ..
            } => {
                write!(out, "{}", width.register(register))?;
                if raw_bits {
                    out.write_str(" (bits)")?;
                }
                Ok(())
            }
            Self::FloatStack { offset, width, .. } => {
                write!(out, "stack[{offset:#x}].f{}", width.bits())
            }
            Self::VectorRegister { register, .. } => write!(out, "v{register}"),
        }
    }
}

/// An access located relative to SP at function entry. Pairs are contiguous.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Arm64StackAccess {
    pub offset: i64,
    pub width: u8,
    pub count: u8,
}

impl fmt::Display for Arm64StackAccess {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.offset < 0 { '-' } else { '+' };
        write!(
            out,
            "[entry_sp {sign} {:#x}].{}",
            self.offset.unsigned_abs(),
            self.width
        )?;
        if self.count > 1 {
            write!(out, " × {}", self.count)?;
        }
        Ok(())
    }
}

/// Evidence for the primary integer result at an ordinary AArch64 return.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Arm64Result {
    pub width: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub constant: Option<u64>,
}

impl fmt::Display for Arm64Result {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&Arm64Register::General { index: 0 }.name(self.width))?;
        if let Some(constant) = self.constant {
            write!(out, " = {constant:#x}")?;
        }
        Ok(())
    }
}

pub(super) fn annotate(
    report: &Analysis,
    entry: u64,
    blocks: &mut [IrBlock],
    allow_integer_result: bool,
    allow_float_result: bool,
    allow_vector_result: bool,
) -> Vec<Arm64Input> {
    let indexes: BTreeMap<_, _> = blocks
        .iter()
        .enumerate()
        .map(|(index, block)| (block.address, index))
        .collect();
    let Some(&entry) = indexes.get(&entry) else {
        return Vec::new();
    };
    let mut inputs = vec![None; blocks.len()];
    inputs[entry] = Some(State::entry());
    let unknown = State::default();
    let mut pending = VecDeque::from([entry]);
    let mut queued = vec![false; blocks.len()];
    queued[entry] = true;
    while let Some(index) = pending.pop_front() {
        queued[index] = false;
        let block = &blocks[index];
        let mut state = inputs[index].clone().unwrap();
        for operation in &block.operations {
            state.apply(operation, &report.instructions[&operation.address]);
        }
        for edge in &report.blocks[&block.address].successors {
            let Some(&successor) = indexes.get(&edge.target) else {
                continue;
            };
            let incoming = if edge.kind == EdgeKind::Recovery {
                &unknown
            } else {
                &state
            };
            let changed = match &mut inputs[successor] {
                Some(input) => input.join(incoming),
                input @ None => {
                    *input = Some(incoming.clone());
                    true
                }
            };
            if changed && !queued[successor] {
                queued[successor] = true;
                pending.push_back(successor);
            }
        }
    }

    let mut observed = Observations::default();
    for (block, input) in blocks.iter_mut().zip(inputs) {
        let Some(mut state) = input else { continue };
        for operation in &mut block.operations {
            let instruction = &report.instructions[&operation.address];
            operation.arm64_sp_offset = state.sp_offset();
            operation.arm64_stack_access = state.stack_access(operation);
            (
                operation.arm64_argument_address,
                operation.arm64_argument_index,
            ) = state.argument_address(operation);
            operation.arm64_frame_registers = state.frame_registers(operation);
            operation.arm64_redundant_float_store = operation
                .arm64_float
                .is_some_and(|effect| state.redundant_float_store(effect));
            observed.operation(&state, operation, instruction);
            if let Some(call) = &mut operation.arm64_call {
                observed.call(&state, call, operation.address);
            }
            state.apply(operation, instruction);
        }
        let terminal = &mut block.terminator;
        let address = terminal.address;
        if state.values[STACK_POINTER] == Some(Value::Stack(0))
            && state.values[30] == Some(Value::EntryLink)
        {
            if let Some(call) = &mut terminal.arm64_call {
                observed.call(&state, call, address);
                terminal.arm64_restored_registers = state.restored_registers(0xd65f_03c0);
            }
        } else {
            terminal.arm64_call = None;
        }
        match terminal.arm64_condition {
            Some(Arm64Predicate::Zero {
                register, width, ..
            }) => {
                observed.register(&state, register, width, address);
            }
            Some(Arm64Predicate::Bit { register, bit, .. }) => {
                observed.register(&state, register, if bit < 32 { 32 } else { 64 }, address);
            }
            _ => {}
        }
        if let Some(instruction) = report.instructions.get(&address) {
            if matches!(instruction.flow, Flow::Jump { target: None }) {
                observed.transfer(&state, instruction);
            }
            if matches!(terminal.exit, IrExit::Return { .. })
                && cpu::word(instruction).is_some_and(cpu::is_abi_return)
            {
                if let Some(Value::Stack(offset)) = state.values[STACK_POINTER] {
                    terminal.arm64_return_sp_offset = Some(offset);
                }
                terminal.arm64_restored_registers =
                    state.restored_registers(cpu::word(instruction).unwrap());
                if allow_float_result {
                    terminal.arm64_float_result = state.float_result;
                }
                if allow_vector_result {
                    terminal.arm64_vector_result = state.vector_result;
                }
                if allow_integer_result {
                    terminal.arm64_result = state.result_width.map(|width| Arm64Result {
                        width,
                        constant: match state.values[0] {
                            Some(Value::Constant(value) | Value::ImageAddress(value)) => {
                                Some(value)
                            }
                            _ => None,
                        },
                    });
                }
            }
        }
    }
    observed.into_inputs()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ArgumentAddress {
    pub(super) register: u8,
    pub(super) offset: i64,
    pub(super) index: Option<ScaledArgument>,
}

impl ArgumentAddress {
    fn displaced(self, offset: i64) -> Option<Self> {
        Some(Self {
            offset: self.offset.checked_add(offset)?,
            ..self
        })
    }

    pub(super) fn indexed(mut self, index: ScaledArgument) -> Option<Self> {
        self.index = Some(match self.index {
            None => index,
            Some(existing) => existing.add(index)?,
        });
        Some(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IndexWidth {
    Full,
    Signed(u8),
    Unsigned(u8),
}

impl IndexWidth {
    fn bits(self) -> u8 {
        match self {
            Self::Full => 64,
            Self::Signed(bits) | Self::Unsigned(bits) => bits,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ScaledArgument {
    pub(super) register: u8,
    pub(super) width: IndexWidth,
    pub(super) scale: u64,
}

impl ScaledArgument {
    fn add(self, other: Self) -> Option<Self> {
        if self.register != other.register || self.width != other.width {
            return None;
        }
        Some(Self {
            scale: self.scale.checked_add(other.scale)?,
            ..self
        })
    }

    fn scaled(self, factor: u64) -> Option<Self> {
        Some(Self {
            scale: self.scale.checked_mul(factor)?,
            ..self
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    Constant(u64),
    ImageAddress(u64),
    Argument(ArgumentAddress),
    Index(ScaledArgument),
    Stack(i64),
    EntrySaved(u8),
    EntryLink,
    SignedLink { offset: i64, key_b: bool },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FloatOrigin {
    Register(Arm64FloatRegister),
    Stack { offset: i64, width: Arm64FloatWidth },
}

impl FloatOrigin {
    fn width(self) -> Arm64FloatWidth {
        match self {
            Self::Register(register) => register.width,
            Self::Stack { width, .. } => width,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct StackValue {
    value: Option<Value>,
    width: u8,
}

#[derive(Clone, Default)]
struct State {
    incoming: u8,
    preserved_inputs: u8,
    float_inputs: u8,
    preserved_float_inputs: u8,
    float_values: [Option<(Arm64FloatWidth, u64)>; 32],
    float_origins: [Option<FloatOrigin>; 32],
    float_result: Option<Arm64FloatWidth>,
    vector_result: Option<Arm64VectorLayout>,
    values: [Option<Value>; 32],
    result_width: Option<u8>,
    stack_writes: StackWrites,
    stack_values: BTreeMap<i64, StackValue>,
    frame_may_escape: bool,
}

impl State {
    fn entry() -> Self {
        let mut state = Self {
            incoming: u8::MAX,
            preserved_inputs: u8::MAX,
            float_inputs: u8::MAX,
            preserved_float_inputs: u8::MAX,
            stack_writes: StackWrites::entry(),
            ..Self::default()
        };
        state.values[STACK_POINTER] = Some(Value::Stack(0));
        for register in 0..8 {
            state.values[usize::from(register)] = Some(Value::Argument(ArgumentAddress {
                register,
                offset: 0,
                index: None,
            }));
        }
        for index in 19..30 {
            state.values[index] = Some(Value::EntrySaved(index as u8));
        }
        state.values[30] = Some(Value::EntryLink);
        state
    }

    fn join(&mut self, incoming: &Self) -> bool {
        let known = self.incoming | incoming.incoming;
        let float_inputs = self.float_inputs | incoming.float_inputs;
        let preserved_float_inputs = self.preserved_float_inputs & incoming.preserved_float_inputs;
        let float_result = self
            .float_result
            .filter(|_| self.float_result == incoming.float_result);
        let vector_result = self
            .vector_result
            .filter(|_| self.vector_result == incoming.vector_result);
        let preserved = self.preserved_inputs & incoming.preserved_inputs;
        let frame_may_escape = self.frame_may_escape || incoming.frame_may_escape;
        let result = self
            .result_width
            .zip(incoming.result_width)
            .map(|(left, right)| left.max(right));
        let mut changed = self.incoming != known
            || self.preserved_inputs != preserved
            || self.result_width != result
            || self.frame_may_escape != frame_may_escape
            || self.float_inputs != float_inputs
            || self.preserved_float_inputs != preserved_float_inputs
            || self.float_result != float_result;
        changed |= self.vector_result != vector_result;
        self.incoming = known;
        self.preserved_inputs = preserved;
        self.float_inputs = float_inputs;
        self.preserved_float_inputs = preserved_float_inputs;
        self.float_result = float_result;
        self.vector_result = vector_result;
        self.frame_may_escape = frame_may_escape;
        self.result_width = result;
        for (current, other) in self.values.iter_mut().zip(incoming.values) {
            if current.is_some() && *current != other {
                *current = None;
                changed = true;
            }
        }
        for (current, other) in self.float_values.iter_mut().zip(incoming.float_values) {
            if current.is_some() && *current != other {
                *current = None;
                changed = true;
            }
        }
        for (current, other) in self.float_origins.iter_mut().zip(incoming.float_origins) {
            if current.is_some() && *current != other {
                *current = None;
                changed = true;
            }
        }
        let live_slots = self.stack_values.len();
        self.stack_values.retain(|offset, slot| {
            let Some(other) = incoming.stack_values.get(offset) else {
                return false;
            };
            if other.width != slot.width {
                return false;
            }
            if slot.value.is_some() && slot.value != other.value {
                slot.value = None;
                changed = true;
            }
            true
        });
        self.stack_writes.join(&incoming.stack_writes)
            || changed
            || self.stack_values.len() != live_slots
    }

    fn apply(&mut self, operation: &IrOperation, instruction: &Instruction) {
        if let Some(float) = operation.arm64_float {
            self.apply_float(float);
            return;
        }
        if let Some(vector) = operation.arm64_vector {
            self.apply_vector(vector);
            return;
        }
        match &operation.arm64_effect {
            Some(Arm64Effect::ConditionalCompare { .. }) => {}
            Some(Arm64Effect::Compute {
                destination,
                width,
                operator,
                operands,
                ..
            }) => {
                if !identity(*operator, *destination, *width, operands) {
                    let value = self.compute(operator, *width, operands);
                    self.define(*destination, *width, value);
                }
            }
            Some(Arm64Effect::Load {
                destination,
                second,
                width,
                access_width,
                signed,
                address,
                ..
            }) => {
                let access = self.stack_access(operation);
                let first_value = access.and_then(|access| {
                    self.load_stack_value(access.offset, *access_width, *width, *signed)
                });
                let second_value = access.and_then(|access| {
                    let offset = access.offset.checked_add(i64::from(*access_width / 8))?;
                    self.load_stack_value(offset, *access_width, *width, *signed)
                });
                self.writeback(address);
                self.define(*destination, *width, first_value);
                if let Some(second) = second {
                    self.define(*second, *width, second_value);
                }
            }
            Some(Arm64Effect::Store {
                source,
                second,
                address,
                ..
            }) => {
                if let Some(access) = self.stack_access(operation) {
                    if let Some(end) = access
                        .offset
                        .checked_add(i64::from(access.width / 8 * access.count))
                    {
                        self.stack_writes.write(access.offset, end);
                        if end > 0 {
                            self.frame_may_escape |=
                                matches!(self.register(*source), Some(Value::Stack(_)))
                                    || second.is_some_and(|register| {
                                        matches!(self.register(register), Some(Value::Stack(_)))
                                    });
                        }
                        self.stack_values.retain(|&offset, slot| {
                            offset >= end || offset + i64::from(slot.width / 8) <= access.offset
                        });
                        self.save_stack_value(access.offset, *source, access.width);
                        if let Some(second) = second {
                            self.save_stack_value(
                                access.offset + i64::from(access.width / 8),
                                *second,
                                access.width,
                            );
                        }
                    } else {
                        self.stack_writes.forget();
                        self.stack_values.clear();
                        self.frame_may_escape = true;
                    }
                } else {
                    self.stack_writes.forget();
                    self.stack_values.clear();
                    self.frame_may_escape = true;
                }
                self.writeback(address);
            }
            Some(Arm64Effect::Nop) => {}
            None if matches!(instruction.flow, Flow::Call { .. }) => {
                self.retain_frame_saves(operation.arm64_call.as_ref());
                for (register, value) in self.values.iter_mut().enumerate() {
                    if cpu::CALL_CLOBBERS & (1 << register) != 0 {
                        *value = None;
                    }
                }
                self.incoming = 0;
                self.preserved_inputs = 0;
                self.float_inputs = 0;
                self.preserved_float_inputs = 0;
                for (register, value) in self.float_values.iter_mut().enumerate() {
                    if super::arm64_calls::FLOAT_CALL_CLOBBERS & (1 << register) != 0 {
                        *value = None;
                        self.float_origins[register] = None;
                    }
                }
                let result = operation
                    .arm64_call
                    .as_ref()
                    .and_then(|call| call.result.as_ref());
                self.float_result = result.and_then(|result| result.float_width);
                self.vector_result = result
                    .filter(|result| result.vector)
                    .map(|_| Arm64VectorLayout::QUAD);
                self.result_width = result
                    .filter(|result| result.integer.is_some())
                    .map(|result| result.width.max(32));
                self.stack_writes.forget();
            }
            None => match cpu::word(instruction) {
                Some(word @ (0xd503_233f | 0xd503_237f | 0xd503_23bf | 0xd503_23ff)) => {
                    self.link_authentication(word);
                }
                _ if matches!(cpu::value_op(instruction), cpu::ValueOp::Preserve) => {}
                _ => *self = Self::default(),
            },
        }
    }

    fn apply_float(&mut self, effect: Arm64FloatEffect) {
        use Arm64FloatEffect::*;
        if self.redundant_float_store(effect) {
            return;
        }
        match effect {
            ToInteger {
                operator,
                destination,
                integer_width,
                source,
                ..
            } => {
                let value = (operator == "fmov")
                    .then(|| self.float_bits(source).map(Value::Constant))
                    .flatten();
                self.define(
                    Arm64Register::scalar_fp_gpr(destination, false),
                    integer_width,
                    value,
                );
            }
            Load {
                destination,
                second,
                address,
                ..
            } => {
                let address = address.into();
                let width = destination.width.bits();
                if let Some(stack) = self.stack_location(&address, width, second.is_some()) {
                    for (lane, register) in std::iter::once(destination).chain(second).enumerate() {
                        let offset = stack.offset.checked_add(i64::from(width / 8) * lane as i64);
                        let bits = offset.and_then(|offset| {
                            match self.load_stack_value(offset, width, width, false) {
                                Some(Value::Constant(bits)) => Some(bits),
                                _ => None,
                            }
                        });
                        self.define_float(register, bits);
                        if let Some(offset) = offset.filter(|&offset| {
                            self.stack_writes.is_unchanged(offset, u32::from(width))
                        }) {
                            self.float_origins[usize::from(register.index)] =
                                Some(FloatOrigin::Stack {
                                    offset,
                                    width: register.width,
                                });
                        }
                    }
                } else {
                    for register in std::iter::once(destination).chain(second) {
                        self.define_float(register, None);
                    }
                }
                self.writeback(&address);
            }
            Store {
                source,
                second,
                address,
                ..
            } => {
                let address = address.into();
                let width = source.width.bits();
                let known = self
                    .stack_location(&address, width, second.is_some())
                    .and_then(|stack| {
                        stack
                            .offset
                            .checked_add(i64::from(width / 8 * stack.count))
                            .map(|end| (stack.offset, end))
                    });
                if let Some((start, end)) = known {
                    self.stack_writes.write(start, end);
                    self.stack_values.retain(|&offset, slot| {
                        offset >= end || offset + i64::from(slot.width / 8) <= start
                    });
                    for (lane, register) in std::iter::once(source).chain(second).enumerate() {
                        let value = self.float_bits(register).map(Value::Constant);
                        self.insert_stack_value(
                            start + i64::from(width / 8) * lane as i64,
                            width,
                            value,
                        );
                    }
                } else {
                    self.stack_writes.forget();
                    self.stack_values.clear();
                    self.frame_may_escape = true;
                }
                self.writeback(&address);
            }
            Immediate { destination, bits } => self.define_float(destination, Some(bits)),
            SimdConvert {
                operator,
                destination,
                ..
            } => {
                self.define_float(destination, None);
                if destination.index == 0 && matches!(operator, "fcvtzs" | "fcvtzu") {
                    self.float_result = None;
                }
            }
            Unary {
                operator: "fmov",
                destination,
                source,
            } => {
                let origin = self.float_origin(source);
                self.define_float(destination, self.float_bits(source));
                self.float_origins[usize::from(destination.index)] = origin;
            }
            FromInteger {
                operator: "fmov",
                destination,
                source,
                ..
            } => {
                let bits = match self.register(Arm64Register::scalar_fp_gpr(source, false)) {
                    Some(Value::Constant(bits)) => Some(low_bits(bits, destination.width.bits())),
                    _ => None,
                };
                self.define_float(destination, bits);
            }
            _ => {
                if let Some(destination) = effect.destination() {
                    self.define_float(destination, None);
                }
            }
        }
    }

    fn apply_vector(&mut self, effect: Arm64VectorEffect) {
        let writes = effect.writes();
        self.float_inputs &= !(writes as u8);
        self.preserved_float_inputs &= !(writes as u8);
        for index in 0..32 {
            if writes & (1 << index) != 0 {
                self.float_values[index] = None;
                self.float_origins[index] = None;
            }
        }
        if writes & 1 != 0 {
            self.vector_result = effect.result_layout();
            self.float_result = match effect {
                Arm64VectorEffect::Reduce {
                    shape,
                    element: Arm64VectorKind::Float,
                    ..
                } => Arm64FloatWidth::from_bits(shape.lane_bits),
                _ => None,
            };
        }
        match effect {
            Arm64VectorEffect::Extract {
                destination, width, ..
            } => {
                self.define(
                    Arm64Register::scalar_fp_gpr(destination, false),
                    width,
                    None,
                );
            }
            Arm64VectorEffect::Memory {
                load,
                count,
                format,
                address,
                post_register,
                ..
            } => {
                let mut address = address.into();
                let width = format.bits();
                if !load {
                    let range = self
                        .stack_location(&address, width, false)
                        .and_then(|access| {
                            access
                                .offset
                                .checked_add(i64::from(width / 8) * i64::from(count))
                                .map(|end| (access.offset, end))
                        });
                    if let Some((start, end)) = range {
                        self.stack_writes.write(start, end);
                        self.stack_values.retain(|&offset, slot| {
                            offset >= end || offset + i64::from(slot.width / 8) <= start
                        });
                    } else {
                        self.stack_writes.forget();
                        self.stack_values.clear();
                        self.frame_may_escape = true;
                    }
                }
                if let (
                    Some(index),
                    Arm64Address::Base {
                        base, writeback, ..
                    },
                ) = (post_register, &mut address)
                {
                    let index = Arm64Register::scalar_fp_gpr(index, false);
                    if let Some(Value::Constant(value)) = self.register(index) {
                        *writeback = Some(value as i64);
                    } else {
                        self.define(*base, 64, None);
                    }
                }
                self.writeback(&address);
            }
            _ => {}
        }
    }

    fn float_bits(&self, register: Arm64FloatRegister) -> Option<u64> {
        let (width, bits) = self.float_values[usize::from(register.index)]?;
        (width >= register.width).then(|| low_bits(bits, register.width.bits()))
    }

    fn float_origin(&self, register: Arm64FloatRegister) -> Option<FloatOrigin> {
        if self.preserved_float_inputs & argument_bit(register.index) != 0 {
            return Some(FloatOrigin::Register(register));
        }
        self.float_origins[usize::from(register.index)]
            .filter(|origin| origin.width() == register.width)
    }

    fn redundant_float_store(&self, effect: Arm64FloatEffect) -> bool {
        let Arm64FloatEffect::Store {
            source,
            second,
            address,
            ..
        } = effect
        else {
            return false;
        };
        let address = address.into();
        if matches!(
            address,
            Arm64Address::Base {
                writeback: Some(_),
                ..
            }
        ) {
            return false;
        }
        let width = source.width.bits();
        let Some(access) = self.stack_location(&address, width, second.is_some()) else {
            return false;
        };
        std::iter::once(source)
            .chain(second)
            .enumerate()
            .all(|(lane, register)| {
                access
                    .offset
                    .checked_add(i64::from(width / 8) * lane as i64)
                    .is_some_and(|offset| {
                        self.stack_writes.is_unchanged(offset, u32::from(width))
                            && self.float_origin(register)
                                == Some(FloatOrigin::Stack {
                                    offset,
                                    width: register.width,
                                })
                    })
            })
    }

    fn define_float(&mut self, register: Arm64FloatRegister, bits: Option<u64>) {
        self.float_origins[usize::from(register.index)] = None;
        self.float_values[usize::from(register.index)] = bits.map(|bits| (register.width, bits));
        self.float_inputs &= !argument_bit(register.index);
        self.preserved_float_inputs &= !argument_bit(register.index);
        if register.index == 0 {
            self.float_result = Some(register.width);
            self.vector_result = None;
        }
    }

    fn retain_frame_saves(&mut self, call: Option<&Arm64Call>) {
        // A fixed call with no frame pointer passed in its arguments cannot use
        // the private save slot above its outgoing parameter area. For other
        // calls, leave saved register values unproven.
        let known_private = call.and_then(|call| {
            let Some(Value::Stack(sp)) = self.values[STACK_POINTER] else {
                return None;
            };
            for argument in &call.arguments {
                if argument.value_type.is_pointer() {
                    return None;
                }
                match argument.location {
                    Arm64CallLocation::Register { index }
                        if matches!(self.values[usize::from(index)], Some(Value::Stack(_))) =>
                    {
                        return None;
                    }
                    Arm64CallLocation::Stack { offset } => {
                        let width = argument.value_type.width;
                        if matches!(
                            self.load_stack_value(sp.checked_add(offset)?, width, width, false),
                            Some(Value::Stack(_))
                        ) {
                            return None;
                        }
                    }
                    _ => {}
                }
            }
            sp.checked_add(call.stack_size()?)
        });
        self.frame_may_escape |= known_private.is_none();
        self.stack_values.retain(|&offset, slot| {
            matches!(
                slot.value,
                Some(Value::EntrySaved(_) | Value::EntryLink | Value::SignedLink { .. })
            ) && !self.frame_may_escape
                && known_private.is_some_and(|start| offset >= start && offset <= -8)
        });
    }

    fn link_authentication(&mut self, word: u32) {
        self.values[30] = match (self.values[30], self.values[STACK_POINTER], word) {
            (Some(Value::EntryLink), Some(Value::Stack(offset)), 0xd503_233f | 0xd503_237f) => {
                Some(Value::SignedLink {
                    offset,
                    key_b: word == 0xd503_237f,
                })
            }
            (
                Some(Value::SignedLink { offset, key_b }),
                Some(Value::Stack(sp)),
                0xd503_23bf | 0xd503_23ff,
            ) if offset == sp && key_b == (word == 0xd503_23ff) => Some(Value::EntryLink),
            _ => None,
        };
    }

    fn save_stack_value(&mut self, offset: i64, source: Arm64Register, width: u8) {
        let value = match self.register(source) {
            Some(Value::Constant(value)) => Some(Value::Constant(low_bits(value, width))),
            Some(
                value @ (Value::Stack(_)
                | Value::Argument(_)
                | Value::Index(_)
                | Value::EntrySaved(_)
                | Value::EntryLink
                | Value::SignedLink { .. }),
            ) if width == 64 => Some(value),
            _ => None,
        };
        self.insert_stack_value(offset, width, value);
    }

    fn insert_stack_value(&mut self, offset: i64, width: u8, value: Option<Value>) {
        if self.stack_values.len() == 96 {
            self.stack_values.clear();
        }
        self.stack_values
            .insert(offset, StackValue { value, width });
    }

    fn load_stack_value(
        &self,
        offset: i64,
        width: u8,
        register_width: u8,
        signed: bool,
    ) -> Option<Value> {
        let (slot, shift) = self.stack_slot(offset, width)?;
        match slot.value? {
            Value::Constant(value) => {
                let value = low_bits(value >> shift, width);
                let value = if signed {
                    let padding = 64 - width;
                    (((value << padding) as i64) >> padding) as u64
                } else {
                    value
                };
                Some(Value::Constant(low_bits(value, register_width)))
            }
            value if width == 64 && register_width == 64 => Some(value),
            _ => None,
        }
    }

    fn stack_slot(&self, offset: i64, width: u8) -> Option<(&StackValue, i64)> {
        let (&start, slot) = self.stack_values.range(..=offset).next_back()?;
        let shift = offset.checked_sub(start)?.checked_mul(8)?;
        if shift.checked_add(i64::from(width))? > i64::from(slot.width) {
            return None;
        }
        Some((slot, shift))
    }

    fn sp_offset(&self) -> Option<i64> {
        match self.values[STACK_POINTER] {
            Some(Value::Stack(offset)) => Some(offset),
            _ => None,
        }
    }

    fn frame_registers(&self, operation: &IrOperation) -> u32 {
        let Some(access) = operation
            .arm64_stack_access
            .filter(|access| access.width == 64 && access.offset < 0)
        else {
            return 0;
        };
        let (first, second, load) = match &operation.arm64_effect {
            Some(Arm64Effect::Load {
                destination,
                second,
                width: 64,
                unprivileged: false,
                ..
            }) => (*destination, *second, true),
            Some(Arm64Effect::Store {
                source,
                second,
                unprivileged: false,
                ..
            }) => (*source, *second, false),
            _ => return 0,
        };
        [Some(first), second]
            .into_iter()
            .enumerate()
            .fold(0, |mask, (lane, register)| {
                let Some(
                    register @ Arm64Register::General {
                        index: index @ 19..=30,
                    },
                ) = register
                else {
                    return mask;
                };
                let value = if load {
                    access
                        .offset
                        .checked_add((lane * 8) as i64)
                        .and_then(|offset| self.load_stack_value(offset, 64, 64, false))
                } else {
                    self.register(register)
                };
                let matched = match value {
                    Some(Value::EntrySaved(original)) => index == original,
                    Some(Value::EntryLink | Value::SignedLink { .. }) => index == 30,
                    _ => false,
                };
                mask | (u32::from(matched) << index)
            })
    }

    fn restored_registers(&self, word: u32) -> u32 {
        let mut mask = 0;
        for index in 19..30 {
            if self.values[index] == Some(Value::EntrySaved(index as u8)) {
                mask |= 1 << index;
            }
        }
        let link = match (self.values[30], word) {
            (Some(Value::EntryLink), 0xd65f_03c0) => true,
            (Some(Value::SignedLink { offset, key_b }), 0xd65f_0bff | 0xd65f_0fff) => {
                self.sp_offset() == Some(offset) && key_b == (word == 0xd65f_0fff)
            }
            _ => false,
        };
        mask | (u32::from(link) << 30)
    }

    fn register(&self, register: Arm64Register) -> Option<Value> {
        match register {
            Arm64Register::General { index } => self.values[usize::from(index)],
            Arm64Register::StackPointer => self.values[STACK_POINTER],
            Arm64Register::Zero => Some(Value::Constant(0)),
        }
    }

    fn define(&mut self, register: Arm64Register, width: u8, value: Option<Value>) {
        match register {
            Arm64Register::General { index } => {
                self.values[usize::from(index)] = value;
                self.incoming &= !argument_bit(index);
                self.preserved_inputs &= !argument_bit(index);
                if index == 0 {
                    self.result_width = Some(width);
                }
            }
            Arm64Register::StackPointer => {
                match (self.values[STACK_POINTER], value) {
                    (Some(Value::Stack(old)), Some(Value::Stack(new))) if new > old => {
                        self.stack_values.retain(|&offset, _| offset >= new);
                    }
                    (_, Some(Value::Stack(_))) => {}
                    _ => self.stack_values.clear(),
                }
                self.values[STACK_POINTER] = value;
            }
            Arm64Register::Zero => {}
        }
    }

    fn compute(&self, operator: &str, width: u8, operands: &[Arm64Operand]) -> Option<Value> {
        use Arm64Operand::Immediate;
        use Value::{Constant, ImageAddress, Stack};

        if width == 64
            && let Some(value) = self.indexed_arithmetic(operator, operands)
        {
            return Some(value);
        }
        let constant = |operand| match self.register(plain_register(operand)?)? {
            Constant(value) => Some(value),
            _ => None,
        };
        let value = match (operator, operands) {
            ("const", [Immediate { value }]) => Constant(*value),
            ("addr", [Immediate { value }]) => ImageAddress(*value),
            ("copy", [source]) => {
                let register = plain_register(source)?;
                if width == 32
                    && let Some(index) = self.entry_index(register, IndexWidth::Unsigned(32))
                {
                    return Some(Value::Index(index));
                }
                self.register(register)?
            }
            ("insert_mask", [source, Immediate { value: mask }, Immediate { value }]) => {
                let Constant(old) = self.register(plain_register(source)?)? else {
                    return None;
                };
                Constant((old & !mask) | value)
            }
            ("xor" | "sub", _) if zero_idiom(operator, operands) => Constant(0),
            (
                "bfm",
                [
                    destination,
                    source,
                    Immediate { value: rotate },
                    Immediate { value: end },
                ],
            ) => {
                let field = cpu::BitfieldMove::new(
                    cpu::BitfieldKind::Insert,
                    width,
                    (*rotate).try_into().ok()?,
                    (*end).try_into().ok()?,
                )?;
                Constant(field.evaluate(constant(destination)?, constant(source)?))
            }
            (
                "sbfm" | "ubfm",
                [
                    source,
                    Immediate { value: rotate },
                    Immediate { value: end },
                ],
            ) => {
                let field = cpu::BitfieldMove::new(
                    cpu::BitfieldKind::from_operator(operator)?,
                    width,
                    (*rotate).try_into().ok()?,
                    (*end).try_into().ok()?,
                )?;
                Constant(field.evaluate(0, constant(source)?))
            }
            ("extr", [left, right, Immediate { value: shift }]) if *shift < u64::from(width) => {
                Constant(cpu::extract_pair(
                    width,
                    *shift as u8,
                    constant(left)?,
                    constant(right)?,
                ))
            }
            ("lsl" | "lsr" | "asr" | "ror", [source, Immediate { value: shift }])
                if *shift < u64::from(width) =>
            {
                let shift = *shift as u8;
                let source = constant(source)? & cpu::low_bits(width);
                Constant(match operator {
                    "lsl" => source << shift,
                    "lsr" => source >> shift,
                    "asr" if width == 32 => ((source as i32) >> shift) as u32 as u64,
                    "asr" => ((source as i64) >> shift) as u64,
                    _ => cpu::extract_pair(width, shift, source, source),
                })
            }
            ("add" | "sub", [source, Immediate { value }]) => {
                let offset = i64::try_from(*value).ok()?;
                let offset = if operator == "sub" { -offset } else { offset };
                match self.register(plain_register(source)?)? {
                    Constant(base) => Constant(base.wrapping_add_signed(offset)),
                    ImageAddress(base) => ImageAddress(base.wrapping_add_signed(offset)),
                    Value::Argument(base) => Value::Argument(base.displaced(offset)?),
                    Stack(base) => Stack(base.checked_add(offset)?),
                    saved
                    @ (Value::EntrySaved(_) | Value::EntryLink | Value::SignedLink { .. })
                        if offset == 0 =>
                    {
                        saved
                    }
                    _ => return None,
                }
            }
            _ => return None,
        };
        match (value, width) {
            (Constant(value), 32) => Some(Constant(u64::from(value as u32))),
            (_, 64) => Some(value),
            _ => None,
        }
    }

    fn entry_index(&self, register: Arm64Register, width: IndexWidth) -> Option<ScaledArgument> {
        match self.register(register)? {
            Value::Argument(ArgumentAddress {
                register,
                offset: 0,
                index: None,
            }) => Some(ScaledArgument {
                register,
                width,
                scale: 1,
            }),
            Value::Index(index) if width == IndexWidth::Full => Some(index),
            Value::Index(index) if index.scale == 1 && index.width.bits() >= width.bits() => {
                Some(ScaledArgument { width, ..index })
            }
            _ => None,
        }
    }

    fn index_operand(&self, operand: &Arm64Operand) -> Option<ScaledArgument> {
        let Arm64Operand::Register {
            register,
            width,
            extension,
            shift,
            inverted: false,
        } = *operand
        else {
            return None;
        };
        let width = match extension {
            Some(extension) if extension.signed => IndexWidth::Signed(extension.from_width),
            Some(extension) => IndexWidth::Unsigned(extension.from_width),
            None if width == 64 => IndexWidth::Full,
            _ => return None,
        };
        let factor = match shift {
            None => 1,
            Some(shift) if shift.operation == "lsl" => 1u64.checked_shl(u32::from(shift.amount))?,
            _ => return None,
        };
        self.entry_index(register, width)?.scaled(factor)
    }

    fn indexed_arithmetic(&self, operator: &str, operands: &[Arm64Operand]) -> Option<Value> {
        use Arm64Operand::Immediate;
        match (operator, operands) {
            ("add", [left, right]) => {
                if let Some(sum) = self
                    .index_operand(left)
                    .and_then(|left| left.add(self.index_operand(right)?))
                {
                    return Some(Value::Index(sum));
                }
                [(left, right), (right, left)]
                    .into_iter()
                    .find_map(|(base, index)| {
                        let Value::Argument(base) = self.register(plain_register(base)?)? else {
                            return None;
                        };
                        Some(Value::Argument(base.indexed(self.index_operand(index)?)?))
                    })
            }
            ("lsl", [source, Immediate { value: shift }]) => {
                let factor = 1u64.checked_shl((*shift).try_into().ok()?)?;
                Some(Value::Index(self.index_operand(source)?.scaled(factor)?))
            }
            (
                "sbfm" | "ubfm",
                [
                    source,
                    Immediate { value: rotate },
                    Immediate { value: end },
                ],
            ) if *rotate < 64 && *end < 64 && (*rotate == 0 || end < rotate) => {
                // Sign/zero extension, optionally shifted left (SBFIZ/UBFIZ).
                let bits = u8::try_from(end + 1).ok()?;
                let width = if bits == 64 {
                    IndexWidth::Full
                } else if operator == "sbfm" {
                    IndexWidth::Signed(bits)
                } else {
                    IndexWidth::Unsigned(bits)
                };
                let shift = (64 - rotate) % 64;
                let factor = 1u64 << shift;
                Some(Value::Index(
                    self.entry_index(plain_register(source)?, width)?
                        .scaled(factor)?,
                ))
            }
            ("madd" | "smaddl" | "umaddl", [left, right, addend]) => {
                let width = match operator {
                    "smaddl" => IndexWidth::Signed(32),
                    "umaddl" => IndexWidth::Unsigned(32),
                    _ => IndexWidth::Full,
                };
                let index =
                    [(left, right), (right, left)]
                        .into_iter()
                        .find_map(|(index, factor)| {
                            let Value::Constant(factor) = self.register(plain_register(factor)?)?
                            else {
                                return None;
                            };
                            let factor = match width {
                                IndexWidth::Signed(_) => u64::try_from(factor as i32).ok()?,
                                IndexWidth::Unsigned(_) => u64::from(factor as u32),
                                IndexWidth::Full => factor,
                            };
                            self.entry_index(plain_register(index)?, width)?
                                .scaled(factor)
                        })?;
                match self.register(plain_register(addend)?)? {
                    Value::Argument(base) => Some(Value::Argument(base.indexed(index)?)),
                    Value::Constant(0) => Some(Value::Index(index)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn stack_access(&self, operation: &IrOperation) -> Option<Arm64StackAccess> {
        match operation.arm64_float {
            Some(Arm64FloatEffect::Load {
                destination,
                second,
                address,
                ..
            })
            | Some(Arm64FloatEffect::Store {
                source: destination,
                second,
                address,
                ..
            }) => {
                return self.stack_location(
                    &address.into(),
                    destination.width.bits(),
                    second.is_some(),
                );
            }
            _ => {}
        }
        let (address, width, pair) = match &operation.arm64_effect {
            Some(
                Arm64Effect::Load {
                    address,
                    access_width,
                    second,
                    ..
                }
                | Arm64Effect::Store {
                    address,
                    access_width,
                    second,
                    ..
                },
            ) => (address, *access_width, second.is_some()),
            _ => return None,
        };
        self.stack_location(address, width, pair)
    }

    fn argument_address(
        &self,
        operation: &IrOperation,
    ) -> (Option<ArgumentAddress>, Option<ScaledArgument>) {
        let value = match (&operation.arm64_effect, operation.arm64_float) {
            (Some(Arm64Effect::Load { address, .. } | Arm64Effect::Store { address, .. }), _) => {
                return self.argument_memory(address);
            }
            (
                Some(Arm64Effect::Compute {
                    width,
                    sets_flags: false,
                    operator:
                        operator @ ("add" | "sub" | "copy" | "lsl" | "sbfm" | "ubfm" | "madd" | "smaddl"
                        | "umaddl"),
                    operands,
                    ..
                }),
                _,
            ) => self.compute(operator, *width, operands),
            (
                _,
                Some(
                    Arm64FloatEffect::Load { address, .. }
                    | Arm64FloatEffect::Store { address, .. },
                ),
            ) => return self.argument_memory(&address.into()),
            _ => None,
        };
        match value {
            Some(Value::Argument(argument)) => (Some(argument), None),
            Some(Value::Index(index)) => (None, Some(index)),
            _ => (None, None),
        }
    }

    fn argument_memory(
        &self,
        address: &Arm64Address,
    ) -> (Option<ArgumentAddress>, Option<ScaledArgument>) {
        let Arm64Address::Base {
            base,
            index,
            writeback: None,
            ..
        } = address
        else {
            return (None, None);
        };
        let Some(Value::Argument(base)) = self.register(*base) else {
            return (None, None);
        };
        (
            Some(base),
            index.as_ref().and_then(|index| self.index_operand(index)),
        )
    }

    fn stack_location(
        &self,
        address: &Arm64Address,
        width: u8,
        pair: bool,
    ) -> Option<Arm64StackAccess> {
        let Arm64Address::Base {
            base,
            offset,
            index: None,
            ..
        } = address
        else {
            return None;
        };
        let Value::Stack(base) = self.register(*base)? else {
            return None;
        };
        Some(Arm64StackAccess {
            offset: base.checked_add(*offset)?,
            width,
            count: 1 + u8::from(pair),
        })
    }

    fn writeback(&mut self, address: &Arm64Address) {
        if let Arm64Address::Base {
            base,
            writeback: Some(offset),
            ..
        } = address
        {
            let value = match self.register(*base) {
                Some(Value::Stack(base)) => base.checked_add(*offset).map(Value::Stack),
                Some(Value::Argument(base)) => base.displaced(*offset).map(Value::Argument),
                Some(Value::Constant(base)) => {
                    Some(Value::Constant(base.wrapping_add_signed(*offset)))
                }
                Some(Value::ImageAddress(base)) => {
                    Some(Value::ImageAddress(base.wrapping_add_signed(*offset)))
                }
                _ => None,
            };
            self.define(*base, 64, value);
        }
    }
}

fn argument_bit(index: u8) -> u8 {
    1u8.checked_shl(u32::from(index)).unwrap_or(0)
}

fn low_bits(value: u64, width: u8) -> u64 {
    value & (u64::MAX >> (64 - width))
}

fn plain_register(operand: &Arm64Operand) -> Option<Arm64Register> {
    if let Arm64Operand::Register {
        register,
        extension: None,
        shift: None,
        inverted: false,
        ..
    } = *operand
    {
        Some(register)
    } else {
        None
    }
}

fn identity(
    operator: &str,
    destination: Arm64Register,
    width: u8,
    operands: &[Arm64Operand],
) -> bool {
    matches!((operator, width, operands), ("copy", 64, [source]) if plain_register(source) == Some(destination))
}

fn zero_idiom(operator: &str, operands: &[Arm64Operand]) -> bool {
    matches!((operator, operands), ("xor" | "sub", [left, right]) if plain_register(left).is_some() && plain_register(left) == plain_register(right))
}

#[derive(Default)]
struct Observations {
    registers: BTreeMap<u8, (u8, u64)>,
    stack: BTreeMap<(i64, u8), u64>,
    floats: BTreeMap<(u8, Arm64FloatWidth), (u64, bool)>,
    float_stack: BTreeMap<(i64, Arm64FloatWidth), u64>,
    vectors: BTreeMap<u8, u64>,
}

impl Observations {
    fn float_register(
        &mut self,
        state: &State,
        register: Arm64FloatRegister,
        address: u64,
        raw_bits: bool,
    ) {
        if state.float_inputs & argument_bit(register.index) != 0 {
            let entry = self
                .floats
                .entry((register.index, register.width))
                .or_insert((address, raw_bits));
            entry.0 = entry.0.min(address);
            entry.1 &= raw_bits;
        }
    }

    fn stack_input(
        &mut self,
        state: &State,
        offset: i64,
        width: u8,
        float_width: Option<Arm64FloatWidth>,
        address: u64,
    ) -> bool {
        if !state.stack_writes.is_unchanged(offset, u32::from(width)) {
            return false;
        }
        let first = if let Some(float_width) = float_width {
            self.float_stack
                .entry((offset, float_width))
                .or_insert(address)
        } else {
            self.stack.entry((offset, width)).or_insert(address)
        };
        *first = (*first).min(address);
        true
    }

    fn stack_load(
        &mut self,
        state: &State,
        operation: &IrOperation,
        float_width: Option<Arm64FloatWidth>,
    ) {
        if let Some(access) = operation.arm64_stack_access {
            for lane in 0..access.count {
                let Some(offset) = access
                    .offset
                    .checked_add(i64::from(access.width / 8) * i64::from(lane))
                else {
                    break;
                };
                self.stack_input(state, offset, access.width, float_width, operation.address);
            }
        }
    }

    fn call(&mut self, state: &State, call: &mut Arm64Call, address: u64) {
        for argument in &mut call.arguments {
            let width = argument.value_type.width;
            match argument.location {
                Arm64CallLocation::Register { index } => {
                    let register = Arm64Register::General { index };
                    self.register(state, register, width.max(32), address);
                    argument.incoming_register = state.preserved_inputs & argument_bit(index) != 0;
                    if let Some(Value::Constant(value)) = state.register(register) {
                        argument.constant = Some(low_bits(value, width));
                    }
                }
                Arm64CallLocation::FloatRegister { index } => {
                    let register = Arm64FloatRegister {
                        index,
                        width: argument.value_type.float_width.unwrap(),
                    };
                    self.float_register(state, register, address, false);
                    if let Some(FloatOrigin::Register(origin)) = state.float_origin(register) {
                        if origin.index == index {
                            argument.incoming_register = true;
                        } else {
                            argument.incoming_float_register = Some(origin.index);
                        }
                    }
                    argument.constant = state.float_bits(register);
                }
                Arm64CallLocation::VectorRegister { index } => {
                    if state.float_inputs & argument_bit(index) != 0 {
                        let first = self.vectors.entry(index).or_insert(address);
                        *first = (*first).min(address);
                    }
                    argument.incoming_register =
                        state.preserved_float_inputs & argument_bit(index) != 0;
                }
                Arm64CallLocation::Stack { offset } => {
                    if let Some(Value::Stack(base)) = state.values[STACK_POINTER] {
                        if let Some(offset) = base.checked_add(offset) {
                            argument.entry_sp_offset = Some(offset);
                            argument.stack_initialized = state.stack_slot(offset, width).is_some();
                            if let Some(Value::Constant(value)) =
                                state.load_stack_value(offset, width, width, false)
                            {
                                argument.constant = Some(value);
                            }
                            if self.stack_input(
                                state,
                                offset,
                                width,
                                argument.value_type.float_width,
                                address,
                            ) {
                                argument.incoming_stack_offset = Some(offset);
                            }
                        }
                    }
                }
            }
        }
    }

    fn register(&mut self, state: &State, register: Arm64Register, width: u8, address: u64) {
        if let Arm64Register::General { index } = register {
            if state.incoming & argument_bit(index) != 0 {
                let entry = self.registers.entry(index).or_insert((width, address));
                entry.0 = entry.0.max(width);
                entry.1 = entry.1.min(address);
            }
        }
    }

    fn operand(&mut self, state: &State, operand: &Arm64Operand, address: u64) {
        if let Arm64Operand::Register {
            register, width, ..
        } = *operand
        {
            self.register(state, register, width, address);
        }
    }

    fn memory(&mut self, state: &State, location: &Arm64Address, address: u64) {
        if let Arm64Address::Base { base, index, .. } = location {
            self.register(state, *base, 64, address);
            if let Some(index) = index {
                self.operand(state, index, address);
            }
        }
    }

    fn transfer(&mut self, state: &State, instruction: &Instruction) {
        if let Some(word) = cpu::word(instruction) {
            if matches!(word & 0xffff_fc1f, 0xd61f_0000 | 0xd63f_0000) {
                let register = Arm64Register::General {
                    index: ((word >> 5) & 31) as u8,
                };
                self.register(state, register, 64, instruction.address);
            }
        }
    }

    fn operation(&mut self, state: &State, operation: &IrOperation, instruction: &Instruction) {
        let address = operation.address;
        if let Some(effect) = operation.arm64_vector {
            let incoming = effect.reads() as u8 & state.float_inputs;
            for index in 0..8 {
                if incoming & argument_bit(index) != 0 {
                    let first = self.vectors.entry(index).or_insert(address);
                    *first = (*first).min(address);
                }
            }
            match effect {
                Arm64VectorEffect::Broadcast {
                    source: Arm64VectorSource::General { index },
                    shape,
                    ..
                } => {
                    self.register(
                        state,
                        Arm64Register::scalar_fp_gpr(index, false),
                        shape.lane_bits.max(32),
                        address,
                    );
                }
                Arm64VectorEffect::Insert {
                    source: Arm64VectorSource::General { index },
                    lane_bits,
                    ..
                } => {
                    self.register(
                        state,
                        Arm64Register::scalar_fp_gpr(index, false),
                        lane_bits.max(32),
                        address,
                    );
                }
                Arm64VectorEffect::Memory {
                    address: location,
                    post_register,
                    ..
                } => {
                    self.memory(state, &location.into(), address);
                    if let Some(index) = post_register {
                        self.register(
                            state,
                            Arm64Register::scalar_fp_gpr(index, false),
                            64,
                            address,
                        );
                    }
                }
                _ => {}
            }
            return;
        }
        if let Some(effect) = operation.arm64_float {
            let raw_bits = matches!(
                effect,
                Arm64FloatEffect::ToInteger {
                    operator: "fmov",
                    ..
                }
            );
            for register in effect.sources().into_iter().flatten() {
                self.float_register(state, register, address, raw_bits);
            }
            match effect {
                Arm64FloatEffect::FromInteger {
                    source,
                    integer_width,
                    ..
                } => {
                    self.register(
                        state,
                        Arm64Register::scalar_fp_gpr(source, false),
                        integer_width,
                        address,
                    );
                }
                Arm64FloatEffect::Load {
                    address: location,
                    destination,
                    ..
                } => {
                    self.memory(state, &location.into(), address);
                    self.stack_load(state, operation, Some(destination.width));
                }
                Arm64FloatEffect::Store {
                    address: location, ..
                } => {
                    self.memory(state, &location.into(), address);
                }
                _ => {}
            }
            return;
        }
        match &operation.arm64_effect {
            Some(Arm64Effect::Compute {
                destination,
                width,
                operator,
                operands,
                sets_flags,
            }) if (*destination != Arm64Register::Zero || *sets_flags)
                && !identity(operator, *destination, *width, operands)
                && !zero_idiom(operator, operands) =>
            {
                for operand in operands {
                    self.operand(state, operand, address);
                }
            }
            Some(Arm64Effect::ConditionalCompare { left, right, .. }) => {
                self.operand(state, left, address);
                self.operand(state, right, address);
            }
            Some(Arm64Effect::Load {
                address: location, ..
            }) => {
                self.memory(state, location, address);
                self.stack_load(state, operation, None);
            }
            Some(Arm64Effect::Store {
                source,
                second,
                access_width,
                address: location,
                ..
            }) => {
                self.memory(state, location, address);
                let width = (*access_width).max(32);
                self.register(state, *source, width, address);
                if let Some(second) = second {
                    self.register(state, *second, width, address);
                }
            }
            None if matches!(instruction.flow, Flow::Call { target: None }) => {
                self.transfer(state, instruction);
            }
            _ => {}
        }
    }

    fn into_inputs(self) -> Vec<Arm64Input> {
        self.registers
            .into_iter()
            .map(|(register, (width, first_use))| Arm64Input::Register {
                register,
                width,
                first_use,
            })
            .chain(
                self.floats
                    .into_iter()
                    .map(
                        |((register, width), (first_use, raw_bits))| Arm64Input::FloatRegister {
                            register,
                            width,
                            first_use,
                            raw_bits,
                        },
                    ),
            )
            .chain(
                self.stack
                    .into_iter()
                    .map(|((offset, width), first_use)| Arm64Input::Stack {
                        offset,
                        width,
                        first_use,
                    }),
            )
            .chain(
                self.float_stack
                    .into_iter()
                    .map(|((offset, width), first_use)| Arm64Input::FloatStack {
                        offset,
                        width,
                        first_use,
                    }),
            )
            .chain(self.vectors.into_iter().map(|(register, first_use)| {
                Arm64Input::VectorRegister {
                    register,
                    first_use,
                }
            }))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        analysis::Options,
        decompile::{Abi, lift_ir},
        image::{Image, Mode},
    };

    fn address_at(words: &[u32], index: u64) -> (Option<ArgumentAddress>, Option<ScaledArgument>) {
        let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let image = Image::raw(&bytes, Mode::Arm64, 0x1000).unwrap();
        let report = crate::analysis::analyze(&image, &[], Options::default()).unwrap();
        let ir = lift_ir(&report, Mode::Arm64, 0x1000, Abi::Aapcs64, None).unwrap();
        let operation = ir
            .blocks
            .iter()
            .flat_map(|block| &block.operations)
            .find(|operation| operation.address == 0x1000 + 4 * index)
            .unwrap();
        (
            operation.arm64_argument_address,
            operation.arm64_argument_index,
        )
    }

    #[test]
    fn keeps_index_scale_sign_and_source_through_address_calculations() {
        let signed = ScaledArgument {
            register: 1,
            width: IndexWidth::Signed(32),
            scale: 24,
        };
        let (address, _) = address_at(
            &[
                0x5280_0308, // mov w8, #24
                0x9b28_0028, // smaddl x8, w1, w8, x0
                0x5280_0001, // mov w1, #0, after the address captured its incoming value
                0xfd00_0500, // str d0, [x8, #8]
                0xd65f_03c0, // ret
            ],
            3,
        );
        assert_eq!(
            address,
            Some(ArgumentAddress {
                register: 0,
                offset: 0,
                index: Some(signed)
            })
        );

        let (_, index) = address_at(
            &[
                0x937c_7c28, // sbfiz x8, x1, #4, #32
                0xf868_6800, // ldr x0, [x0, x8]
                0xd65f_03c0, // ret
            ],
            1,
        );
        assert_eq!(
            index,
            Some(ScaledArgument {
                scale: 16,
                ..signed
            })
        );

        let (address, _) = address_at(
            &[
                0x8b01_0828, // add x8, x1, x1, lsl #2 (5 * i)
                0x8b08_0c08, // add x8, x0, x8, lsl #3 (40 * i)
                0xf940_0100, // ldr x0, [x8]
                0xd65f_03c0, // ret
            ],
            2,
        );
        assert_eq!(
            address.unwrap().index,
            Some(ScaledArgument {
                register: 1,
                width: IndexWidth::Full,
                scale: 40
            })
        );
    }

    #[test]
    fn drops_index_provenance_at_a_join_when_the_strides_differ() {
        let mut words = [
            0x3400_0062, // cbz w2, second
            0x8b01_1008, // add x8, x0, x1, lsl #4
            0x1400_0002, // b join
            0x8b01_0c08, // second: add x8, x0, x1, lsl #3
            0xf940_0100, // join: ldr x0, [x8]
            0xd65f_03c0, // ret
        ];
        assert_eq!(address_at(&words, 4), (None, None));
        words[3] = words[1];
        assert_eq!(address_at(&words, 4).0.unwrap().index.unwrap().scale, 16);
    }
}
