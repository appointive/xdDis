use super::{
    IrBlock, IrExit, IrOperation, RiscVCall, RiscVInput, RiscVIntegerEffect as Effect,
    RiscVIntegerOperand as Operand, RiscVIntegerOperator as Operator, RiscVResult,
    RiscVStackArgumentSource,
    riscv_abi::{A0, AbiState, IntegerAbi, Observations, preserves_destination},
};
use crate::{
    analysis::{Analysis, EdgeKind},
    decode::{Flow, Instruction, riscv, riscv_gpr},
    image::Mode,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
};

const SP: usize = 2;
// Bound propagated stack values per block. Address annotations do not use this limit.
const MAX_SPILLS: usize = 64;

/// A memory access whose address is known relative to the function's entry SP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RiscVStackAccess {
    /// Signed byte offset from the stack pointer on entry.
    pub offset: i64,
    pub width: u32,
    /// Architectural register number when the access transfers its entry value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_register: Option<u32>,
}

impl fmt::Display for RiscVStackAccess {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.offset < 0 {
            write!(out, "stack[-{:#x}]", self.offset.unsigned_abs())?;
        } else {
            write!(out, "stack[{:#x}]", self.offset)?;
        }
        if let Some(register) = self.entry_register {
            write!(out, " (entry {})", riscv_gpr(register))?;
        }
        Ok(())
    }
}

pub(super) fn annotate(
    report: &Analysis,
    mode: Mode,
    entry: u64,
    blocks: &mut [IrBlock],
    void: bool,
    return_width: Option<u32>,
) -> Vec<RiscVInput> {
    let indexes: BTreeMap<_, _> = blocks
        .iter()
        .enumerate()
        .map(|(index, block)| (block.address, index))
        .collect();
    let Some(&entry) = indexes.get(&entry) else {
        return Vec::new();
    };
    let abi = IntegerAbi::new(mode, report.riscv_ilp32e);
    let mut inputs = vec![None; blocks.len()];
    inputs[entry] = Some(State::entry(abi));
    let mut pending = VecDeque::from([entry]);
    let mut queued = vec![false; blocks.len()];
    queued[entry] = true;
    let unknown = State::unknown(abi);
    while let Some(index) = pending.pop_front() {
        queued[index] = false;
        let block = &blocks[index];
        let mut state = inputs[index].clone().unwrap();
        for operation in &block.operations {
            state.apply(mode, operation, &report.instructions[&operation.address]);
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
                pending.push_back(successor);
                queued[successor] = true;
            }
        }
    }

    let mut observed = Observations::default();
    for (block, input) in blocks.iter_mut().zip(inputs) {
        let Some(mut state) = input else { continue };
        for operation in &mut block.operations {
            let instruction = &report.instructions[&operation.address];
            if let Some(call) = &mut operation.riscv_call {
                state.arguments(mode, call);
            }
            observed.operation(&state.abi, operation, instruction, mode.bitness());
            operation.stack_access = state.apply(mode, operation, instruction);
            observed.stack_load(&state.abi, operation);
        }
        let terminal = &mut block.terminator;
        if let Some(instruction) = report.instructions.get(&terminal.address) {
            observed.transfer(&state.abi, instruction);
            if let Some(call) = &mut terminal.riscv_call {
                state.arguments(mode, call);
                observed.call(&state.abi, call, terminal.address);
            }
            let wide = return_width.map_or_else(
                || state.has_forwarded_result_pair(),
                |width| width > mode.bitness(),
            );
            if !void
                && matches!(terminal.exit, IrExit::Return { .. })
                && riscv::is_abi_return(instruction)
                && (wide || state.abi.result_defined)
            {
                let constant = if let Value::Constant(low) = state.get(A0) {
                    if wide {
                        match state.get(A0 + 1) {
                            Value::Constant(high) => Some((high << 32) | low),
                            _ => None,
                        }
                    } else {
                        Some(low)
                    }
                } else {
                    None
                };
                terminal.riscv_result = Some(RiscVResult {
                    register: A0,
                    high_register: wide.then_some(A0 + 1),
                    constant,
                });
            }
        }
    }
    observed.into_inputs()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    Unknown,
    Stack(i64),
    Constant(u64),
    Entry(u32),
    IncomingStack { offset: i64, width: u32 },
    CallWord { address: u64, high: bool },
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Spill {
    width: u32,
    value: Value,
}

impl Spill {
    fn read(self, mode: Mode, width: u32, signed: bool) -> Value {
        if self.width < width {
            return Value::Unknown;
        }
        match self.value {
            Value::Constant(value) => {
                let shift = 64 - width;
                let value = if signed {
                    (((value << shift) as i64) >> shift) as u64
                } else {
                    (value << shift) >> shift
                };
                Value::Constant(mode.wrap_address(value))
            }
            Value::IncomingStack {
                offset,
                width: source_width,
            } => Value::IncomingStack {
                offset,
                width: source_width.min(width),
            },
            value if width == mode.bitness() => value,
            _ => Value::Unknown,
        }
    }
}

#[derive(Clone)]
struct State {
    registers: [Value; 32],
    spills: BTreeMap<i64, Spill>,
    abi: AbiState,
}

impl State {
    fn unknown(abi: IntegerAbi) -> Self {
        let mut registers = [Value::Unknown; 32];
        registers[0] = Value::Constant(0);
        Self {
            registers,
            spills: BTreeMap::new(),
            abi: AbiState::unknown(abi),
        }
    }

    fn entry(abi: IntegerAbi) -> Self {
        let mut state = Self::unknown(abi);
        for (index, register) in state.registers.iter_mut().enumerate().skip(1) {
            *register = Value::Entry(index as u32);
        }
        state.registers[SP] = Value::Stack(0);
        state.abi = AbiState::entry(abi);
        state
    }

    fn join(&mut self, incoming: &Self) -> bool {
        let mut changed = false;
        for (current, other) in self.registers.iter_mut().zip(incoming.registers) {
            if *current != other && *current != Value::Unknown {
                *current = Value::Unknown;
                changed = true;
            }
        }
        let before = self.spills.len();
        self.spills
            .retain(|offset, value| incoming.spills.get(offset) == Some(value));
        let abi_changed = self.abi.join(&incoming.abi);
        changed || self.spills.len() != before || abi_changed
    }

    fn apply(
        &mut self,
        mode: Mode,
        operation: &IrOperation,
        instruction: &Instruction,
    ) -> Option<RiscVStackAccess> {
        let xlen = mode.bitness();
        match operation.riscv_effect {
            Some(Effect::Address { destination, .. }) => self.define(destination, Value::Unknown),
            Some(Effect::Constant { destination, value }) => {
                self.define(destination, Value::Constant(value))
            }
            Some(Effect::Binary {
                destination,
                operator,
                left,
                right,
                width,
            }) => {
                if preserves_destination(destination, operator, left, right, width, xlen) {
                    return None;
                }
                let rhs = match right {
                    Operand::Register(register) => self.get(register),
                    Operand::Immediate(value) => Value::Constant(value as u64),
                };
                self.define(
                    destination,
                    binary(mode, operator, self.get(left), rhs, width),
                );
            }
            Some(Effect::Load {
                destination,
                base,
                offset,
                width,
                signed,
            }) => {
                let offset = self.stack_offset(mode, base, offset, width);
                let value = offset.map_or(Value::Unknown, |offset| {
                    self.load_stack(mode, offset, width, signed)
                });
                self.define(destination, value);
                return offset.map(|offset| stack_access(offset, width, value));
            }
            Some(Effect::Store {
                source,
                base,
                offset,
                width,
            }) => {
                let Some(offset) = self.stack_offset(mode, base, offset, width) else {
                    self.spills.clear();
                    self.abi.stack_unknown();
                    return None;
                };
                let bytes = i64::from(width / 8);
                let end = offset + bytes;
                self.abi.stack_write(offset, end);
                self.spills.retain(|&start, spill| {
                    start >= end || start + i64::from(spill.width / 8) <= offset
                });
                let value = self.get(source);
                if value != Value::Unknown && self.spills.len() < MAX_SPILLS {
                    self.spills.insert(offset, Spill { width, value });
                }
                let entry = if width == xlen { value } else { Value::Unknown };
                return Some(stack_access(offset, width, entry));
            }
            None if matches!(instruction.flow, Flow::Call { .. }) => {
                // A callee can access a spill through an escaped pointer or its incoming stack args.
                for (register, value) in self.registers.iter_mut().enumerate() {
                    if matches!(register, 3 | 4) || self.abi.convention.clobbers(register as u32) {
                        *value = Value::Unknown;
                    }
                }
                self.spills.clear();
                self.abi.call();
                if let Some(result) = operation
                    .riscv_call
                    .as_ref()
                    .and_then(|call| call.result.as_ref())
                {
                    if let Some(high) = result.high_register() {
                        self.define(
                            A0,
                            Value::CallWord {
                                address: operation.address,
                                high: false,
                            },
                        );
                        self.define(
                            high,
                            Value::CallWord {
                                address: operation.address,
                                high: true,
                            },
                        );
                    } else {
                        self.define(A0, Value::Unknown);
                    }
                }
            }
            None => self.apply_opaque(instruction),
        }
        None
    }

    fn load_stack(&self, mode: Mode, offset: i64, width: u32, signed: bool) -> Value {
        if let Some(spill) = self.spills.get(&offset) {
            spill.read(mode, width, signed)
        } else if self.abi.reads_entry_stack(offset, width) {
            Value::IncomingStack { offset, width }
        } else {
            Value::Unknown
        }
    }

    fn arguments(&self, mode: Mode, call: &mut RiscVCall) {
        for argument in call.stack_words_mut() {
            let Some(offset) = self.stack_offset(mode, SP as u32, argument.offset, argument.width)
            else {
                continue;
            };
            argument.entry_offset = Some(offset);
            argument.source = match self.load_stack(mode, offset, argument.width, false) {
                Value::Constant(value) => Some(RiscVStackArgumentSource::Constant { value }),
                Value::IncomingStack { offset, width } if width == argument.width => {
                    Some(RiscVStackArgumentSource::Incoming { offset, width })
                }
                _ => None,
            };
        }
    }

    fn has_forwarded_result_pair(&self) -> bool {
        let Value::CallWord {
            address,
            high: false,
        } = self.get(A0)
        else {
            return false;
        };
        self.get(A0 + 1)
            == Value::CallWord {
                address,
                high: true,
            }
    }

    fn apply_opaque(&mut self, instruction: &Instruction) {
        if let Ok(bytes) = <[u8; 4]>::try_from(instruction.bytes.as_slice()) {
            let word = u32::from_le_bytes(bytes);
            let rd = (word >> 7) & 31;
            match word & 0x7f {
                0x0f if (word >> 12) & 7 <= 1 => return, // FENCE and FENCE.I
                0x13 | 0x1b | 0x33 | 0x3b => return self.clobber(rd),
                0x07 => return, // FP and vector loads have no integer destination.
                0x27 | 0x2f => {
                    self.spills.clear();
                    self.abi.stack_unknown();
                    if word & 0x7f == 0x2f {
                        self.clobber(rd);
                    }
                    return;
                }
                _ => {}
            }
        }
        *self = Self::unknown(self.abi.convention);
    }

    fn get(&self, register: u32) -> Value {
        self.registers[register as usize]
    }

    fn clobber(&mut self, register: u32) {
        if register != 0 {
            self.registers[register as usize] = Value::Unknown;
            self.abi.write_register(register, false, false);
        }
    }

    fn define(&mut self, register: u32, value: Value) {
        if register != 0 {
            if register as usize == SP {
                match (self.get(register), value) {
                    // A new allocation cannot reuse facts about a released slot.
                    // Keep the old contents available to explicit epilogue loads.
                    (Value::Stack(previous), Value::Stack(next)) if next < previous => {
                        self.spills.retain(|&start, spill| {
                            start >= previous || start + i64::from(spill.width / 8) <= next
                        });
                    }
                    (_, Value::Stack(_)) => {}
                    _ => self.spills.clear(),
                }
            }
            self.registers[register as usize] = value;
            let entry = value == Value::Entry(register);
            self.abi.write_register(register, entry, !entry);
        }
    }

    fn stack_offset(&self, mode: Mode, base: u32, displacement: i64, width: u32) -> Option<i64> {
        let Value::Stack(base) = self.get(base) else {
            return None;
        };
        let offset = signed_address(mode, base.wrapping_add(displacement) as u64);
        let end = offset.checked_add(i64::from(width / 8))?;
        (signed_address(mode, (end - 1) as u64) == end - 1).then_some(offset)
    }
}

fn binary(mode: Mode, operator: Operator, lhs: Value, rhs: Value, width: u32) -> Value {
    use Value::*;

    if let (Constant(lhs), Constant(rhs)) = (lhs, rhs) {
        let result = match operator {
            Operator::Add => lhs.wrapping_add(rhs),
            Operator::Sub => lhs.wrapping_sub(rhs),
            Operator::And => lhs & rhs,
            Operator::Or => lhs | rhs,
            Operator::Xor => lhs ^ rhs,
            Operator::Shl => lhs << (rhs % u64::from(width)),
            _ => return Unknown,
        };
        let result = if width == 32 && mode.bitness() == 64 {
            i64::from(result as i32) as u64
        } else {
            mode.wrap_address(result)
        };
        return Constant(result);
    }
    if width != mode.bitness() {
        return Unknown;
    }
    match (operator, lhs, rhs) {
        (Operator::Add, value, Constant(0))
        | (Operator::Add, Constant(0), value)
        | (Operator::Sub, value, Constant(0)) => value,
        (Operator::Add, Stack(base), Constant(offset))
        | (Operator::Add, Constant(offset), Stack(base)) => {
            Stack(signed_address(mode, (base as u64).wrapping_add(offset)))
        }
        (Operator::Sub, Stack(base), Constant(offset)) => {
            Stack(signed_address(mode, (base as u64).wrapping_sub(offset)))
        }
        _ => Unknown,
    }
}

fn stack_access(offset: i64, width: u32, value: Value) -> RiscVStackAccess {
    let entry_register = match value {
        Value::Entry(register) => Some(register),
        _ => None,
    };
    RiscVStackAccess {
        offset,
        width,
        entry_register,
    }
}

fn signed_address(mode: Mode, value: u64) -> i64 {
    if mode == Mode::RiscV32 {
        i64::from(value as i32)
    } else {
        value as i64
    }
}
