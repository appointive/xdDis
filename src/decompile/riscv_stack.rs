use super::{
    IrBlock, IrExit, IrOperation, RiscVInput, RiscVIntegerEffect as Effect,
    RiscVIntegerOperand as Operand, RiscVIntegerOperator as Operator, RiscVResult,
    riscv_abi::{A0, AbiState, Observations, preserves_destination},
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
// Bound propagated word values per block. Address annotations do not use this limit.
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
) -> Vec<RiscVInput> {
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
    let mut pending = VecDeque::from([entry]);
    let mut queued = vec![false; blocks.len()];
    queued[entry] = true;
    let unknown = State::unknown();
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
            observed.operation(&state.abi, operation, instruction, mode.bitness());
            operation.stack_access = state.apply(mode, operation, instruction);
            observed.stack_load(&state.abi, operation);
        }
        let terminal = &mut block.terminator;
        if let Some(instruction) = report.instructions.get(&terminal.address) {
            observed.transfer(&state.abi, instruction);
            if let Some(call) = &terminal.riscv_call {
                observed.call(&state.abi, call, terminal.address);
            }
            if !void
                && matches!(terminal.exit, IrExit::Return { .. })
                && riscv::is_abi_return(instruction)
                && state.abi.result_defined
            {
                let constant = match state.get(A0) {
                    Value::Constant(value) => Some(value),
                    _ => None,
                };
                terminal.riscv_result = Some(RiscVResult {
                    register: A0,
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
}

#[derive(Clone)]
struct State {
    registers: [Value; 32],
    spills: BTreeMap<i64, Value>,
    abi: AbiState,
}

impl State {
    fn unknown() -> Self {
        let mut registers = [Value::Unknown; 32];
        registers[0] = Value::Constant(0);
        Self {
            registers,
            spills: BTreeMap::new(),
            abi: AbiState::unknown(),
        }
    }

    fn entry() -> Self {
        let mut state = Self::unknown();
        for (index, register) in state.registers.iter_mut().enumerate().skip(1) {
            *register = Value::Entry(index as u32);
        }
        state.registers[SP] = Value::Stack(0);
        state.abi = AbiState::entry();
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
        let word_bytes = i64::from(xlen / 8);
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
                ..
            }) => {
                let offset = self.stack_offset(mode, base, offset, width);
                let value = offset
                    .filter(|_| width == xlen)
                    .and_then(|offset| self.spills.get(&offset).copied())
                    .unwrap_or(Value::Unknown);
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
                self.spills
                    .retain(|&start, _| start >= end || start + word_bytes <= offset);
                let value = if width == xlen {
                    self.get(source)
                } else {
                    Value::Unknown
                };
                if value != Value::Unknown && self.spills.len() < MAX_SPILLS {
                    self.spills.insert(offset, value);
                }
                return Some(stack_access(offset, width, value));
            }
            None if matches!(instruction.flow, Flow::Call { .. }) => {
                // RISC-V psABI preserves SP and s0-s11. A callee can access a
                // spill through an escaped pointer or its incoming stack args.
                for register in [
                    1, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31,
                ] {
                    self.registers[register] = Value::Unknown;
                }
                self.spills.clear();
                self.abi.call();
                if operation
                    .riscv_call
                    .as_ref()
                    .is_some_and(|call| call.result.is_some())
                {
                    self.define(A0, Value::Unknown);
                }
            }
            None => self.apply_opaque(instruction),
        }
        None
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
        *self = Self::unknown();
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
