use super::{
    Arm64Address, Arm64Effect, Arm64Operand, Arm64Predicate, Arm64Register, IrBlock, IrExit,
    IrOperation, stack_writes::StackWrites,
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
}

impl fmt::Display for Arm64Input {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Register {
                register, width, ..
            } => out.write_str(&Arm64Register::General { index: register }.name(width)),
            Self::Stack { offset, width, .. } => write!(out, "stack[{offset:#x}].{width}"),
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
            operation.arm64_stack_access = state.stack_access(operation);
            observed.operation(&state, operation, instruction);
            state.apply(operation, instruction);
        }
        let terminal = &mut block.terminator;
        let address = terminal.address;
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
                if allow_integer_result {
                    terminal.arm64_result = state.result_width.map(|width| Arm64Result {
                        width,
                        constant: match state.values[0] {
                            Some(Value::Constant(value)) => Some(value),
                            _ => None,
                        },
                    });
                }
            }
        }
    }
    observed.into_inputs()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    Constant(u64),
    Stack(i64),
}

#[derive(Clone, Default)]
struct State {
    incoming: u8,
    values: [Option<Value>; 32],
    result_width: Option<u8>,
    stack_writes: StackWrites,
}

impl State {
    fn entry() -> Self {
        let mut state = Self {
            incoming: u8::MAX,
            stack_writes: StackWrites::entry(),
            ..Self::default()
        };
        state.values[STACK_POINTER] = Some(Value::Stack(0));
        state
    }

    fn join(&mut self, incoming: &Self) -> bool {
        let known = self.incoming | incoming.incoming;
        let result = self
            .result_width
            .zip(incoming.result_width)
            .map(|(left, right)| left.max(right));
        let mut changed = self.incoming != known || self.result_width != result;
        self.incoming = known;
        self.result_width = result;
        for (current, other) in self.values.iter_mut().zip(incoming.values) {
            if current.is_some() && *current != other {
                *current = None;
                changed = true;
            }
        }
        self.stack_writes.join(&incoming.stack_writes) || changed
    }

    fn apply(&mut self, operation: &IrOperation, instruction: &Instruction) {
        match &operation.arm64_effect {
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
                address,
                ..
            }) => {
                self.writeback(address);
                self.define(*destination, *width, None);
                if let Some(second) = second {
                    self.define(*second, *width, None);
                }
            }
            Some(Arm64Effect::Store { address, .. }) => {
                if let Some(access) = self.stack_access(operation) {
                    if let Some(end) = access
                        .offset
                        .checked_add(i64::from(access.width / 8 * access.count))
                    {
                        self.stack_writes.write(access.offset, end);
                    } else {
                        self.stack_writes.forget();
                    }
                } else {
                    self.stack_writes.forget();
                }
                self.writeback(address);
            }
            Some(Arm64Effect::Nop) => {}
            None if matches!(instruction.flow, Flow::Call { .. }) => {
                for (register, value) in self.values.iter_mut().enumerate() {
                    if cpu::CALL_CLOBBERS & (1 << register) != 0 {
                        *value = None;
                    }
                }
                self.incoming = 0;
                self.result_width = None;
                self.stack_writes.forget();
            }
            None => match cpu::word(instruction) {
                // PAC/AUT SP prologues and epilogues affect LR, leaving SP and arguments intact.
                Some(0xd503_233f | 0xd503_237f | 0xd503_23bf | 0xd503_23ff) => {
                    self.values[30] = None;
                }
                _ if matches!(cpu::value_op(instruction), cpu::ValueOp::Preserve) => {}
                _ => *self = Self::default(),
            },
        }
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
                if index == 0 {
                    self.result_width = Some(width);
                }
            }
            Arm64Register::StackPointer => self.values[STACK_POINTER] = value,
            Arm64Register::Zero => {}
        }
    }

    fn compute(&self, operator: &str, width: u8, operands: &[Arm64Operand]) -> Option<Value> {
        use Arm64Operand::Immediate;
        use Value::{Constant, Stack};

        let value = match (operator, operands) {
            ("const" | "addr", [Immediate { value }]) => Constant(*value),
            ("copy", [source]) => self.register(plain_register(source)?)?,
            ("insert_mask", [source, Immediate { value: mask }, Immediate { value }]) => {
                let Constant(old) = self.register(plain_register(source)?)? else {
                    return None;
                };
                Constant((old & !mask) | value)
            }
            ("xor" | "sub", _) if zero_idiom(operator, operands) => Constant(0),
            ("add" | "sub", [source, Immediate { value }]) => {
                let offset = i64::try_from(*value).ok()?;
                let offset = if operator == "sub" { -offset } else { offset };
                match self.register(plain_register(source)?)? {
                    Constant(base) => Constant(base.wrapping_add_signed(offset)),
                    Stack(base) => Stack(base.checked_add(offset)?),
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

    fn stack_access(&self, operation: &IrOperation) -> Option<Arm64StackAccess> {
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
                Some(Value::Constant(base)) => {
                    Some(Value::Constant(base.wrapping_add_signed(*offset)))
                }
                None => None,
            };
            self.define(*base, 64, value);
        }
    }
}

fn argument_bit(index: u8) -> u8 {
    1u8.checked_shl(u32::from(index)).unwrap_or(0)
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
}

impl Observations {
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
            Some(Arm64Effect::Load {
                address: location, ..
            }) => {
                self.memory(state, location, address);
                if let Some(access) = operation.arm64_stack_access {
                    let bytes = i64::from(access.width / 8);
                    for lane in 0..access.count {
                        let Some(offset) = access.offset.checked_add(bytes * i64::from(lane))
                        else {
                            break;
                        };
                        if state
                            .stack_writes
                            .is_unchanged(offset, u32::from(access.width))
                        {
                            let first = self.stack.entry((offset, access.width)).or_insert(address);
                            *first = (*first).min(address);
                        }
                    }
                }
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
                self.stack
                    .into_iter()
                    .map(|((offset, width), first_use)| Arm64Input::Stack {
                        offset,
                        width,
                        first_use,
                    }),
            )
            .collect()
    }
}
