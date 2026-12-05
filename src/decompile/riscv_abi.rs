use super::{
    IrOperation, RiscVCall, RiscVIntegerEffect as Effect, RiscVIntegerOperand as Operand,
    RiscVIntegerOperator as Operator, RiscVStackArgumentSource, ValueType,
};
use crate::{
    debug::DebugType,
    decode::{Instruction, riscv, riscv_gpr},
    image::Mode,
};
use serde::Serialize;
use std::{collections::BTreeMap, fmt, ops::Range};

pub(super) const A0: u32 = 10;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct IntegerAbi {
    pub xlen: u32,
    pub ilp32e: bool,
}

impl IntegerAbi {
    pub fn new(mode: Mode, ilp32e: bool) -> Self {
        Self {
            xlen: mode.bitness(),
            ilp32e: mode == Mode::RiscV32 && ilp32e,
        }
    }

    pub fn argument_registers(self) -> u32 {
        if self.ilp32e { 6 } else { 8 }
    }

    pub fn clobbers(self, register: u32) -> bool {
        matches!(register, 1 | 5..=7 | 10..=17 | 28..=31)
            || self.ilp32e && matches!(register, 18..=27)
    }

    fn argument_bit(self, register: u32) -> Option<u8> {
        (A0..A0 + self.argument_registers())
            .contains(&register)
            .then(|| 1 << (register - A0))
    }
}

#[derive(Clone, Copy)]
pub(super) enum Location {
    Register(u32),
    Stack(i64),
}

impl fmt::Display for Location {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Register(register) => out.write_str(riscv_gpr(register)),
            Self::Stack(offset) => write!(out, "stack[{offset:#x}]"),
        }
    }
}

pub(super) struct ArgumentLayout {
    abi: IntegerAbi,
    register: u32,
    stack: i64,
}

impl ArgumentLayout {
    pub fn new(abi: IntegerAbi) -> Self {
        Self {
            abi,
            register: A0,
            stack: 0,
        }
    }

    pub fn scalar(&mut self, ty: ValueType) -> (Location, Option<Location>) {
        let wide = ty.bits(self.abi.xlen) > self.abi.xlen;
        if wide && !self.abi.ilp32e && self.register == A0 + self.abi.argument_registers() {
            let alignment = i64::from(self.abi.xlen / 4);
            self.stack = (self.stack + alignment - 1) & !(alignment - 1);
        }
        let low = self.word();
        let high = wide.then(|| self.word());
        (low, high)
    }

    fn word(&mut self) -> Location {
        if self.register < A0 + self.abi.argument_registers() {
            let register = self.register;
            self.register += 1;
            Location::Register(register)
        } else {
            let offset = self.stack;
            self.stack += i64::from(self.abi.xlen / 8);
            Location::Stack(offset)
        }
    }
}

pub(super) fn scalar(ty: &DebugType, xlen: u32) -> Option<ValueType> {
    let representation = ty.representation?;
    let width = representation.bits(xlen);
    (matches!(width, 8 | 16 | 32 | 64) && ty.size? == u64::from(width / 8))
        .then_some(representation)
}

/// A read of an incoming integer ABI location. These observations can have gaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RiscVInput {
    Register {
        register: u32,
        first_use: u64,
    },
    Stack {
        offset: i64,
        width: u32,
        first_use: u64,
    },
}

impl fmt::Display for RiscVInput {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Register { register, .. } => out.write_str(riscv_gpr(register)),
            Self::Stack { offset, width, .. } => write!(out, "stack[{offset:#x}].{width}"),
        }
    }
}

/// Evidence for the primary integer result register at an explicit return.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RiscVResult {
    pub register: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub high_register: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub constant: Option<u64>,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct AbiState {
    pub convention: IntegerAbi,
    incoming: u8,
    pub result_defined: bool,
    /// Bytes at or above the entry SP which may have changed on any path.
    stack_writes: Option<Vec<Range<i64>>>,
}

impl AbiState {
    pub fn unknown(convention: IntegerAbi) -> Self {
        Self {
            convention,
            incoming: 0,
            result_defined: false,
            stack_writes: None,
        }
    }

    pub fn entry(convention: IntegerAbi) -> Self {
        Self {
            convention,
            incoming: u8::MAX >> (8 - convention.argument_registers()),
            result_defined: false,
            stack_writes: Some(Vec::new()),
        }
    }

    pub fn join(&mut self, incoming: &Self) -> bool {
        let before = (self.incoming, self.result_defined);
        self.incoming |= incoming.incoming;
        self.result_defined &= incoming.result_defined;
        let mut changed = (self.incoming, self.result_defined) != before;
        if let Some(ranges) = &incoming.stack_writes {
            for range in ranges {
                changed |= self.stack_write(range.start, range.end);
            }
        } else {
            changed |= self.stack_writes.take().is_some();
        }
        changed
    }

    pub fn write_register(&mut self, register: u32, entry_value: bool, result: bool) {
        if let Some(bit) = self.convention.argument_bit(register) {
            self.incoming &= !bit;
            if entry_value {
                self.incoming |= bit;
            }
        }
        if register == A0 {
            self.result_defined = result;
        }
    }

    pub fn call(&mut self) {
        *self = Self::unknown(self.convention);
    }

    pub fn stack_unknown(&mut self) {
        self.stack_writes = None;
    }

    pub fn stack_write(&mut self, start: i64, end: i64) -> bool {
        if end <= 0 {
            return false;
        }
        let Some(ranges) = &mut self.stack_writes else {
            return false;
        };
        let mut start = start.max(0);
        let mut end = end;
        let first = ranges.partition_point(|range| range.end < start);
        if ranges
            .get(first)
            .is_some_and(|range| range.start <= start && end <= range.end)
        {
            return false;
        }
        let tail = first + ranges[first..].partition_point(|range| range.start <= end);
        if first < tail {
            start = start.min(ranges[first].start);
            end = end.max(ranges[tail - 1].end);
        }
        ranges.splice(first..tail, [start..end]);
        // A very fragmented write set can conservatively cover the whole input area.
        if ranges.len() > 64 {
            self.stack_writes = None;
        }
        true
    }

    pub fn reads_entry_stack(&self, offset: i64, width: u32) -> bool {
        let Some(end) = offset.checked_add(i64::from(width / 8)) else {
            return false;
        };
        offset >= 0
            && self.stack_writes.as_ref().is_some_and(|ranges| {
                let next = ranges.partition_point(|range| range.end <= offset);
                ranges.get(next).is_none_or(|range| range.start >= end)
            })
    }
}

#[derive(Default)]
pub(super) struct Observations {
    register_reads: BTreeMap<u32, u64>,
    stack_reads: BTreeMap<(i64, u32), u64>,
}

impl Observations {
    pub fn operation(
        &mut self,
        state: &AbiState,
        operation: &IrOperation,
        instruction: &Instruction,
        xlen: u32,
    ) {
        let address = operation.address;
        if let Some(call) = &operation.riscv_call {
            self.call(state, call, address);
        }
        match operation.riscv_effect {
            Some(Effect::Binary {
                destination,
                operator,
                left,
                right,
                width,
            }) if destination != 0
                && !preserves_destination(destination, operator, left, right, width, xlen) =>
            {
                self.register(state, left, address);
                if let Operand::Register(right) = right {
                    self.register(state, right, address);
                }
            }
            Some(Effect::Load { base, .. }) => {
                self.register(state, base, address);
            }
            Some(Effect::Store { source, base, .. }) => {
                self.register(state, source, address);
                self.register(state, base, address);
            }
            None => self.transfer(state, instruction),
            _ => {}
        }
    }

    pub fn stack_load(&mut self, state: &AbiState, operation: &IrOperation) {
        if !matches!(operation.riscv_effect, Some(Effect::Load { destination, .. }) if destination != 0)
        {
            return;
        }
        let Some(access) = operation.stack_access else {
            return;
        };
        if state.reads_entry_stack(access.offset, access.width) {
            self.stack_read(access.offset, access.width, operation.address);
        }
    }

    pub fn transfer(&mut self, state: &AbiState, instruction: &Instruction) {
        if let Some((lhs, rhs, _)) = riscv::branch_comparison(instruction) {
            self.register(state, lhs, instruction.address);
            self.register(state, rhs, instruction.address);
        }
        if let Some((base, _)) = riscv::indirect_register(instruction) {
            self.register(state, base, instruction.address);
        }
    }

    pub fn call(&mut self, state: &AbiState, call: &RiscVCall, address: u64) {
        for argument in &call.arguments {
            self.register(state, argument.register, address);
            if let Some(super::RiscVHighWord::Register { register }) = argument.high {
                self.register(state, register, address);
            }
        }
        for word in call.stack_words() {
            if let Some(RiscVStackArgumentSource::Incoming { offset, width }) = word.source {
                self.stack_read(offset, width, address);
            }
        }
    }

    fn stack_read(&mut self, offset: i64, width: u32, address: u64) {
        let first = self.stack_reads.entry((offset, width)).or_insert(address);
        *first = (*first).min(address);
    }

    fn register(&mut self, state: &AbiState, register: u32, address: u64) {
        if state
            .convention
            .argument_bit(register)
            .is_some_and(|bit| state.incoming & bit != 0)
        {
            let first = self.register_reads.entry(register).or_insert(address);
            *first = (*first).min(address);
        }
    }

    pub fn into_inputs(self) -> Vec<RiscVInput> {
        self.register_reads
            .into_iter()
            .map(|(register, first_use)| RiscVInput::Register {
                register,
                first_use,
            })
            .chain(
                self.stack_reads
                    .into_iter()
                    .map(|((offset, width), first_use)| RiscVInput::Stack {
                        offset,
                        width,
                        first_use,
                    }),
            )
            .collect()
    }
}

pub(super) fn preserves_destination(
    destination: u32,
    operator: Operator,
    left: u32,
    right: Operand,
    width: u32,
    xlen: u32,
) -> bool {
    width == xlen
        && match (operator, right) {
            (Operator::Add | Operator::Sub, Operand::Immediate(0) | Operand::Register(0)) => {
                destination == left
            }
            (Operator::Add, Operand::Register(register)) if left == 0 => destination == register,
            _ => false,
        }
}
