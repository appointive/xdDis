use super::{Evidence, Fact, Mode, memory_pointee};
use crate::{
    analysis::{Analysis, EdgeKind},
    decode::Flow,
    decode::x86::{Instruction, Mnemonic, OpKind, Register},
};
use std::collections::{BTreeMap, VecDeque};

// Ignore constant offsets. This keeps an induction cursor on the same root
// across a back edge and also recognises p + (q - p) as an address based on q.
type Coefficients = [i8; 6];
type State = [Option<Coefficients>; 16];
const OFFSET: Coefficients = [0; 6];

pub(super) fn register_index(register: Register) -> Option<usize> {
    let id = register.full_register() as usize;
    (Register::RAX as usize..=Register::R15 as usize)
        .contains(&id)
        .then(|| id - Register::RAX as usize)
}

pub(super) fn recover(
    report: &Analysis,
    mode: Mode,
    entry: u64,
    arguments: &[Register],
    machine: &BTreeMap<u64, Vec<Fact>>,
    evidence: &mut [Evidence; 6],
) {
    if arguments.is_empty()
        || !machine.values().any(|facts| {
            facts.iter().enumerate().any(|(i, fact)| {
                fact.instruction.memory_size().size() != 0
                    && memory_pointee(fact, facts.get(i + 1)).is_some()
            })
        })
    {
        return;
    }
    let mut initial = [None; 16];
    for (argument, &register) in arguments.iter().enumerate() {
        if let Some(register) = register_index(register) {
            let mut coefficients = OFFSET;
            coefficients[argument] = 1;
            initial[register] = Some(coefficients);
        }
    }
    let mut states = BTreeMap::from([(entry, initial)]);
    let mut pending = VecDeque::from([entry]);
    while let Some(address) = pending.pop_front() {
        let mut state = states[&address];
        for fact in &machine[&address] {
            step(&mut state, fact, mode);
        }
        for edge in &report.blocks[&address].successors {
            let next = edge.target;
            if edge.kind == EdgeKind::Recovery || !machine.contains_key(&next) {
                continue;
            }
            match states.entry(next) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(state);
                    pending.push_back(next);
                }
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    let previous = entry.get_mut();
                    let mut changed = false;
                    for (old, new) in previous.iter_mut().zip(state) {
                        if old.is_some() && *old != new {
                            *old = None;
                            changed = true;
                        }
                    }
                    if changed {
                        pending.push_back(next);
                    }
                }
            }
        }
    }

    let mut uncertain_write = false;
    for (address, mut state) in states {
        let facts = &machine[&address];
        for (index, fact) in facts.iter().enumerate() {
            let instruction = &fact.instruction;
            if instruction.mnemonic() != Mnemonic::Lea
                && instruction.op_kinds().any(|kind| kind == OpKind::Memory)
                && !matches!(instruction.memory_segment(), Register::FS | Register::GS)
            {
                let operand = memory_address(&state, instruction, mode);
                if let Some(argument) = operand.and_then(single_argument) {
                    let hint = &mut evidence[argument];
                    hint.memory(instruction, memory_pointee(fact, facts.get(index + 1)));
                    if hint.pointee.is_some() {
                        hint.record(mode.bitness(), None, true);
                    }
                } else if instruction.op0_kind() == OpKind::Memory
                    && !matches!(
                        instruction.memory_base().full_register(),
                        Register::RSP | Register::RBP
                    )
                {
                    uncertain_write = true;
                }
            }
            uncertain_write |= matches!(fact.flow, Flow::Call { .. });
            step(&mut state, fact, mode);
        }
    }
    if uncertain_write {
        for hint in evidence {
            hint.memory_written = true;
        }
    }
}

fn single_argument(coefficients: Coefficients) -> Option<usize> {
    let mut nonzero = coefficients
        .into_iter()
        .enumerate()
        .filter(|&(_, value)| value != 0);
    let (index, value) = nonzero.next()?;
    (value == 1 && nonzero.next().is_none()).then_some(index)
}

fn step(state: &mut State, fact: &Fact, mode: Mode) {
    if matches!(fact.flow, Flow::Call { .. }) {
        *state = [None; 16];
        return;
    }
    if fact.gpr_writes == 0 {
        return;
    }
    let instruction = &fact.instruction;
    let register = instruction.op0_register();
    let position = register_index(register);
    let value = position.and_then(|position| {
        if fact.gpr_writes & (1 << position) == 0 {
            return None;
        }
        let destination = state[position];
        let other = || match instruction.op1_kind() {
            OpKind::Register => state[register_index(instruction.op1_register())?],
            OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => Some(OFFSET),
            _ => None,
        };
        use Mnemonic::*;
        let native = register.size() as u32 * 8 == mode.bitness();
        let zeroed = matches!(instruction.mnemonic(), Xor | Sub)
            && register == instruction.op1_register()
            && register.size() >= 4;
        if zeroed {
            return Some(OFFSET);
        }
        if !native {
            return (register.is_gpr32()
                && matches!(instruction.mnemonic(), Movzx | Movsx)
                && instruction.op1_kind() == OpKind::Memory)
                .then_some(OFFSET);
        }
        match instruction.mnemonic() {
            Mov => other(),
            Lea => memory_address(state, instruction, mode),
            Add => combine(destination?, other()?, 1),
            Sub => combine(destination?, other()?, -1),
            Inc | Dec => destination,
            Shr if instruction.op1_kind() == OpKind::Immediate8
                && (1..u64::from(mode.bitness())).contains(&instruction.immediate(1)) =>
            {
                Some(OFFSET)
            }
            _ => None,
        }
    });
    for (index, register) in state.iter_mut().enumerate() {
        if fact.gpr_writes & (1 << index) != 0 {
            *register = if Some(index) == position { value } else { None };
        }
    }
}

fn memory_address(state: &State, instruction: &Instruction, mode: Mode) -> Option<Coefficients> {
    let root = |register: Register| {
        if register == Register::None {
            Some(OFFSET)
        } else if register.size() as u32 * 8 == mode.bitness() {
            state[register_index(register)?]
        } else {
            None
        }
    };
    combine(
        root(instruction.memory_base())?,
        root(instruction.memory_index())?,
        instruction.memory_index_scale() as i8,
    )
}

fn combine(mut left: Coefficients, right: Coefficients, scale: i8) -> Option<Coefficients> {
    for (left, right) in left.iter_mut().zip(right) {
        *left = left.checked_add(right.checked_mul(scale)?)?;
    }
    Some(left)
}
