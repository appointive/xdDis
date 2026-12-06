use super::{Evidence, Fact, Mode, memory_pointee};
use crate::{
    analysis::{Analysis, EdgeKind},
    decode::Flow,
    decode::x86::{Instruction, Mnemonic, OpKind, Register},
};
use std::collections::{BTreeMap, VecDeque};

type Coefficients = [i8; 6];
type State = [Option<Address>; 16];
const OFFSET: Coefficients = [0; 6];

#[derive(Clone, Copy, PartialEq, Eq)]
struct Address {
    arguments: Coefficients,
    displacement: Option<i64>,
    narrow: Option<NarrowIndex>,
}

impl Address {
    fn constant(displacement: Option<i64>) -> Self {
        Self {
            arguments: OFFSET,
            displacement,
            narrow: None,
        }
    }

    fn low_word(self) -> Option<LowWord> {
        let mut word = LowWord {
            arguments: self.arguments,
            displacement: self.displacement? as u32,
        };
        if let Some(index) = self.narrow {
            word = word.add(index.word, index.scale)?;
        }
        Some(word)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct LowWord {
    pub(super) arguments: Coefficients,
    pub(super) displacement: u32,
}

impl LowWord {
    const ZERO: Self = Self {
        arguments: OFFSET,
        displacement: 0,
    };

    fn add(mut self, right: Self, scale: i64) -> Option<Self> {
        combine_arguments(&mut self.arguments, right.arguments, scale)?;
        self.displacement = self
            .displacement
            .wrapping_add(right.displacement.wrapping_mul(scale as u32));
        Some(self)
    }

    fn extend(self, signed: bool) -> Address {
        if self.arguments == OFFSET {
            let value = if signed {
                i64::from(self.displacement as i32)
            } else {
                i64::from(self.displacement)
            };
            return Address::constant(Some(value));
        }
        Address {
            arguments: OFFSET,
            displacement: Some(0),
            narrow: Some(NarrowIndex {
                word: self,
                signed,
                scale: 1,
            }),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct NarrowIndex {
    pub(super) word: LowWord,
    pub(super) signed: bool,
    pub(super) scale: i64,
}

pub(super) struct MemoryOrigin {
    pub(super) arguments: Coefficients,
    pub(super) displacement: i64,
    pub(super) store: bool,
    pub(super) narrow: Option<NarrowIndex>,
}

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
    trace_layouts: bool,
) -> BTreeMap<u64, MemoryOrigin> {
    let mut origins = BTreeMap::new();
    if arguments.is_empty()
        || (!trace_layouts
            && !machine.values().any(|facts| {
                facts.iter().enumerate().any(|(i, fact)| {
                    fact.instruction.memory_size().size() != 0
                        && memory_pointee(fact, facts.get(i + 1)).is_some()
                })
            }))
    {
        return origins;
    }
    let mut initial = [None; 16];
    for (argument, &register) in arguments.iter().enumerate() {
        if let Some(register) = register_index(register) {
            let mut coefficients = OFFSET;
            coefficients[argument] = 1;
            initial[register] = Some(Address {
                arguments: coefficients,
                displacement: trace_layouts.then_some(0),
                narrow: None,
            });
        }
    }
    let mut states = BTreeMap::from([(entry, initial)]);
    let mut pending = VecDeque::from([entry]);
    while let Some(address) = pending.pop_front() {
        let mut state = states[&address];
        for fact in &machine[&address] {
            step(&mut state, fact, mode, trace_layouts);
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
                        // Keep the coarse root when offsets diverge, such as on a loop back edge.
                        let joined = (*old).zip(new).and_then(|(mut left, right)| {
                            if left.arguments != right.arguments || left.narrow != right.narrow {
                                return None;
                            }
                            if left.displacement != right.displacement {
                                left.displacement = None;
                            }
                            Some(left)
                        });
                        if *old != joined {
                            *old = joined;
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
                if trace_layouts
                    && let Some(Address {
                        arguments,
                        displacement: Some(displacement),
                        narrow,
                    }) = operand
                    && arguments != OFFSET
                    && !instruction.has_lock_prefix()
                    && !instruction.has_rep_prefix()
                    && !instruction.has_repne_prefix()
                {
                    origins.insert(
                        instruction.ip(),
                        MemoryOrigin {
                            arguments,
                            displacement,
                            store: fact.memory_written,
                            narrow,
                        },
                    );
                }
                if let Some(argument) = operand.and_then(|address| {
                    address
                        .narrow
                        .is_none()
                        .then(|| single_argument(address.arguments))
                        .flatten()
                }) {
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
            step(&mut state, fact, mode, trace_layouts);
        }
    }
    if uncertain_write {
        for hint in evidence {
            hint.memory_written = true;
        }
    }
    origins
}

fn single_argument(coefficients: Coefficients) -> Option<usize> {
    let mut nonzero = coefficients
        .into_iter()
        .enumerate()
        .filter(|&(_, value)| value != 0);
    let (index, value) = nonzero.next()?;
    (value == 1 && nonzero.next().is_none()).then_some(index)
}

fn step(state: &mut State, fact: &Fact, mode: Mode, trace_layouts: bool) {
    if matches!(fact.flow, Flow::Call { .. }) {
        *state = [None; 16];
        return;
    }
    if fact.gpr_writes == 0 {
        return;
    }
    let instruction = &fact.instruction;
    let register = if trace_layouts && instruction.mnemonic() == Mnemonic::Cdqe && mode == Mode::X64
    {
        Register::RAX
    } else {
        instruction.op0_register()
    };
    let position = register_index(register);
    let value = position.and_then(|position| {
        if fact.gpr_writes & (1 << position) == 0 {
            return None;
        }
        let destination = state[position];
        let other = || operand_value(state, instruction, 1);
        use Mnemonic::*;
        let native = register.size() as u32 * 8 == mode.bitness();
        let zeroed = matches!(instruction.mnemonic(), Xor | Sub)
            && register == instruction.op1_register()
            && register.size() >= 4;
        if zeroed {
            return Some(Address::constant(Some(0)));
        }
        if !native {
            if trace_layouts
                && mode == Mode::X64
                && register.is_gpr32()
                && let Some(word) = low_word_operation(state, instruction, destination)
            {
                return Some(word.extend(false));
            }
            return (register.is_gpr32()
                && matches!(instruction.mnemonic(), Movzx | Movsx)
                && instruction.op1_kind() == OpKind::Memory)
                .then_some(Address::constant(None));
        }
        match instruction.mnemonic() {
            Mov => other(),
            Movsxd
                if trace_layouts
                    && register.is_gpr64()
                    && instruction.op1_register().is_gpr32() =>
            {
                Some(other()?.low_word()?.extend(true))
            }
            Cdqe => Some(destination?.low_word()?.extend(true)),
            Lea => memory_address(state, instruction, mode),
            Add => combine(destination?, other()?, 1),
            Sub => combine(destination?, other()?, -1),
            Inc | Dec => combine(
                destination?,
                Address::constant(Some(1)),
                if instruction.mnemonic() == Inc { 1 } else { -1 },
            ),
            Shl if instruction.op1_kind() == OpKind::Immediate8 => {
                let count = instruction.immediate(1) & (u64::from(mode.bitness()) - 1);
                combine(
                    Address::constant(Some(0)),
                    destination?,
                    1i64.checked_shl(count as u32)?,
                )
            }
            Imul if instruction.op_count() == 3 && instruction.op1_kind() == OpKind::Register => {
                let multiplier = operand_value(state, instruction, 2)?;
                combine(
                    Address::constant(Some(0)),
                    other()?,
                    multiplier.displacement?,
                )
            }
            Shr if instruction.op1_kind() == OpKind::Immediate8
                && (1..u64::from(mode.bitness())).contains(&instruction.immediate(1)) =>
            {
                Some(Address::constant(None))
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

fn low_word_operation(
    state: &State,
    instruction: &Instruction,
    destination: Option<Address>,
) -> Option<LowWord> {
    use Mnemonic::*;
    let destination = || destination?.low_word();
    let other = || operand_value(state, instruction, 1)?.low_word();
    match instruction.mnemonic() {
        Mov => other(),
        Lea => {
            let register_word = |register| match register {
                Register::None => Some(LowWord::ZERO),
                _ => state[register_index(register)?]?.low_word(),
            };
            let base = register_word(instruction.memory_base())?;
            let index = register_word(instruction.memory_index())?;
            let mut word = base.add(index, i64::from(instruction.memory_index_scale()))?;
            word.displacement = word
                .displacement
                .wrapping_add(instruction.memory_displacement32());
            Some(word)
        }
        Add => destination()?.add(other()?, 1),
        Sub => destination()?.add(other()?, -1),
        Inc | Dec => {
            let one = LowWord {
                arguments: OFFSET,
                displacement: 1,
            };
            destination()?.add(one, if instruction.mnemonic() == Inc { 1 } else { -1 })
        }
        Shl if instruction.op1_kind() == OpKind::Immediate8 => {
            LowWord::ZERO.add(destination()?, 1i64 << (instruction.immediate(1) & 31))
        }
        Imul if instruction.op_count() == 3 && instruction.op1_kind() == OpKind::Register => {
            let multiplier = operand_value(state, instruction, 2)?;
            LowWord::ZERO.add(other()?, multiplier.displacement?)
        }
        _ => None,
    }
}

fn operand_value(state: &State, instruction: &Instruction, index: u32) -> Option<Address> {
    match instruction.op_kind(index) {
        OpKind::Register => state[register_index(instruction.op_register(index))?],
        OpKind::Immediate8
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => {
            Some(Address::constant(Some(instruction.immediate(index) as i64)))
        }
        _ => None,
    }
}

fn memory_address(state: &State, instruction: &Instruction, mode: Mode) -> Option<Address> {
    let root = |register: Register| {
        if register == Register::None {
            Some(Address::constant(Some(0)))
        } else if register.size() as u32 * 8 == mode.bitness() {
            state[register_index(register)?]
        } else {
            None
        }
    };
    let mut address = combine(
        root(instruction.memory_base())?,
        root(instruction.memory_index())?,
        i64::from(instruction.memory_index_scale()),
    )?;
    address.displacement = address
        .displacement
        .and_then(|offset| offset.checked_add(instruction.memory_displacement64() as i64));
    Some(address)
}

fn combine(mut left: Address, right: Address, scale: i64) -> Option<Address> {
    combine_arguments(&mut left.arguments, right.arguments, scale)?;
    if let Some(mut index) = right.narrow {
        index.scale = index.scale.checked_mul(scale)?;
        if let Some(previous) = left.narrow {
            if previous.word != index.word || previous.signed != index.signed {
                return None;
            }
            index.scale = index.scale.checked_add(previous.scale)?;
        }
        left.narrow = (index.scale != 0).then_some(index);
    }
    left.displacement = left
        .displacement
        .and_then(|value| value.checked_add(right.displacement?.checked_mul(scale)?));
    Some(left)
}

fn combine_arguments(left: &mut Coefficients, right: Coefficients, scale: i64) -> Option<()> {
    for (left, right) in left.iter_mut().zip(right) {
        *left = left.checked_add(i8::try_from(i64::from(right).checked_mul(scale)?).ok()?)?;
    }
    Some(())
}
