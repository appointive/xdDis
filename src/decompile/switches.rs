use super::{Abi, Block, Exit, Line, X86Mode, lift, recover::Recovery};
use crate::decode::x86::{
    Decoder, DecoderOptions, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, Register,
};
use crate::{
    analysis::{Analysis, JumpTable},
    decode::Flow,
};
use std::collections::{BTreeMap, VecDeque};

pub(super) struct Switch {
    pub selector: String,
    pub arms: Vec<Arm>,
    pub default: u64,
}

pub(super) struct Arm {
    pub labels: Vec<String>,
    pub target: u64,
}

pub(super) fn recover(
    report: &Analysis,
    mode: X86Mode,
    abi: Abi,
    recovery: &Recovery,
    blocks: &mut BTreeMap<u64, Block>,
) {
    for table in report.jump_tables.values() {
        let Some(guard) = table.guard else { continue };
        if !blocks.contains_key(&guard.block) || !blocks.contains_key(&guard.dispatch) {
            continue;
        }
        let first = guard.normalization.map_or(0, |value| value.first);
        let bits = (guard.register.size() * 8) as u32;
        let signed = signed_value(first, bits) < 0;
        let mut switch = Switch {
            selector: String::new(),
            arms: arms(table, first, bits, signed),
            default: table.default_target,
        };
        if disposable_dispatch(report, table, abi) {
            let (address, register) = guard
                .normalization
                .map_or((guard.compare, guard.register), |norm| {
                    (norm.address, norm.register)
                });
            switch.selector = lift::switch_selector(register, mode, recovery.site(address), signed);
            let block = blocks.get_mut(&guard.block).unwrap();
            block.body.retain(|line| {
                line.address != Some(guard.compare)
                    && guard
                        .normalization
                        .is_none_or(|norm| line.address != Some(norm.address))
            });
            block.exit = Exit::Switch(switch);
            blocks.remove(&guard.dispatch);
        } else {
            // Keep the original guard and dispatcher effects if a successor may
            // observe them. Snapshot the selector before the dispatcher overwrites it.
            let input =
                lift::switch_selector(guard.register, mode, recovery.site(guard.compare), false);
            let integer = if signed { "int" } else { "uint" };
            let suffix = if bits == 32 { "U" } else { "ULL" };
            let selector = format!("__switch_{:x}", guard.dispatch);
            let block = blocks.get_mut(&guard.dispatch).unwrap();
            block.body.insert(0, Line { address: Some(guard.dispatch), decode_gap: None, text: format!("{integer}{bits}_t {selector} = ({integer}{bits}_t)((uint{bits}_t)({input}) + {first:#x}{suffix});") });
            switch.selector = selector;
            block.exit = Exit::Switch(switch);
        }
    }
}

fn signed_value(value: u64, bits: u32) -> i64 {
    if bits == 32 {
        i64::from(value as i32)
    } else {
        value as i64
    }
}

pub(super) fn arms(table: &JumpTable, first: u64, bits: u32, signed: bool) -> Vec<Arm> {
    let mut arms: Vec<Arm> = Vec::new();
    let mut indices = BTreeMap::new();
    for (slot, &target) in table.case_targets.iter().enumerate() {
        if target == table.default_target {
            continue;
        }
        let value = first.wrapping_add(slot as u64);
        let value = if bits == 32 {
            u64::from(value as u32)
        } else {
            value
        };
        let label = if signed {
            match signed_value(value, bits) {
                i64::MIN => "INT64_MIN".to_owned(),
                value => value.to_string(),
            }
        } else if value > i64::MAX as u64 {
            format!("{value}ULL")
        } else {
            value.to_string()
        };
        let index = *indices.entry(target).or_insert_with(|| {
            arms.push(Arm {
                labels: Vec::new(),
                target,
            });
            arms.len() - 1
        });
        arms[index].labels.push(label);
    }
    arms
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct State {
    registers: u32,
    flags: u32,
}

impl State {
    fn union(self, other: Self) -> Self {
        Self {
            registers: self.registers | other.registers,
            flags: self.flags | other.flags,
        }
    }
}

fn disposable_dispatch(report: &Analysis, table: &JumpTable, abi: Abi) -> bool {
    let Some(guard) = table.guard else {
        return false;
    };
    let mut info = InstructionInfoFactory::new();
    let decode_at = |address| report.instructions.get(&address).map(machine);
    let Some(compare) = decode_at(guard.compare) else {
        return false;
    };
    let mut outside = State {
        registers: 0,
        flags: compare.rflags_modified(),
    };
    if let Some(normalization) = guard.normalization.and_then(|norm| decode_at(norm.address)) {
        outside = outside.union(modifies(&normalization, &mut info));
    }
    let mut inside = outside;
    for instruction in report.block_instructions(&report.blocks[&guard.dispatch]) {
        inside = inside.union(modifies(&machine(instruction), &mut info));
    }
    let mut paths = VecDeque::from([(table.default_target, outside)]);
    paths.extend(table.case_targets.iter().map(|&target| (target, inside)));
    let mut seen = BTreeMap::<u64, State>::new();
    let mut budget = 8192_u32;
    while let Some((address, state)) = paths.pop_front() {
        let known = seen.entry(address).or_default();
        let mut current = known.union(state);
        if current == *known {
            continue;
        }
        *known = current;
        let Some(block) = report
            .blocks
            .get(&address)
            .filter(|block| block.instruction_count > 0)
        else {
            return false;
        };
        let mut returned = false;
        for decoded in report.block_instructions(block) {
            if current == State::default() {
                break;
            }
            let Some(next) = budget.checked_sub(1) else {
                return false;
            };
            budget = next;
            let instruction = machine(decoded);
            match decoded.flow {
                Flow::Return => {
                    if instruction.mnemonic() != Mnemonic::Ret
                        || current.registers & returns(abi) != 0
                    {
                        return false;
                    }
                    returned = true;
                }
                Flow::Call { target } => {
                    if !advance(&mut current, &instruction, &mut info) {
                        return false;
                    }
                    let Some(target) = target else { return false };
                    if !leaf(report, target, &mut current, &mut info) {
                        return false;
                    }
                }
                _ if !advance(&mut current, &instruction, &mut info) => return false,
                _ => {}
            }
        }
        if current == State::default() || returned {
            continue;
        }
        if block.successors.is_empty()
            || block
                .successors
                .iter()
                .any(|edge| edge.target == guard.block || edge.target == guard.dispatch)
        {
            return false;
        }
        paths.extend(block.successors.iter().map(|edge| (edge.target, current)));
    }
    true
}

fn leaf(
    report: &Analysis,
    address: u64,
    current: &mut State,
    info: &mut InstructionInfoFactory,
) -> bool {
    // A decoded straight-line callee can prove that its argument registers were
    // unused. Preserve differences it does not overwrite on return to the caller.
    let Some(block) = report
        .blocks
        .get(&address)
        .filter(|block| block.instruction_count <= 64 && block.successors.is_empty())
    else {
        return false;
    };
    for instruction in report.block_instructions(block) {
        if *current == State::default() {
            return true;
        }
        let decoded = machine(instruction);
        match instruction.flow {
            Flow::Next if advance(current, &decoded, info) => {}
            Flow::Return if decoded.mnemonic() == Mnemonic::Ret => {
                return current.registers & mask(Register::RAX) == 0;
            }
            _ => return false,
        }
    }
    false
}

fn machine(instruction: &crate::decode::Instruction) -> Instruction {
    Decoder::with_ip(
        64,
        &instruction.bytes,
        instruction.address,
        DecoderOptions::NONE,
    )
    .decode()
}

fn mask(register: Register) -> u32 {
    let full = register.full_register();
    if full.is_gpr64() {
        1 << full.number()
    } else {
        0
    }
}

fn returns(abi: Abi) -> u32 {
    use Register::*;
    let preserved = [RAX, RBX, RBP, RSP, R12, R13, R14, R15]
        .into_iter()
        .map(mask)
        .fold(0, |all, bit| all | bit);
    if abi == Abi::SystemV64 {
        preserved
    } else {
        preserved | mask(RSI) | mask(RDI)
    }
}

fn modifies(instruction: &Instruction, info: &mut InstructionInfoFactory) -> State {
    let registers = info
        .info(instruction)
        .used_registers()
        .iter()
        .filter(|reg| {
            matches!(
                reg.access(),
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            )
        })
        .fold(0, |bits, reg| bits | mask(reg.register()));
    State {
        registers,
        flags: instruction.rflags_modified(),
    }
}

fn advance(
    state: &mut State,
    instruction: &Instruction,
    info: &mut InstructionInfoFactory,
) -> bool {
    let registers = info.info(instruction).used_registers();
    if state.flags & instruction.rflags_read() != 0
        || registers.iter().any(|reg| {
            state.registers & mask(reg.register()) != 0
                && matches!(
                    reg.access(),
                    OpAccess::Read
                        | OpAccess::CondRead
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                )
        })
    {
        return false;
    }
    for reg in registers {
        if matches!(reg.access(), OpAccess::Write | OpAccess::ReadWrite)
            && (reg.register().is_gpr64() || reg.register().is_gpr32())
        {
            state.registers &= !mask(reg.register());
        }
    }
    // Runtime shifts can leave the flags unchanged for a zero shift count.
    if matches!(
        instruction.mnemonic(),
        Mnemonic::Cmp
            | Mnemonic::Test
            | Mnemonic::Add
            | Mnemonic::Sub
            | Mnemonic::Adc
            | Mnemonic::Sbb
            | Mnemonic::And
            | Mnemonic::Or
            | Mnemonic::Xor
            | Mnemonic::Inc
            | Mnemonic::Dec
            | Mnemonic::Neg
    ) {
        state.flags &= !instruction.rflags_modified();
    }
    true
}
