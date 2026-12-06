use crate::decode::x86::{
    ConditionCode, ConversionForm, Decoder, DecoderOptions, Instruction, InstructionInfoFactory,
    Mnemonic, OpAccess, OpKind, Register, SimdLane,
};
use crate::{
    analysis::{Analysis, EdgeKind},
    decode::Flow,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::{
    Abi, X86Mode as Mode,
    calls::{CallSites, Signature},
};
use crate::debug::{DebugType, ScalarKind};

mod debug_bind;
mod pointees;
mod simd_moves;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueType {
    Unsigned(u32),
    Signed(u32),
    Pointer,
    TypedPointer { pointee: Pointee, read_only: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pointee {
    Void,
    Char,
    Wchar,
    Float,
    Double,
    Signed32,
    Signed64,
    Mask8,
    Mask16,
    Mask32,
    Mask64,
}

impl ValueType {
    pub(super) fn bits(self, native: u32) -> u32 {
        match self {
            Self::Signed(bits) | Self::Unsigned(bits) => bits,
            Self::Pointer | Self::TypedPointer { .. } => native,
        }
    }

    pub fn c_name(self) -> &'static str {
        match self {
            Self::Signed(8) => "int8_t",
            Self::Signed(16) => "int16_t",
            Self::Signed(32) => "int32_t",
            Self::Signed(64) => "int64_t",
            Self::Unsigned(8) => "uint8_t",
            Self::Unsigned(16) => "uint16_t",
            Self::Unsigned(32) => "uint32_t",
            Self::Unsigned(64) => "uint64_t",
            Self::Pointer => "void *",
            Self::TypedPointer { pointee, read_only } => match (pointee, read_only) {
                (Pointee::Void, false) => "void *",
                (Pointee::Void, true) => "const void *",
                (Pointee::Char, false) => "char *",
                (Pointee::Char, true) => "const char *",
                (Pointee::Wchar, false) => "wchar_t *",
                (Pointee::Wchar, true) => "const wchar_t *",
                (Pointee::Float, false) => "float *",
                (Pointee::Float, true) => "const float *",
                (Pointee::Double, false) => "double *",
                (Pointee::Double, true) => "const double *",
                (Pointee::Signed32, false) => "int32_t *",
                (Pointee::Signed32, true) => "const int32_t *",
                (Pointee::Signed64, false) => "int64_t *",
                (Pointee::Signed64, true) => "const int64_t *",
                (Pointee::Mask8, false) => "uint8_t *",
                (Pointee::Mask8, true) => "const uint8_t *",
                (Pointee::Mask16, false) => "uint16_t *",
                (Pointee::Mask16, true) => "const uint16_t *",
                (Pointee::Mask32, false) => "uint32_t *",
                (Pointee::Mask32, true) => "const uint32_t *",
                (Pointee::Mask64, false) => "uint64_t *",
                (Pointee::Mask64, true) => "const uint64_t *",
            },
            _ => "uintptr_t",
        }
    }

    pub(super) fn declaration(self, name: &str) -> String {
        if self.is_pointer() {
            format!("{}{name}", self.c_name())
        } else {
            format!("{} {name}", self.c_name())
        }
    }

    pub(super) fn is_pointer(self) -> bool {
        matches!(self, Self::Pointer | Self::TypedPointer { .. })
    }
}

#[derive(Debug)]
pub struct Variable {
    pub name: String,
    pub value_type: ValueType,
    pub location: String,
    pub source_type: Option<DebugType>,
    pub source_name: Option<String>,
}

impl Variable {
    pub fn type_name(&self) -> String {
        self.source_type
            .as_ref()
            .map_or_else(|| self.value_type.c_name().to_owned(), DebugType::name)
    }

    pub(super) fn declaration(&self) -> String {
        self.source_type.as_ref().map_or_else(
            || self.value_type.declaration(&self.name),
            |ty| ty.declaration(&self.name),
        )
    }
}

#[derive(Clone, Copy, Default)]
struct Evidence {
    bits: u32,
    signed: bool,
    unsigned: bool,
    pointer: bool,
    pointee: Option<Pointee>,
    mixed_pointee: bool,
    memory_written: bool,
}

impl Evidence {
    fn record(&mut self, bits: u32, sign: Option<bool>, pointer: bool) {
        self.bits = self.bits.max(bits);
        self.signed |= sign == Some(true);
        self.unsigned |= sign == Some(false);
        self.pointer |= pointer;
    }

    fn value_type(self, bits: u32) -> ValueType {
        if self.pointer && self.bits == bits {
            if let Some(pointee) = self.pointee.filter(|_| !self.mixed_pointee) {
                return ValueType::TypedPointer {
                    pointee,
                    read_only: !self.memory_written,
                };
            }
        }
        if self.pointer && self.bits == bits && !self.signed && !self.unsigned {
            ValueType::Pointer
        } else if self.signed && !self.unsigned {
            ValueType::Signed(self.bits)
        } else {
            ValueType::Unsigned(self.bits)
        }
    }

    fn memory(&mut self, instruction: &Instruction, pointee: Option<Pointee>) {
        self.memory_written |= instruction.op0_kind() == OpKind::Memory;
        self.add_pointee(pointee);
    }

    fn add_pointee(&mut self, pointee: Option<Pointee>) {
        self.mixed_pointee |= pointee.is_none()
            || self
                .pointee
                .is_some_and(|previous| Some(previous) != pointee);
        self.pointee = self.pointee.or(pointee);
    }
}

fn memory_pointee(fact: &Fact, next: Option<&Fact>) -> Option<Pointee> {
    let instruction = &fact.instruction;
    let conversion_source = instruction
        .simd_conversion()
        .map(|conversion| conversion.from);
    match fact.simd_move_lane.or(conversion_source) {
        Some(SimdLane::F32) => return Some(Pointee::Float),
        Some(SimdLane::F64) => return Some(Pointee::Double),
        Some(SimdLane::I32) => return Some(Pointee::Signed32),
        Some(SimdLane::I64) => return Some(Pointee::Signed64),
        Some(SimdLane::U32) => return Some(Pointee::Mask32),
        Some(SimdLane::U64) => return Some(Pointee::Mask64),
        _ => {}
    }
    match instruction.vector_lane() {
        Some(SimdLane::F32) => return Some(Pointee::Float),
        Some(SimdLane::F64) => return Some(Pointee::Double),
        _ => {}
    }
    let mask_move = |instruction: &Instruction| {
        instruction
            .vector_name()
            .is_some_and(|name| name.starts_with("kmov"))
    };
    if !(mask_move(instruction)
        || instruction.mnemonic() == Mnemonic::Movzx
            && next.is_some_and(|fact| {
                mask_move(&fact.instruction)
                    && fact.instruction.op1_register().full_register()
                        == instruction.op0_register().full_register()
            }))
    {
        return None;
    }
    match instruction.memory_size().size() {
        1 => Some(Pointee::Mask8),
        2 => Some(Pointee::Mask16),
        4 => Some(Pointee::Mask32),
        8 => Some(Pointee::Mask64),
        _ => None,
    }
}

#[derive(Default)]
struct SlotEvidence {
    kind: Evidence,
    widths: u8,
    read: bool,
    written: bool,
    writes: usize,
}

#[derive(Default)]
struct SiteFacts {
    regs: u8,
    stack: Option<i64>,
    frame_operation: bool,
    flags_live_after: u32,
    sp: Option<i64>,
    bp: Option<i64>,
    stack_size: u32,
    source_stack: Option<(bool, usize)>,
    simd_move_lane: Option<SimdLane>,
}

pub(super) struct Recovery {
    pub params: Vec<Variable>,
    pub locals: Vec<Variable>,
    pub return_type: ValueType,
    pub has_inferred_return: bool,
    pub return_void: bool,
    pub enabled: bool,
    pub calls: CallSites,
    slots: BTreeMap<i64, (bool, usize)>,
    sites: BTreeMap<u64, SiteFacts>,
    memory_origins: BTreeMap<u64, pointees::MemoryOrigin>,
    reg_params: [Option<usize>; 6],
    reg_copies: u8,
    abi: Abi,
    hide_frame: bool,
}

#[derive(Clone, Copy)]
pub(super) struct Site<'a> {
    recovery: &'a Recovery,
    facts: Option<&'a SiteFacts>,
}

impl<'a> Site<'a> {
    pub fn argument_registers(self) -> &'static [Register] {
        self.recovery.abi.registers()
    }

    pub fn simd_move_lane(self) -> Option<SimdLane> {
        self.facts?.simd_move_lane
    }

    pub fn register(self, register: Register) -> Option<&'a Variable> {
        let index = self
            .recovery
            .abi
            .registers()
            .iter()
            .position(|&reg| reg == register.full_register())?;
        if self.facts?.regs & (1 << index) == 0 {
            return None;
        }
        Some(&self.recovery.params[self.recovery.reg_params[index]?])
    }

    pub fn stack(self) -> Option<&'a Variable> {
        let facts = self.facts?;
        let (parameter, index) = facts
            .source_stack
            .or_else(|| self.recovery.slots.get(&facts.stack?).copied())?;
        if parameter {
            Some(&self.recovery.params[index])
        } else {
            Some(&self.recovery.locals[index])
        }
    }

    pub fn integer_field(self, address: u64, bits: u32) -> Option<(String, bool)> {
        let origin = self.recovery.memory_origins.get(&address)?;
        let mut pointer = None;
        let mut index = None;
        for (slot, stride) in origin
            .arguments
            .into_iter()
            .enumerate()
            .filter(|&(_, stride)| stride != 0)
        {
            let parameter = &self.recovery.params[self.recovery.reg_params[slot]?];
            let ty = parameter.source_type.as_ref()?;
            if let Some(layout) = ty.nonvolatile_record(origin.store) {
                if stride != 1 || pointer.is_some() {
                    return None;
                }
                pointer = Some((&parameter.name, layout));
            } else if matches!(
                ty.representation,
                Some(ValueType::Signed(64) | ValueType::Unsigned(64))
            ) && index.is_none()
            {
                index = Some((parameter.name.clone(), i64::from(stride)));
            } else {
                return None;
            }
        }
        if let Some(narrow) = origin.narrow {
            if index.is_some() {
                return None;
            }
            index = Some((self.narrow_index(narrow)?, narrow.scale));
        }
        let (base, layout) = pointer?;
        let stride = i64::try_from(layout.size).ok()?;
        let offset = origin.displacement.rem_euclid(stride) as u64;
        let element = origin.displacement.div_euclid(stride);
        let (field, scalar) =
            layout.scalar_field(offset, u8::try_from(bits).ok()?, origin.store)?;
        let ScalarKind::Integer { signed } = scalar.kind else {
            return None;
        };
        if layout.overlaps_volatile(offset * 8..offset * 8 + u64::from(bits)) {
            return None;
        }
        let expression = if let Some((index, scale)) = index {
            if scale != stride {
                return None;
            }
            if element == 0 {
                format!("{base}[{index}].{field}")
            } else {
                let operator = if element < 0 { '-' } else { '+' };
                format!(
                    "{base}[(intptr_t){index} {operator} {}].{field}",
                    element.unsigned_abs()
                )
            }
        } else if element == 0 {
            format!("{base}->{field}")
        } else {
            format!("{base}[{element}].{field}")
        };
        Some((expression, signed))
    }

    fn narrow_index(self, index: pointees::NarrowIndex) -> Option<String> {
        let parameters = &self.recovery.params;
        let mut terms = Vec::new();
        for (slot, coefficient) in index
            .word
            .arguments
            .into_iter()
            .enumerate()
            .filter(|&(_, coefficient)| coefficient != 0)
        {
            let parameter = &parameters[self.recovery.reg_params[slot]?];
            let ty = parameter.source_type.as_ref()?.representation?;
            if !matches!(
                ty,
                ValueType::Signed(32 | 64) | ValueType::Unsigned(32 | 64)
            ) {
                return None;
            }
            terms.push((parameter.name.as_str(), ty, coefficient));
        }
        let (cast, matching) = if index.signed {
            ("int32_t", ValueType::Signed(32))
        } else {
            ("uint32_t", ValueType::Unsigned(32))
        };
        if let [(name, ty, 1)] = terms.as_slice()
            && index.word.displacement == 0
        {
            return Some(if *ty == matching {
                (*name).to_owned()
            } else {
                format!("({cast}){name}")
            });
        }

        let mut expression = String::new();
        for (name, ty, coefficient) in terms {
            let term = if ty == ValueType::Unsigned(32) {
                name.to_owned()
            } else {
                format!("(uint32_t){name}")
            };
            let multiplier = coefficient.unsigned_abs();
            let term = if multiplier == 1 {
                term
            } else {
                format!("{term} * {multiplier}u")
            };
            if expression.is_empty() {
                if coefficient < 0 {
                    expression.push('-');
                }
            } else {
                expression.push_str(if coefficient < 0 { " - " } else { " + " });
            }
            expression.push_str(&term);
        }
        if index.word.displacement != 0 {
            let displacement = index.word.displacement as i32;
            let operator = if displacement < 0 { " - " } else { " + " };
            expression.push_str(&format!("{operator}{}u", displacement.unsigned_abs()));
        }
        Some(format!("({cast})({expression})"))
    }

    pub fn frame_operation(self) -> bool {
        self.recovery.hide_frame && self.facts.is_some_and(|facts| facts.frame_operation)
    }

    pub fn recovered(self) -> bool {
        self.recovery.enabled
    }

    pub fn flags_dead(self, written: u32) -> bool {
        self.facts
            .is_some_and(|facts| facts.flags_live_after & written == 0)
    }

    pub fn temporary(self, register: Register) -> Option<&'static str> {
        use Register::*;
        match (self.recovery.abi, register) {
            (Abi::X86Stack, EAX) => Some("eax"),
            (Abi::X86Stack, ECX) => Some("ecx"),
            (Abi::X86Stack, EDX) => Some("edx"),
            (Abi::SystemV64 | Abi::WindowsX64, RAX) => Some("rax"),
            (Abi::SystemV64 | Abi::WindowsX64, RCX) => Some("rcx"),
            (Abi::SystemV64 | Abi::WindowsX64, RDX) => Some("rdx"),
            (Abi::SystemV64 | Abi::WindowsX64, R8) => Some("r8"),
            (Abi::SystemV64 | Abi::WindowsX64, R9) => Some("r9"),
            (Abi::SystemV64 | Abi::WindowsX64, R10) => Some("r10"),
            (Abi::SystemV64 | Abi::WindowsX64, R11) => Some("r11"),
            (Abi::SystemV64, RSI) => Some("rsi"),
            (Abi::SystemV64, RDI) => Some("rdi"),
            _ => Option::None,
        }
    }
}

impl Recovery {
    pub fn new(
        report: &Analysis,
        mode: Mode,
        abi: Abi,
        entry: u64,
        blocks: &BTreeSet<u64>,
        calls: CallSites,
        trace_layouts: bool,
    ) -> Self {
        let mut result = Self {
            params: Vec::new(),
            locals: Vec::new(),
            return_type: ValueType::Unsigned(mode.bitness()),
            has_inferred_return: false,
            return_void: false,
            enabled: abi != Abi::Unknown,
            calls,
            slots: BTreeMap::new(),
            sites: BTreeMap::new(),
            memory_origins: BTreeMap::new(),
            reg_params: [None; 6],
            reg_copies: 0,
            abi,
            hide_frame: false,
        };
        if result.enabled {
            result.infer(report, mode, entry, blocks, trace_layouts);
        }
        result
    }

    pub fn site(&self, address: u64) -> Site<'_> {
        Site {
            recovery: self,
            facts: self.sites.get(&address),
        }
    }

    pub fn register_copies(&self) -> impl Iterator<Item = (Register, &Variable)> {
        self.abi
            .registers()
            .iter()
            .copied()
            .enumerate()
            .filter_map(|(index, register)| {
                (self.reg_copies & (1 << index) != 0).then_some(())?;
                Some((register, &self.params[self.reg_params[index]?]))
            })
    }

    fn infer(
        &mut self,
        report: &Analysis,
        mode: Mode,
        entry: u64,
        blocks: &BTreeSet<u64>,
        trace_layouts: bool,
    ) {
        let word = i64::from(mode.bitness() / 8);
        let regs = self.abi.registers();
        let mut factory = InstructionInfoFactory::new();
        let machine: BTreeMap<_, Vec<_>> = blocks
            .iter()
            .map(|&address| {
                let mut instructions: Vec<_> = report
                    .block_instructions(&report.blocks[&address])
                    .map(|decoded| {
                        let instruction = Decoder::with_ip(
                            mode.bitness(),
                            &decoded.bytes,
                            decoded.address,
                            DecoderOptions::NONE,
                        )
                        .decode();
                        let signature = self
                            .calls
                            .get(&decoded.address)
                            .and_then(|call| call.signature.as_ref());
                        Fact::new(
                            instruction,
                            decoded.flow,
                            mode,
                            regs,
                            signature,
                            &mut factory,
                        )
                    })
                    .collect();
                simd_moves::infer(&mut instructions);
                (address, instructions)
            })
            .collect();

        let states = entry_states(report, entry, &machine, word);
        let flags = live_flags(report, &machine);
        let mut reg_evidence = [Evidence::default(); 6];
        let mut slots = BTreeMap::<i64, SlotEvidence>::new();
        let mut saved_slots = BTreeSet::new();
        let mut spills = BTreeMap::new();
        let mut return_type = None;
        let mut saw_void_return = false;
        let mut all_returns_known = true;
        let mut frame_is_self_contained = true;
        for (&address, instructions) in &machine {
            let Some(mut state) = states.get(&address).copied() else {
                continue;
            };
            frame_is_self_contained &= report.blocks[&address]
                .successors
                .iter()
                .all(|edge| edge.kind != EdgeKind::Recovery && machine.contains_key(&edge.target));
            if report.blocks[&address].successors.is_empty() {
                frame_is_self_contained &= instructions
                    .last()
                    .is_some_and(|fact| matches!(fact.flow, Flow::Return));
            }
            let mut stack_load = None;
            let mut live = flags[&address];
            let mut live_after = Vec::with_capacity(instructions.len());
            for fact in instructions.iter().rev() {
                live_after.push(live);
                live = fact.flags_before(live);
            }
            for (index, fact) in instructions.iter().enumerate() {
                let insn = &fact.instruction;
                let signature = self
                    .calls
                    .get(&insn.ip())
                    .and_then(|call| call.signature.as_ref());
                let sign = if insn
                    .simd_conversion()
                    .is_some_and(|conversion| conversion.form == ConversionForm::FromGpr)
                {
                    Some(true)
                } else {
                    sign_hint(insn.mnemonic(), instructions.get(index + 1))
                };
                let explicit_register = |register| {
                    insn.op_kinds().enumerate().any(|(index, kind)| {
                        kind == OpKind::Register
                            && insn.op_register(index as u32).full_register() == register
                    })
                };
                if let Some((register, offset, width)) = stack_load.take() {
                    let pointer = insn.memory_base().full_register() == register
                        && insn.mnemonic() != Mnemonic::Lea
                        && width == mode.bitness();
                    let sign = if insn.op_kinds().enumerate().any(|(index, kind)| {
                        if kind != OpKind::Register {
                            return false;
                        }
                        let operand = insn.op_register(index as u32);
                        operand.full_register() == register && operand.size() as u32 * 8 == width
                    }) {
                        sign
                    } else {
                        None
                    };
                    if let Some(slot) = slots.get_mut(&offset) {
                        slot.kind.record(width, sign, pointer);
                    }
                }
                for (index, &read_bits) in fact.reads.iter().enumerate().take(regs.len()) {
                    if read_bits == 0 {
                        continue;
                    }
                    let argument = signature.and_then(|signature| signature.params.get(index));
                    let pointer = argument.is_some_and(|argument| argument.ty.is_pointer())
                        || insn.memory_base().full_register() == regs[index]
                            && insn.mnemonic() != Mnemonic::Lea;
                    if state.maybe_written & (1 << index) == 0 {
                        let sign = if let Some(argument) = argument {
                            match argument.ty {
                                ValueType::Signed(_) => Some(true),
                                ValueType::Unsigned(_) => Some(false),
                                _ => None,
                            }
                        } else if explicit_register(regs[index]) {
                            sign
                        } else {
                            None
                        };
                        let width = if insn.mnemonic() == Mnemonic::Lea
                            && insn.op0_kind() == OpKind::Register
                        {
                            read_bits.min(insn.op0_register().size() as u32 * 8)
                        } else {
                            read_bits
                        };
                        reg_evidence[index].record(width, sign, pointer);
                        if let Some(argument) = argument {
                            let hint = &mut reg_evidence[index];
                            match argument.ty {
                                ValueType::TypedPointer { pointee, read_only } => {
                                    hint.add_pointee(Some(pointee));
                                    hint.memory_written |= !read_only;
                                }
                                ValueType::Pointer => hint.memory_written = true,
                                _ => {}
                            }
                        }
                    } else if state.written & (1 << index) == 0 {
                        self.reg_copies |= 1 << index;
                        // The first iteration may still read the argument even
                        // when a later back edge carries an advanced pointer.
                        if pointer && read_bits == mode.bitness() {
                            reg_evidence[index].record(read_bits, None, true);
                        }
                    }
                }

                let mut stack = None;
                if let Some(access) = &fact.stack {
                    if let Some(offset) = state
                        .offset(access.base)
                        .and_then(|base| base.checked_add(access.displacement))
                    {
                        let slot = slots.entry(offset).or_default();
                        if access.bits != 0 {
                            slot.kind.record(access.bits, sign, false);
                            slot.widths |= (access.bits / 8) as u8;
                            slot.read |= is_read(access.access);
                            slot.written |= is_write(access.access);
                            slot.writes += usize::from(is_write(access.access));
                            if insn.mnemonic() == Mnemonic::Mov
                                && insn.op0_kind() == OpKind::Register
                                && insn.op1_kind() == OpKind::Memory
                            {
                                stack_load = Some((
                                    insn.op0_register().full_register(),
                                    offset,
                                    access.bits,
                                ));
                            }
                            if self.abi == Abi::WindowsX64
                                && address == entry
                                && (8..40).contains(&offset)
                                && insn.mnemonic() == Mnemonic::Mov
                                && insn.op0_kind() == OpKind::Memory
                                && insn.op1_kind() == OpKind::Register
                            {
                                if let Some(argument) = regs.iter().position(|&register| {
                                    register == insn.op1_register().full_register()
                                }) {
                                    if state.maybe_written & (1 << argument) == 0
                                        && offset == (argument as i64 + 1) * word
                                    {
                                        spills.insert(offset, argument);
                                    }
                                }
                            }
                        }
                        stack = Some(offset);
                    }
                    frame_is_self_contained &= stack.is_some();
                }
                if matches!(fact.stack_effect, StackEffect::SaveFrame) {
                    if let Some(offset) = state.sp.and_then(|offset| offset.checked_sub(word)) {
                        saved_slots.insert(offset);
                    }
                }
                let tail = signature.filter(|_| matches!(fact.flow, Flow::Jump { .. }));
                if matches!(fact.flow, Flow::Return) || tail.is_some() {
                    let value = tail.map_or(state.acc_value, |signature| signature.result);
                    saw_void_return |= tail.is_some_and(|signature| signature.result.is_none());
                    all_returns_known &= tail.is_some()
                        || value.is_some() && fact.instruction.mnemonic() == Mnemonic::Ret;
                    if let Some(value) = value {
                        return_type = match return_type {
                            Some(previous) if value != previous => {
                                Some(ValueType::Unsigned(mode.bitness()))
                            }
                            _ => Some(value),
                        };
                    }
                    frame_is_self_contained &= state.sp == Some(0);
                }
                frame_is_self_contained &= !matches!(fact.flow, Flow::Call { .. });
                let demand = live_after[instructions.len() - 1 - index];
                if fact.frame_operation {
                    frame_is_self_contained &= fact.instruction.rflags_modified() & demand == 0;
                }
                frame_is_self_contained &= !fact.exposes_frame;
                self.sites.insert(
                    fact.instruction.ip(),
                    SiteFacts {
                        regs: !state.maybe_written,
                        stack,
                        frame_operation: fact.frame_operation,
                        flags_live_after: demand,
                        sp: state.sp,
                        bp: state.bp,
                        stack_size: fact.stack.as_ref().map_or(0, |stack| stack.bits / 8),
                        source_stack: None,
                        simd_move_lane: fact.simd_move_lane,
                    },
                );
                state.step(fact, word);
            }
        }
        if all_returns_known {
            match return_type {
                Some(ty) if !saw_void_return => {
                    self.return_type = ty;
                    self.has_inferred_return = true;
                }
                None if saw_void_return => self.return_void = true,
                _ => {}
            }
        }

        self.memory_origins = pointees::recover(
            report,
            mode,
            entry,
            regs,
            &machine,
            &mut reg_evidence,
            trace_layouts,
        );
        for (offset, index) in spills {
            let slot = &slots[&offset];
            if slot.writes == 1
                && slot.widths.count_ones() == 1
                && slot.kind.bits == reg_evidence[index].bits
            {
                let hint = &mut reg_evidence[index];
                hint.signed |= slot.kind.signed;
                hint.unsigned |= slot.kind.unsigned;
                hint.pointer |= slot.kind.pointer;
            }
        }
        let mut arguments = BTreeMap::new();
        for (index, evidence) in reg_evidence.into_iter().enumerate().take(regs.len()) {
            if evidence.bits != 0 {
                arguments.insert(
                    index,
                    (
                        evidence.value_type(mode.bitness()),
                        ArgumentSource::Register(index),
                    ),
                );
            }
        }
        let mut end = i64::MIN;
        let mut overlaps = BTreeSet::new();
        let mut previous = None;
        for (&offset, slot) in &slots {
            if slot.kind.bits == 0 {
                continue;
            }
            if offset < end {
                overlaps.insert(offset);
                if let Some(previous) = previous {
                    overlaps.insert(previous);
                }
            }
            let next = offset.saturating_add(i64::from(slot.kind.bits / 8));
            if next > end {
                previous = Some(offset);
                end = next;
            }
        }
        for (offset, slot) in slots {
            if slot.widths.count_ones() != 1 || overlaps.contains(&offset) {
                continue;
            }
            if saved_slots
                .range(..offset.saturating_add(i64::from(slot.kind.bits / 8)))
                .next_back()
                .is_some_and(|&saved| saved.saturating_add(word) > offset)
            {
                continue;
            }
            let ty = slot.kind.value_type(mode.bitness());
            if let Some(index) = self.abi.stack_argument(offset, word) {
                if slot.read && !slot.written {
                    arguments.insert(index, (ty, ArgumentSource::Stack(offset)));
                }
            } else if offset < 0 && offset.saturating_add(i64::from(slot.kind.bits / 8)) <= 0
                || self.abi == Abi::WindowsX64 && (8..40).contains(&offset) && slot.written
            {
                let name = if offset < 0 {
                    format!("local_{:x}", offset.unsigned_abs())
                } else {
                    format!("home_{offset:x}")
                };
                self.slots.insert(offset, (false, self.locals.len()));
                self.locals.push(Variable {
                    name,
                    value_type: ty,
                    location: format!("stack {offset:+#x}"),
                    source_type: None,
                    source_name: None,
                });
            }
        }
        if let Some(last) = arguments.keys().copied().next_back() {
            // Keep positional gaps explicit. Large displacements need not be a
            // credible argument list and must not expand into a huge signature.
            for index in 0..=last {
                let (ty, source) = arguments
                    .remove(&index)
                    .unwrap_or((ValueType::Unsigned(mode.bitness()), ArgumentSource::Gap));
                let location = match source {
                    ArgumentSource::Register(register) => {
                        self.reg_params[register] = Some(index);
                        format!("{:?}", regs[register]).to_ascii_lowercase()
                    }
                    ArgumentSource::Stack(offset) => {
                        self.slots.insert(offset, (true, index));
                        format!("stack +{offset:#x}")
                    }
                    ArgumentSource::Gap => "unobserved position".to_owned(),
                };
                self.params.push(Variable {
                    name: format!("arg{}", index + 1),
                    value_type: ty,
                    location,
                    source_type: None,
                    source_name: None,
                });
            }
        }
        self.hide_frame = frame_is_self_contained
            && self.sites.values().all(|site| {
                site.stack
                    .is_none_or(|offset| self.slots.contains_key(&offset))
            });
    }
}

enum ArgumentSource {
    Register(usize),
    Stack(i64),
    Gap,
}

impl Abi {
    pub(super) fn registers(self) -> &'static [Register] {
        use Register::*;
        match self {
            Self::WindowsX64 => &[RCX, RDX, R8, R9],
            Self::SystemV64 => &[RDI, RSI, RDX, RCX, R8, R9],
            _ => &[],
        }
    }

    fn stack_argument(self, offset: i64, word: i64) -> Option<usize> {
        let start = if self == Self::WindowsX64 { 40 } else { word };
        let extra = offset.checked_sub(start)?;
        if !(0..word * 32).contains(&extra) || extra % word != 0 {
            return None;
        }
        Some(self.registers().len() + (extra / word) as usize)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct State {
    sp: Option<i64>,
    bp: Option<i64>,
    maybe_written: u8,
    written: u8,
    acc_value: Option<ValueType>,
}

impl State {
    const ENTRY: Self = Self {
        sp: Some(0),
        bp: None,
        maybe_written: 0,
        written: 0,
        acc_value: None,
    };

    fn merge(&mut self, incoming: Self) {
        if self.sp != incoming.sp {
            self.sp = None;
        }
        if self.bp != incoming.bp {
            self.bp = None;
        }
        if self.acc_value != incoming.acc_value {
            self.acc_value = None;
        }
        self.maybe_written |= incoming.maybe_written;
        self.written &= incoming.written;
    }

    fn offset(self, base: Register) -> Option<i64> {
        if matches!(base, Register::RSP | Register::ESP) {
            self.sp
        } else {
            self.bp
        }
    }

    fn step(&mut self, fact: &Fact, word: i64) {
        if matches!(fact.flow, Flow::Call { .. }) {
            self.maybe_written |= fact.call_clobbers;
            self.written |= fact.call_clobbers;
            self.acc_value = fact.acc_write;
            return;
        }
        self.maybe_written |= fact.maybe_writes;
        self.written |= fact.writes;
        if fact.acc_modified {
            self.acc_value = fact.acc_write;
        }
        let original = *self;
        if fact.sp_written {
            self.sp = None;
        }
        if fact.bp_written {
            self.bp = None;
        }
        match fact.stack_effect {
            StackEffect::Advance(displacement) => {
                self.sp = original.sp.and_then(|sp| sp.checked_add(displacement))
            }
            StackEffect::SaveFrame => self.sp = original.sp.and_then(|sp| sp.checked_sub(word)),
            StackEffect::RestoreFrame => self.sp = original.sp.and_then(|sp| sp.checked_add(word)),
            StackEffect::SetStack(base, displacement) => {
                self.sp = original
                    .offset(base)
                    .and_then(|sp| sp.checked_add(displacement))
            }
            StackEffect::SetFrame(base, displacement) => {
                self.bp = original
                    .offset(base)
                    .and_then(|bp| bp.checked_add(displacement))
            }
            StackEffect::Leave => self.sp = original.bp.and_then(|bp| bp.checked_add(word)),
            StackEffect::None => {}
        }
    }
}

fn entry_states(
    report: &Analysis,
    entry: u64,
    machine: &BTreeMap<u64, Vec<Fact>>,
    word: i64,
) -> BTreeMap<u64, State> {
    let mut states = BTreeMap::from([(entry, State::ENTRY)]);
    let mut queue = VecDeque::from([entry]);
    let mut pending = BTreeSet::from([entry]);
    while let Some(address) = queue.pop_front() {
        pending.remove(&address);
        let mut state = states[&address];
        for fact in &machine[&address] {
            state.step(fact, word);
        }
        for edge in &report.blocks[&address].successors {
            if edge.kind == EdgeKind::Recovery || !machine.contains_key(&edge.target) {
                continue;
            }
            let changed = match states.entry(edge.target) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(state);
                    true
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    let previous = *slot.get();
                    slot.get_mut().merge(state);
                    *slot.get() != previous
                }
            };
            if changed && pending.insert(edge.target) {
                queue.push_back(edge.target);
            }
        }
    }
    states
}

fn live_flags(report: &Analysis, machine: &BTreeMap<u64, Vec<Fact>>) -> BTreeMap<u64, u32> {
    let mut predecessors = BTreeMap::<u64, Vec<u64>>::new();
    let mut entries: BTreeMap<_, _> = machine.keys().map(|&address| (address, 0)).collect();
    for &address in machine.keys() {
        for edge in &report.blocks[&address].successors {
            if edge.kind == EdgeKind::Recovery {
                continue;
            }
            predecessors.entry(edge.target).or_default().push(address);
        }
    }
    let live_out = |address, entries: &BTreeMap<u64, u32>| {
        let successors = &report.blocks[&address].successors;
        if successors.is_empty()
            && !machine[&address]
                .last()
                .is_some_and(|fact| matches!(fact.flow, Flow::Return))
        {
            return u32::MAX;
        }
        successors.iter().fold(0, |flags, edge| {
            if edge.kind == EdgeKind::Recovery {
                return u32::MAX;
            }
            flags | entries.get(&edge.target).copied().unwrap_or(u32::MAX)
        })
    };
    let mut queue: VecDeque<_> = machine.keys().rev().copied().collect();
    let mut pending: BTreeSet<_> = machine.keys().copied().collect();
    while let Some(address) = queue.pop_front() {
        pending.remove(&address);
        let result = machine[&address]
            .iter()
            .rev()
            .fold(live_out(address, &entries), |flags, fact| {
                fact.flags_before(flags)
            });
        if entries[&address] != result {
            entries.insert(address, result);
            if let Some(sources) = predecessors.get(&address) {
                for &source in sources {
                    if pending.insert(source) {
                        queue.push_back(source);
                    }
                }
            }
        }
    }
    machine
        .keys()
        .map(|&address| (address, live_out(address, &entries)))
        .collect()
}

#[derive(Clone, Copy)]
enum StackEffect {
    None,
    Advance(i64),
    SaveFrame,
    RestoreFrame,
    SetStack(Register, i64),
    SetFrame(Register, i64),
    Leave,
}

struct StackAccess {
    base: Register,
    displacement: i64,
    bits: u32,
    access: OpAccess,
}

struct Fact {
    instruction: Instruction,
    flow: Flow,
    reads: [u32; 6],
    writes: u8,
    maybe_writes: u8,
    gpr_writes: u16,
    memory_written: bool,
    vector_reads: u32,
    vector_writes: u32,
    simd_move_lane: Option<SimdLane>,
    call_clobbers: u8,
    sp_written: bool,
    bp_written: bool,
    acc_modified: bool,
    acc_write: Option<ValueType>,
    stack_effect: StackEffect,
    stack: Option<StackAccess>,
    frame_operation: bool,
    exposes_frame: bool,
}

impl Fact {
    fn flags_before(&self, flags: u32) -> u32 {
        if matches!(self.flow, Flow::Call { .. }) {
            if self.instruction.mnemonic() == Mnemonic::Call {
                // An ordinary ABI call may require a clear direction flag. Keep any
                // flags the caller explicitly reads later in case the callee preserves them.
                flags | crate::decode::x86::RflagsBits::DF
            } else {
                u32::MAX
            }
        } else {
            (flags & !self.instruction.rflags_modified()) | self.instruction.rflags_read()
        }
    }

    fn new(
        instruction: Instruction,
        flow: Flow,
        mode: Mode,
        arg_regs: &[Register],
        signature: Option<&Signature>,
        factory: &mut InstructionInfoFactory,
    ) -> Self {
        let info = factory.info(&instruction);
        let mut reads = [0; 6];
        let mut writes = 0;
        let mut maybe_writes = 0;
        let mut gpr_writes = 0;
        let mut vector_reads = 0;
        let mut vector_writes = 0;
        let mut sp_written = false;
        let mut bp_written = false;
        let mut acc_modified = false;
        let mut acc_write = None;
        let stack_effect = stack_effect(&instruction, mode);
        let frame_operation = matches!(
            stack_effect,
            StackEffect::SaveFrame
                | StackEffect::RestoreFrame
                | StackEffect::SetFrame(..)
                | StackEffect::SetStack(..)
                | StackEffect::Leave
        ) || matches!(stack_effect, StackEffect::Advance(_))
            && matches!(instruction.mnemonic(), Mnemonic::Add | Mnemonic::Sub);
        let stack = if frame_operation {
            None
        } else {
            stack_access(&instruction, info, mode)
        };
        let mut exposes_frame = false;
        for used in info.used_registers() {
            let reg = used.register();
            let full = reg.full_register();
            let access = used.access();
            let bits = reg.size() as u32 * 8;
            if let Some(index) = reg.vector_index() {
                if is_read(access) {
                    vector_reads |= 1 << index;
                }
                if is_write(access) {
                    vector_writes |= 1 << index;
                }
            }
            if let Some(index) = pointees::register_index(reg).filter(|_| is_write(access)) {
                gpr_writes |= 1 << index;
            }
            if let Some(index) = arg_regs.iter().position(|&arg| arg == full) {
                if is_read(access) {
                    reads[index] = reads[index].max(bits);
                }
                if is_write(access) {
                    maybe_writes |= 1 << index;
                    if matches!(access, OpAccess::Write | OpAccess::ReadWrite) {
                        writes |= 1 << index;
                    }
                }
            }
            if full == Register::RAX && is_write(access) {
                acc_modified = true;
            }
            sp_written |= full == Register::RSP && is_write(access);
            bp_written |= full == Register::RBP && is_write(access);
            if matches!(full, Register::RSP | Register::RBP)
                && !frame_operation
                && !matches!(flow, Flow::Return | Flow::Call { .. })
            {
                // The frame may only disappear when every reference to its
                // registers is a named stack access.
                let explicit = instruction.op_kinds().enumerate().any(|(index, kind)| {
                    kind == OpKind::Register
                        && instruction.op_register(index as u32).full_register() == full
                });
                exposes_frame |= explicit || stack.is_none() || is_write(access);
            }
        }
        if acc_modified
            && instruction.op0_kind() == OpKind::Register
            && instruction.op0_register().full_register() == Register::RAX
            && matches!(info.op_access(0), OpAccess::Write | OpAccess::ReadWrite)
        {
            let bits = instruction.op0_register().size() as u32 * 8;
            if matches!(bits, 32 | 64) {
                acc_write = Some(ValueType::Unsigned(bits));
            }
        }
        if let Some(signature) = signature {
            for (reads, argument) in reads.iter_mut().zip(&signature.params) {
                *reads = (*reads).max(argument.ty.bits(mode.bitness()));
            }
            if matches!(flow, Flow::Call { .. }) {
                acc_write = signature.result;
            }
        }
        Self {
            instruction,
            flow,
            reads,
            writes,
            maybe_writes,
            gpr_writes,
            memory_written: info
                .used_memory()
                .iter()
                .any(|memory| is_write(memory.access())),
            vector_reads,
            vector_writes,
            simd_move_lane: None,
            sp_written,
            bp_written,
            acc_modified,
            acc_write,
            stack_effect,
            stack,
            frame_operation,
            exposes_frame,
            call_clobbers: (1 << arg_regs.len()) - 1,
        }
    }
}

fn stack_access(
    instruction: &Instruction,
    info: &crate::decode::x86::InstructionInfo,
    mode: Mode,
) -> Option<StackAccess> {
    let base = instruction.memory_base();
    let bases = match mode {
        Mode::X86 => [Register::ESP, Register::EBP],
        Mode::X64 => [Register::RSP, Register::RBP],
    };
    if !bases.contains(&base)
        || instruction.memory_index() != Register::None
        || matches!(instruction.memory_segment(), Register::FS | Register::GS)
        || instruction.has_lock_prefix()
        || matches!(instruction.mnemonic(), Mnemonic::Push | Mnemonic::Pop)
    {
        return None;
    }
    let (index, _) = instruction
        .op_kinds()
        .enumerate()
        .find(|(_, kind)| *kind == OpKind::Memory)?;
    let bits = instruction.memory_size().size() as u32 * 8;
    if instruction.mnemonic() != Mnemonic::Lea && !matches!(bits, 8 | 16 | 32 | 64) {
        return None;
    }
    Some(StackAccess {
        base,
        displacement: displacement(instruction, mode),
        bits: if instruction.mnemonic() == Mnemonic::Lea {
            0
        } else {
            bits
        },
        access: info.op_access(index as u32),
    })
}

fn stack_effect(inst: &Instruction, mode: Mode) -> StackEffect {
    use Mnemonic::*;
    let (sp, bp) = match mode {
        Mode::X86 => (Register::ESP, Register::EBP),
        Mode::X64 => (Register::RSP, Register::RBP),
    };
    let dest = inst.op0_register();
    let src = inst.op1_register();
    let word = (mode.bitness() / 8) as i32;
    match inst.mnemonic() {
        Push if dest == bp && inst.stack_pointer_increment() == -word => StackEffect::SaveFrame,
        Pop if dest == bp && inst.stack_pointer_increment() == word => StackEffect::RestoreFrame,
        Push | Pop if dest != sp => StackEffect::Advance(i64::from(inst.stack_pointer_increment())),
        Leave if matches!(inst.operand_width(), 4 | 8) => StackEffect::Leave,
        Mov if dest == bp && src == sp => StackEffect::SetFrame(sp, 0),
        Mov if dest == sp && src == bp => StackEffect::SetStack(bp, 0),
        Add | Sub
            if dest == sp
                && matches!(
                    inst.op1_kind(),
                    OpKind::Immediate8to32
                        | OpKind::Immediate8to64
                        | OpKind::Immediate32
                        | OpKind::Immediate32to64
                ) =>
        {
            let delta = if mode == Mode::X86 {
                i64::from(inst.immediate(1) as i32)
            } else {
                inst.immediate(1) as i64
            };
            StackEffect::Advance(if inst.mnemonic() == Sub {
                -delta
            } else {
                delta
            })
        }
        Lea if matches!(
            dest,
            Register::RSP | Register::RBP | Register::ESP | Register::EBP
        ) && (dest == sp || dest == bp)
            && [sp, bp].contains(&inst.memory_base())
            && inst.memory_index() == Register::None =>
        {
            let base = inst.memory_base();
            let distance = displacement(inst, mode);
            if dest == sp {
                StackEffect::SetStack(base, distance)
            } else {
                StackEffect::SetFrame(base, distance)
            }
        }
        _ => StackEffect::None,
    }
}

fn displacement(inst: &Instruction, mode: Mode) -> i64 {
    if mode == Mode::X86 {
        i64::from(inst.memory_displacement32() as i32)
    } else {
        inst.memory_displacement64() as i64
    }
}

fn is_read(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn is_write(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn sign_hint(mnemonic: Mnemonic, next: Option<&Fact>) -> Option<bool> {
    if matches!(mnemonic, Mnemonic::Movsx | Mnemonic::Movsxd) {
        return Some(true);
    }
    if mnemonic == Mnemonic::Movzx {
        return Some(false);
    }
    if mnemonic != Mnemonic::Cmp {
        return None;
    }
    match next?.instruction.condition_code() {
        ConditionCode::l | ConditionCode::le | ConditionCode::ge | ConditionCode::g => Some(true),
        ConditionCode::b | ConditionCode::be | ConditionCode::ae | ConditionCode::a => Some(false),
        _ => None,
    }
}
