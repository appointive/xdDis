use crate::{
    analysis::Analysis,
    decode::x86::{
        ConversionForm, Decoder, DecoderOptions, Instruction, InstructionInfoFactory, Mnemonic,
        OpAccess, OpKind, Register, SimdLane,
    },
    decompile::{Line, ValueType, Variable, Writer, X86Mode, recover::Recovery},
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct UnrolledLoop {
    pub lanes: usize,
    pub index: Option<String>,
    pub vector: Option<VectorBatch>,
    offsets: BTreeMap<u64, (String, String)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct VectorBatch {
    pub width: usize,
    pub bytes: usize,
    pub element: Option<SimdLane>,
    pub masked: bool,
    pub conversion: Option<(SimdLane, SimdLane)>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Stream {
    cursor: Register,
    base: Register,
    scale: i64,
    width: i64,
}

impl UnrolledLoop {
    pub fn discover(
        report: &Analysis,
        mode: X86Mode,
        graph: &FlowGraph<'_>,
        natural_loop: &NaturalLoop,
        recovery: &Recovery,
    ) -> Option<Self> {
        let mut paths = Vec::new();
        if natural_loop.members.len() > 24
            || !iteration_paths(
                graph,
                natural_loop,
                natural_loop.header,
                &mut Vec::new(),
                &mut paths,
                &mut 192,
            )
        {
            return None;
        }
        let mut paths = paths.into_iter();
        let mut evidence = Self::trace(report, mode, &paths.next()?, recovery)?;
        for path in paths {
            let other = Self::trace(report, mode, &path, recovery)?;
            if (evidence.lanes, &evidence.index, evidence.vector)
                != (other.lanes, &other.index, other.vector)
            {
                return None;
            }
            evidence.offsets.extend(other.offsets);
        }
        Some(evidence)
    }

    fn trace(report: &Analysis, mode: X86Mode, path: &[u64], recovery: &Recovery) -> Option<Self> {
        let blocks: Vec<_> = path
            .iter()
            .map(|address| report.blocks.get(address))
            .collect::<Option<_>>()?;
        let count: usize = blocks.iter().map(|block| block.instruction_count).sum();
        if !(4..=192).contains(&count) {
            return None;
        }
        let instructions: Vec<_> = blocks
            .into_iter()
            .flat_map(|block| report.block_instructions(block))
            .map(|instruction| {
                Decoder::with_ip(
                    mode.bitness(),
                    &instruction.bytes,
                    instruction.address,
                    DecoderOptions::NONE,
                )
                .decode()
            })
            .collect();
        if instructions.iter().any(|instruction| {
            instruction.is_invalid()
                || instruction.mnemonic() == Mnemonic::Call
                || instruction.has_rep_prefix()
                || instruction.has_repne_prefix()
        }) {
            return None;
        }
        let mut info = InstructionInfoFactory::new();
        let mut unstable = BTreeSet::new();
        let mut written = BTreeSet::new();
        let mut strides = BTreeMap::<Register, i64>::new();
        let mut updates = Vec::with_capacity(instructions.len());
        for instruction in &instructions {
            let update = affine_step(instruction, mode);
            for used in info.info(instruction).used_registers() {
                if matches!(
                    used.access(),
                    OpAccess::Write
                        | OpAccess::CondWrite
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                ) {
                    let register = native(used.register(), mode);
                    written.insert(register);
                    if update.is_none_or(|(cursor, _)| cursor != register) {
                        unstable.insert(register);
                    }
                }
            }
            if let Some((cursor, amount)) = update {
                *strides.entry(cursor).or_default() += amount;
            }
            updates.push(update);
        }
        strides.retain(|cursor, stride| {
            !unstable.contains(cursor) && (2..=256).contains(&stride.abs())
        });

        let mut positions = BTreeMap::<Register, i64>::new();
        let mut accesses = BTreeMap::<Stream, Vec<(u64, i64, i64)>>::new();
        for (instruction, update) in instructions.iter().zip(updates) {
            if let Some(stream) = memory_stream(instruction, &strides, &written, mode) {
                let displacement = instruction.memory_displacement64() as i64;
                if (-4096..=4096).contains(&displacement) {
                    let phase = positions.get(&stream.cursor).copied().unwrap_or(0);
                    let normalized = displacement + phase * stream.scale;
                    accesses.entry(stream).or_default().push((
                        instruction.ip(),
                        displacement,
                        normalized,
                    ));
                }
            }
            if let Some((cursor, step)) = update {
                *positions.entry(cursor).or_default() += step;
            }
        }
        let mut best = None;
        let mut offsets = BTreeMap::new();
        for (stream, references) in accesses {
            let stride = strides[&stream.cursor] * stream.scale;
            let lanes = stride.abs() / stream.width;
            let min_lanes = if stream.width > 8 { 1 } else { 2 };
            if !(min_lanes..=32).contains(&lanes) || stride % stream.width != 0 {
                continue;
            }
            let positions: BTreeSet<_> = references.iter().map(|&(_, _, offset)| offset).collect();
            let Some(&first) = positions.first() else {
                continue;
            };
            if positions.len() != lanes as usize
                || !positions
                    .iter()
                    .copied()
                    .eq((0..lanes).map(|lane| first + lane * stream.width))
            {
                continue;
            }
            let indexed = stream.base != Register::None;
            let vector = (stream.width > 8).then(|| {
                let width = stream.width as usize;
                let conversion = loop_conversion(&instructions, width);
                let element = if conversion.is_some() {
                    stream_lane(&instructions, &references, recovery)
                } else {
                    packed_lane(&instructions, width)
                };
                VectorBatch {
                    width: width * 8,
                    bytes: stride.unsigned_abs() as usize,
                    element,
                    masked: instructions.iter().any(|instruction| {
                        instruction.vector_modifiers().mask != 0
                            && uses_vector_width(instruction, width)
                    }),
                    conversion,
                }
            });
            let rank = (vector.is_some(), stride.abs(), indexed);
            if best.is_none_or(|(prior, _, _, _, _)| rank > prior) {
                best = Some((rank, lanes, stream.cursor, indexed, vector));
            }
            if indexed && stream.scale > 1 {
                let cursor = register_name(stream.cursor);
                for (address, displacement, _) in references {
                    let lane = displacement / stream.scale;
                    if lane == 0 || displacement % stream.scale != 0 || lane.abs() > 32 {
                        continue;
                    }
                    let sign = if lane > 0 { '+' } else { '-' };
                    let scale = stream.scale;
                    offsets.insert(
                        address,
                        (
                            format!(
                                "{cursor} * {scale} {sign} {:#x}",
                                displacement.unsigned_abs()
                            ),
                            format!("({cursor} {sign} {}) * {scale}", lane.unsigned_abs()),
                        ),
                    );
                }
            }
        }
        let (_, lanes, cursor, indexed, vector) = best?;
        let index = if indexed {
            Some(register_name(cursor))
        } else {
            let elements = vector
                .and_then(|batch| batch.element.map(|lane| batch.bytes / lane.bytes()))
                .map_or(lanes, |elements| elements as i64);
            let mut counters = strides
                .iter()
                .filter(|&(register, stride)| *register != cursor && stride.abs() == elements);
            let (register, _) = counters.next().unzip();
            register
                .filter(|_| counters.next().is_none())
                .map(|&register| register_name(register))
        };
        Some(Self {
            lanes: lanes as usize,
            index,
            vector,
            offsets,
        })
    }

    pub fn rewrite_offsets(&self, lines: &mut [Line]) {
        for line in lines {
            if let Some((before, after)) =
                line.address.and_then(|address| self.offsets.get(&address))
            {
                if !line.text.contains('"') {
                    // Match the exact lowered address and leave the access type intact.
                    let before = format!("{before})");
                    let after = format!("{after})");
                    let positions: Vec<_> = line.text.match_indices(&before).filter_map(|(offset, _)| {
                        (offset == 0 || !matches!(line.text.as_bytes()[offset - 1], b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_')).then_some(offset)
                    }).collect();
                    for offset in positions.into_iter().rev() {
                        line.text
                            .replace_range(offset..offset + before.len(), &after);
                    }
                }
            }
        }
    }
}

fn iteration_paths(
    graph: &FlowGraph<'_>,
    natural_loop: &NaturalLoop,
    node: u64,
    active: &mut Vec<u64>,
    paths: &mut Vec<Vec<u64>>,
    budget: &mut usize,
) -> bool {
    let Some(remaining) = budget.checked_sub(1) else {
        return false;
    };
    *budget = remaining;
    if active.contains(&node) {
        return false; // Nested cycles are analysed independently.
    }
    active.push(node);
    let mut last = None;
    for target in targets(graph.exit(node)).filter(|target| natural_loop.members.contains(target)) {
        if Some(target) == last {
            continue;
        }
        last = Some(target);
        if target == natural_loop.header {
            if paths.len() == 12 {
                return false;
            }
            paths.push(active.clone());
        } else if !iteration_paths(graph, natural_loop, target, active, paths, budget) {
            return false;
        }
    }
    active.pop();
    true
}

fn uses_vector_width(instruction: &Instruction, width: usize) -> bool {
    if instruction.simd_conversion().is_some_and(|conversion| {
        conversion.form == ConversionForm::Packed
            && conversion.lanes * conversion.from.bytes() == width
    }) {
        return true;
    }
    instruction.op_kinds().enumerate().any(|(index, kind)| {
        let register = instruction.op_register(index as u32);
        kind == OpKind::Register && register.vector_index().is_some() && register.size() == width
    })
}

fn loop_conversion(instructions: &[Instruction], width: usize) -> Option<(SimdLane, SimdLane)> {
    let mut conversions = instructions.iter().filter_map(|instruction| {
        let conversion = instruction.simd_conversion()?;
        (conversion.form == ConversionForm::Packed && uses_vector_width(instruction, width))
            .then_some((conversion.from, conversion.to))
    });
    let first = conversions.next()?;
    conversions
        .all(|conversion| conversion == first)
        .then_some(first)
}

fn stream_lane(
    instructions: &[Instruction],
    references: &[(u64, i64, i64)],
    recovery: &Recovery,
) -> Option<SimdLane> {
    let mut result = None;
    for &(address, _, _) in references {
        let instruction = instructions
            .iter()
            .find(|instruction| instruction.ip() == address)?;
        let lane = recovery
            .site(address)
            .simd_move_lane()
            .or_else(|| {
                instruction
                    .simd_conversion()
                    .map(|conversion| conversion.from)
            })
            .or_else(|| instruction.vector_lane())?;
        if result.is_some_and(|previous| previous != lane) {
            return None;
        }
        result = Some(lane);
    }
    result
}

fn packed_lane(instructions: &[Instruction], width: usize) -> Option<SimdLane> {
    let candidates = instructions.iter().filter_map(|instruction| {
        if !uses_vector_width(instruction, width) {
            return None;
        }
        let name = instruction.vector_name()?;
        if (name.ends_with("ss") || name.ends_with("sd")) && !name.starts_with("broadcast") {
            return None;
        }
        let lane = match instruction.vector_lane()? {
            SimdLane::I8 => SimdLane::U8,
            SimdLane::I16 => SimdLane::U16,
            SimdLane::I32 => SimdLane::U32,
            SimdLane::I64 => SimdLane::U64,
            lane => lane,
        };
        let arithmetic = !name.starts_with("mov") && !name.contains("broadcast");
        Some((arithmetic, lane))
    });
    let strong = candidates.clone().any(|(arithmetic, _)| arithmetic);
    let mut lanes =
        candidates.filter_map(|(arithmetic, lane)| (arithmetic == strong).then_some(lane));
    let first = lanes.next()?;
    lanes.all(|lane| lane == first).then_some(first)
}

fn native(register: Register, mode: X86Mode) -> Register {
    match mode {
        X86Mode::X86 => register.full_register32(),
        X86Mode::X64 => register.full_register(),
    }
}

fn register_name(register: Register) -> String {
    format!("{register:?}").to_ascii_lowercase()
}

fn affine_step(instruction: &Instruction, mode: X86Mode) -> Option<(Register, i64)> {
    let register = instruction.op0_register();
    if !register.is_gpr()
        || register.size() as u32 * 8 != mode.bitness()
        || matches!(
            register,
            Register::RSP | Register::RBP | Register::ESP | Register::EBP
        )
    {
        return None;
    }
    let amount = match instruction.mnemonic() {
        Mnemonic::Inc => 1,
        Mnemonic::Dec => -1,
        Mnemonic::Add | Mnemonic::Sub
            if matches!(
                instruction.op1_kind(),
                OpKind::Immediate8
                    | OpKind::Immediate32
                    | OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32to64
            ) =>
        {
            let amount = match mode {
                X86Mode::X86 => i64::from(instruction.immediate(1) as i32),
                X86Mode::X64 => instruction.immediate(1) as i64,
            };
            if instruction.mnemonic() == Mnemonic::Sub {
                amount.checked_neg()?
            } else {
                amount
            }
        }
        Mnemonic::Lea
            if instruction.memory_base() == register
                && instruction.memory_index() == Register::None =>
        {
            instruction.memory_displacement64() as i64
        }
        _ => return None,
    };
    (amount != 0 && (-256..=256).contains(&amount)).then_some((register, amount))
}

fn memory_stream(
    instruction: &Instruction,
    strides: &BTreeMap<Register, i64>,
    written: &BTreeSet<Register>,
    mode: X86Mode,
) -> Option<Stream> {
    let width = instruction.memory_size().size() as i64;
    if !matches!(width, 1 | 2 | 4 | 8 | 16 | 32 | 64)
        || instruction.mnemonic() == Mnemonic::Lea
        || instruction.vector_modifiers().broadcast != 0
        || instruction.has_rep_prefix()
        || instruction.has_repne_prefix()
        || matches!(instruction.memory_segment(), Register::FS | Register::GS)
        || !instruction.op_kinds().any(|kind| kind == OpKind::Memory)
    {
        return None;
    }
    if width > 8
        && (instruction.vector_name().is_none() || !uses_vector_width(instruction, width as usize))
    {
        return None;
    }
    let base = instruction.memory_base();
    let index = instruction.memory_index();
    if index == Register::None && strides.contains_key(&base) {
        Some(Stream {
            cursor: base,
            base: Register::None,
            scale: 1,
            width,
        })
    } else if strides.contains_key(&index)
        && base.is_gpr()
        && base.size() as u32 * 8 == mode.bitness()
        && !written.contains(&base)
        && (width > 8 || i64::from(instruction.memory_index_scale()) == width)
    {
        Some(Stream {
            cursor: index,
            base,
            scale: i64::from(instruction.memory_index_scale()),
            width,
        })
    } else {
        None
    }
}

/// Fold only adjacent integer additions with identical operands apart from
/// a unit displacement. Keep their original order, including descending runs.
pub(in crate::decompile) fn fold_reductions(
    text: &mut Writer,
    report: &Analysis,
    mode: X86Mode,
    locals: &mut Vec<Variable>,
) -> BTreeMap<u64, u64> {
    if !text.lines.windows(4).any(|lines| {
        lines
            .iter()
            .all(|line| line.address.is_some() && line.text.contains(" + *("))
    }) {
        return BTreeMap::new();
    }
    let mut occupied: BTreeSet<_> = text
        .lines
        .iter()
        .flat_map(|line| {
            line.text
                .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
        })
        .filter(|name| matches!(*name, "i" | "j" | "k") || name.starts_with("index_"))
        .map(str::to_owned)
        .collect();
    let mut names = ["i", "j", "k"]
        .into_iter()
        .map(str::to_owned)
        .chain((1..).map(|n| format!("index_{n}")));
    let mut aliases = BTreeMap::new();
    let mut input = std::mem::take(&mut text.lines).into_iter().peekable();
    while let Some(line) = input.next() {
        let Some(first) = Addend::new(&line, report, mode) else {
            text.lines.push(line);
            continue;
        };
        let Some((_, block)) = report
            .blocks
            .range(..=first.address)
            .next_back()
            .filter(|(_, block)| first.address < block.end)
        else {
            text.lines.push(line);
            continue;
        };
        let mut run = vec![line];
        let mut end = first.end;
        let mut offset = first.offset;
        let mut step = None;
        while let Some(next) = input
            .peek()
            .filter(|line| line.address == Some(end) && end < block.end)
            .and_then(|line| Addend::new(line, report, mode))
        {
            let delta = next.offset - offset;
            if first.template != next.template
                || first.base != next.base
                || first.destination != next.destination
                || delta.abs() != 1
                || step.is_some_and(|step| step != delta)
            {
                break;
            }
            step = Some(delta);
            end = next.end;
            offset = next.offset;
            run.push(input.next().unwrap());
        }
        if run.len() < 4 {
            text.lines.extend(run);
            continue;
        }
        let Some(name) = names.find(|name| occupied.insert(name.clone())) else {
            text.lines.extend(run);
            continue;
        };
        let value_type = ValueType::Signed(mode.bitness());
        let ty = value_type.c_name();
        let indent = (run[0].text.len() - run[0].text.trim_start().len()) / 4;
        let origin = Some(first.address);
        let ascending = step == Some(1);
        let limit = if ascending { "<=" } else { ">=" };
        let increment = if ascending { "++" } else { "--" };
        text.indented(
            indent,
            None,
            format!(
                "/* Unrolled reduction: {} consecutive additions. */",
                run.len()
            ),
        );
        text.indented(
            indent,
            origin,
            format!(
                "for ({ty} {name} = {}; {name} {limit} {offset}; {increment}{name}) {{",
                first.offset
            ),
        );
        let (prefix, suffix) = first.template;
        text.indented(
            indent + 1,
            origin,
            format!("{prefix} + {name} * {}{suffix}", first.width),
        );
        text.indented(indent, None, "}");
        for line in run.into_iter().skip(1) {
            if let Some(address) = line.address {
                aliases.insert(address, first.address);
            }
        }
        locals.push(Variable {
            name,
            value_type,
            location: format!("unrolled reduction at {:#x}", first.address),
            source_type: None,
            source_name: None,
        });
    }
    aliases
}

struct Addend {
    address: u64,
    end: u64,
    offset: i64,
    width: i64,
    base: Register,
    destination: Register,
    template: (String, String),
}

impl Addend {
    fn new(line: &Line, report: &Analysis, mode: X86Mode) -> Option<Self> {
        if !line.text.contains(" + *(") || line.text.contains('"') {
            return None;
        }
        let address = line.address?;
        let raw = report.instructions.get(&address)?;
        let instruction =
            Decoder::with_ip(mode.bitness(), &raw.bytes, address, DecoderOptions::NONE).decode();
        let width = instruction.memory_size().size() as i64;
        let base = instruction.memory_base();
        if instruction.mnemonic() != Mnemonic::Add
            || !matches!(width, 4 | 8)
            || instruction.op0_kind() != OpKind::Register
            || instruction.op1_kind() != OpKind::Memory
            || !base.is_gpr()
            || base.size() as u32 * 8 != mode.bitness()
            || native(instruction.op0_register(), mode) == base
            || instruction.memory_index() != Register::None
            || matches!(instruction.memory_segment(), Register::FS | Register::GS)
            || instruction.has_lock_prefix()
            || instruction.has_rep_prefix()
            || instruction.has_repne_prefix()
        {
            return None;
        }
        let displacement = instruction.memory_displacement64() as i64;
        if !(-4096..=4096).contains(&displacement) || displacement % width != 0 {
            return None;
        }
        let text = line.text.trim_start();
        let size = width * 8;
        let operand = format!(" + *(uint{size}_t *)(");
        let start = text.find(&operand)? + operand.len();
        let mut depth = 0;
        let end = start
            + text[start..].bytes().position(|byte| match byte {
                b'(' => {
                    depth += 1;
                    false
                }
                b')' if depth == 0 => true,
                b')' => {
                    depth -= 1;
                    false
                }
                _ => false,
            })?;
        let body = &text[start..end];
        let operand_base = if displacement == 0 {
            body
        } else {
            let sign = if displacement < 0 { '-' } else { '+' };
            body.strip_suffix(&format!(" {sign} {:#x}", displacement.unsigned_abs()))?
        };
        // A plain native register or a pointer already converted to uintptr_t.
        let name = operand_base
            .strip_prefix("(uintptr_t)")
            .unwrap_or(operand_base);
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return None;
        }
        Some(Self {
            address,
            end: raw.end(),
            offset: displacement / width,
            width,
            base,
            destination: instruction.op0_register(),
            template: (
                format!("{}{operand_base}", &text[..start]),
                text[end..].to_owned(),
            ),
        })
    }
}
use super::{FlowGraph, NaturalLoop, targets};
