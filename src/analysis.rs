use crate::decode::{
    Disassembler, Flow, Instruction, Syntax, paired_memory_target, paired_transfer,
};
use crate::image::{Image, Mode};
use anyhow::{Result, ensure};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Bound::{Excluded, Unbounded};

mod jump_table;
mod resync;

pub const DEFAULT_INSTRUCTION_LIMIT: usize = 250_000;

#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub syntax: Syntax,
    pub max_instructions: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            syntax: Syntax::Intel,
            max_instructions: DEFAULT_INSTRUCTION_LIMIT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FunctionSource {
    Entry,
    User,
    Symbol,
    Unwind,
    MachOFunctionStarts,
    DirectCall,
    Fallback,
}

#[derive(Debug, Serialize)]
pub struct Function {
    pub name: String,
    pub sources: BTreeSet<FunctionSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Fallthrough,
    Jump,
    Taken,
    NotTaken,
    Case,
    Recovery,
}

impl EdgeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Fallthrough => "fallthrough",
            Self::Jump => "jump",
            Self::Taken => "taken",
            Self::NotTaken => "not taken",
            Self::Case => "case",
            Self::Recovery => "decode recovery",
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Edge {
    pub target: u64,
    pub kind: EdgeKind,
}

#[derive(Debug, Serialize)]
pub struct Block {
    pub address: u64,
    pub end: u64,
    pub instruction_count: usize,
    pub successors: Vec<Edge>,
}

#[derive(Debug, Serialize)]
pub struct JumpTable {
    pub address: u64,
    pub default_target: u64,
    /// One destination per zero-based table index, including repeated destinations.
    pub case_targets: Vec<u64>,
    #[serde(skip)]
    pub(crate) guard: SwitchGuard,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SwitchGuard {
    pub(crate) block: u64,
    pub(crate) dispatch: u64,
    pub(crate) compare: u64,
    pub(crate) register: crate::decode::x86::Register,
    pub(crate) normalization: Option<SwitchNormalization>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SwitchNormalization {
    pub(crate) address: u64,
    pub(crate) register: crate::decode::x86::Register,
    /// The machine value associated with table slot zero.
    pub(crate) first: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceKind {
    Call,
    Branch,
    Memory,
}

impl ReferenceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::Branch => "branch",
            Self::Memory => "memory",
        }
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Reference {
    pub target: u64,
    pub source: u64,
    pub kind: ReferenceKind,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DecodeIssue {
    InvalidInstruction,
    Resynchronized {
        resume_at: u64,
        method: RecoveryMethod,
    },
    OverlappingInstruction {
        existing: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryMethod {
    EncodedLength,
    KnownBoundary,
    Heuristic,
}

impl RecoveryMethod {
    pub fn label(self) -> &'static str {
        match self {
            Self::EncodedLength => "encoded length",
            Self::KnownBoundary => "previously decoded boundary",
            Self::Heuristic => "estimated boundary",
        }
    }
}

impl DecodeIssue {
    pub fn recovery_label(&self, address: u64) -> Option<String> {
        let Self::Resynchronized { resume_at, method } = *self else {
            return None;
        };
        let method = method.label();
        Some(format!(
            "Decode gap at {address:#x} · resume at {resume_at:#x} ({method})"
        ))
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Analysis {
    pub functions: BTreeMap<u64, Function>,
    pub instructions: BTreeMap<u64, Instruction>,
    pub blocks: BTreeMap<u64, Block>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub jump_tables: BTreeMap<u64, JumpTable>,
    pub references: Vec<Reference>,
    pub issues: BTreeMap<u64, DecodeIssue>,
    pub instruction_limit_reached: bool,
}

impl Analysis {
    pub fn references_to(&self, address: u64) -> &[Reference] {
        let start = self
            .references
            .partition_point(|reference| reference.target < address);
        let end = self
            .references
            .partition_point(|reference| reference.target <= address);
        &self.references[start..end]
    }

    pub fn block_instructions(
        &self,
        block: &Block,
    ) -> impl DoubleEndedIterator<Item = &Instruction> {
        self.instructions
            .range(block.address..block.end)
            .map(|(_, instruction)| instruction)
    }

    pub fn reachable_blocks(&self, start: u64) -> BTreeSet<u64> {
        self.collect_blocks(start, false)
    }

    /// Includes speculative continuations for the disassembly listing and graph.
    pub fn listing_blocks(&self, start: u64) -> BTreeSet<u64> {
        self.collect_blocks(start, true)
    }

    fn collect_blocks(&self, start: u64, recoveries: bool) -> BTreeSet<u64> {
        let mut visited = BTreeSet::new();
        let mut pending = vec![start];
        while let Some(address) = pending.pop() {
            if address != start && self.functions.contains_key(&address) {
                continue;
            }
            if let Some(block) = self.blocks.get(&address) {
                if visited.insert(address) {
                    pending.extend(
                        block
                            .successors
                            .iter()
                            .filter(|edge| recoveries || edge.kind != EdgeKind::Recovery)
                            .map(|edge| edge.target),
                    );
                }
            }
        }
        visited
    }
}

pub fn analyze(image: &Image<'_>, extra_entries: &[u64], options: Options) -> Result<Analysis> {
    ensure!(
        options.syntax.supported_by(image.mode),
        "AT&T syntax is available for x86 and x86-64"
    );
    ensure!(
        options.max_instructions > 0,
        "instruction limit must be positive"
    );
    for &entry in extra_entries {
        ensure!(
            image.code_at(entry).is_some(),
            "address {entry:#x} has no file-backed executable bytes"
        );
    }

    let mut analyzer = Analyzer {
        image,
        report: Analysis::default(),
        pending: VecDeque::new(),
        gaps: VecDeque::new(),
        attempts: 0,
        leaders: BTreeSet::new(),
        paired_transfers: Vec::new(),
        decoder: Disassembler::new(image.mode, options.syntax),
    };
    for &entry in extra_entries {
        analyzer.add_function(entry, FunctionSource::User);
    }
    if let Some(entry) = image.entry {
        analyzer.add_function(entry, FunctionSource::Entry);
    }
    for symbol in image.symbols() {
        if symbol.function {
            analyzer.add_function(symbol.address, FunctionSource::Symbol);
        }
    }
    for &address in &image.unwind_starts {
        analyzer.add_function(address, FunctionSource::Unwind);
    }
    for &address in &image.function_starts {
        analyzer.add_function(address, FunctionSource::MachOFunctionStarts);
    }
    if analyzer.pending.is_empty() {
        if let Some(start) = image.default_start() {
            analyzer.add_function(start, FunctionSource::Fallback);
        }
    }
    analyzer.visit(options.max_instructions);
    analyzer.confirm_paired_transfers();
    analyzer.build_blocks();
    if image.mode == Mode::X64 {
        analyzer.resolve_jump_tables(options.max_instructions);
    }
    if !image.mode.is_x86() {
        add_paired_references(image.mode, &mut analyzer.report);
    }
    analyzer.report.references.sort_unstable();
    analyzer.report.references.dedup();
    Ok(analyzer.report)
}

fn add_paired_references(mode: Mode, report: &mut Analysis) {
    for block in report.blocks.values() {
        // A second instruction at a known entry point could have a different register value.
        let mut previous = None;
        for instruction in report
            .instructions
            .range_mut(block.address..block.end)
            .map(|(_, instruction)| instruction)
        {
            let word = instruction
                .bytes
                .as_slice()
                .try_into()
                .ok()
                .map(u32::from_le_bytes);
            if let Some(target) = previous
                .zip(word)
                .and_then(|(previous, word)| paired_memory_target(mode, previous, word))
            {
                instruction.memory_target = Some(target);
                report.references.push(Reference {
                    source: instruction.address,
                    target,
                    kind: ReferenceKind::Memory,
                });
            }
            previous = word.map(|word| (instruction.address, word));
        }
    }
}

struct Analyzer<'image, 'data> {
    image: &'image Image<'data>,
    report: Analysis,
    pending: VecDeque<u64>,
    gaps: VecDeque<u64>,
    attempts: usize,
    leaders: BTreeSet<u64>,
    paired_transfers: Vec<(u64, Flow)>,
    decoder: Disassembler,
}

impl Analyzer<'_, '_> {
    fn resolve_jump_tables(&mut self, limit: usize) {
        let mut case_entries = BTreeSet::new();
        let mut tables = jump_table::find(self.image, &self.report, &case_entries);
        // Recover nested tables in batches. Recheck proof of dispatch bounds after
        // newly discovered blocks can introduce other entries into a dispatch.
        for _ in 0..8 {
            if self.report.instruction_limit_reached || tables.is_empty() {
                break;
            }
            for candidate in &tables {
                for &target in &candidate.table.case_targets {
                    case_entries.insert(target);
                    self.add_branch(target);
                }
            }
            if self.pending.is_empty() {
                break;
            }
            self.visit(limit);
            self.build_blocks();
            tables = jump_table::find(self.image, &self.report, &case_entries);
        }
        case_entries.extend(
            tables
                .iter()
                .flat_map(|candidate| candidate.table.case_targets.iter().copied()),
        );
        for candidate in tables {
            if case_entries.contains(&candidate.dispatch)
                || case_entries.contains(&candidate.guard_branch)
            {
                continue;
            }
            let jump = candidate.jump;
            let targets: BTreeSet<_> = candidate.table.case_targets.iter().copied().collect();
            for &target in &targets {
                self.reference(jump, target, ReferenceKind::Branch);
            }
            self.reference(jump, candidate.table.address, ReferenceKind::Memory);
            self.report
                .blocks
                .get_mut(&candidate.dispatch)
                .unwrap()
                .successors = targets
                .into_iter()
                .map(|target| Edge {
                    target,
                    kind: EdgeKind::Case,
                })
                .collect();
            self.report.jump_tables.insert(jump, candidate.table);
        }
    }

    fn add_function(&mut self, address: u64, source: FunctionSource) {
        if self.image.code_at(address).is_none() {
            return;
        }
        self.report
            .functions
            .entry(address)
            .or_insert_with(|| {
                let name = self
                    .image
                    .symbols_at(address)
                    .find(|symbol| symbol.function)
                    .map(|symbol| symbol.name.clone())
                    .unwrap_or_else(|| {
                        if self.image.entry == Some(address) {
                            "entry".into()
                        } else {
                            format!("sub_{address:x}")
                        }
                    });
                Function {
                    name,
                    sources: BTreeSet::new(),
                }
            })
            .sources
            .insert(source);
        if self.leaders.insert(address) {
            self.pending.push_back(address);
        }
    }

    fn add_branch(&mut self, address: u64) {
        if self.image.code_at(address).is_some() && self.leaders.insert(address) {
            self.pending.push_front(address);
        }
    }

    fn visit(&mut self, limit: usize) {
        let riscv = matches!(self.image.mode, Mode::RiscV32 | Mode::RiscV64);
        'work: while let Some(mut address) = self.next_address(limit) {
            loop {
                if self.report.instructions.contains_key(&address)
                    || self.report.issues.contains_key(&address)
                {
                    break;
                }
                let previous = self
                    .report
                    .instructions
                    .range(..address)
                    .next_back()
                    .map(|(_, instruction)| instruction);
                if let Some(previous) = previous.filter(|previous| address < previous.end()) {
                    self.report.issues.insert(
                        address,
                        DecodeIssue::OverlappingInstruction {
                            existing: previous.address,
                        },
                    );
                    break;
                }
                let Some(bytes) = self.image.code_at(address) else {
                    break;
                };
                if self.attempts == limit {
                    self.report.instruction_limit_reached = true;
                    break 'work;
                }
                self.attempts += 1;
                let Ok(instruction) = self.decoder.decode(bytes, address) else {
                    self.report
                        .issues
                        .insert(address, DecodeIssue::InvalidInstruction);
                    self.gaps.push_back(address);
                    break;
                };
                if let Some((&next, _)) = self
                    .report
                    .instructions
                    .range((Excluded(address), Unbounded))
                    .next()
                {
                    if instruction.end() > next {
                        self.report.issues.insert(
                            address,
                            DecodeIssue::OverlappingInstruction { existing: next },
                        );
                        break;
                    }
                }

                let flow = instruction.flow;
                let fallthrough = instruction.fallthrough(self.image.mode);
                if riscv && !self.leaders.contains(&address) {
                    if let Some((flow, target)) = previous
                        .and_then(|previous| {
                            paired_transfer(self.image.mode, previous, &instruction)
                        })
                        .and_then(|flow| flow.target().map(|target| (flow, target)))
                    {
                        self.paired_transfers.push((address, flow));
                        // Explore the destination before committing a reference. A later path
                        // can still make this JALR an independent block entry.
                        if !matches!(flow, Flow::Call { .. }) || target != fallthrough {
                            self.add_branch(target);
                        }
                    }
                }
                if let Some(target) = instruction.memory_target {
                    self.reference(address, target, ReferenceKind::Memory);
                }
                self.report.instructions.insert(address, instruction);

                match flow {
                    Flow::Call {
                        target: Some(target),
                    } => {
                        self.reference(address, target, ReferenceKind::Call);
                        // A call to its own continuation can be a call/pop IP idiom.
                        if target != fallthrough {
                            self.add_function(target, FunctionSource::DirectCall);
                        }
                    }
                    Flow::Jump {
                        target: Some(target),
                    } => {
                        self.reference(address, target, ReferenceKind::Branch);
                        self.add_branch(target);
                        break;
                    }
                    Flow::Conditional { target } => {
                        self.reference(address, target, ReferenceKind::Branch);
                        self.add_branch(target);
                        if self.image.code_at(fallthrough).is_some() {
                            self.leaders.insert(fallthrough);
                        }
                    }
                    Flow::Jump { target: None } | Flow::Return | Flow::Stop => break,
                    Flow::Next | Flow::Call { target: None } => {}
                }
                if flow.continues_block() && self.leaders.contains(&fallthrough) {
                    break;
                }
                address = fallthrough;
            }
        }
    }

    fn next_address(&mut self, limit: usize) -> Option<u64> {
        if let Some(address) = self.pending.pop_front() {
            return Some(address);
        }
        // Resolve normal branch targets before making any guesses. Otherwise a
        // guessed instruction could occupy bytes belonging to a real target.
        while self.attempts < limit {
            let gap = self.gaps.pop_front()?;
            if let Some((resume_at, method)) = resync::find(self, gap) {
                self.report
                    .issues
                    .insert(gap, DecodeIssue::Resynchronized { resume_at, method });
                self.leaders.insert(resume_at);
                return Some(resume_at);
            }
        }
        self.report.instruction_limit_reached |= !self.gaps.is_empty();
        None
    }

    fn build_blocks(&mut self) {
        self.report.blocks = build_blocks(self.image, &self.report.instructions, &self.leaders);
        for (&address, issue) in &mut self.report.issues {
            if let DecodeIssue::Resynchronized { resume_at, .. } = *issue {
                // Jump-table targets are discovered after the first recovery
                // pass and can add instructions inside a previously skipped span.
                let overlaps = self
                    .report
                    .instructions
                    .range(..address)
                    .next_back()
                    .is_some_and(|(_, instruction)| instruction.end() > address)
                    || self
                        .report
                        .instructions
                        .range(address..resume_at)
                        .next()
                        .is_some();
                if overlaps {
                    *issue = DecodeIssue::InvalidInstruction;
                    continue;
                }
                self.report.blocks.insert(
                    address,
                    Block {
                        address,
                        end: resume_at,
                        instruction_count: 0,
                        successors: vec![Edge {
                            target: resume_at,
                            kind: EdgeKind::Recovery,
                        }],
                    },
                );
            }
        }
    }

    fn confirm_paired_transfers(&mut self) {
        for (source, flow) in std::mem::take(&mut self.paired_transfers) {
            if self.leaders.contains(&source) {
                continue;
            }
            let target = flow
                .target()
                .expect("paired transfers have a concrete target");
            let instruction = self.report.instructions.get_mut(&source).unwrap();
            instruction.flow = flow;
            let kind = if matches!(flow, Flow::Call { .. }) {
                if target != instruction.fallthrough(self.image.mode) {
                    self.add_function(target, FunctionSource::DirectCall);
                }
                ReferenceKind::Call
            } else {
                ReferenceKind::Branch
            };
            self.reference(source, target, kind);
        }
    }

    fn reference(&mut self, source: u64, target: u64, kind: ReferenceKind) {
        self.report.references.push(Reference {
            target,
            source,
            kind,
        });
    }
}

fn build_blocks(
    image: &Image<'_>,
    instructions: &BTreeMap<u64, Instruction>,
    leaders: &BTreeSet<u64>,
) -> BTreeMap<u64, Block> {
    let mut blocks = BTreeMap::new();
    let mut instructions = instructions.values().peekable();
    while let Some(first) = instructions.next() {
        let mut last = first;
        let mut instruction_count = 1;
        while last.flow.continues_block() {
            let Some(next) = instructions
                .next_if(|next| next.address == last.end() && !leaders.contains(&next.address))
            else {
                break;
            };
            last = next;
            instruction_count += 1;
        }

        let fallthrough = last.fallthrough(image.mode);
        let edge = |target, kind| Edge { target, kind };
        let successors = match last.flow {
            Flow::Conditional { target } => vec![
                edge(target, EdgeKind::Taken),
                edge(fallthrough, EdgeKind::NotTaken),
            ],
            Flow::Jump {
                target: Some(target),
            } => vec![edge(target, EdgeKind::Jump)],
            Flow::Next | Flow::Call { .. } if image.code_at(fallthrough).is_some() => {
                vec![edge(fallthrough, EdgeKind::Fallthrough)]
            }
            _ => Vec::new(),
        };
        blocks.insert(
            first.address,
            Block {
                address: first.address,
                end: last.end(),
                instruction_count,
                successors,
            },
        );
    }
    blocks
}
