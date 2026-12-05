use crate::decode::{
    Disassembler, Flow, Instruction, MemoryReferences, PointerIndex, Syntax, paired_transfer,
};
use crate::image::{Image, Mode};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Bound::{Excluded, Unbounded};

mod arm64_returns;
mod arm64_switches;
mod checkpoint_delta;
mod imports;
mod indirect_calls;
mod jump_table;
mod resync;
mod riscv_switches;
mod selector_ranges;

pub use checkpoint_delta::CheckpointDelta;

pub const DEFAULT_INSTRUCTION_LIMIT: usize = 250_000;
const CHECKPOINT_VERSION: u32 = 1;
const JUMP_TABLE_BATCH_LIMIT: usize = 8;

fn supports_jump_tables(mode: Mode) -> bool {
    matches!(mode, Mode::X64 | Mode::Arm64) || mode.is_riscv()
}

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

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Decoding,
    BuildingBlocks,
    RecoveringJumpTables,
    RecoveringIndirectCalls,
    Finalizing,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub phase: Phase,
    pub decoded: usize,
    pub attempts: usize,
    pub limit: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Control {
    Continue,
    Pause,
}

/// Capture the current decoder state without stopping the analysis.
pub type CheckpointSnapshot<'a> = &'a dyn Fn() -> Checkpoint;

type Observer<'a> = dyn FnMut(Progress, Option<CheckpointSnapshot<'_>>) -> Result<Control> + 'a;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FunctionSource {
    Entry,
    User,
    Symbol,
    Unwind,
    MachOFunctionStarts,
    DirectCall,
    Fallback,
    ImportThunk,
    RuntimeMain,
    IndirectCall,
    IndirectCandidate,
}

impl FunctionSource {
    fn is_image_seed(self) -> bool {
        !matches!(
            self,
            Self::DirectCall | Self::IndirectCall | Self::IndirectCandidate
        )
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<JumpTableSelector>,
    #[serde(skip)]
    pub(crate) guard: Option<SwitchGuard>,
}

impl JumpTable {
    pub fn label(&self) -> String {
        let first = self
            .selector
            .as_ref()
            .map_or(0, |selector| selector.first_case);
        let last = first + self.case_targets.len() as i64 - 1;
        format!("Cases {first}–{last} · default {:#x}", self.default_target)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JumpTableSelector {
    pub register: String,
    pub before: u64,
    pub first_case: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IndirectCall {
    pub pointer_address: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<CallTableIndex>,
    /// Ordered slot targets, including duplicates. An unguarded index may
    /// select additional addresses outside the observed relocation run.
    pub targets: Vec<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector_range: Option<SelectorRange>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub caller_ranges: Vec<CallerRange>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct SelectorRange {
    pub first: u32,
    pub last: u32,
}

impl SelectorRange {
    const ALL: Self = Self {
        first: 0,
        last: u32::MAX,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CallerRange {
    pub source: u64,
    pub range: SelectorRange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CallTableIndex {
    pub load: u64,
    pub register: u8,
    pub extension: PointerIndex,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guarded_slots: Option<usize>,
}

impl IndirectCall {
    pub fn label(&self) -> String {
        match self.index {
            None => format!(
                "call pointer {:#x} -> {:#x}",
                self.pointer_address, self.targets[0]
            ),
            Some(index) => {
                let evidence = if index.guarded_slots.is_some() {
                    "bounds checked"
                } else {
                    "relocation candidates"
                };
                let suffix = if self.truncated { ", truncated" } else { "" };
                let mut label = format!(
                    "call table {:#x} ({} slots, {evidence}{suffix})",
                    self.pointer_address,
                    self.targets.len()
                );
                use std::fmt::Write as _;
                if let Some(range) = self.selector_range {
                    let _ = write!(label, " index {}..={}", range.first, range.last);
                }
                if let [caller] = self.caller_ranges.as_slice() {
                    let _ = write!(
                        label,
                        " index {}..={} from {:#x}",
                        caller.range.first, caller.range.last, caller.source
                    );
                } else if !self.caller_ranges.is_empty() {
                    let _ = write!(label, " ({} caller ranges)", self.caller_ranges.len());
                }
                label
            }
        }
    }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceKind {
    Call,
    Branch,
    Memory,
    Import,
    Callback,
    CallCandidate,
}

impl ReferenceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::Branch => "branch",
            Self::Memory => "memory",
            Self::Import => "import",
            Self::Callback => "callback",
            Self::CallCandidate => "call candidate",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Reference {
    pub target: u64,
    pub source: u64,
    pub kind: ReferenceKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub riscv_ilp32e: bool,
    pub functions: BTreeMap<u64, Function>,
    pub instructions: BTreeMap<u64, Instruction>,
    pub blocks: BTreeMap<u64, Block>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub jump_tables: BTreeMap<u64, JumpTable>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub indirect_calls: BTreeMap<u64, IndirectCall>,
    /// Calls to imports with a known non-returning contract.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub non_returning_calls: BTreeSet<u64>,
    pub references: Vec<Reference>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub import_slots: BTreeMap<u64, crate::image::Import>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub import_thunks: BTreeMap<u64, u64>,
    /// Call or jump instruction address to the import pointer slot it uses.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub import_transfers: BTreeMap<u64, u64>,
    pub issues: BTreeMap<u64, DecodeIssue>,
    pub instruction_limit_reached: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub paused: bool,
}

/// Decoder work retained when an analysis pauses or reaches its instruction budget.
/// Presentation data is rebuilt from the retained instructions when resumed.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    version: u32,
    mode: Mode,
    syntax: Syntax,
    attempts: usize,
    #[serde(default)]
    paused: bool,
    functions: BTreeMap<u64, Function>,
    instructions: BTreeMap<u64, Instruction>,
    references: Vec<Reference>,
    issues: BTreeMap<u64, DecodeIssue>,
    pending: VecDeque<u64>,
    gaps: VecDeque<u64>,
    leaders: BTreeSet<u64>,
    paired_transfers: Vec<(u64, Flow)>,
    jump_tables: Option<JumpTableScan>,
}

impl Checkpoint {
    pub fn attempts(&self) -> usize {
        self.attempts
    }

    pub fn instruction_count(&self) -> usize {
        self.instructions.len()
    }

    /// Validate the checkpoint's metadata without loading its binary.
    pub fn validate_metadata(&self, mode: Mode, options: Options) -> Result<()> {
        ensure!(
            self.version == CHECKPOINT_VERSION,
            "Unsupported analysis checkpoint version"
        );
        ensure!(
            self.mode == mode && self.syntax == options.syntax,
            "The checkpoint architecture or syntax differs from the analysis"
        );
        ensure!(
            options.max_instructions > 0 && self.attempts <= options.max_instructions,
            "Invalid saved analysis budget"
        );
        ensure!(
            self.attempts >= self.instructions.len()
                && (!self.pending.is_empty() || !self.gaps.is_empty()),
            "Invalid analysis checkpoint budget or work queue"
        );
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum AnalysisStart<'a> {
    Fresh,
    /// Publish the saved snapshot while leaving its decoder queue untouched.
    Restore(&'a Checkpoint),
    /// Continue decoding from the saved queue.
    Resume(&'a Checkpoint),
}

#[derive(Debug)]
pub struct InvalidCheckpoint(anyhow::Error);

impl std::fmt::Display for InvalidCheckpoint {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "Invalid analysis checkpoint: {:#}", self.0)
    }
}

impl std::error::Error for InvalidCheckpoint {}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct JumpTableScan {
    case_entries: BTreeSet<u64>,
    batches_started: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    arm64_case_origins: BTreeMap<u64, BTreeSet<u64>>,
}

impl JumpTableScan {
    fn record_cases(&mut self, mode: Mode, candidate: &jump_table::Candidate) -> bool {
        let mut changed = false;
        for &target in &candidate.table.case_targets {
            let added = self.case_entries.insert(target);
            changed |= added;
            // Older checkpoints know the destination but cannot identify its sources.
            if mode == Mode::Arm64 && (added || self.arm64_case_origins.contains_key(&target)) {
                changed |= self
                    .arm64_case_origins
                    .entry(target)
                    .or_default()
                    .insert(candidate.jump);
            }
        }
        changed
    }
}

impl Analysis {
    pub fn import_at_transfer(&self, address: u64) -> Option<(u64, &crate::image::Import)> {
        let &slot = self.import_transfers.get(&address)?;
        Some((slot, self.import_slots.get(&slot)?))
    }

    pub fn is_partial(&self) -> bool {
        self.paused || self.instruction_limit_reached
    }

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

    pub fn block_indirect_calls(
        &self,
        block: &Block,
    ) -> impl Iterator<Item = (u64, &IndirectCall)> {
        self.indirect_calls
            .range(block.address..block.end)
            .map(|(&address, call)| (address, call))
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
    analyze_with_progress(image, extra_entries, options, |_| Ok(()))
}

/// Analyze executable code, reporting phase changes and decode checkpoints.
/// Returning an error from the callback stops analysis and returns that error.
pub fn analyze_with_progress(
    image: &Image<'_>,
    extra_entries: &[u64],
    options: Options,
    mut progress: impl FnMut(Progress) -> Result<()>,
) -> Result<Analysis> {
    let (report, _) = run_analysis(
        image,
        extra_entries,
        options,
        AnalysisStart::Fresh,
        false,
        &mut |state, _| progress(state).map(|()| Control::Continue),
    )?;
    Ok(report)
}

/// Analyze from scratch or continue a budget-limited analysis of the same image.
pub fn analyze_incremental(
    image: &Image<'_>,
    extra_entries: &[u64],
    options: Options,
    checkpoint: Option<&Checkpoint>,
    mut progress: impl FnMut(Progress) -> Result<()>,
) -> Result<(Analysis, Option<Checkpoint>)> {
    let start = checkpoint.map_or(AnalysisStart::Fresh, AnalysisStart::Resume);
    analyze_controlled(image, extra_entries, options, start, |state| {
        progress(state).map(|()| Control::Continue)
    })
}

/// Analyze with a pause request observed at safe decoding boundaries.
pub fn analyze_controlled(
    image: &Image<'_>,
    extra_entries: &[u64],
    options: Options,
    start: AnalysisStart<'_>,
    mut progress: impl FnMut(Progress) -> Result<Control>,
) -> Result<(Analysis, Option<Checkpoint>)> {
    analyze_with_checkpoints(image, extra_entries, options, start, |state, _| {
        progress(state)
    })
}

/// Report progress and offer a lazy snapshot at resumable decoding boundaries.
pub fn analyze_with_checkpoints(
    image: &Image<'_>,
    extra_entries: &[u64],
    options: Options,
    start: AnalysisStart<'_>,
    mut progress: impl FnMut(Progress, Option<CheckpointSnapshot<'_>>) -> Result<Control>,
) -> Result<(Analysis, Option<Checkpoint>)> {
    run_analysis(image, extra_entries, options, start, true, &mut progress)
}

fn run_analysis(
    image: &Image<'_>,
    extra_entries: &[u64],
    options: Options,
    start: AnalysisStart<'_>,
    keep_checkpoint: bool,
    progress: &mut Observer<'_>,
) -> Result<(Analysis, Option<Checkpoint>)> {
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
        report: Analysis {
            riscv_ilp32e: image.riscv_ilp32e,
            import_slots: image.import_slots.clone(),
            ..Analysis::default()
        },
        pending: VecDeque::new(),
        gaps: VecDeque::new(),
        attempts: 0,
        leaders: BTreeSet::new(),
        paired_transfers: Vec::new(),
        decoder: Disassembler::new(image.mode, options.syntax),
    };
    let limit = options.max_instructions;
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
    if image.is_relocatable() {
        for region in image
            .regions()
            .iter()
            .filter(|region| region.executable && region.file_size > 0)
        {
            let range = region.address..region.address + region.file_size;
            if analyzer.report.functions.range(range).next().is_none() {
                analyzer.add_function(region.address, FunctionSource::Fallback);
            }
        }
    }
    if analyzer.pending.is_empty() {
        if let Some(start) = image.default_start() {
            analyzer.add_function(start, FunctionSource::Fallback);
        }
    }
    let scan = if let AnalysisStart::Restore(checkpoint) | AnalysisStart::Resume(checkpoint) = start
    {
        let includes_main = image.runtime_main.as_ref().is_some_and(|main| {
            checkpoint
                .functions
                .get(&main.address)
                .is_some_and(|function| function.sources.contains(&FunctionSource::RuntimeMain))
        });
        if includes_main {
            analyzer.add_runtime_main();
        }
        analyzer
            .restore(checkpoint, options)
            .map_err(InvalidCheckpoint)?;
        // Older checkpoints retain their original queue and code in snapshot
        // view. Schedule the newly discovered entry only when decoding resumes.
        if !includes_main && matches!(start, AnalysisStart::Resume(_)) {
            analyzer.add_runtime_main();
        }
        checkpoint.jump_tables.clone()
    } else {
        analyzer.add_runtime_main();
        None
    };
    if let AnalysisStart::Restore(checkpoint) = start {
        analyzer.report.paused = checkpoint.paused;
        analyzer.report.instruction_limit_reached = !checkpoint.paused;
    } else {
        analyzer.visit(options, scan.as_ref(), progress)?;
    }
    let mut saved = if keep_checkpoint && analyzer.report.is_partial() {
        Some(analyzer.checkpoint(options.syntax, scan.as_ref(), None))
    } else {
        None
    };
    progress(analyzer.progress(Phase::BuildingBlocks, limit), None)?;
    analyzer.build_blocks();
    let mut scan = scan.unwrap_or_default();
    let mut tables = Vec::new();
    if supports_jump_tables(image.mode) {
        progress(analyzer.progress(Phase::RecoveringJumpTables, limit), None)?;
        let (table_checkpoint, candidates) =
            analyzer.resolve_jump_tables(options, &mut scan, keep_checkpoint, progress)?;
        tables = candidates;
        if table_checkpoint.is_some() {
            saved = table_checkpoint;
        }
    }
    if !analyzer.paired_transfers.is_empty() {
        // A newly discovered case can enter at the JALR and bypass its AUIPC.
        // Confirm pairs after the case entries are known, then recheck the
        // switch guards against any direct edges the pairs introduced.
        analyzer.confirm_paired_transfers();
        analyzer.build_blocks();
        tables = analyzer.find_jump_tables(&scan);
    }
    if !image.arm64_code_pointers.is_empty() {
        let call_checkpoint = analyzer.resolve_indirect_calls(
            options,
            !matches!(start, AnalysisStart::Restore(_)),
            keep_checkpoint,
            &mut scan,
            tables,
            progress,
        )?;
        if call_checkpoint.is_some() {
            saved = call_checkpoint;
        }
    } else {
        analyzer.publish_jump_tables(&scan, tables);
    }
    progress(analyzer.progress(Phase::Finalizing, limit), None)?;
    if !image.mode.is_x86() {
        add_native_references(image.mode, &mut analyzer.report);
    }
    imports::resolve_thunks(image, &mut analyzer.report);
    if let Some(main) = &image.runtime_main {
        if analyzer
            .report
            .import_transfers
            .contains_key(&main.transfer)
            && analyzer
                .report
                .functions
                .get(&main.address)
                .is_some_and(|function| function.sources.contains(&FunctionSource::RuntimeMain))
        {
            analyzer.report.references.push(Reference {
                source: main.transfer,
                target: main.address,
                kind: ReferenceKind::Callback,
            });
        }
    }
    analyzer.report.references.sort_unstable();
    analyzer.report.references.dedup();
    Ok((analyzer.report, saved))
}

fn add_native_references(mode: Mode, report: &mut Analysis) {
    for block in report.blocks.values() {
        // A block entry can be reached with different register values.
        let mut references = MemoryReferences::new(mode);
        for instruction in report
            .instructions
            .range_mut(block.address..block.end)
            .map(|(_, instruction)| instruction)
        {
            if let Some(target) = references.target(instruction) {
                instruction.memory_target = Some(target);
                report.references.push(Reference {
                    source: instruction.address,
                    target,
                    kind: ReferenceKind::Memory,
                });
            }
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
    fn checkpoint(
        &self,
        syntax: Syntax,
        jump_tables: Option<&JumpTableScan>,
        next: Option<u64>,
    ) -> Checkpoint {
        let mut pending = self.pending.clone();
        if let Some(address) = next {
            pending.push_front(address);
        }
        Checkpoint {
            version: CHECKPOINT_VERSION,
            mode: self.image.mode,
            syntax,
            attempts: self.attempts,
            paused: self.report.paused,
            functions: self.report.functions.clone(),
            instructions: self.report.instructions.clone(),
            references: self.report.references.clone(),
            issues: self.report.issues.clone(),
            pending,
            gaps: self.gaps.clone(),
            leaders: self.leaders.clone(),
            paired_transfers: self.paired_transfers.clone(),
            jump_tables: jump_tables.cloned(),
        }
    }

    fn restore(&mut self, checkpoint: &Checkpoint, options: Options) -> Result<()> {
        checkpoint.validate_metadata(self.image.mode, options)?;

        let mut saved_seeds = checkpoint
            .functions
            .iter()
            .filter(|(_, function)| function.sources.iter().any(|source| source.is_image_seed()));
        ensure!(
            saved_seeds.clone().count() == self.report.functions.len()
                && saved_seeds.all(|(address, saved)| {
                    self.report.functions.get(address).is_some_and(|fresh| {
                        saved.name == fresh.name
                            && saved
                                .sources
                                .iter()
                                .filter(|&&source| source.is_image_seed())
                                .eq(fresh.sources.iter())
                    })
                }),
            "The binary's function seeds or debug symbols have changed"
        );

        let executable = |address| self.image.code_at(address).is_some();
        let mut previous_end = 0;
        for (&address, instruction) in &checkpoint.instructions {
            let end = address
                .checked_add(instruction.bytes.len() as u64)
                .ok_or_else(|| anyhow::anyhow!("Saved instruction at {address:#x} overflows"))?;
            ensure!(
                address == instruction.address
                    && address >= previous_end
                    && !instruction.bytes.is_empty()
                    && self
                        .image
                        .code_at(address)
                        .is_some_and(|bytes| bytes.starts_with(&instruction.bytes)),
                "The saved instruction at {address:#x} does not match the binary"
            );
            previous_end = end;
        }
        ensure!(
            checkpoint
                .leaders
                .iter()
                .chain(&checkpoint.pending)
                .copied()
                .all(executable)
                && checkpoint
                    .functions
                    .keys()
                    .all(|address| checkpoint.leaders.contains(address))
                && checkpoint.gaps.iter().all(|address| matches!(
                    checkpoint.issues.get(address),
                    Some(DecodeIssue::InvalidInstruction)
                ))
                && checkpoint
                    .issues
                    .iter()
                    .all(|(&address, issue)| executable(address)
                        && match issue {
                            DecodeIssue::Resynchronized { resume_at, .. } =>
                                *resume_at > address && executable(*resume_at),
                            _ => true,
                        })
                && checkpoint
                    .references
                    .iter()
                    .all(|reference| checkpoint.instructions.contains_key(&reference.source)),
            "The saved analysis contains invalid addresses"
        );
        ensure!(
            checkpoint.paired_transfers.iter().all(|(source, flow)| {
                checkpoint.instructions.contains_key(source)
                    && matches!(
                        flow,
                        Flow::Call { target: Some(_) } | Flow::Jump { target: Some(_) }
                    )
            }) && checkpoint.jump_tables.as_ref().is_none_or(|scan| {
                supports_jump_tables(self.image.mode)
                    && (1..=JUMP_TABLE_BATCH_LIMIT).contains(&scan.batches_started)
                    && scan.case_entries.iter().copied().all(executable)
                    && scan.arm64_case_origins.iter().all(|(target, origins)| {
                        self.image.mode == Mode::Arm64
                            && scan.case_entries.contains(target)
                            && !origins.is_empty()
                            && origins.iter().all(|source| {
                                checkpoint
                                    .instructions
                                    .get(source)
                                    .is_some_and(|instruction| {
                                        arm64_switches::branch_register(instruction).is_some()
                                    })
                            })
                    })
            }),
            "The saved analysis contains invalid control-flow state"
        );
        self.report.functions.clone_from(&checkpoint.functions);
        self.report
            .instructions
            .clone_from(&checkpoint.instructions);
        if self.image.mode == Mode::Arm64 {
            // This classification is derived from the image, so old checkpoints
            // can reuse decoded instructions without storing import contracts.
            self.report.non_returning_calls = self
                .report
                .instructions
                .values()
                .filter(|instruction| imports::call_does_not_return(self.image, instruction.flow))
                .map(|instruction| instruction.address)
                .collect();
        }
        self.report.references.clone_from(&checkpoint.references);
        self.report.issues.clone_from(&checkpoint.issues);
        self.pending.clone_from(&checkpoint.pending);
        self.gaps.clone_from(&checkpoint.gaps);
        self.leaders.clone_from(&checkpoint.leaders);
        self.paired_transfers
            .clone_from(&checkpoint.paired_transfers);
        self.attempts = checkpoint.attempts;
        Ok(())
    }

    fn progress(&self, phase: Phase, limit: usize) -> Progress {
        Progress {
            phase,
            decoded: self.report.instructions.len(),
            attempts: self.attempts,
            limit,
        }
    }

    fn resolve_jump_tables(
        &mut self,
        options: Options,
        scan: &mut JumpTableScan,
        keep_checkpoint: bool,
        progress: &mut Observer<'_>,
    ) -> Result<(Option<Checkpoint>, Vec<jump_table::Candidate>)> {
        let limit = options.max_instructions;
        let mut saved = None;
        let mut tables = self.find_jump_tables(scan);
        // Recover nested tables in batches. Recheck proof of dispatch bounds after
        // newly discovered blocks can introduce other entries into a dispatch.
        for _ in 0..JUMP_TABLE_BATCH_LIMIT {
            if scan.batches_started == JUMP_TABLE_BATCH_LIMIT
                || self.report.is_partial()
                || tables.is_empty()
            {
                break;
            }
            let mut changed = false;
            for candidate in &tables {
                changed |= scan.record_cases(self.image.mode, candidate);
                for &target in &candidate.table.case_targets {
                    self.add_branch(target);
                }
            }
            if self.pending.is_empty() {
                if self.image.mode != Mode::Arm64 || !changed {
                    break;
                }
                tables = self.find_jump_tables(scan);
                continue;
            }
            scan.batches_started += 1;
            self.visit(options, Some(scan), progress)?;
            if keep_checkpoint && self.report.is_partial() {
                saved = Some(self.checkpoint(options.syntax, Some(scan), None));
            }
            progress(self.progress(Phase::RecoveringJumpTables, limit), None)?;
            self.build_blocks();
            tables = self.find_jump_tables(scan);
        }
        Ok((saved, tables))
    }

    fn find_jump_tables(&self, scan: &JumpTableScan) -> Vec<jump_table::Candidate> {
        match self.image.mode {
            Mode::Arm64 => arm64_switches::find(
                self.image,
                &self.report,
                &scan.case_entries,
                &scan.arm64_case_origins,
            ),
            Mode::RiscV32 | Mode::RiscV64 => {
                riscv_switches::find(self.image, &self.report, &scan.case_entries)
            }
            Mode::X64 => jump_table::find(self.image, &self.report, &scan.case_entries),
            _ => Vec::new(),
        }
    }

    fn publish_jump_tables(
        &mut self,
        scan: &JumpTableScan,
        mut tables: Vec<jump_table::Candidate>,
    ) {
        if self.image.mode == Mode::Arm64 && !tables.is_empty() {
            let mut evidence = scan.clone();
            for candidate in &tables {
                evidence.record_cases(self.image.mode, candidate);
            }
            tables = arm64_switches::verify(
                self.image,
                &self.report,
                &evidence.case_entries,
                &evidence.arm64_case_origins,
                tables,
            );
        }
        let case_entries: BTreeSet<_> = scan
            .case_entries
            .iter()
            .copied()
            .chain(
                tables
                    .iter()
                    .flat_map(|candidate| candidate.table.case_targets.iter().copied()),
            )
            .collect();
        for candidate in tables {
            let guard = &self.report.blocks[&candidate.guard_block];
            let dispatch = &self.report.blocks[&candidate.dispatch];
            if case_entries
                .range((Excluded(guard.address), Excluded(guard.end)))
                .next()
                .is_some()
                || case_entries
                    .range(dispatch.address..dispatch.end)
                    .next()
                    .is_some()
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

    fn resolve_indirect_calls(
        &mut self,
        options: Options,
        may_decode: bool,
        keep_checkpoint: bool,
        scan: &mut JumpTableScan,
        mut tables: Vec<jump_table::Candidate>,
        progress: &mut Observer<'_>,
    ) -> Result<Option<Checkpoint>> {
        let limit = options.max_instructions;
        let mut saved = None;
        loop {
            progress(self.progress(Phase::RecoveringIndirectCalls, limit), None)?;
            let mut calls = indirect_calls::find(self.image, &self.report);
            if may_decode && !self.report.is_partial() {
                let old_functions = self.report.functions.len();
                for call in calls.values() {
                    let source = if call
                        .index
                        .is_some_and(|index| index.guarded_slots.is_none())
                    {
                        FunctionSource::IndirectCandidate
                    } else {
                        FunctionSource::IndirectCall
                    };
                    for &target in &call.targets {
                        self.add_function(target, source);
                    }
                }
                if !self.pending.is_empty() {
                    let active_scan = (scan.batches_started > 0).then_some(&*scan);
                    self.visit(options, active_scan, progress)?;
                    if keep_checkpoint && self.report.is_partial() {
                        saved = Some(self.checkpoint(options.syntax, active_scan, None));
                    }
                    self.build_blocks();
                    let (checkpoint, candidates) =
                        self.resolve_jump_tables(options, scan, keep_checkpoint, progress)?;
                    if checkpoint.is_some() {
                        saved = checkpoint;
                    }
                    tables = candidates;
                    continue;
                }
                if self.report.functions.len() != old_functions {
                    // A decoded block promoted to a function can no longer
                    // inherit an index guard from another entry.
                    tables = self.find_jump_tables(scan);
                    continue;
                }
            }
            self.publish_jump_tables(scan, tables);
            if !self.report.is_partial() {
                selector_ranges::annotate(self.image, &self.report, &mut calls);
            }
            for (&source, call) in &calls {
                self.reference(source, call.pointer_address, ReferenceKind::Memory);
                let kind = if call.index.is_some() {
                    ReferenceKind::CallCandidate
                } else {
                    ReferenceKind::Call
                };
                let reachable = call
                    .selector_range
                    .map_or(call.targets.as_slice(), |range| {
                        &call.targets[range.first as usize..=range.last as usize]
                    });
                for &target in reachable {
                    self.reference(source, target, kind);
                }
            }
            self.report.indirect_calls = calls;
            return Ok(saved);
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

    fn add_runtime_main(&mut self) {
        if let Some(main) = &self.image.runtime_main {
            self.add_function(main.address, FunctionSource::RuntimeMain);
            if let Some(function) = self.report.functions.get_mut(&main.address) {
                if function.name == format!("sub_{:x}", main.address) {
                    function.name = "main".into();
                }
            }
        }
    }

    fn add_branch(&mut self, address: u64) {
        if self.image.code_at(address).is_some() && self.leaders.insert(address) {
            self.pending.push_front(address);
        }
    }

    fn decoding_control(
        &self,
        options: Options,
        scan: Option<&JumpTableScan>,
        next: Option<u64>,
        progress: &mut Observer<'_>,
    ) -> Result<Control> {
        let state = self.progress(Phase::Decoding, options.max_instructions);
        let snapshot = || {
            let mut checkpoint = self.checkpoint(options.syntax, scan, next);
            checkpoint.paused = true;
            checkpoint
        };
        let has_work = next.is_some() || !self.pending.is_empty() || !self.gaps.is_empty();
        let available = has_work && state.attempts < state.limit;
        progress(
            state,
            available.then_some(&snapshot as CheckpointSnapshot<'_>),
        )
    }

    fn visit(
        &mut self,
        options: Options,
        scan: Option<&JumpTableScan>,
        progress: &mut Observer<'_>,
    ) -> Result<()> {
        let limit = options.max_instructions;
        let control = self.decoding_control(options, scan, None, progress)?;
        if control == Control::Pause
            && self.attempts < limit
            && (!self.pending.is_empty() || !self.gaps.is_empty())
        {
            self.report.paused = true;
            return Ok(());
        }
        let riscv = matches!(self.image.mode, Mode::RiscV32 | Mode::RiscV64);
        'work: while let Some(mut address) = self.next_address(options, scan, progress)? {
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
                    self.pending.push_front(address);
                    self.report.instruction_limit_reached = true;
                    break 'work;
                }
                if self.attempts > 0
                    && self.attempts % 512 == 0
                    && self.decoding_control(options, scan, Some(address), progress)?
                        == Control::Pause
                {
                    self.pending.push_front(address);
                    self.report.paused = true;
                    break 'work;
                }
                self.attempts += 1;
                let Ok(instruction) =
                    self.image
                        .decode_instruction(&mut self.decoder, bytes, address)
                else {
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
                        if imports::call_does_not_return(self.image, flow) {
                            self.report.non_returning_calls.insert(address);
                            break;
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
        Ok(())
    }

    fn next_address(
        &mut self,
        options: Options,
        scan: Option<&JumpTableScan>,
        progress: &mut Observer<'_>,
    ) -> Result<Option<u64>> {
        if let Some(address) = self.pending.pop_front() {
            return Ok(Some(address));
        }
        // Resolve normal branch targets before making any guesses. Otherwise a
        // guessed instruction could occupy bytes belonging to a real target.
        let mut checked = 0;
        while self.attempts < options.max_instructions && !self.gaps.is_empty() {
            if checked % 64 == 63
                && self.decoding_control(options, scan, None, progress)? == Control::Pause
            {
                self.report.paused = true;
                return Ok(None);
            }
            let gap = self.gaps.pop_front().unwrap();
            checked += 1;
            if let Some((resume_at, method)) = resync::find(self, gap) {
                self.report
                    .issues
                    .insert(gap, DecodeIssue::Resynchronized { resume_at, method });
                self.leaders.insert(resume_at);
                return Ok(Some(resume_at));
            }
        }
        self.report.instruction_limit_reached |= !self.gaps.is_empty();
        Ok(None)
    }

    fn build_blocks(&mut self) {
        self.report.blocks = build_blocks(
            self.image,
            &self.report.instructions,
            &self.leaders,
            &self.report.non_returning_calls,
        );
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
    non_returning_calls: &BTreeSet<u64>,
) -> BTreeMap<u64, Block> {
    let mut blocks = BTreeMap::new();
    let mut instructions = instructions.values().peekable();
    while let Some(first) = instructions.next() {
        let mut last = first;
        let mut instruction_count = 1;
        while last.flow.continues_block() && !non_returning_calls.contains(&last.address) {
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
            Flow::Next | Flow::Call { .. }
                if !non_returning_calls.contains(&last.address)
                    && image.code_at(fallthrough).is_some() =>
            {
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
