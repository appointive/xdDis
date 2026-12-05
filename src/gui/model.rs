use super::{annotations::AnnotationState, recovery::Recovery, session::Session};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::PathBuf,
    sync::{Arc, RwLock},
};
use xddis::analysis::{
    self, Analysis, AnalysisStart, Checkpoint, CheckpointSnapshot, Control, DecodeIssue, Options,
    Reference,
};
use xddis::debug::DebugSymbols;
use xddis::image::{Format, Image, Mode};
use xddis::search::SearchIndex;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    pub function: u64,
    pub address: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LoadProgress {
    ReadingBinary,
    LoadingSymbols,
    Analyzing(analysis::Progress),
    Indexing,
}

pub enum LoadCheckpoint {
    Restore(Arc<Checkpoint>),
    Resume(Arc<Checkpoint>),
    Recover(Arc<Checkpoint>),
}

#[derive(Debug)]
pub struct BinaryMismatch;

impl std::fmt::Display for BinaryMismatch {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("The binary differs from the one saved in this workspace.")
    }
}

impl std::error::Error for BinaryMismatch {}

pub struct LoadRequest {
    pub path: PathBuf,
    pub symbols: Option<PathBuf>,
    pub mode: Option<Mode>,
    pub expected: Option<[u8; 32]>,
    pub instruction_limit: usize,
    pub checkpoint: Option<LoadCheckpoint>,
}

pub struct Workspace {
    pub annotations: RwLock<AnnotationState>,
    pub path: PathBuf,
    pub fingerprint: [u8; 32],
    pub symbol_path: Option<PathBuf>,
    pub format: Format,
    pub mode: Mode,
    pub universal_modes: Vec<Mode>,
    pub entry: Option<u64>,
    pub warnings: Vec<String>,
    pub report: Analysis,
    pub instruction_limit: usize,
    pub checkpoint: Option<Arc<Checkpoint>>,
    pub debug_symbols: Option<DebugSymbols>,
    pub search: SearchIndex,
    function_search: Vec<(u64, String)>,
    block_owners: BTreeMap<u64, u64>,
    references_by_source: Vec<usize>,
}

impl Workspace {
    pub fn load(
        request: LoadRequest,
        recovery: Option<Recovery>,
        mut progress: impl FnMut(LoadProgress) -> Result<Control>,
    ) -> Result<Self> {
        let LoadRequest {
            path,
            symbols: explicit,
            mode,
            expected,
            instruction_limit,
            checkpoint,
        } = request;
        progress(LoadProgress::ReadingBinary)?;
        let path = std::path::absolute(path).context("Could not resolve the binary path")?;
        let bytes = std::fs::read(&path).context("Could not read the file")?;
        let fingerprint = *blake3::hash(&bytes).as_bytes();
        if expected.is_some_and(|expected| expected != fingerprint) {
            return Err(BinaryMismatch.into());
        }
        let explicit = explicit.map(std::path::absolute).transpose()?;
        let mut image = Image::parse_as(&bytes, mode).context("Could not load the binary")?;
        let universal_modes = Image::universal_modes(&bytes)?;
        progress(LoadProgress::LoadingSymbols)?;
        let symbols =
            match DebugSymbols::load_for_mode(&path, &bytes, explicit.as_deref(), image.mode) {
                Ok(symbols) => symbols,
                Err(error) if explicit.is_none() => {
                    image.warnings.push(format!("{error:#}"));
                    None
                }
                Err(error) => return Err(error),
            };
        if let Some(symbols) = &symbols {
            symbols.apply(&mut image);
        }
        let mut record = recovery.map(|recovery| {
            let identity = Session::for_binary(
                path.clone(),
                fingerprint,
                image.mode,
                explicit.clone(),
                instruction_limit,
            );
            recovery.record(identity, image.default_start())
        });
        let mut workspace = Self::analyze_image(
            path,
            image,
            symbols,
            universal_modes,
            instruction_limit,
            checkpoint.as_ref(),
            |state, snapshot| {
                let control = progress(state)?;
                if let (
                    Control::Continue,
                    LoadProgress::Analyzing(state),
                    Some(record),
                    Some(capture),
                ) = (control, state, &mut record, snapshot)
                {
                    record(state, capture);
                }
                Ok(control)
            },
        )?;
        workspace.fingerprint = fingerprint;
        workspace.symbol_path = explicit;
        Ok(workspace)
    }

    #[cfg(test)]
    pub(super) fn from_image(path: PathBuf, image: Image<'_>) -> Result<Self> {
        Self::analyze_image(
            path,
            image,
            None,
            Vec::new(),
            analysis::DEFAULT_INSTRUCTION_LIMIT,
            None,
            |_, _| Ok(Control::Continue),
        )
    }

    fn analyze_image(
        path: PathBuf,
        mut image: Image<'_>,
        debug_symbols: Option<DebugSymbols>,
        universal_modes: Vec<Mode>,
        instruction_limit: usize,
        checkpoint: Option<&LoadCheckpoint>,
        mut progress: impl FnMut(LoadProgress, Option<CheckpointSnapshot<'_>>) -> Result<Control>,
    ) -> Result<Self> {
        let options = Options {
            max_instructions: instruction_limit,
            ..Options::default()
        };
        let mut analyze = |start| {
            analysis::analyze_with_checkpoints(&image, &[], options, start, |state, snapshot| {
                progress(LoadProgress::Analyzing(state), snapshot)
            })
        };
        let start = match checkpoint {
            Some(LoadCheckpoint::Restore(checkpoint)) => AnalysisStart::Restore(checkpoint),
            Some(LoadCheckpoint::Resume(checkpoint) | LoadCheckpoint::Recover(checkpoint)) => {
                AnalysisStart::Resume(checkpoint)
            }
            None => AnalysisStart::Fresh,
        };
        let (report, checkpoint) = match analyze(start) {
            Err(error)
                if error.is::<analysis::InvalidCheckpoint>()
                    && !matches!(checkpoint, Some(LoadCheckpoint::Recover(_))) =>
            {
                let result =
                    analyze(AnalysisStart::Fresh).context("Could not rebuild the analysis")?;
                image
                    .warnings
                    .push(format!("{error}. Analysis was rebuilt."));
                result
            }
            result => result.context("Could not analyze the binary")?,
        };
        progress(LoadProgress::Indexing, None)?;
        let function_search = report
            .functions
            .iter()
            .map(|(&address, function)| {
                (
                    address,
                    format!("{address:#x} {}", function.name.to_lowercase()),
                )
            })
            .collect();
        let block_owners = block_owners(&report);
        let mut references_by_source: Vec<_> = (0..report.references.len()).collect();
        references_by_source.sort_unstable_by_key(|&index| {
            let reference = &report.references[index];
            (reference.source, reference.target, reference.kind)
        });
        Ok(Self {
            annotations: RwLock::default(),
            path,
            fingerprint: [0; 32],
            symbol_path: None,
            format: image.format,
            mode: image.mode,
            universal_modes,
            entry: image.entry,
            search: SearchIndex::new(&image),
            warnings: image.warnings,
            report,
            instruction_limit,
            checkpoint: checkpoint.map(Arc::new),
            debug_symbols,
            function_search,
            block_owners,
            references_by_source,
        })
    }

    pub fn filtered_functions(&self, filter: &str) -> Vec<u64> {
        self.matching_functions(filter, usize::MAX)
    }

    pub fn function_name(&self, address: u64) -> Option<Cow<'_, str>> {
        if let Some(name) = self
            .annotations
            .read()
            .unwrap()
            .data
            .functions
            .get(&address)
        {
            return Some(Cow::Owned(name.clone()));
        }
        self.report
            .functions
            .get(&address)
            .map(|function| Cow::Borrowed(function.name.as_str()))
    }

    pub fn target_name(&self, address: u64) -> Option<Cow<'_, str>> {
        self.function_name(address).or_else(|| {
            self.report
                .import_slots
                .get(&address)
                .map(|import| Cow::Owned(import.display_name()))
        })
    }

    pub fn comment(&self, address: u64) -> Option<String> {
        self.annotations
            .read()
            .unwrap()
            .data
            .comments
            .get(&address)
            .cloned()
    }

    pub fn matching_functions(&self, filter: &str, limit: usize) -> Vec<u64> {
        let filter = filter.trim().to_lowercase();
        let annotations = self.annotations.read().unwrap();
        self.function_search
            .iter()
            .filter(|(address, searchable)| {
                searchable.contains(&filter)
                    || annotations
                        .data
                        .functions
                        .get(address)
                        .is_some_and(|name| name.to_ascii_lowercase().contains(&filter))
            })
            .take(limit)
            .map(|(address, _)| *address)
            .collect()
    }

    pub fn initial_function(&self) -> Option<u64> {
        self.entry
            .filter(|address| self.report.blocks.contains_key(address))
            .or_else(|| {
                let symbols = self.debug_symbols.as_ref()?;
                self.report.functions.keys().copied().find(|address| {
                    symbols.function(*address).is_some() && self.report.blocks.contains_key(address)
                })
            })
            .or_else(|| {
                self.report
                    .functions
                    .keys()
                    .copied()
                    .find(|address| self.report.blocks.contains_key(address))
            })
            .or_else(|| self.report.functions.keys().next().copied())
    }

    pub fn location(&self, address: u64, current: Option<&FunctionView>) -> Option<Location> {
        if self.report.functions.contains_key(&address) {
            return Some(Location {
                function: address,
                address,
            });
        }
        if !self.report.instructions.contains_key(&address)
            && !self.report.blocks.contains_key(&address)
        {
            return None;
        }
        let (block, _) = self.report.blocks.range(..=address).next_back()?;
        let function = match current {
            Some(view) if view.blocks.contains(block) => view.entry,
            _ => *self.block_owners.get(block)?,
        };
        Some(Location { function, address })
    }

    pub fn references_from_instruction(&self, address: u64) -> &[usize] {
        let indices = &self.references_by_source;
        let source = |index: usize| self.report.references[index].source;
        let start = indices.partition_point(|&index| source(index) < address);
        let end = indices.partition_point(|&index| source(index) <= address);
        &indices[start..end]
    }

    fn references_from_range(&self, start: u64, end: u64) -> &[usize] {
        let indices = &self.references_by_source;
        let source = |index: usize| self.report.references[index].source;
        let first = indices.partition_point(|&index| source(index) < start);
        let last = indices.partition_point(|&index| source(index) < end);
        &indices[first..last]
    }

    pub fn reference(&self, index: usize) -> &Reference {
        &self.report.references[index]
    }
}

fn block_owners(report: &Analysis) -> BTreeMap<u64, u64> {
    // Traverse all function entries together so an interior address has a
    // deterministic destination even when several functions share a tail.
    let mut owners: BTreeMap<_, _> = report
        .functions
        .keys()
        .copied()
        .filter(|address| report.blocks.contains_key(address))
        .map(|entry| (entry, entry))
        .collect();
    let mut queue: VecDeque<_> = owners.keys().copied().collect();
    while let Some(address) = queue.pop_front() {
        let owner = owners[&address];
        for edge in &report.blocks[&address].successors {
            if report.blocks.contains_key(&edge.target) {
                if let std::collections::btree_map::Entry::Vacant(entry) = owners.entry(edge.target)
                {
                    entry.insert(owner);
                    queue.push_back(edge.target);
                }
            }
        }
    }
    owners
}

#[derive(Clone, Copy)]
pub enum DisasmRow {
    Block(u64),
    Instruction(u64),
}

impl DisasmRow {
    pub fn address(self) -> u64 {
        match self {
            Self::Block(address) | Self::Instruction(address) => address,
        }
    }
}

pub struct FunctionView {
    pub entry: u64,
    pub blocks: BTreeSet<u64>,
    pub rows: Vec<DisasmRow>,
    pub outgoing: Vec<usize>,
    pub resume_sources: BTreeMap<u64, Vec<Location>>,
}

impl FunctionView {
    pub fn new(workspace: &Workspace, entry: u64) -> Self {
        let blocks = workspace.report.listing_blocks(entry);
        let mut rows = Vec::new();
        let mut outgoing = Vec::new();
        let mut resume_sources = BTreeMap::<u64, Vec<Location>>::new();
        for &address in &blocks {
            let block = &workspace.report.blocks[&address];
            rows.push(DisasmRow::Block(address));
            rows.extend(
                workspace
                    .report
                    .block_instructions(block)
                    .map(|instruction| DisasmRow::Instruction(instruction.address)),
            );
            outgoing.extend_from_slice(workspace.references_from_range(address, block.end));
            if let Some(&DecodeIssue::Resynchronized { resume_at, .. }) =
                workspace.report.issues.get(&address)
            {
                resume_sources.entry(resume_at).or_default().push(Location {
                    function: entry,
                    address,
                });
            }
        }
        Self {
            entry,
            blocks,
            rows,
            outgoing,
            resume_sources,
        }
    }

    pub fn reveal_row(&self, address: u64) -> usize {
        self.rows.partition_point(|row| row.address() < address)
    }
}
