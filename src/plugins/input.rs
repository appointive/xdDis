use super::{API_VERSION, Analysis, Flow, Mode};
use crate::{
    analysis::{Block, Reference},
    decode::Instruction,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;

const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_INSTRUCTIONS: usize = 8192;
const MAX_REFERENCES: usize = 32768;

pub struct PluginInput {
    pub(super) json: Vec<u8>,
    pub(super) instructions: Vec<(u64, Flow)>,
}

#[derive(Serialize)]
struct FunctionSnapshot<'a> {
    api_version: u32,
    architecture: Mode,
    entry: u64,
    name: &'a str,
    analysis_is_partial: bool,
    blocks: Vec<&'a Block>,
    instructions: Vec<&'a Instruction>,
    references: Vec<&'a Reference>,
}

impl PluginInput {
    pub fn for_function(report: &Analysis, architecture: Mode, entry: u64) -> Result<Self> {
        let function = report
            .functions
            .get(&entry)
            .context("Select an analyzed function.")?;
        let blocks = report.reachable_blocks(entry);
        ensure!(
            !blocks.is_empty(),
            "The selected function has no decoded blocks."
        );
        let blocks: Vec<_> = blocks
            .iter()
            .map(|address| &report.blocks[address])
            .collect();
        let instructions: Vec<_> = blocks
            .iter()
            .flat_map(|block| report.block_instructions(block))
            .take(MAX_INSTRUCTIONS + 1)
            .collect();
        ensure!(
            instructions.len() <= MAX_INSTRUCTIONS,
            "Plugin input is limited to {MAX_INSTRUCTIONS} instructions per function."
        );
        let indexed: Vec<_> = instructions
            .iter()
            .map(|instruction| (instruction.address, instruction.flow))
            .collect();
        let references: Vec<_> = report
            .references
            .iter()
            .filter(|reference| {
                reference.target == entry
                    || indexed
                        .binary_search_by_key(&reference.source, |&(address, _)| address)
                        .is_ok()
            })
            .take(MAX_REFERENCES + 1)
            .collect();
        ensure!(
            references.len() <= MAX_REFERENCES,
            "Plugin input is limited to {MAX_REFERENCES} references per function."
        );
        let json = serde_json::to_vec(&FunctionSnapshot {
            api_version: API_VERSION,
            architecture,
            entry,
            name: &function.name,
            analysis_is_partial: report.instruction_limit_reached,
            blocks,
            instructions,
            references,
        })?;
        ensure!(
            json.len() <= MAX_INPUT_BYTES,
            "Plugin input is limited to 4 MiB per function."
        );
        Ok(Self {
            json,
            instructions: indexed,
        })
    }

    pub(super) fn contains(&self, address: u64) -> bool {
        self.instructions
            .binary_search_by_key(&address, |&(address, _)| address)
            .is_ok()
    }
}
