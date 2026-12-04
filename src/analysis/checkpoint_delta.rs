use super::{Checkpoint, DecodeIssue, Function, JumpTableScan, Reference};
use crate::decode::{Flow, Instruction};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    ops::Range,
};

/// Changes between consecutive checkpoints of the same analysis.
#[derive(Serialize, Deserialize)]
pub struct CheckpointDelta {
    attempts: usize,
    paused: bool,
    functions: MapDelta<Function>,
    instructions: MapDelta<Instruction>,
    issues: MapDelta<DecodeIssue>,
    references: ListDelta<Reference>,
    pending: ListDelta<u64>,
    gaps: ListDelta<u64>,
    leaders_added: Vec<u64>,
    leaders_removed: Vec<u64>,
    paired_transfers: ListDelta<(u64, Flow)>,
    jump_tables: Option<JumpTableScan>,
}

impl CheckpointDelta {
    pub fn between(previous: &Checkpoint, current: &Checkpoint) -> Option<Self> {
        if previous.version != current.version
            || previous.mode != current.mode
            || previous.syntax != current.syntax
            || previous.attempts > current.attempts
        {
            return None;
        }
        Some(Self {
            attempts: current.attempts,
            paused: current.paused,
            functions: MapDelta::between(&previous.functions, &current.functions),
            instructions: MapDelta::between(&previous.instructions, &current.instructions),
            issues: MapDelta::between(&previous.issues, &current.issues),
            references: ListDelta::between(previous.references.iter(), current.references.iter()),
            pending: ListDelta::between(previous.pending.iter(), current.pending.iter()),
            gaps: ListDelta::between(previous.gaps.iter(), current.gaps.iter()),
            leaders_added: current
                .leaders
                .difference(&previous.leaders)
                .copied()
                .collect(),
            leaders_removed: previous
                .leaders
                .difference(&current.leaders)
                .copied()
                .collect(),
            paired_transfers: ListDelta::between(
                previous.paired_transfers.iter(),
                current.paired_transfers.iter(),
            ),
            jump_tables: current.jump_tables.clone(),
        })
    }

    pub fn apply(self, checkpoint: &mut Checkpoint) -> Result<()> {
        ensure!(
            self.attempts >= checkpoint.attempts,
            "Invalid checkpoint delta order"
        );
        let references = self.references.range(checkpoint.references.len())?;
        let paired = self
            .paired_transfers
            .range(checkpoint.paired_transfers.len())?;
        let pending = self.pending.range(checkpoint.pending.len())?;
        let gaps = self.gaps.range(checkpoint.gaps.len())?;

        self.functions.apply(&mut checkpoint.functions);
        self.instructions.apply(&mut checkpoint.instructions);
        self.issues.apply(&mut checkpoint.issues);
        checkpoint
            .references
            .splice(references, self.references.values);
        checkpoint
            .paired_transfers
            .splice(paired, self.paired_transfers.values);
        self.pending.apply_queue(&mut checkpoint.pending, pending);
        self.gaps.apply_queue(&mut checkpoint.gaps, gaps);
        for address in self.leaders_removed {
            checkpoint.leaders.remove(&address);
        }
        checkpoint.leaders.extend(self.leaders_added);
        checkpoint.attempts = self.attempts;
        checkpoint.paused = self.paused;
        checkpoint.jump_tables = self.jump_tables;
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct MapDelta<T> {
    changed: Vec<(u64, T)>,
    removed: Vec<u64>,
}

impl<T: Clone + Eq> MapDelta<T> {
    fn between(previous: &BTreeMap<u64, T>, current: &BTreeMap<u64, T>) -> Self {
        let mut old = previous.iter().peekable();
        let mut changed = Vec::new();
        let mut removed = Vec::new();
        for (&address, value) in current {
            while let Some((&removed_address, _)) = old.next_if(|(key, _)| **key < address) {
                removed.push(removed_address);
            }
            if old
                .next_if(|(key, _)| **key == address)
                .is_none_or(|(_, old_value)| old_value != value)
            {
                changed.push((address, value.clone()));
            }
        }
        removed.extend(old.map(|(&address, _)| address));
        Self { changed, removed }
    }

    fn apply(self, map: &mut BTreeMap<u64, T>) {
        for address in self.removed {
            map.remove(&address);
        }
        map.extend(self.changed);
    }
}

#[derive(Serialize, Deserialize)]
struct ListDelta<T> {
    prefix: usize,
    suffix: usize,
    values: Vec<T>,
}

impl<T: Clone + Eq> ListDelta<T> {
    fn between<'a, I>(previous: I, current: I) -> Self
    where
        T: 'a,
        I: DoubleEndedIterator<Item = &'a T> + ExactSizeIterator + Clone,
    {
        let prefix = previous
            .clone()
            .zip(current.clone())
            .take_while(|(a, b)| a == b)
            .count();
        let suffix = previous.len().min(current.len()) - prefix;
        let suffix = previous
            .rev()
            .zip(current.clone().rev())
            .take(suffix)
            .take_while(|(a, b)| a == b)
            .count();
        let middle = current.len() - prefix - suffix;
        let values = current.skip(prefix).take(middle).cloned().collect();
        Self {
            prefix,
            suffix,
            values,
        }
    }

    fn range(&self, len: usize) -> Result<Range<usize>> {
        ensure!(
            self.prefix <= len && self.suffix <= len - self.prefix,
            "Invalid checkpoint delta range"
        );
        Ok(self.prefix..len - self.suffix)
    }

    fn apply_queue(self, queue: &mut VecDeque<T>, range: Range<usize>) {
        if range.start == 0 {
            drop(queue.drain(..range.end));
            for value in self.values.into_iter().rev() {
                queue.push_front(value);
            }
            return;
        }
        let mut suffix = queue.split_off(range.end);
        queue.truncate(range.start);
        queue.extend(self.values);
        queue.append(&mut suffix);
    }
}
