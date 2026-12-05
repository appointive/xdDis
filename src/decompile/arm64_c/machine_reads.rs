use super::{Arm64Effect, Block, Exit, IrFunction, Line, Printer, Register};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const READ_REGISTERS: &str = "__arm64_read_registers(";
const READ_FLAGS: &str = "nzcv = __arm64_read_nzcv();";
const FLAGS: u64 = 1 << 32;

pub(super) fn disposable_assignments(ir: &IrFunction, abstract_frame: bool) -> BTreeSet<u64> {
    let has_call = ir.blocks.iter().any(|block| {
        block.terminator.arm64_call.is_some()
            || block.operations.iter().any(|op| op.arm64_call.is_some())
    });
    if !has_call {
        return BTreeSet::new();
    }
    ir.blocks
        .iter()
        .flat_map(|block| &block.operations)
        .filter_map(|operation| {
            let Some(Arm64Effect::Compute {
                destination: Register::General { index },
                operator,
                sets_flags: false,
                ..
            }) = &operation.arm64_effect
            else {
                return None;
            };
            (*index < 29 && abstract_frame || *index < 8 && *operator == "const")
                .then_some(operation.address)
        })
        .collect()
}

impl Printer<'_> {
    /// Omit register refreshes whose values are overwritten or never read
    /// before the next return. Track successor uses as well as local ones.
    pub(super) fn prune_machine_reads(
        &self,
        blocks: &mut BTreeMap<u64, Block>,
        disposable: &BTreeSet<u64>,
        entry: u64,
    ) -> u64 {
        if disposable.is_empty()
            && !blocks
                .values()
                .any(|block| block.body.iter().any(|line| reads_machine(line).is_some()))
        {
            return u64::MAX;
        }
        let names = self
            .registers
            .widths
            .iter()
            .enumerate()
            .filter(|&(_, width)| *width != 0)
            .map(|(index, _)| (self.register_name(index), 1u64 << index))
            .chain(std::iter::once(("nzcv".into(), FLAGS)))
            .collect::<BTreeMap<_, _>>();
        let unknown = names.values().fold(0, |mask, bit| mask | bit);
        let effects: Vec<_> = blocks
            .values()
            .map(|block| {
                let (mut uses, mut writes) = (0, 0);
                let lines = block
                    .body
                    .iter()
                    .map(|line| {
                        let effect = statement(&line.text, &names, unknown);
                        uses |= effect.reads & !writes;
                        writes |= effect.writes;
                        effect
                    })
                    .collect::<Vec<_>>();
                let (terminal, targets) = match &block.exit {
                    Exit::Branch {
                        condition,
                        taken,
                        other,
                    } => (words(condition, &names), vec![*taken, *other]),
                    Exit::Goto(target) => (0, vec![*target]),
                    Exit::Switch(switch) => (
                        words(&switch.selector, &names),
                        switch
                            .arms
                            .iter()
                            .map(|arm| arm.target)
                            .chain(std::iter::once(switch.default))
                            .collect(),
                    ),
                    Exit::Return(value) => (words(value, &names), Vec::new()),
                    Exit::Stop(_) | Exit::DecodeGap { .. } => (unknown, Vec::new()),
                };
                (
                    Effect {
                        reads: uses,
                        writes,
                    },
                    lines,
                    terminal,
                    targets,
                )
            })
            .collect();
        let indexes: BTreeMap<_, _> = blocks
            .keys()
            .enumerate()
            .map(|(index, &address)| (address, index))
            .collect();
        let mut predecessors = vec![Vec::new(); effects.len()];
        for (index, (_, _, _, targets)) in effects.iter().enumerate() {
            for target in targets {
                if let Some(&next) = indexes.get(target) {
                    predecessors[next].push(index);
                }
            }
        }
        let mut live_in = vec![0; effects.len()];
        let live_out = |index: usize, live_in: &[u64]| {
            let (_, _, terminal, targets) = &effects[index];
            targets.iter().fold(*terminal, |live, target| {
                live | indexes.get(target).map_or(unknown, |&next| live_in[next])
            })
        };
        let mut pending: VecDeque<_> = (0..effects.len()).rev().collect();
        let mut queued = vec![true; effects.len()];
        while let Some(index) = pending.pop_front() {
            queued[index] = false;
            let bits = effects[index].0.apply(live_out(index, &live_in));
            if bits != live_in[index] {
                live_in[index] = bits;
                for &prior in &predecessors[index] {
                    if !queued[prior] {
                        queued[prior] = true;
                        pending.push_back(prior);
                    }
                }
            }
        }
        for (index, block) in blocks.values_mut().enumerate() {
            let mut live = live_out(index, &live_in);
            let mut effects = effects[index].1.iter().rev();
            block.body.reverse();
            block.body.retain_mut(|line| {
                let effect = effects.next().unwrap();
                let retain = if let Some(args) = reads_machine(line) {
                    if let Some(args) = args {
                        let pieces: Vec<_> = args.split(", ").collect();
                        let wanted = pieces
                            .chunks_exact(2)
                            .filter_map(|pair| {
                                let name = pair[1].strip_prefix('&')?;
                                names
                                    .get(name)
                                    .is_some_and(|bit| live & bit != 0)
                                    .then(|| pair.join(", "))
                            })
                            .collect::<Vec<_>>();
                        if wanted.is_empty() {
                            false
                        } else {
                            line.text = format!("{READ_REGISTERS}{});", wanted.join(", "));
                            true
                        }
                    } else {
                        live & FLAGS != 0
                    }
                } else {
                    // This is a pure assignment to a register whose value
                    // is no longer read by the C view.
                    !(effect.writes != 0
                        && effect.writes & live == 0
                        && line
                            .address
                            .is_some_and(|address| disposable.contains(&address)))
                };
                if retain {
                    live = effect.apply(live);
                }
                retain
            });
            block.body.reverse();
        }
        indexes
            .get(&entry)
            .map_or(u64::MAX, |&index| live_in[index])
    }
}

#[derive(Clone, Copy)]
struct Effect {
    reads: u64,
    writes: u64,
}

impl Effect {
    fn apply(self, after: u64) -> u64 {
        self.reads | (after & !self.writes)
    }
}

fn reads_machine(line: &Line) -> Option<Option<&str>> {
    if line.text == READ_FLAGS {
        return Some(None);
    }
    line.text
        .strip_prefix(READ_REGISTERS)
        .and_then(|text| text.strip_suffix(");"))
        .map(Some)
}

fn statement(text: &str, names: &BTreeMap<String, u64>, unknown: u64) -> Effect {
    if text.starts_with(READ_REGISTERS) || text == READ_FLAGS {
        return Effect {
            reads: 0,
            writes: words(text, names),
        };
    }
    if text.starts_with("__call") || text.starts_with("__asm(") {
        return Effect {
            reads: unknown,
            writes: 0,
        };
    }
    if let Some((destination, source)) = text.split_once(" = ") {
        if let Some(&writes) = names.get(destination) {
            return Effect {
                reads: words(source, names),
                writes,
            };
        }
    }
    Effect {
        reads: words(text, names),
        writes: 0,
    }
}

fn words(text: &str, names: &BTreeMap<String, u64>) -> u64 {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter_map(|word| names.get(word))
        .fold(0, |mask, bit| mask | bit)
}
