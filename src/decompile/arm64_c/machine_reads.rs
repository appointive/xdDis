use super::{Arm64Effect, Block, Exit, IrFunction, Printer, Register};
use crate::decompile::Arm64FloatEffect;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const READ_REGISTERS: &str = "__arm64_read_registers(";
const READ_FLAGS: &str = "nzcv = __arm64_read_nzcv();";
pub(super) const FLAGS: u128 = 1 << 64;

pub(super) fn float_bit(index: usize) -> u128 {
    1 << (32 + index)
}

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
            if abstract_frame
                && operation.arm64_stack_access.is_some()
                && matches!(operation.arm64_float, Some(Arm64FloatEffect::Load { .. }))
            {
                return Some(operation.address);
            }
            if matches!(
                operation.arm64_float,
                Some(
                    Arm64FloatEffect::Immediate { .. }
                        | Arm64FloatEffect::Unary {
                            operator: "fmov",
                            ..
                        }
                        | Arm64FloatEffect::FromInteger {
                            operator: "fmov",
                            ..
                        }
                )
            ) {
                return Some(operation.address);
            }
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
        track_live_in: bool,
    ) -> (u128, BTreeMap<u64, u128>) {
        let prune = !disposable.is_empty()
            || blocks.values().any(|block| {
                block
                    .body
                    .iter()
                    .any(|line| reads_machine(&line.text).is_some())
            });
        if !track_live_in && !prune {
            return (u128::MAX, BTreeMap::new());
        }
        let names = self
            .registers
            .widths
            .iter()
            .enumerate()
            .filter(|&(_, width)| *width != 0)
            .map(|(index, _)| (self.register_name(index), 1u128 << index))
            .chain((0..32).filter_map(|index| {
                self.floats
                    .storage(index)
                    .map(|(_, name)| (name, float_bit(index)))
            }))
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
                        let removable = effect.writes != 0
                            && line
                                .address
                                .is_some_and(|address| disposable.contains(&address));
                        (effect, removable)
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
                    (!lines.iter().any(|&(_, removable)| removable)).then_some(Effect {
                        reads: uses,
                        writes,
                    }),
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
        let live_out = |index: usize, live_in: &[u128]| {
            let (_, _, terminal, targets) = &effects[index];
            targets.iter().fold(*terminal, |live, target| {
                live | indexes.get(target).map_or(unknown, |&next| live_in[next])
            })
        };
        let mut pending: VecDeque<_> = (0..effects.len()).rev().collect();
        let mut queued = vec![true; effects.len()];
        while let Some(index) = pending.pop_front() {
            queued[index] = false;
            let after = live_out(index, &live_in);
            let (summary, lines, _, _) = &effects[index];
            // A dead update must not keep its inputs live in a predecessor.
            let bits = summary.map_or_else(
                || {
                    lines
                        .iter()
                        .rev()
                        .fold(after, |after, &(effect, removable)| {
                            if removable && effect.writes & after == 0 {
                                after
                            } else {
                                effect.apply(after)
                            }
                        })
                },
                |effect| effect.apply(after),
            );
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
                let &(effect, removable) = effects.next().unwrap();
                let retain = if let Some(args) = reads_machine(&line.text) {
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
                        live & effect.writes != 0
                    }
                } else {
                    !removable || effect.writes & live != 0
                };
                if retain {
                    live = effect.apply(live);
                }
                retain
            });
            block.body.reverse();
        }
        let entry_reads = if prune {
            indexes
                .get(&entry)
                .map_or(u128::MAX, |&index| live_in[index])
        } else {
            u128::MAX
        };
        let live_in = if track_live_in {
            indexes
                .into_iter()
                .map(|(address, index)| (address, live_in[index]))
                .collect()
        } else {
            BTreeMap::new()
        };
        (entry_reads, live_in)
    }
}

#[derive(Clone, Copy)]
struct Effect {
    reads: u128,
    writes: u128,
}

impl Effect {
    fn apply(self, after: u128) -> u128 {
        self.reads | (after & !self.writes)
    }
}

fn reads_machine(text: &str) -> Option<Option<&str>> {
    if text == READ_FLAGS
        || text.split_once(" = ").is_some_and(|(_, source)| {
            source.starts_with("__arm64_read_f16(")
                || source.starts_with("__arm64_read_q(")
                || source.starts_with("__arm64_read_f32(")
                || source.starts_with("__arm64_read_f64(")
                || source.starts_with("__arm64_read_v_bits(")
        })
    {
        return Some(None);
    }
    text.strip_prefix(READ_REGISTERS)
        .and_then(|text| text.strip_suffix(");"))
        .map(Some)
}

fn statement(text: &str, names: &BTreeMap<String, u128>, unknown: u128) -> Effect {
    if reads_machine(text).is_some() {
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

fn words(text: &str, names: &BTreeMap<String, u128>) -> u128 {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter_map(|word| names.get(word))
        .fold(0, |mask, bit| mask | bit)
}
