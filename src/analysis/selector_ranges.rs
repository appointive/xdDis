use super::{Analysis, CallerRange, EdgeKind, IndirectCall, SelectorRange, arm64_returns};
use crate::{
    decode::{
        Flow, PointerIndex, arm64_unsigned_guard,
        arm64_values::{ValueOp, value_op, word},
    },
    image::Image,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};

const TRACE_LIMIT: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Query {
    block: u64,
    before: u64,
    register: u8,
    bounds: SelectorRange,
}

#[derive(Default)]
struct Trace {
    values: Option<SelectorRange>,
    arguments: BTreeSet<Query>,
}

type Callers = BTreeMap<u64, Vec<(u64, u64)>>;

struct Bounds<'a, 'data> {
    image: &'a Image<'data>,
    report: &'a Analysis,
    incoming: BTreeMap<u64, Vec<(u64, EdgeKind)>>,
    callers: Callers,
    summaries: BTreeMap<u64, Option<BTreeSet<u32>>>,
}

pub(super) fn annotate(
    image: &Image<'_>,
    report: &Analysis,
    calls: &mut BTreeMap<u64, IndirectCall>,
) {
    if !calls.values().any(|call| {
        call.index.is_some_and(|index| {
            index.guarded_slots.is_none()
                && matches!(index.extension, PointerIndex::Uxtw | PointerIndex::Sxtw)
        })
    }) {
        return;
    }
    let mut bounds = Bounds {
        image,
        report,
        incoming: BTreeMap::new(),
        callers: BTreeMap::new(),
        summaries: BTreeMap::new(),
    };
    for block in report.blocks.values() {
        for edge in &block.successors {
            bounds
                .incoming
                .entry(edge.target)
                .or_default()
                .push((block.address, edge.kind));
        }
        for instruction in report.block_instructions(block) {
            if let Flow::Call {
                target: Some(target),
            } = instruction.flow
            {
                bounds
                    .callers
                    .entry(target)
                    .or_default()
                    .push((block.address, instruction.address));
            }
        }
    }
    for call in calls.values_mut() {
        let Some(index) = call.index.filter(|index| {
            index.guarded_slots.is_none()
                && matches!(index.extension, PointerIndex::Uxtw | PointerIndex::Sxtw)
        }) else {
            continue;
        };
        let Some((&block, section)) = report.blocks.range(..=index.load).next_back() else {
            continue;
        };
        if index.load >= section.end {
            continue;
        }
        let query = Query {
            block,
            before: index.load,
            register: index.register,
            bounds: SelectorRange::ALL,
        };
        let Some(trace) = bounds.trace(query, true) else {
            continue;
        };
        let fits = |range: SelectorRange| {
            (range.last as usize) < call.targets.len()
                && (index.extension == PointerIndex::Uxtw || range.last <= i32::MAX as u32)
        };
        if trace.arguments.is_empty() {
            call.selector_range = trace.values.filter(|&range| fits(range));
            continue;
        }
        // A direct call supplies a context, not a closed-world proof that the
        // dispatcher cannot also be reached with different arguments.
        let Some(root) = trace.arguments.iter().next().map(|arg| arg.block) else {
            continue;
        };
        if trace.arguments.iter().any(|arg| arg.block != root) {
            continue;
        }
        let sites = bounds.callers.get(&root).cloned().unwrap_or_default();
        for (block, source) in sites {
            let mut range = trace.values;
            let proven = trace.arguments.iter().all(|arg| {
                let query = Query {
                    block,
                    before: source,
                    ..*arg
                };
                let Some(trace) = bounds.trace(query, false) else {
                    return false;
                };
                merge_range(&mut range, trace.values);
                true
            });
            if let Some(range) = range.filter(|&range| proven && fits(range)) {
                call.caller_ranges.push(CallerRange { source, range });
            }
        }
    }
}

impl Bounds<'_, '_> {
    fn trace(&mut self, start: Query, allow_arguments: bool) -> Option<Trace> {
        let mut pending = vec![start];
        let mut seen = HashSet::new();
        let mut trace = Trace::default();
        'work: while let Some(mut query) = pending.pop() {
            if !seen.insert(query) {
                continue;
            }
            if seen.len() > TRACE_LIMIT {
                return None;
            }
            for (_, instruction) in self
                .report
                .instructions
                .range(query.block..query.before)
                .rev()
            {
                match value_op(instruction) {
                    ValueOp::Constant { dst, value } if dst == query.register => {
                        observe_value(&mut trace.values, query.bounds, value as u32);
                        continue 'work;
                    }
                    ValueOp::Copy { dst, src, .. } if dst == query.register => {
                        if src == 31 {
                            observe_value(&mut trace.values, query.bounds, 0);
                            continue 'work;
                        }
                        query.register = src;
                    }
                    op @ ValueOp::Clobber(_) if query.register == 0 => {
                        if let Flow::Call {
                            target: Some(target),
                        } = instruction.flow
                        {
                            let values = self.summaries.entry(target).or_insert_with(|| {
                                arm64_returns::values(self.image, self.report, target)
                            });
                            for &value in values.as_ref()? {
                                observe_value(&mut trace.values, query.bounds, value);
                            }
                            continue 'work;
                        }
                        if op.writes(query.register) {
                            return None;
                        }
                    }
                    op if op.writes(query.register) => return None,
                    _ => {}
                }
            }
            let function_entry = self.report.functions.contains_key(&query.block);
            if function_entry {
                if !allow_arguments || query.register >= 8 {
                    return None;
                }
                trace.arguments.insert(Query {
                    before: query.block,
                    ..query
                });
            }
            let incoming = self
                .incoming
                .get(&query.block)
                .map_or(&[][..], Vec::as_slice);
            if incoming.is_empty() && !function_entry {
                return None;
            }
            for &(block, edge) in incoming {
                if edge == EdgeKind::Recovery {
                    return None;
                }
                let predecessor = &self.report.blocks[&block];
                let mut tail = self.report.block_instructions(predecessor).rev();
                let restriction = match edge {
                    EdgeKind::Taken | EdgeKind::NotTaken => {
                        let branch = tail.next()?;
                        let taken = edge == EdgeKind::Taken;
                        let test = bit_guard(word(branch)?, query.register, taken);
                        test.or_else(|| {
                            let (reg, wide, count) =
                                arm64_unsigned_guard(tail.next()?, branch, taken)?;
                            (reg == query.register && !wide).then_some((0, count as i64 - 1))
                        })
                    }
                    _ => None,
                };
                if let Some(bounds) = restrict(query.bounds, restriction) {
                    pending.push(Query {
                        block,
                        before: predecessor.end,
                        bounds,
                        ..query
                    });
                }
            }
        }
        Some(trace)
    }
}

fn bit_guard(instruction: u32, register: u8, taken: bool) -> Option<(u32, i64)> {
    if instruction & 31 != u32::from(register) {
        return None;
    }
    let zero_test = taken ^ (instruction & 0x0100_0000 != 0);
    match instruction & 0xfe00_0000 {
        0x3400_0000 if zero_test => Some((0, 0)),
        0x3400_0000 => Some((1, i64::from(u32::MAX))),
        0x3600_0000 if (instruction >> 19) & 31 == 31 && zero_test => {
            Some((0, i64::from(i32::MAX)))
        }
        0x3600_0000 if (instruction >> 19) & 31 == 31 => Some((1 << 31, i64::from(u32::MAX))),
        _ => None,
    }
}

fn restrict(bounds: SelectorRange, restriction: Option<(u32, i64)>) -> Option<SelectorRange> {
    let Some((first, last)) = restriction else {
        return Some(bounds);
    };
    let first = first.max(bounds.first);
    let last = u32::try_from(last).ok()?.min(bounds.last);
    (first <= last).then_some(SelectorRange { first, last })
}

fn observe_value(result: &mut Option<SelectorRange>, restriction: SelectorRange, value: u32) {
    if restriction.first <= value && value <= restriction.last {
        merge_range(
            result,
            Some(SelectorRange {
                first: value,
                last: value,
            }),
        );
    }
}

fn merge_range(result: &mut Option<SelectorRange>, other: Option<SelectorRange>) {
    if let Some(other) = other {
        *result = Some(result.map_or(other, |old| SelectorRange {
            first: old.first.min(other.first),
            last: old.last.max(other.last),
        }));
    }
}
