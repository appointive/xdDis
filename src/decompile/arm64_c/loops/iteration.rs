use super::pointer_ends::PointerTest;
use super::{Counter, IrBlock, IrExit, targets};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub(super) struct Iteration<'a> {
    pub(super) header: u64,
    pub(super) follow: u64,
    pub(super) preheader: Option<&'a IrBlock>,
    pub(super) latch: &'a IrBlock,
    pub(super) test: LoopTest,
    // Topological order after removing the latch's back edge and exit.
    pub(super) order: Vec<&'a IrBlock>,
}

pub(super) enum LoopTest {
    Counted(Counter),
    Pointer(PointerTest),
}

impl LoopTest {
    pub(super) fn address(&self) -> u64 {
        match self {
            Self::Counted(counter) => counter.address,
            Self::Pointer(test) => test.address,
        }
    }

    pub(super) fn sets_flags(&self) -> bool {
        match self {
            Self::Counted(counter) => counter.flags,
            Self::Pointer(_) => true,
        }
    }
}

pub(super) fn predecessors(blocks: &[IrBlock]) -> BTreeMap<u64, Vec<&IrBlock>> {
    let mut incoming = BTreeMap::<u64, Vec<&IrBlock>>::new();
    for block in blocks {
        for target in targets(&block.terminator.exit).collect::<BTreeSet<_>>() {
            incoming.entry(target).or_default().push(block);
        }
    }
    incoming
}

pub(super) fn discover<'a>(
    blocks: &'a [IrBlock],
    entry: u64,
    incoming: &BTreeMap<u64, Vec<&'a IrBlock>>,
) -> Vec<Iteration<'a>> {
    let by_address: BTreeMap<_, _> = blocks.iter().map(|block| (block.address, block)).collect();
    let mut result = Vec::new();
    let mut budget = blocks.len().saturating_mul(16);
    for latch in blocks {
        let IrExit::Branch { taken, other, .. } = latch.terminator.exit else {
            continue;
        };
        if taken == other {
            continue;
        }
        for (header, follow, repeats_on_taken) in [(taken, other, true), (other, taken, false)] {
            if follow == latch.address {
                continue;
            };
            let Some(test) = Counter::discover(latch, repeats_on_taken)
                .map(LoopTest::Counted)
                .or_else(|| PointerTest::discover(latch, repeats_on_taken).map(LoopTest::Pointer))
            else {
                continue;
            };
            let pointer = matches!(test, LoopTest::Pointer(_));
            let preheader = match incoming.get(&header).map(Vec::as_slice) {
                Some([back]) if header == entry && pointer && back.address == latch.address => None,
                Some([first, second]) if header != entry && first.address == latch.address => {
                    Some(*second)
                }
                Some([first, second]) if header != entry && second.address == latch.address => {
                    Some(*first)
                }
                _ => continue,
            };
            if preheader.is_some_and(|block| {
                block.terminator.arm64_call.is_some()
                    || match block.terminator.exit {
                        IrExit::Jump { target } => target != header,
                        IrExit::Branch { taken, other, .. } => {
                            !pointer || taken == other || (taken != header && other != header)
                        }
                        _ => true,
                    }
            }) {
                continue;
            }
            if let Some(order) = order(
                header,
                latch.address,
                follow,
                entry,
                preheader.map(|block| block.address),
                &by_address,
                incoming,
                &mut budget,
            ) {
                result.push(Iteration {
                    header,
                    follow,
                    preheader,
                    latch,
                    test,
                    order,
                });
            }
            if budget == 0 {
                return result;
            }
        }
    }
    result
}

fn order<'a>(
    header: u64,
    latch: u64,
    follow: u64,
    entry: u64,
    preheader: Option<u64>,
    by_address: &BTreeMap<u64, &'a IrBlock>,
    incoming: &BTreeMap<u64, Vec<&'a IrBlock>>,
    budget: &mut usize,
) -> Option<Vec<&'a IrBlock>> {
    let mut members = BTreeSet::new();
    let mut pending = vec![header];
    while let Some(address) = pending.pop() {
        if !members.insert(address) {
            continue;
        }
        *budget = budget.checked_sub(1)?;
        if address == follow
            || (address == entry && address != header)
            || Some(address) == preheader
        {
            return None;
        }
        let block = by_address.get(&address)?;
        if block.recovered || block.terminator.arm64_call.is_some() {
            return None;
        }
        if address != latch {
            match block.terminator.exit {
                IrExit::Jump { .. } | IrExit::Branch { .. } => {
                    pending.extend(targets(&block.terminator.exit))
                }
                _ => return None,
            }
        }
    }
    if !members.contains(&latch) {
        return None;
    }
    let mut degrees = BTreeMap::new();
    for &address in &members {
        if address != header {
            let sources = incoming.get(&address)?;
            if sources
                .iter()
                .any(|source| !members.contains(&source.address))
            {
                return None;
            }
            degrees.insert(address, sources.len());
        }
    }
    let mut result = Vec::with_capacity(members.len());
    let mut ready = VecDeque::from([header]);
    while let Some(address) = ready.pop_front() {
        let block = by_address[&address];
        result.push(block);
        if address != latch {
            for target in targets(&block.terminator.exit).collect::<BTreeSet<_>>() {
                let degree = degrees.get_mut(&target)?;
                *degree = degree.checked_sub(1)?;
                if *degree == 0 {
                    ready.push_back(target);
                }
            }
        }
    }
    (result.len() == members.len() && result.last()?.address == latch).then_some(result)
}
