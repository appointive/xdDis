use super::{Exit, FlowGraph, targets};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct NaturalLoop {
    pub header: u64,
    pub exits: Vec<u64>,
    pub members: BTreeSet<u64>,
    pub preheader: Option<u64>,
    pub latch: Option<u64>,
}

#[derive(Clone, Copy)]
pub(super) struct RotatedLoop {
    pub body: u64,
    pub test: u64,
    pub follow: u64,
}

pub(super) fn rotated_loops(graph: &FlowGraph<'_>, entry: u64) -> BTreeMap<u64, RotatedLoop> {
    let mut incoming = BTreeMap::<u64, BTreeSet<u64>>::new();
    for address in graph.addresses() {
        for target in targets(graph.exit(address)) {
            incoming.entry(target).or_default().insert(address);
        }
    }
    let mut loops = BTreeMap::new();
    for body in graph.addresses() {
        let Exit::Goto(test) = *graph.exit(body) else {
            continue;
        };
        if test == body || !graph.blocks.contains_key(&test) {
            continue;
        }
        let Exit::Branch { taken, other, .. } = *graph.exit(test) else {
            continue;
        };
        let follow = if taken == body {
            other
        } else if other == body {
            taken
        } else {
            continue;
        };
        if follow == body
            || follow == test
            || graph.blocks[&body].body.len() + graph.blocks[&test].body.len() > 32
        {
            continue;
        }
        let externally_reachable = |address, peer| {
            address == entry
                || incoming
                    .get(&address)
                    .is_some_and(|sources| sources.iter().any(|&source| source != peer))
        };
        if externally_reachable(body, test) && externally_reachable(test, body) {
            let candidate = RotatedLoop { body, test, follow };
            loops.insert(body, candidate);
            loops.insert(test, candidate);
        }
    }
    loops
}

pub(super) fn discover(graph: &FlowGraph<'_>, entry: u64) -> BTreeMap<u64, NaturalLoop> {
    let successors: BTreeMap<_, Vec<_>> = graph
        .addresses()
        .map(|address| (address, targets(graph.exit(address)).collect()))
        .collect();
    if !successors
        .iter()
        .any(|(&source, targets)| targets.iter().any(|&target| target <= source))
    {
        return BTreeMap::new();
    }
    let mut predecessors = BTreeMap::<u64, Vec<u64>>::new();
    for (&source, targets) in &successors {
        for &target in targets {
            if successors.contains_key(&target) {
                predecessors.entry(target).or_default().push(source);
            }
        }
    }

    // A back edge of a natural loop always leads to an ancestor in a DFS.
    let mut back_edges = BTreeMap::<u64, Vec<u64>>::new();
    let mut visited = BTreeSet::from([entry]);
    let mut active = visited.clone();
    let mut stack = vec![(entry, 0)];
    while let Some((address, cursor)) = stack.last_mut() {
        if let Some(&next) = successors[address].get(*cursor) {
            *cursor += 1;
            if active.contains(&next) {
                back_edges.entry(next).or_default().push(*address);
            } else if successors.contains_key(&next) && visited.insert(next) {
                active.insert(next);
                stack.push((next, 0));
            }
        } else {
            active.remove(address);
            stack.pop();
        }
    }

    let mut loops = BTreeMap::new();
    // Bound repeated scans of overlapping loop candidates in large functions.
    let mut budget =
        (graph.len() + predecessors.values().map(Vec::len).sum::<usize>()).saturating_mul(16);
    'candidate: for (header, mut pending) in back_edges {
        let mut members = BTreeSet::from([header]);
        while let Some(node) = pending.pop() {
            let Some(remaining) = budget.checked_sub(1) else {
                return loops;
            };
            budget = remaining;
            if members.insert(node) {
                // The reverse walk stops at the header. Reaching the entry
                // any other way proves that a loop edge bypasses the header.
                if node == entry {
                    continue 'candidate;
                }
                if let Some(sources) = predecessors.get(&node) {
                    pending.extend_from_slice(sources);
                }
            }
        }

        let mut exits = BTreeSet::new();
        for &node in &members {
            // A C break inside a switch would bind to the switch.
            if matches!(graph.exit(node), Exit::Switch(_)) {
                continue 'candidate;
            }
            for &target in &successors[&node] {
                if !members.contains(&target) {
                    exits.insert(target);
                }
            }
        }
        if !exits.is_empty() {
            let sources = predecessors.get(&header).map_or(&[][..], Vec::as_slice);
            let unique_source = |inside| {
                let mut sources = sources
                    .iter()
                    .copied()
                    .filter(|source| members.contains(source) == inside);
                let first = sources.next()?;
                sources.all(|source| source == first).then_some(first)
            };
            loops.insert(
                header,
                NaturalLoop {
                    header,
                    exits: exits.into_iter().collect(),
                    preheader: unique_source(false),
                    latch: unique_source(true),
                    members,
                },
            );
        }
    }
    loops
}
