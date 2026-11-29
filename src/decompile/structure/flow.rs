use super::{Block, Exit, targets};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct FlowGraph<'a> {
    pub blocks: &'a BTreeMap<u64, Block>,
    redirects: BTreeMap<u64, u64>,
    exits: BTreeMap<u64, Exit>,
}

impl<'a> FlowGraph<'a> {
    pub fn new(
        blocks: &'a BTreeMap<u64, Block>,
        entry: u64,
        resume_points: &BTreeSet<u64>,
    ) -> Self {
        let protected: BTreeSet<_> = blocks
            .values()
            .filter(|block| matches!(block.exit, Exit::Switch(_)))
            .flat_map(|block| targets(&block.exit))
            .chain(resume_points.iter().copied())
            .chain([entry])
            .collect();
        let forwarders: BTreeMap<_, _> = blocks
            .iter()
            .filter_map(|(&address, block)| match block.exit {
                Exit::Goto(target) if block.body.is_empty() && !protected.contains(&address) => {
                    Some((address, target))
                }
                _ => None,
            })
            .collect();
        let redirects = resolve(&forwarders);
        let target = |address| redirects.get(&address).copied().unwrap_or(address);
        let mut exits = BTreeMap::new();
        for (&address, block) in blocks {
            if redirects.contains_key(&address) {
                continue;
            }
            let exit = match &block.exit {
                Exit::Goto(destination) if target(*destination) != *destination => {
                    Exit::Goto(target(*destination))
                }
                Exit::Branch {
                    condition,
                    taken,
                    other,
                } if target(*taken) != *taken || target(*other) != *other => Exit::Branch {
                    condition: condition.clone(),
                    taken: target(*taken),
                    other: target(*other),
                },
                _ => continue,
            };
            exits.insert(address, exit);
        }
        Self {
            blocks,
            redirects,
            exits,
        }
    }

    pub fn addresses(&self) -> impl Iterator<Item = u64> + '_ {
        self.blocks
            .keys()
            .copied()
            .filter(|address| !self.redirects.contains_key(address))
    }

    pub fn len(&self) -> usize {
        self.blocks.len() - self.redirects.len()
    }

    pub fn exit(&self, address: u64) -> &Exit {
        self.exits
            .get(&address)
            .unwrap_or(&self.blocks[&address].exit)
    }
}

fn resolve(forwarders: &BTreeMap<u64, u64>) -> BTreeMap<u64, u64> {
    let mut resolved: BTreeMap<u64, Option<u64>> = BTreeMap::new();
    for &start in forwarders.keys() {
        if resolved.contains_key(&start) {
            continue;
        }
        let mut path = Vec::new();
        let mut address = start;
        let destination = loop {
            if let Some(&destination) = resolved.get(&address) {
                break destination;
            }
            let Some(&next) = forwarders.get(&address) else {
                break Some(address);
            };
            // Keep cycles and any forwarding path into them in the original graph.
            resolved.insert(address, None);
            path.push(address);
            address = next;
        };
        if let Some(destination) = destination {
            for address in path {
                resolved.insert(address, Some(destination));
            }
        }
    }
    resolved
        .into_iter()
        .filter_map(|(address, target)| Some((address, target?)))
        .collect()
}
