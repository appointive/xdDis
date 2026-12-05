use super::{Analysis, CallTableIndex, EdgeKind, IndirectCall};
use crate::{
    decode::{AddressOrigin, Arm64AddressTracker, Flow, PointerIndex, arm64_unsigned_guard},
    image::Image,
};
use std::collections::{BTreeMap, btree_map::Entry};

const MAX_SLOTS: usize = 4096;

pub(super) fn find(image: &Image<'_>, report: &Analysis) -> BTreeMap<u64, IndirectCall> {
    let mut incoming = BTreeMap::new();
    for block in report.blocks.values() {
        for edge in &block.successors {
            match incoming.entry(edge.target) {
                Entry::Vacant(slot) => {
                    slot.insert(Some((block.address, edge.kind)));
                }
                Entry::Occupied(mut slot) => {
                    slot.insert(None);
                }
            }
        }
    }

    let mut calls = BTreeMap::new();
    for block in report.blocks.values() {
        if !report
            .block_instructions(block)
            .any(|instruction| instruction.flow == (Flow::Call { target: None }))
        {
            continue;
        }
        let mut tracker = Arm64AddressTracker::default();
        for instruction in report.block_instructions(block) {
            let origin = tracker.observe_transfer(instruction);
            if instruction.flow != (Flow::Call { target: None }) {
                continue;
            }
            let call = match origin {
                Some(AddressOrigin::Load(slot)) => {
                    let Some(&target) = image.arm64_code_pointers.get(&slot) else {
                        continue;
                    };
                    IndirectCall {
                        pointer_address: slot,
                        index: None,
                        targets: vec![target],
                        selector_range: None,
                        caller_ranges: Vec::new(),
                        truncated: false,
                    }
                }
                Some(AddressOrigin::IndexedLoad {
                    table,
                    instruction: load,
                    register,
                    index,
                    entry_value,
                }) => {
                    let count = if entry_value && !report.functions.contains_key(&block.address) {
                        incoming.get(&block.address).copied().flatten().and_then(
                            |(predecessor, edge)| {
                                let taken = match edge {
                                    EdgeKind::Taken => true,
                                    EdgeKind::NotTaken => false,
                                    _ => return None,
                                };
                                let mut tail = report
                                    .block_instructions(&report.blocks[&predecessor])
                                    .rev();
                                let branch = tail.next()?;
                                let compare = tail.next()?;
                                let (source, wide, count) =
                                    arm64_unsigned_guard(compare, branch, taken)?;
                                let wide_index =
                                    matches!(index, PointerIndex::Lsl | PointerIndex::Sxtx);
                                (source == register && wide == wide_index).then_some(count)
                            },
                        )
                    } else {
                        None
                    };
                    let Some(call) = read_table(
                        image,
                        table,
                        CallTableIndex {
                            load,
                            register,
                            extension: index,
                            guarded_slots: count,
                        },
                    ) else {
                        continue;
                    };
                    call
                }
                _ => continue,
            };
            calls.insert(instruction.address, call);
        }
    }
    calls
}

fn read_table(image: &Image<'_>, table: u64, index: CallTableIndex) -> Option<IndirectCall> {
    let expected = index.guarded_slots.unwrap_or(MAX_SLOTS + 1);
    if expected == 0 || table % 8 != 0 {
        return None;
    }
    let targets: Vec<_> = (0..expected.min(MAX_SLOTS))
        .map_while(|slot| {
            let address = table.checked_add(slot as u64 * 8)?;
            image.arm64_code_pointers.get(&address).copied()
        })
        .collect();
    if let Some(count) = index.guarded_slots {
        if targets.len() != count.min(MAX_SLOTS) {
            return None;
        }
    } else if targets.len() < 2 {
        // A single relocation establishes a fixed pointer, not an array.
        return None;
    }
    let truncated = targets.len() == MAX_SLOTS
        && expected > MAX_SLOTS
        && (index.guarded_slots.is_some()
            || table
                .checked_add(MAX_SLOTS as u64 * 8)
                .is_some_and(|next| image.arm64_code_pointers.contains_key(&next)));
    Some(IndirectCall {
        pointer_address: table,
        index: Some(index),
        targets,
        selector_range: None,
        caller_ranges: Vec::new(),
        truncated,
    })
}
