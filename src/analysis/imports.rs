use super::{Analysis, Function, FunctionSource, Reference, ReferenceKind};
use crate::{
    decode::{Disassembler, Flow, Syntax, x86_import_operand},
    image::{Format, Image, Mode},
};
use std::collections::{BTreeMap, BTreeSet};

const ENDBR64: [u8; 4] = [0xf3, 0x0f, 0x1e, 0xfa];

pub(super) fn resolve_thunks(image: &Image<'_>, report: &mut Analysis) {
    if image.mode != Mode::X64 || report.import_slots.is_empty() {
        return;
    }
    let plt: Vec<_> = image
        .regions()
        .iter()
        .filter(|region| {
            region.executable
                && matches!(
                    region.name.as_str(),
                    ".plt" | ".plt.got" | ".plt.sec" | ".iplt"
                )
        })
        .map(|region| region.address..region.address + region.file_size)
        .collect();
    let mut candidates = BTreeSet::new();
    for instruction in report.instructions.values() {
        match instruction.flow {
            Flow::Call {
                target: Some(target),
            } => {
                candidates.insert(target);
            }
            Flow::Jump {
                target: Some(target),
            } if report.functions.contains_key(&target)
                || plt.iter().any(|region| region.contains(&target))
                || (matches!(image.format, Format::Elf)
                    && image
                        .code_at(target)
                        .is_some_and(|bytes| is_plt_entry(target, bytes))) =>
            {
                candidates.insert(target);
            }
            _ => {}
        }
    }
    let mut decoder = Disassembler::new(image.mode, Syntax::Intel);
    let thunks: BTreeMap<_, _> = candidates
        .into_iter()
        .filter_map(|entry| {
            let bytes = image.code_at(entry)?;
            let jump = if bytes.starts_with(&ENDBR64) {
                entry.checked_add(ENDBR64.len() as u64)?
            } else {
                entry
            };
            let instruction = image.decode_at(&mut decoder, jump).ok()?;
            if instruction.flow != (Flow::Jump { target: None }) {
                return None;
            }
            let slot = x86_import_operand(&instruction, image.mode)?;
            report
                .import_slots
                .get(&slot)
                .filter(|import| import.function != Some(false))
                .map(|_| (entry, slot))
        })
        .collect();

    // Keep display names and derived references out of the decoder checkpoint.
    for (&entry, &slot) in &thunks {
        let import = &report.import_slots[&slot];
        let generated_name = format!("sub_{entry:x}");
        let function = report.functions.entry(entry).or_insert_with(|| Function {
            name: generated_name.clone(),
            sources: BTreeSet::new(),
        });
        function.sources.insert(FunctionSource::ImportThunk);
        if function.name == generated_name {
            let suffix = if matches!(image.format, Format::Elf) {
                "plt"
            } else {
                "thunk"
            };
            function.name = format!("{}@{suffix}", import.name);
        }
    }
    report
        .references
        .extend(report.instructions.values().filter_map(|instruction| {
            let target = match instruction.flow {
                Flow::Call {
                    target: Some(target),
                }
                | Flow::Jump {
                    target: Some(target),
                } => target,
                _ => return None,
            };
            Some(Reference {
                source: instruction.address,
                target: *thunks.get(&target)?,
                kind: ReferenceKind::Import,
            })
        }));
    report.import_thunks = thunks;
}

// A tail jump may be the only reference to a PLT entry. Without a section
// name or a discovered function, require an x86-64 linker stub layout before
// treating its target as a function rather than an internal block.
fn is_plt_entry(address: u64, bytes: &[u8]) -> bool {
    let classic = matches!(
        bytes.get(..16),
        Some([0xff, 0x25, _, _, _, _, 0x68, _, _, _, _, 0xe9, ..])
    );
    let cet = matches!(
        bytes.get(..16),
        Some(
            [
                0xf3,
                0x0f,
                0x1e,
                0xfa,
                0xff,
                0x25,
                _,
                _,
                _,
                _,
                0x66,
                0x0f,
                0x1f,
                0x44,
                0x00,
                0x00
            ] | [
                0xf3,
                0x0f,
                0x1e,
                0xfa,
                0xf2,
                0xff,
                0x25,
                _,
                _,
                _,
                _,
                0x0f,
                0x1f,
                0x44,
                0x00,
                0x00
            ]
        )
    );
    let compact = matches!(bytes.get(..8), Some([0xff, 0x25, _, _, _, _, 0x66, 0x90]));
    ((classic || cet) && address % 16 == 0) || (compact && address % 8 == 0)
}
