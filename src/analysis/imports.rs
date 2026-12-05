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
                || plt.iter().any(|region| region.contains(&target)) =>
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
