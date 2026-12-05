use super::{Analysis, Function, FunctionSource, Reference, ReferenceKind};
use crate::{
    decode::{
        Arm64AddressTracker, Disassembler, Flow, Syntax, arm64_elf_plt_slot, riscv, x64_thunk_slot,
        x86_import_operand,
    },
    image::{Format, Image, Mode},
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn call_does_not_return(image: &Image<'_>, flow: Flow) -> bool {
    let Flow::Call {
        target: Some(target),
    } = flow
    else {
        return false;
    };
    if image.mode != Mode::Arm64
        || !matches!(image.format, Format::Elf)
        || image.import_slots.is_empty()
    {
        return false;
    }
    image
        .code_at(target)
        .and_then(|code| arm64_elf_plt_slot(target, code))
        .and_then(|slot| image.import_slots.get(&slot))
        .is_some_and(|import| {
            import.function != Some(false)
                && import.library == "libc.so.6"
                && import.name == "__stack_chk_fail"
                && import
                    .version
                    .as_deref()
                    .is_some_and(|version| version.starts_with("GLIBC_"))
        })
}

pub(super) fn resolve_thunks(image: &Image<'_>, report: &mut Analysis) {
    if report.import_slots.is_empty()
        || !(matches!(image.mode, Mode::X64 | Mode::Arm64) || image.mode.is_riscv())
    {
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
                    && image.code_at(target).is_some_and(|bytes| match image.mode {
                        Mode::Arm64 => arm64_elf_plt_slot(target, bytes).is_some(),
                        Mode::RiscV32 | Mode::RiscV64 => {
                            riscv::elf_plt_slot(image.mode, target, bytes).is_some()
                        }
                        _ => is_x64_plt_entry(target, bytes),
                    })) =>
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
            let slot = match image.mode {
                Mode::Arm64 => arm64_elf_plt_slot(entry, bytes),
                Mode::RiscV32 | Mode::RiscV64 => riscv::elf_plt_slot(image.mode, entry, bytes),
                _ => x64_thunk_slot(&mut decoder, entry, bytes),
            }?;
            function_slot(report, slot).map(|slot| (entry, slot))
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
    let mut transfers: BTreeMap<_, _> = report
        .instructions
        .values()
        .filter_map(|instruction| {
            let slot = match instruction.flow {
                Flow::Call {
                    target: Some(target),
                }
                | Flow::Jump {
                    target: Some(target),
                } => *thunks.get(&target)?,
                Flow::Call { target: None } | Flow::Jump { target: None }
                    if image.mode == Mode::X64 =>
                {
                    function_slot(report, x86_import_operand(instruction, image.mode)?)?
                }
                _ => return None,
            };
            Some((instruction.address, slot))
        })
        .collect();
    if image.mode == Mode::Arm64 {
        for block in report.blocks.values() {
            let mut tracker = Arm64AddressTracker::default();
            transfers.extend(report.block_instructions(block).filter_map(|instruction| {
                let slot = function_slot(report, tracker.transfer_slot(instruction)?)?;
                Some((instruction.address, slot))
            }));
        }
    }
    if image.mode.is_riscv() {
        for block in report.blocks.values() {
            let mut tracker = riscv::AddressTracker::new(image.mode);
            transfers.extend(report.block_instructions(block).filter_map(|instruction| {
                let slot = function_slot(report, tracker.transfer_slot(instruction)?)?;
                Some((instruction.address, slot))
            }));
        }
    }
    report
        .references
        .extend(transfers.iter().map(|(&source, &target)| Reference {
            source,
            target,
            kind: ReferenceKind::Import,
        }));
    report.import_thunks = thunks;
    report.import_transfers = transfers;
}

fn function_slot(report: &Analysis, slot: u64) -> Option<u64> {
    report
        .import_slots
        .get(&slot)
        .filter(|import| import.function != Some(false))
        .map(|_| slot)
}

// A tail jump may be the only reference to a PLT entry. Without a section
// name or a discovered function, require an x86-64 linker stub layout before
// treating its target as a function rather than an internal block.
fn is_x64_plt_entry(address: u64, bytes: &[u8]) -> bool {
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
