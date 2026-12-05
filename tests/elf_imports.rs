use object::{
    elf,
    read::elf::{Dyn, ElfFile32, ElfFile64, ProgramHeader},
};
use xddis::{
    analysis::{
        Analysis, AnalysisStart, CallerRange, CheckpointDelta, Control, FunctionSource,
        IndirectCall, Options, ReferenceKind, SelectorRange, analyze, analyze_incremental,
        analyze_with_checkpoints,
    },
    decode::Flow,
    decompile::{Abi, IrExit, decompile_with_abi, lift_ir},
    image::{Image, Mode},
    search::{Kind, SearchIndex},
};

// Rebuild using `zig cc -target x86_64-linux-gnu -shared -fPIC -O2 -g0 -s -fno-builtin
// imports.c -lc -o imports-plt.so`, then add `-fno-plt` and output `imports-got.so`.
const PLT: &[u8] = include_bytes!("fixtures/elf-imports/imports-plt.so");
const GOT: &[u8] = include_bytes!("fixtures/elf-imports/imports-got.so");
// zig cc -target x86_64-linux-gnu -O2 -g0 -s -fPIE -pie -Wl,--hash-style=gnu
// -Wl,--eh-frame-hdr program.c -lc -o program-pie.elf
const PIE: &[u8] = include_bytes!("fixtures/elf-imports/program-pie.elf");
// zig cc -target aarch64-linux-gnu -shared -fPIC -O2 -g0 -s -fno-builtin
// imports.c imports-arm64.S -lc -o imports-arm64.so
const ARM64: &[u8] = include_bytes!("fixtures/elf-imports/imports-arm64.so");
// Compile imports.c with the same target, -c -fPIC -O2 -g0 -fno-builtin
// -mbranch-protection=standard, then link it with the matching libc.so.6 using
// zig ld.lld -shared -s --eh-frame-hdr -z force-bti -z pac-plt.
const ARM64_PAC: &[u8] = include_bytes!("fixtures/elf-imports/imports-arm64-pac-bti.so");
// zig cc -target aarch64-linux-gnu -c start-arm64.S -o start-arm64.o
// zig ld.lld -pie -s --no-relax start-arm64.o libc.so.6 -o start-arm64-rela.elf
// Add --pack-dyn-relocs=relr to generate start-arm64-relr.elf.
const ARM64_START_RELA: &[u8] = include_bytes!("fixtures/elf-imports/start-arm64-rela.elf");
const ARM64_START_RELR: &[u8] = include_bytes!("fixtures/elf-imports/start-arm64-relr.elf");
// zig cc -target aarch64-linux-gnu -c call-tables-arm64.S -o call-tables-arm64.o
// zig ld.lld -shared -s --no-relax call-tables-arm64.o -o call-tables-arm64-rela.so
// Add --pack-dyn-relocs=relr to generate call-tables-arm64-relr.so.
const ARM64_TABLE_RELA: &[u8] = include_bytes!("fixtures/elf-imports/call-tables-arm64-rela.so");
const ARM64_TABLE_RELR: &[u8] = include_bytes!("fixtures/elf-imports/call-tables-arm64-relr.so");
// zig cc -target aarch64-linux-gnu -c selector-arm64.S -o selector.o
// zig ld.lld -shared -s --no-relax --pack-dyn-relocs=relr selector.o -o selector-arm64.so
const ARM64_SELECTOR: &[u8] = include_bytes!("fixtures/elf-imports/selector-arm64.so");
// zig cc -target aarch64-linux-gnu -shared -fPIC -s noreturn-arm64.S -lc -o noreturn-arm64.so
const ARM64_NORETURN: &[u8] = include_bytes!("fixtures/elf-imports/noreturn-arm64.so");
// For each width assemble riscv-libc.S and start-riscv.S with
// zig cc -target riscv{32,64}-linux-gnu -fPIC -c. Link the stub with
// zig ld.lld -shared -soname=libc.so.6 --version-script=riscv-libc.map.
// Link the executable against the stub with -pie --no-relax -s, adding
// --pack-dyn-relocs=relr on RV64. For the direct variant use -DDIRECT_MAIN
// when assembling and omit --no-relax and --pack-dyn-relocs=relr.
const RISCV_START32: &[u8] = include_bytes!("fixtures/elf-imports/start-riscv32.elf");
const RISCV_START64: &[u8] = include_bytes!("fixtures/elf-imports/start-riscv64.elf");
const RISCV_START_DIRECT: &[u8] = include_bytes!("fixtures/elf-imports/start-riscv64-direct.elf");

fn without_sections(bytes: &[u8]) -> Vec<u8> {
    if bytes[4] == elf::ELFCLASS32 {
        let offset = u32::from_le_bytes(bytes[32..36].try_into().unwrap()) as usize;
        let mut bytes = bytes[..offset].to_vec();
        bytes[32..36].fill(0);
        bytes[46..52].fill(0);
        bytes
    } else {
        let offset = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
        let mut bytes = bytes[..offset].to_vec();
        bytes[40..48].fill(0);
        bytes[58..64].fill(0);
        bytes
    }
}

fn dynamic_tag(bytes: &[u8], tag: u32) -> (usize, u64) {
    let file = ElfFile64::<object::Endianness>::parse(bytes).unwrap();
    let endian = file.endian();
    let segment = file
        .elf_program_headers()
        .iter()
        .find(|segment| segment.p_type(endian) == elf::PT_DYNAMIC)
        .unwrap();
    let (index, entry) = segment
        .dynamic(endian, bytes)
        .unwrap()
        .unwrap()
        .iter()
        .enumerate()
        .find(|(_, entry)| entry.tag32(endian) == Some(tag))
        .unwrap();
    (
        segment.p_offset(endian) as usize + index * 16,
        entry.d_val(endian),
    )
}

fn window_at(bytes: &[u8], address: u64) -> usize {
    let image = Image::parse(bytes).unwrap();
    let region = image
        .regions()
        .iter()
        .find(|region| (region.address..region.address + region.file_size).contains(&address))
        .unwrap();
    (region.file_offset.unwrap() + address - region.address) as usize
}

#[test]
fn versioned_elf_imports_resolve_both_plt_and_got_calls() {
    for (bytes, uses_plt) in [(PLT, true), (GOT, false)] {
        let image = Image::parse(bytes).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        assert!(image.warnings.is_empty());
        assert_eq!(report.import_slots, image.import_slots);
        let (&slot, name) = report
            .import_slots
            .iter()
            .find(|(_, import)| import.name == "strlen")
            .unwrap();
        assert_eq!(name.library, "libc.so.6");
        assert_eq!(name.version.as_deref(), Some("GLIBC_2.2.5"));
        assert_eq!(name.function, Some(true));

        let render = |name| {
            let entry = image.resolve(name).unwrap();
            decompile_with_abi(&report, Mode::X64, entry, Abi::SystemV64)
                .unwrap()
                .to_string()
        };
        let measure = render("measure");
        assert!(
            measure.starts_with("uint64_t measure(const char *arg1)"),
            "{measure}"
        );
        assert!(measure.contains("return strlen(arg1);"), "{measure}");
        assert!(!measure.contains("__jump"), "{measure}");
        let compare = render("compare_bytes");
        assert!(
            compare.starts_with(
                "int32_t compare_bytes(const void *arg1, const void *arg2, uint64_t arg3)"
            ),
            "{compare}"
        );
        assert!(
            compare.contains("return memcmp(arg1, arg2, arg3);"),
            "{compare}"
        );
        let unknown = render("say");
        assert!(unknown.contains("__call(puts);"), "{unknown}");

        let results =
            SearchIndex::new(&image).find(&report, "strlen@GLIBC_2.2.5", Some(Kind::Import), 8);
        assert_eq!(results.hits.len(), 1);
        assert_eq!(results.hits[0].address, Some(slot));
        let (&data, _) = report
            .import_slots
            .iter()
            .find(|(_, import)| import.name == "environ" && import.function == Some(false))
            .unwrap();
        assert!(
            report
                .references_to(data)
                .iter()
                .any(|reference| reference.kind == ReferenceKind::Memory)
        );
        if uses_plt {
            let (&thunk, _) = report
                .import_thunks
                .iter()
                .find(|(_, target)| **target == slot)
                .unwrap();
            assert_eq!(report.functions[&thunk].name, "strlen@plt");
            assert!(
                report.functions[&thunk]
                    .sources
                    .contains(&FunctionSource::ImportThunk)
            );
            let cross_refs = report.references_to(slot);
            assert!(
                cross_refs
                    .iter()
                    .any(|reference| reference.kind == ReferenceKind::Memory
                        && reference.source == thunk)
            );
            assert!(
                cross_refs
                    .iter()
                    .any(|reference| reference.kind == ReferenceKind::Import
                        && reference.source != thunk)
            );
        } else {
            assert!(report.import_thunks.is_empty());
            assert_eq!(
                report
                    .references_to(slot)
                    .iter()
                    .filter(|reference| reference.kind == ReferenceKind::Memory)
                    .count(),
                2
            );
        }
    }
}

#[test]
fn plt_recognition_accepts_an_endbr64_prefix_but_rejects_a_data_slot() {
    let image = Image::parse(PLT).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let (&thunk, &slot) = report
        .import_thunks
        .iter()
        .find(|(_, target)| report.import_slots[target].name == "strlen")
        .unwrap();
    let data = *report
        .import_slots
        .iter()
        .find(|(_, import)| import.name == "environ")
        .unwrap()
        .0;
    let region = image
        .regions()
        .iter()
        .find(|region| (region.address..region.address + region.file_size).contains(&thunk))
        .unwrap();
    let offset = (region.file_offset.unwrap() + (thunk - region.address)) as usize;
    assert_eq!(&PLT[offset..offset + 2], &[0xff, 0x25]);

    // Keep the ELF relocations and caller targets. Replace the first PLT slot
    // instruction with the ENDBR64 plus a jump to the same slot.
    let mut fixture = PLT.to_vec();
    fixture[offset..offset + 6].copy_from_slice(&[0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25]);
    let displacement = |target| {
        i32::try_from(target as i64 - (thunk + 10) as i64)
            .unwrap()
            .to_le_bytes()
    };
    fixture[offset + 6..offset + 10].copy_from_slice(&displacement(slot));
    let cet = analyze(&Image::parse(&fixture).unwrap(), &[], Options::default()).unwrap();
    assert_eq!(cet.import_thunks[&thunk], slot);

    fixture[offset + 6..offset + 10].copy_from_slice(&displacement(data));
    let invalid = analyze(&Image::parse(&fixture).unwrap(), &[], Options::default()).unwrap();
    assert!(!invalid.import_thunks.contains_key(&thunk));
    assert!(
        invalid
            .references_to(data)
            .iter()
            .all(|reference| reference.kind != ReferenceKind::Import)
    );
}

#[test]
fn elf_with_only_program_headers_recovers_a_tail_only_cet_plt_entry() {
    let image = Image::parse(PLT).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let (&thunk, &slot) = report
        .import_thunks
        .iter()
        .find(|(_, target)| report.import_slots[target].name == "memcmp")
        .unwrap();
    let mut fixture = without_sections(PLT);
    let offset = window_at(&fixture, thunk);
    fixture[offset..offset + 16].copy_from_slice(&[
        0xf3, 0x0f, 0x1e, 0xfa, 0xf2, 0xff, 0x25, 0, 0, 0, 0, 0x0f, 0x1f, 0x44, 0, 0,
    ]);
    let displacement = (slot as i64 - (thunk + 11) as i64) as i32;
    fixture[offset + 7..offset + 11].copy_from_slice(&displacement.to_le_bytes());

    let image = Image::parse(&fixture).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    assert_eq!(report.import_thunks[&thunk], slot);
    assert!(report.references_to(slot).iter().any(|reference| {
        reference.kind == ReferenceKind::Import
            && report.instructions[&reference.source].flow
                == xddis::decode::Flow::Jump {
                    target: Some(thunk),
                }
    }));
}

#[test]
fn elf_import_thunk_metadata_is_rebuilt_after_a_resume() {
    for bytes in [PLT, &without_sections(PLT)] {
        let image = Image::parse(bytes).unwrap();
        let limited = Options {
            max_instructions: 10,
            ..Options::default()
        };
        let (_, checkpoint) = analyze_incremental(&image, &[], limited, None, |_| Ok(())).unwrap();
        let (resumed, next) =
            analyze_incremental(&image, &[], Options::default(), checkpoint.as_ref(), |_| {
                Ok(())
            })
            .unwrap();
        assert!(checkpoint.is_some() && next.is_none());
        let full = analyze(&image, &[], Options::default()).unwrap();
        assert_eq!(resumed.import_thunks, full.import_thunks);
        assert_eq!(resumed.references, full.references);
        assert_eq!(resumed.functions, full.functions);
    }
}

#[test]
fn elf_with_only_program_headers_recovers_symbols_calls_and_unwind_starts() {
    for (bytes, hash) in [(PLT, elf::DT_HASH), (GOT, elf::DT_GNU_HASH)] {
        let original = Image::parse(bytes).unwrap();
        let original_report = analyze(&original, &[], Options::default()).unwrap();

        let mut sectionless = without_sections(bytes);
        if hash == elf::DT_GNU_HASH {
            let (offset, _) = dynamic_tag(&sectionless, elf::DT_HASH);
            sectionless[offset..offset + 8]
                .copy_from_slice(&u64::from(elf::DT_DEBUG).to_le_bytes());
        }
        let image = Image::parse(&sectionless).unwrap();
        assert!(image.warnings.is_empty(), "{:?}", image.warnings);
        assert_eq!(image.import_slots, original.import_slots);
        assert_eq!(image.imports, original.imports);
        assert_eq!(image.exports(), original.exports());
        assert!(!image.unwind_starts.is_empty());
        assert_eq!(image.unwind_starts, original.unwind_starts);

        let report = analyze(&image, &[], Options::default()).unwrap();
        assert_eq!(report.import_thunks, original_report.import_thunks);
        for (name, expected) in [
            ("measure", "return strlen(arg1);"),
            ("compare_bytes", "return memcmp(arg1, arg2, arg3);"),
        ] {
            let address = image.resolve(name).unwrap();
            let source = decompile_with_abi(&report, Mode::X64, address, Abi::SystemV64)
                .unwrap()
                .to_string();
            assert!(source.contains(expected), "{source}");
        }
    }
}

#[test]
fn empty_gnu_hash_still_resolves_imports_and_private_pie_functions() {
    let original = Image::parse(PIE).unwrap();
    let mut bytes = without_sections(PIE);
    let (_, hash_address) = dynamic_tag(&bytes, elf::DT_GNU_HASH);
    let hash = window_at(&bytes, hash_address);
    assert_eq!(&bytes[hash + 24..hash + 28], &[0; 4]);
    // GNU ld's empty hash sets the symbol base to 1 even with imported symbols.
    bytes[hash + 4..hash + 8].copy_from_slice(&1u32.to_le_bytes());

    let image = Image::parse(&bytes).unwrap();
    assert!(image.warnings.is_empty(), "{:?}", image.warnings);
    assert!(image.exports().is_empty());
    assert!(image.unwind_starts.len() > 1);
    assert_eq!(image.unwind_starts, original.unwind_starts);
    assert_eq!(image.import_slots, original.import_slots);
    assert!(image.imports.iter().any(|import| import.name == "puts"));

    let report = analyze(&image, &[], Options::default()).unwrap();
    let (&slot, _) = report
        .import_slots
        .iter()
        .find(|(_, import)| import.name == "puts")
        .unwrap();
    assert!(report.references_to(slot).iter().any(|reference| {
        reference.kind == ReferenceKind::Import
            && report.functions.iter().any(|(&start, function)| {
                function.sources.contains(&FunctionSource::Unwind)
                    && report.reachable_blocks(start).into_iter().any(|block| {
                        let block = &report.blocks[&block];
                        (block.address..block.end).contains(&reference.source)
                    })
            })
    }));
}

#[test]
fn broken_sectionless_elf_versions_do_not_hide_imports_or_exports() {
    let mut bytes = without_sections(PLT);
    let (_, versions) = dynamic_tag(&bytes, elf::DT_VERNEED);
    let offset = window_at(&bytes, versions);
    bytes[offset + 8..offset + 12].copy_from_slice(&u32::MAX.to_le_bytes());
    let image = Image::parse(&bytes).unwrap();
    assert!(image.resolve("measure").is_ok());
    assert_eq!(image.import_slots.len(), 4);
    assert!(
        image
            .import_slots
            .values()
            .all(|import| import.version.is_none())
    );
    assert!(
        image
            .warnings
            .iter()
            .any(|warning| warning.contains("ELF dynamic symbol versions"))
    );
}

#[test]
fn aarch64_resolves_versioned_plt_calls_and_tail_jumps() {
    for bytes in [
        ARM64,
        ARM64_PAC,
        &without_sections(ARM64),
        &without_sections(ARM64_PAC),
    ] {
        let image = Image::parse(bytes).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        assert!(image.warnings.is_empty(), "{:?}", image.warnings);
        assert_eq!(report.import_thunks.len(), 3);

        let entry = image.resolve("compare_bytes").unwrap();
        let ir = lift_ir(&report, Mode::Arm64, entry, Abi::SystemV64, None).unwrap();
        let exit = &ir.blocks[0].terminator;
        let IrExit::ImportJump {
            name,
            slot,
            thunk: Some(thunk),
        } = &exit.exit
        else {
            panic!("expected an imported tail jump, got {ir}");
        };
        assert_eq!(name, "memcmp@GLIBC_2.17");
        assert_eq!(report.import_slots[slot].library, "libc.so.6");
        assert_eq!(report.functions[thunk].name, "memcmp@plt");
        assert!(
            report.functions[thunk]
                .sources
                .contains(&FunctionSource::ImportThunk)
        );
        assert!(report.references_to(*slot).iter().any(|reference| {
            reference.source == exit.address && reference.kind == ReferenceKind::Import
        }));
        assert!(report.references_to(*thunk).iter().any(|reference| {
            reference.source == exit.address && reference.kind == ReferenceKind::Branch
        }));

        let entry = image.resolve("measure_plus").unwrap();
        let ir = lift_ir(&report, Mode::Arm64, entry, Abi::SystemV64, None).unwrap();
        assert!(ir.to_string().contains("call_import strlen@GLIBC_2.17"));
        let search = SearchIndex::new(&image).find(&report, name, Some(Kind::Import), 8);
        assert!(search.hits.iter().any(|hit| hit.address == Some(*slot)));
    }
}

#[test]
fn aarch64_links_block_local_got_transfers_and_rejects_stale_or_data_targets() {
    let bytes = without_sections(ARM64);
    let image = Image::parse(&bytes).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    for (name, symbol, kind) in [
        ("got_tail", "strlen", Flow::Jump { target: None }),
        ("got_call", "memcmp", Flow::Call { target: None }),
    ] {
        let entry = image.resolve(name).unwrap();
        let branch = report
            .block_instructions(&report.blocks[&entry])
            .find(|instruction| instruction.flow == kind)
            .unwrap();
        let (slot, import) = report.import_at_transfer(branch.address).unwrap();
        assert_eq!(import.name, symbol);
        assert!(
            report
                .import_thunks
                .values()
                .all(|plt_slot| *plt_slot != slot)
        );
        assert!(report.references_to(slot).iter().any(|reference| {
            reference.source == branch.address && reference.kind == ReferenceKind::Import
        }));
        let ir = lift_ir(&report, Mode::Arm64, entry, Abi::SystemV64, None)
            .unwrap()
            .to_string();
        assert!(
            ir.contains(&format!("_import {symbol}@GLIBC_2.17 via GOT[")),
            "{ir}"
        );
        assert!(!ir.contains("(thunk "), "{ir}");
        let text = xddis::decompile::decompile(&report, Mode::Arm64, entry)
            .unwrap()
            .to_string();
        if name == "got_tail" {
            assert!(
                text.contains("return strlen((const char *)(uintptr_t)(arg_0));"),
                "{text}"
            );
        } else {
            assert!(text.contains("memcmp((const void *)(uintptr_t)(arg_0), (const void *)(uintptr_t)(arg_1), arg_2)"), "{text}");
            assert!(!text.contains("__arm64_read_registers"), "{text}");
        }
    }

    for name in [
        "callback_from_data",
        "clobbered_pointer",
        "after_call",
        "shared_tail",
    ] {
        let entry = image.resolve(name).unwrap();
        let ir = lift_ir(&report, Mode::Arm64, entry, Abi::SystemV64, None)
            .unwrap()
            .to_string();
        assert!(ir.contains("jump_indirect"), "{ir}");
        assert!(!ir.contains("jump_import"), "{ir}");
    }
    let (&slot, data) = report
        .import_slots
        .iter()
        .find(|(_, import)| import.name == "environ")
        .unwrap();
    assert_eq!(data.function, Some(false));
    assert!(
        report
            .references_to(slot)
            .iter()
            .any(|reference| reference.kind == ReferenceKind::Memory)
    );
    assert!(
        report
            .references_to(slot)
            .iter()
            .all(|reference| reference.kind != ReferenceKind::Import)
    );

    let limited = Options {
        max_instructions: 15,
        ..Options::default()
    };
    let (_, checkpoint) = analyze_incremental(&image, &[], limited, None, |_| Ok(())).unwrap();
    let (resumed, next) =
        analyze_incremental(&image, &[], Options::default(), checkpoint.as_ref(), |_| {
            Ok(())
        })
        .unwrap();
    assert!(checkpoint.is_some() && next.is_none());
    assert_eq!(resumed.import_transfers, report.import_transfers);
    assert_eq!(resumed.references, report.references);
}

#[test]
fn aarch64_plt_validates_bti_pac_and_the_shared_slot_offset() {
    let image = Image::parse(ARM64_PAC).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let (&thunk, &slot) = report
        .import_thunks
        .iter()
        .find(|(_, slot)| report.import_slots[slot].name == "memcmp")
        .unwrap();
    let mut bytes = without_sections(ARM64_PAC);
    let offset = window_at(&bytes, thunk);
    assert_eq!(thunk >> 12, (thunk + 4) >> 12);
    assert_eq!(
        &bytes[offset + 12..offset + 16],
        &0xd503_219fu32.to_le_bytes()
    ); // autia1716
    assert_eq!(
        &bytes[offset + 20..offset + 24],
        &0xd503_201fu32.to_le_bytes()
    ); // nop
    // Install the optional landing pad in place of linker padding.
    bytes.copy_within(offset..offset + 20, offset + 4);
    bytes[offset..offset + 4].copy_from_slice(&0xd503_245fu32.to_le_bytes()); // bti c
    let image = Image::parse(&bytes).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    assert_eq!(report.import_thunks[&thunk], slot);
    assert_eq!(report.instructions[&thunk].text, "bti c");
    assert_eq!(report.instructions[&(thunk + 16)].text, "autia1716");
    assert_eq!(report.import_transfers[&(thunk + 20)], slot);

    // The modifier in x16 must refer to the same slot as the pointer in x17.
    bytes[offset + 12..offset + 16].copy_from_slice(&0x9100_0210u32.to_le_bytes());
    let image = Image::parse(&bytes).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    assert!(!report.import_thunks.contains_key(&thunk));
    assert!(!report.import_transfers.contains_key(&(thunk + 20)));
}

#[test]
fn stripped_elf_startup_seeds_main_from_glibc_arguments() {
    for (bytes, mode, relative_main) in [
        (PIE, Mode::X64, 0x30),
        (ARM64_START_RELA, Mode::Arm64, 0x30),
        (ARM64_START_RELR, Mode::Arm64, 0x30),
    ] {
        for bytes in [bytes, &without_sections(bytes)] {
            let image = Image::parse(bytes).unwrap();
            let entry = image.entry.unwrap();
            let main = image.runtime_main.as_ref().unwrap();
            assert_eq!(image.mode, mode);
            assert_eq!(main.address, entry + relative_main);
            assert_eq!(image.resolve("main").unwrap(), main.address);
            assert!(
                image
                    .symbols_at(main.address)
                    .all(|symbol| symbol.name != "main")
            );

            let report = analyze(&image, &[], Options::default()).unwrap();
            let function = &report.functions[&main.address];
            assert_eq!(function.name, "main");
            assert!(function.sources.contains(&FunctionSource::RuntimeMain));
            assert!(report.blocks.contains_key(&main.address));
            assert!(report.references_to(main.address).iter().any(|reference| {
                reference.source == main.transfer && reference.kind == ReferenceKind::Callback
            }));
            assert_eq!(
                report.import_at_transfer(main.transfer).unwrap().1.name,
                "__libc_start_main"
            );
        }
    }
}

#[test]
fn riscv_startup_recovers_main_and_versioned_plt_and_got_transfers() {
    for (bytes, mode) in [
        (RISCV_START32, Mode::RiscV32),
        (RISCV_START64, Mode::RiscV64),
        (RISCV_START_DIRECT, Mode::RiscV64),
    ] {
        for bytes in [bytes, &without_sections(bytes)] {
            let image = Image::parse_as(bytes, Some(mode)).unwrap();
            let entry = image.entry.unwrap();
            let main = image.runtime_main.as_ref().unwrap();
            assert_eq!(main.address, entry + 0x40);
            assert_eq!(image.resolve("main").unwrap(), main.address);
            assert!(
                image
                    .symbols_at(main.address)
                    .all(|symbol| symbol.name != "main")
            );

            let report = analyze(&image, &[], Options::default()).unwrap();
            assert!(
                report.functions[&main.address]
                    .sources
                    .contains(&FunctionSource::RuntimeMain)
            );
            let (slot, import) = report.import_at_transfer(main.transfer).unwrap();
            assert_eq!(import.display_name(), "__libc_start_main@GLIBC_2.34");
            assert_eq!(import.library, "libc.so.6");
            let thunk = report.instructions[&main.transfer].flow.target().unwrap();
            assert_eq!(report.import_thunks[&thunk], slot);
            assert!(report.references_to(main.address).iter().any(|reference| {
                reference.source == main.transfer && reference.kind == ReferenceKind::Callback
            }));
            let puts: Vec<_> = report
                .import_slots
                .iter()
                .filter(|(_, import)| import.name == "puts")
                .collect();
            assert_eq!(puts.len(), 2);
            for (&slot, import) in puts {
                assert_eq!(import.display_name(), "puts@GLIBC_2.34");
                assert!(report.references_to(slot).iter().any(|reference| {
                    reference.kind == ReferenceKind::Import && reference.source >= main.address
                }));
            }
            let ir = lift_ir(&report, mode, main.address, Abi::Unknown, None).unwrap();
            assert_eq!(ir.blocks.iter().filter(|block| {
                matches!(&block.terminator.exit, IrExit::ImportJump { name, .. } if name == "puts@GLIBC_2.34")
            }).count(), 2);
        }
    }
}

#[test]
fn riscv_startup_rejects_a_clobbered_callback_and_malformed_plt() {
    let bytes = without_sections(RISCV_START64);
    let image = Image::parse(&bytes).unwrap();
    let main = image.runtime_main.as_ref().unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let clobber = report
        .instructions
        .range(image.entry.unwrap()..main.transfer)
        .find_map(|(&address, op)| (op.text == "c.li a3, 0").then_some(address))
        .unwrap();
    let mut overwritten = bytes.clone();
    let offset = window_at(&bytes, clobber);
    overwritten[offset..offset + 2].copy_from_slice(&0x4501_u16.to_le_bytes()); // C.LI a0, 0
    assert!(Image::parse(&overwritten).unwrap().runtime_main.is_none());

    let thunk = report.instructions[&main.transfer].flow.target().unwrap();
    let offset = window_at(&bytes, thunk + 4);
    let mut malformed = bytes;
    let op = u32::from_le_bytes(malformed[offset..offset + 4].try_into().unwrap());
    malformed[offset..offset + 4].copy_from_slice(&(op & !(31 << 15)).to_le_bytes());
    let image = Image::parse(&malformed).unwrap();
    assert!(image.runtime_main.is_none());
    let report = analyze(&image, &[], Options::default()).unwrap();
    assert!(!report.import_thunks.contains_key(&thunk));
}

#[test]
fn riscv_startup_accepts_gnu_ld_relocation_ranges_covering_plt() {
    let file = ElfFile32::<object::Endianness>::parse(RISCV_START32).unwrap();
    let endian = file.endian();
    let segment = file
        .elf_program_headers()
        .iter()
        .find(|segment| segment.p_type(endian) == elf::PT_DYNAMIC)
        .unwrap();
    let rows = segment.dynamic(endian, RISCV_START32).unwrap().unwrap();
    let find = |tag| {
        rows.iter()
            .enumerate()
            .find(|(_, row)| row.tag32(endian) == Some(tag))
            .unwrap()
    };
    let (index, rela_size) = find(elf::DT_RELASZ);
    let rela_size = rela_size.d_val(endian);
    let plt_size = find(elf::DT_PLTRELSZ).1.d_val(endian);
    assert_eq!(
        find(elf::DT_RELA).1.d_val(endian) + rela_size,
        find(elf::DT_JMPREL).1.d_val(endian)
    );
    let offset = segment.p_offset(endian) as usize + index * 8 + 4;
    let mut bytes = RISCV_START32.to_vec();
    bytes[offset..offset + 4].copy_from_slice(&(rela_size + plt_size).to_le_bytes());

    for bytes in [&bytes, &without_sections(&bytes)] {
        let image = Image::parse(bytes).unwrap();
        let main = image.runtime_main.as_ref().unwrap();
        assert_eq!(main.address, image.entry.unwrap() + 0x40);
        let report = analyze(&image, &[], Options::default()).unwrap();
        assert_eq!(
            report.import_at_transfer(main.transfer).unwrap().1.name,
            "__libc_start_main"
        );
    }
}

#[test]
fn aarch64_startup_rejects_non_relative_pointer_and_clobbered_argument() {
    let bytes = without_sections(ARM64_START_RELA);
    let image = Image::parse(&bytes).unwrap();
    let entry = image.entry.unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let slot = report.instructions[&(entry + 7 * 4)].memory_target.unwrap();
    let (_, rela_address) = dynamic_tag(&bytes, elf::DT_RELA);
    let (_, rela_size) = dynamic_tag(&bytes, elf::DT_RELASZ);
    let table = window_at(&bytes, rela_address);
    let index = bytes[table..table + rela_size as usize]
        .chunks_exact(24)
        .position(|row| u64::from_le_bytes(row[..8].try_into().unwrap()) == slot)
        .unwrap();
    let info = table + 24 * index + 8;
    let mut unresolved = bytes.clone();
    unresolved[info..info + 8].copy_from_slice(&u64::from(elf::R_AARCH64_IRELATIVE).to_le_bytes());
    assert!(Image::parse(&unresolved).unwrap().runtime_main.is_none());

    let mut clobbered = bytes;
    let offset = window_at(&clobbered, entry + 8 * 4);
    // movz w0, #0 replaces the callback before the glibc call.
    clobbered[offset..offset + 4].copy_from_slice(&0x5280_0000u32.to_le_bytes());
    assert!(Image::parse(&clobbered).unwrap().runtime_main.is_none());
}

#[test]
fn aarch64_startup_rejects_a_malformed_relr_bitmap() {
    let mut bytes = without_sections(ARM64_START_RELR);
    let (_, relr_address) = dynamic_tag(&bytes, 36);
    let table = window_at(&bytes, relr_address);
    bytes[table] |= 1;
    assert!(Image::parse(&bytes).unwrap().runtime_main.is_none());
}

#[test]
fn runtime_main_migrates_an_older_analysis_queue_on_resume() {
    let bytes = without_sections(ARM64_START_RELA);
    let image = Image::parse(&bytes).unwrap();
    let main = image.runtime_main.as_ref().unwrap().address;
    let mut legacy = Image::parse(&bytes).unwrap();
    legacy.runtime_main = None;
    let limited = Options {
        max_instructions: 8,
        ..Options::default()
    };
    let (old_report, old_checkpoint) =
        analyze_incremental(&legacy, &[], limited, None, |_| Ok(())).unwrap();
    let old_checkpoint = old_checkpoint.unwrap();
    assert!(!old_report.functions.contains_key(&main));

    let (restored, snapshot) = analyze_with_checkpoints(
        &image,
        &[],
        limited,
        AnalysisStart::Restore(&old_checkpoint),
        |_, _| Ok(Control::Continue),
    )
    .unwrap();
    assert_eq!(restored.functions, old_report.functions);
    assert_eq!(restored.instructions, old_report.instructions);
    assert_eq!(snapshot.as_ref(), Some(&old_checkpoint));

    let (resumed, next) = analyze_incremental(
        &image,
        &[],
        Options::default(),
        Some(&old_checkpoint),
        |_| Ok(()),
    )
    .unwrap();
    let full = analyze(&image, &[], Options::default()).unwrap();
    assert!(next.is_none());
    assert_eq!(resumed.functions, full.functions);
    assert_eq!(resumed.instructions, full.instructions);
    assert_eq!(resumed.references, full.references);

    let (_, checkpoint) = analyze_incremental(&image, &[], limited, None, |_| Ok(())).unwrap();
    let (resumed, next) =
        analyze_incremental(&image, &[], Options::default(), checkpoint.as_ref(), |_| {
            Ok(())
        })
        .unwrap();
    assert!(checkpoint.is_some() && next.is_none());
    assert_eq!(resumed.functions, full.functions);
    assert_eq!(resumed.references, full.references);
}

fn indirect_in(report: &Analysis, start: u64) -> Option<(u64, &IndirectCall)> {
    report
        .reachable_blocks(start)
        .into_iter()
        .find_map(|block| report.block_indirect_calls(&report.blocks[&block]).next())
}

#[test]
fn aarch64_indirect_calls_distinguish_guards_from_relocation_runs() {
    for bytes in [
        ARM64_TABLE_RELA,
        ARM64_TABLE_RELR,
        &without_sections(ARM64_TABLE_RELA),
        &without_sections(ARM64_TABLE_RELR),
    ] {
        let image = Image::parse(bytes).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        assert!(image.warnings.is_empty(), "{:?}", image.warnings);
        assert_eq!(report.indirect_calls.len(), 4);
        let entry = |name| image.resolve(name).unwrap();
        let (source, bounded) = indirect_in(&report, entry("bounded")).unwrap();
        assert_eq!(bounded.index.unwrap().guarded_slots, Some(3));
        assert_eq!(bounded.targets.len(), 3);
        assert_eq!(bounded.targets[0], bounded.targets[2]);
        let candidate = indirect_in(&report, entry("candidate")).unwrap().1;
        assert_eq!(candidate.targets.len(), 4);
        assert!(candidate.index.unwrap().guarded_slots.is_none());
        assert_eq!(bounded.targets, candidate.targets[..3]);
        let other_entry = indirect_in(&report, entry("shared_dispatch")).unwrap().1;
        assert_eq!(other_entry.targets, candidate.targets);
        assert!(other_entry.index.unwrap().guarded_slots.is_none());
        let (call, fixed) = indirect_in(&report, entry("fixed_pointer")).unwrap();
        assert_eq!(fixed.targets, [bounded.targets[0]]);
        assert!(fixed.index.is_none());
        let target = fixed.targets[0];
        assert!(report.references_to(target).iter().any(|reference| {
            reference.kind == ReferenceKind::Call && reference.source == call
        }));
        assert_eq!(
            report
                .references_to(target)
                .iter()
                .filter(|reference| {
                    reference.kind == ReferenceKind::CallCandidate && reference.source == source
                })
                .count(),
            1
        );
        for &target in &candidate.targets {
            assert!(report.instructions.contains_key(&target));
        }
        assert!(
            report.functions[&bounded.targets[1]]
                .sources
                .contains(&FunctionSource::IndirectCall)
        );
        assert_eq!(
            report.functions[&candidate.targets[3]].sources,
            [FunctionSource::IndirectCandidate].into()
        );
        assert!(indirect_in(&report, entry("clobbered")).is_none());
        assert!(indirect_in(&report, entry("writable")).is_none());

        let ir = lift_ir(&report, Mode::Arm64, entry("bounded"), Abi::SystemV64, None).unwrap();
        let operation = ir
            .blocks
            .iter()
            .flat_map(|block| &block.operations)
            .find(|operation| operation.address == source)
            .unwrap();
        assert_eq!(operation.indirect_call.as_ref(), Some(bounded));
        assert!(operation.text.contains("3 slots, bounds checked"));
        assert!(!report.reachable_blocks(entry("bounded")).contains(&target));
    }
}

#[test]
fn arm64_callback_targets_preserve_incremental_checkpoint_work() {
    let bytes = without_sections(ARM64_TABLE_RELR);
    let image = Image::parse(&bytes).unwrap();
    let full = analyze(&image, &[], Options::default()).unwrap();
    let limits = |max_instructions| Options {
        max_instructions,
        ..Options::default()
    };
    let (_, first) = analyze_incremental(&image, &[], limits(12), None, |_| Ok(())).unwrap();
    let first = first.unwrap();
    // This budget ends after the indexed calls have scheduled new functions.
    let (partial, second) = analyze_incremental(
        &image,
        &[],
        limits(full.instructions.len() - 3),
        Some(&first),
        |_| Ok(()),
    )
    .unwrap();
    let second = second.unwrap();
    assert!(partial.functions.values().any(|function| {
        function
            .sources
            .contains(&FunctionSource::IndirectCandidate)
    }));
    let delta = CheckpointDelta::between(&first, &second).unwrap();
    let mut patched = first;
    delta.apply(&mut patched).unwrap();
    assert_eq!(patched, second);

    let (snapshot, saved) = analyze_with_checkpoints(
        &image,
        &[],
        limits(full.instructions.len() - 3),
        AnalysisStart::Restore(&patched),
        |_, _| Ok(Control::Continue),
    )
    .unwrap();
    assert_eq!(saved.as_ref(), Some(&patched));
    assert_eq!(snapshot.indirect_calls, partial.indirect_calls);
    assert_eq!(snapshot.instructions, partial.instructions);

    let (resumed, next) =
        analyze_incremental(&image, &[], Options::default(), Some(&patched), |_| Ok(())).unwrap();
    assert!(next.is_none());
    assert_eq!(resumed.functions, full.functions);
    assert_eq!(resumed.instructions, full.instructions);
    assert_eq!(resumed.references, full.references);
    assert_eq!(resumed.indirect_calls, full.indirect_calls);
}

#[test]
fn aarch64_selector_tracks_helper_returns_and_keeps_caller_context_separate() {
    for bytes in [ARM64_SELECTOR, &without_sections(ARM64_SELECTOR)] {
        let image = Image::parse(bytes).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        let entry = |name| image.resolve(name).unwrap();
        let caller = entry("via_helper") + 12;
        let dispatcher = report.instructions[&caller].flow.target().unwrap();
        let (_, contextual) = indirect_in(&report, dispatcher).unwrap();
        assert!(contextual.selector_range.is_none());
        assert_eq!(
            contextual.caller_ranges,
            [
                CallerRange {
                    source: caller,
                    range: SelectorRange { first: 0, last: 2 }
                },
                CallerRange {
                    source: entry("via_constant") + 8,
                    range: SelectorRange { first: 1, last: 1 }
                },
            ]
        );
        assert_eq!(contextual.targets.len(), 4);

        let (source, direct) = indirect_in(&report, entry("direct_selector")).unwrap();
        assert_eq!(
            direct.selector_range,
            Some(SelectorRange { first: 0, last: 2 })
        );
        assert!(direct.caller_ranges.is_empty());
        assert_eq!(direct.targets, contextual.targets);
        assert!(
            report
                .references_to(direct.targets[1])
                .iter()
                .any(|reference| {
                    reference.source == source && reference.kind == ReferenceKind::CallCandidate
                })
        );
        assert!(
            report
                .references_to(direct.targets[3])
                .iter()
                .all(|reference| reference.source != source)
        );

        let (_, volatile) = indirect_in(&report, entry("volatile_selector")).unwrap();
        assert!(volatile.selector_range.is_none());
        assert!(volatile.caller_ranges.is_empty());
        let ir = lift_ir(&report, Mode::Arm64, dispatcher, Abi::SystemV64, None).unwrap();
        assert!(ir.to_string().contains("2 caller ranges"));
    }
}

#[test]
fn aarch64_selector_rebuilds_bounds_after_resuming_partial_analysis() {
    let bytes = without_sections(ARM64_SELECTOR);
    let image = Image::parse(&bytes).unwrap();
    let full = analyze(&image, &[], Options::default()).unwrap();
    let options = Options {
        max_instructions: full.instructions.len() - 3,
        ..Options::default()
    };
    let (partial, checkpoint) =
        analyze_incremental(&image, &[], options, None, |_| Ok(())).unwrap();
    assert!(partial.is_partial());
    assert!(
        partial
            .indirect_calls
            .values()
            .all(|call| call.selector_range.is_none() && call.caller_ranges.is_empty())
    );
    let (resumed, next) =
        analyze_incremental(&image, &[], Options::default(), checkpoint.as_ref(), |_| {
            Ok(())
        })
        .unwrap();
    assert!(checkpoint.is_some() && next.is_none());
    assert_eq!(resumed.indirect_calls, full.indirect_calls);
    assert_eq!(resumed.references, full.references);
}

#[test]
fn aarch64_glibc_stack_failure_ends_the_callers_block() {
    for bytes in [ARM64_NORETURN, &without_sections(ARM64_NORETURN)] {
        let image = Image::parse(bytes).unwrap();
        let entry = image.resolve("checked_value").unwrap();
        let call = entry + 4;
        let continuation = call + 4;
        let report = analyze(&image, &[], Options::default()).unwrap();

        assert!(report.non_returning_calls.contains(&call));
        assert!(matches!(
            report.instructions[&call].flow,
            Flow::Call { target: Some(_) }
        ));
        assert_eq!(report.blocks[&call].end, continuation);
        assert!(report.blocks[&call].successors.is_empty());
        assert!(!report.instructions.contains_key(&continuation));
        let (slot, import) = report.import_at_transfer(call).unwrap();
        assert_eq!(import.name, "__stack_chk_fail");
        assert!(report.references_to(slot).iter().any(|reference| {
            reference.kind == ReferenceKind::Import && reference.source == call
        }));
        let ir = lift_ir(&report, Mode::Arm64, entry, Abi::SystemV64, None).unwrap();
        let terminal = &ir
            .blocks
            .iter()
            .find(|block| block.address == call)
            .unwrap();
        assert!(matches!(&terminal.terminator.exit, IrExit::Stop { effect }
            if effect == "non-returning call"));
        assert!(terminal.operations[0].text.contains("__stack_chk_fail"));

        let independent = analyze(&image, &[continuation], Options::default()).unwrap();
        assert!(independent.instructions.contains_key(&continuation));
        assert!(independent.blocks[&call].successors.is_empty());

        let (_, checkpoint) = analyze_incremental(
            &image,
            &[],
            Options {
                max_instructions: 2,
                ..Options::default()
            },
            None,
            |_| Ok(()),
        )
        .unwrap();
        let (resumed, next) =
            analyze_incremental(&image, &[], Options::default(), checkpoint.as_ref(), |_| {
                Ok(())
            })
            .unwrap();
        assert!(checkpoint.is_some() && next.is_none());
        assert_eq!(
            serde_json::to_value(resumed).unwrap(),
            serde_json::to_value(report).unwrap()
        );
    }

    let mut bytes = ARM64_NORETURN.to_vec();
    let library = bytes
        .windows(b"libc.so.6\0".len())
        .position(|data| data == b"libc.so.6\0")
        .unwrap();
    bytes[library + 3] = b'x';
    let image = Image::parse(&bytes).unwrap();
    let entry = image.resolve("checked_value").unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    assert!(report.non_returning_calls.is_empty());
    assert!(report.instructions.contains_key(&(entry + 8)));
}
