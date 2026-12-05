use object::{
    elf,
    read::elf::{Dyn, ElfFile64, ProgramHeader},
};
use xddis::{
    analysis::{FunctionSource, Options, ReferenceKind, analyze, analyze_incremental},
    decompile::{Abi, decompile_with_abi},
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

fn without_sections(bytes: &[u8]) -> Vec<u8> {
    let offset = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let mut bytes = bytes[..offset].to_vec();
    bytes[40..48].fill(0);
    bytes[58..64].fill(0);
    bytes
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
