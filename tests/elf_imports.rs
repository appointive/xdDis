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
fn elf_import_thunk_metadata_is_rebuilt_after_a_resume() {
    let image = Image::parse(PLT).unwrap();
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
