use xddis::{
    analysis::{Options, ReferenceKind, analyze, analyze_incremental},
    decompile::{Abi, ValueType, decompile_with_abi},
    image::{Image, Mode},
};

// Rebuild in fixtures/pe-imports using:
// zig dlltool -m i386:x86-64 -d msvcrt.def -l libmsvcrt.a
// zig cc -target x86_64-windows-gnu -nostdlib -shared -Wl,--entry,dll_entry -O2 -g0 -s -fno-builtin imports.c libmsvcrt.a -o imports.dll
const IMPORTS: &[u8] = include_bytes!("fixtures/pe-imports/imports.dll");

#[test]
fn names_and_types_crt_calls_in_a_pe_without_debug_symbols() {
    let image = Image::parse(IMPORTS).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    assert!(image.warnings.is_empty());
    assert_eq!(report.import_slots, image.import_slots);
    assert_eq!(report.import_slots.len(), 4);
    let strlen = report
        .import_slots
        .iter()
        .find(|(_, import)| import.name == "strlen")
        .unwrap();
    assert!(strlen.1.library.eq_ignore_ascii_case("msvcrt.dll"));
    assert_eq!(
        report
            .references_to(*strlen.0)
            .iter()
            .filter(|reference| reference.kind == ReferenceKind::Memory)
            .count(),
        2
    );

    let decompile = |name| {
        decompile_with_abi(
            &report,
            Mode::X64,
            image.resolve(name).unwrap(),
            Abi::WindowsX64,
        )
        .unwrap()
    };
    let measure = decompile("measure");
    let text = measure.to_string();
    assert!(
        text.starts_with("uint64_t measure(const char *arg1)"),
        "{text}"
    );
    assert!(text.contains("return strlen(arg1);"), "{text}");
    assert!(measure.parameters[0].source_type.is_none());

    let measure_plus = decompile("measure_plus").to_string();
    assert!(measure_plus.contains("strlen(arg1)"), "{measure_plus}");
    assert!(!measure_plus.contains("__call("), "{measure_plus}");

    let compare = decompile("compare_bytes").to_string();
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

    let release = decompile("release_memory").to_string();
    assert!(
        release.starts_with("void release_memory(void *arg1)"),
        "{release}"
    );
    assert!(release.contains("free(arg1);"), "{release}");

    let opaque = decompile("print_message");
    assert!(opaque.parameters.is_empty());
    assert!(opaque.to_string().contains("__call(puts);"));
    assert!(matches!(
        decompile("measure").parameters[0].value_type,
        ValueType::TypedPointer {
            read_only: true,
            ..
        }
    ));
}

#[test]
fn pe_import_slots_are_available_after_resuming_a_checkpoint() {
    let image = Image::parse(IMPORTS).unwrap();
    let limited = Options {
        max_instructions: 8,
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
    assert_eq!(resumed.import_slots, full.import_slots);
    let entry = image.resolve("compare_bytes").unwrap();
    let render = |analysis| {
        decompile_with_abi(analysis, Mode::X64, entry, Abi::WindowsX64)
            .unwrap()
            .to_string()
    };
    assert_eq!(render(&resumed), render(&full));
}
