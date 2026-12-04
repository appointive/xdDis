use object::{Object, ObjectSection, ObjectSymbol};
use xddis::{
    analysis::{FunctionSource, Options, ReferenceKind, analyze, analyze_incremental},
    decode::{Disassembler, Flow, Syntax},
    image::{Image, Mode},
};

// Rebuild with `zig cc -target bpfel-freestanding -O2 -g0 -c weights.c -o weights.o`.
const WEIGHTS: &[u8] = include_bytes!("fixtures/ebpf/weights.o");

#[test]
fn resolves_ebpf_section_calls_data_and_external_symbols() {
    let image = Image::parse(WEIGHTS).unwrap();
    let addr = |name| image.resolve(name).unwrap();
    assert_eq!(image.mode, Mode::Ebpf);
    assert!(image.is_relocatable());
    assert!(image.entry.is_none());
    assert!(image.warnings.is_empty());
    assert!(image.regions().windows(2).all(|pair| {
        pair[0].address + pair[0].size < pair[1].address && pair[1].address % 8 == 0
    }));
    let blank = image
        .regions()
        .iter()
        .find(|region| region.address == addr("blank"))
        .unwrap();
    assert_eq!(blank.size, 4);
    assert!(blank.file_bytes().is_empty());

    let report = analyze(&image, &[], Options::default()).unwrap();
    assert!(report.issues.is_empty());
    assert_eq!(report.functions.len(), 5);
    assert_eq!(report.instructions.len(), 31);
    for (source, target) in [
        (addr("sample_one") + 8, addr("double_weight")),
        (addr("sample_one") + 32, addr("add_one")),
        (addr("sample_two"), addr("double_weight")),
    ] {
        assert_eq!(
            report.instructions[&source].flow,
            Flow::Call {
                target: Some(target)
            }
        );
        assert!(report.references_to(target).iter().any(|reference| {
            reference.source == source && reference.kind == ReferenceKind::Call
        }));
    }
    for (source, target) in [
        (addr("sample_one") + 48, addr("value")),
        (addr("sample_one") + 64, addr("value")),
        (addr("sample_one") + 80, addr("private_weights")),
        (addr("sample_one") + 96, addr("private_weights") + 8),
        (addr("sample_two") + 8, addr("blank")),
        (addr("sample_two") + 24, addr("blank")),
    ] {
        assert_eq!(report.instructions[&source].memory_target, Some(target));
        assert!(report.references_to(target).iter().any(|reference| {
            reference.source == source && reference.kind == ReferenceKind::Memory
        }));
    }
    assert_eq!(report.references.len(), 9);

    let external = addr("sample_external");
    assert_eq!(
        report.instructions[&external].flow,
        Flow::Call { target: None }
    );
    assert_eq!(report.instructions[&(external + 8)].memory_target, None);
    assert_eq!(
        report.instructions[&external].text,
        "call external_average <unresolved>"
    );
    assert_eq!(
        report.instructions[&(external + 8)].text,
        "lddw r1, external_weight <unresolved>"
    );
    assert_eq!(
        image
            .imports
            .iter()
            .map(|import| import.name.as_str())
            .collect::<Vec<_>>(),
        ["external_average", "external_weight"]
    );

    let mut decoder = Disassembler::new(image.mode, Syntax::Intel);
    let call = addr("sample_one") + 32;
    let listing = image.decode_at(&mut decoder, call).unwrap();
    assert_eq!(listing, report.instructions[&call]);
    assert_eq!(&listing.bytes, &image.code_at(call).unwrap()[..8]);
    assert!(listing.text.ends_with("<add_one>"));
    let mut unsupported = Disassembler::new(image.mode, Syntax::Att);
    assert!(image.decode_at(&mut unsupported, call).is_err());
}

#[test]
fn ebpf_resume_keeps_relocated_targets_and_file_bytes() {
    let image = Image::parse(WEIGHTS).unwrap();
    let options = Options {
        max_instructions: 15,
        ..Options::default()
    };
    let (partial, checkpoint) =
        analyze_incremental(&image, &[], options, None, |_| Ok(())).unwrap();
    assert!(partial.instruction_limit_reached);
    assert!(
        partial
            .references
            .iter()
            .any(|reference| reference.kind == ReferenceKind::Call)
    );
    let (resumed, checkpoint) =
        analyze_incremental(&image, &[], Options::default(), checkpoint.as_ref(), |_| {
            Ok(())
        })
        .unwrap();
    assert!(checkpoint.is_none());
    let full = analyze(&image, &[], Options::default()).unwrap();
    assert_eq!(
        serde_json::to_value(resumed).unwrap(),
        serde_json::to_value(full).unwrap()
    );
}

#[test]
fn an_ebpf_program_section_with_no_function_symbol_gets_its_own_seed() {
    let elf = object::File::parse(WEIGHTS).unwrap();
    let symtab = elf
        .section_by_name(".symtab")
        .unwrap()
        .file_range()
        .unwrap()
        .0 as usize;
    let symbol = elf
        .symbols()
        .find(|symbol| symbol.name() == Ok("sample_two"))
        .unwrap();
    // The ELF64 st_info byte stores the type in its low nibble.
    let st_info = symtab + symbol.index().0 * 24 + 4;
    let mut fixture = WEIGHTS.to_vec();
    fixture[st_info] &= 0xf0;
    let image = Image::parse(&fixture).unwrap();
    let section = image
        .regions()
        .iter()
        .find(|region| region.name == "sample/two")
        .unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    assert!(
        report.functions[&section.address]
            .sources
            .contains(&FunctionSource::Fallback)
    );
    assert_eq!(
        report.instructions[&section.address].flow,
        Flow::Call {
            target: Some(image.resolve("double_weight").unwrap())
        }
    );
    assert_eq!(report.instructions.len(), 31);
}

#[test]
fn ebpf_invalid_call_relocations_do_not_create_false_edges() {
    let elf = object::File::parse(WEIGHTS).unwrap();
    let rel = elf
        .section_by_name(".relsample/one")
        .unwrap()
        .file_range()
        .unwrap()
        .0 as usize;
    let mut fixture = WEIGHTS.to_vec();
    // The upper half of the first ELF64 r_info names a nonexistent symbol.
    fixture[rel + 12..rel + 16].copy_from_slice(&u32::MAX.to_le_bytes());
    let image = Image::parse(&fixture).unwrap();
    let call = image.resolve("sample_one").unwrap() + 8;
    let report = analyze(&image, &[], Options::default()).unwrap();
    assert_eq!(report.instructions[&call].flow, Flow::Call { target: None });
    assert_eq!(
        report.instructions[&call].text,
        "call <unresolved relocation>"
    );
    assert!(
        report
            .references
            .iter()
            .all(|reference| reference.source != call)
    );
    assert_eq!(
        image.warnings,
        ["could not resolve 1 invalid eBPF code relocations"]
    );
}
