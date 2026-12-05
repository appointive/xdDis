use xddis::{
    analysis::{
        AnalysisStart, Checkpoint, Control, EdgeKind, FunctionSource, Options, ReferenceKind,
        analyze, analyze_incremental, analyze_with_checkpoints,
    },
    decode::Flow,
    decompile::{Abi, IrExit, decompile_with_abi, lift_ir},
    image::{Image, Mode},
};

const BASE: u64 = 0x1000;
// zig cc -target aarch64-linux-gnu -O2 -g0 -fPIC -shared -s switch-arm64.c -o switch-arm64-clang.so
const ARM64_CLANG: &[u8] = include_bytes!("fixtures/elf-imports/switch-arm64-clang.so");
// zig cc -target aarch64-linux-gnu -c switch-arm64-formats.S -o formats.o
// zig ld.lld -shared -s --no-relax formats.o -o switch-arm64-formats.so
const ARM64_FORMATS: &[u8] = include_bytes!("fixtures/elf-imports/switch-arm64-formats.so");
// zig cc -target aarch64-linux-gnu -c switch-arm64-stack.S -o stack.o
// zig ld.lld -shared -s --no-relax stack.o -o switch-arm64-stack.so
const ARM64_STACK: &[u8] = include_bytes!("fixtures/elf-imports/switch-arm64-stack.so");
// zig cc -target aarch64-linux-gnu -c switch-arm64-loop.S -o loop.o
// zig ld.lld -shared -s --no-relax loop.o -o switch-arm64-loop.so
const ARM64_LOOP: &[u8] = include_bytes!("fixtures/elf-imports/switch-arm64-loop.so");
// Compile elf-imports/switch-arm64.c and arm64-switch/handlers.c separately
// using zig cc -target aarch64-windows-msvc -nostdlib -O2 -ffreestanding -c.
// zig lld-link /machine:arm64 /dll /noentry /nodefaultlib /export:dispatch_event ...
const ARM64_PE: &[u8] = include_bytes!("fixtures/arm64-switch/switch-arm64.dll");
// Compile the same sources using zig cc -target aarch64-macos -nostdlib
// -mmacosx-version-min=11.0 -O2 -ffreestanding -c. Link again with the same
// target and deployment version, using -nostdlib -dynamiclib -s.
const ARM64_MACHO: &[u8] = include_bytes!("fixtures/arm64-switch/switch-arm64.dylib");
// Compile elf-imports/switch-arm64.c and arm64-switch/handlers.c with
// zig cc -target riscv{32,64}-linux-gnu -nostdlib -O2 -ffreestanding -fPIC -c.
// For the uncompressed fixture add -mcpu=generic_rv64-c to both compilations.
// zig ld.lld -shared -s --no-relax switch.o handlers.o -o switch.so
const RISCV32: &[u8] = include_bytes!("fixtures/riscv-switch/switch-rv32.so");
const RISCV64: &[u8] = include_bytes!("fixtures/riscv-switch/switch-rv64.so");
const RISCV64_UNCOMPRESSED: &[u8] =
    include_bytes!("fixtures/riscv-switch/switch-rv64-uncompressed.so");

fn without_sections(bytes: &[u8]) -> Vec<u8> {
    let offset = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let mut bytes = bytes[..offset].to_vec();
    bytes[40..48].fill(0);
    bytes[58..64].fill(0);
    bytes
}

fn file_offset(image: &Image<'_>, address: u64) -> usize {
    let region = image
        .regions()
        .iter()
        .find(|region| (region.address..region.address + region.file_size).contains(&address))
        .unwrap();
    (region.file_offset.unwrap() + address - region.address) as usize
}

#[test]
fn recovers_riscv_switches_with_and_without_compressed_instructions() {
    for (bytes, mode, normalization_offset, jump_size) in [
        (RISCV32, Mode::RiscV32, 8, 2),
        (RISCV64, Mode::RiscV64, 8, 2),
        (RISCV64_UNCOMPRESSED, Mode::RiscV64, 16, 4),
    ] {
        let image = Image::parse_as(bytes, Some(mode)).unwrap();
        let entry = image.resolve("dispatch_event").unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        assert_eq!(report.jump_tables.len(), 1, "{mode:?}");
        let (&jump, table) = report.jump_tables.first_key_value().unwrap();
        assert_eq!(report.instructions[&jump].bytes.len(), jump_size);
        assert_eq!(table.case_targets.len(), 26);
        assert_eq!(table.case_targets[0], table.case_targets[2]);
        assert_eq!(table.case_targets[5], table.default_target);
        let selector = table.selector.as_ref().unwrap();
        assert_eq!(selector.register, "a0");
        assert_eq!(selector.before, entry + normalization_offset);
        assert_eq!(selector.first_case, 9);
        let dispatch = report.blocks.range(..=jump).next_back().unwrap().1;
        let successors: std::collections::BTreeSet<_> = dispatch
            .successors
            .iter()
            .map(|edge| {
                assert_eq!(edge.kind, EdgeKind::Case);
                edge.target
            })
            .collect();
        assert_eq!(successors, table.case_targets.iter().copied().collect());
        assert!(successors.is_subset(&report.reachable_blocks(entry).into_iter().collect()));
        for target in successors {
            assert!(report.references_to(target).iter().any(|reference| {
                reference.source == jump && reference.kind == ReferenceKind::Branch
            }));
        }
        assert!(report.references_to(table.address).iter().any(|reference| {
            reference.source == jump && reference.kind == ReferenceKind::Memory
        }));
        let ir = lift_ir(&report, mode, entry, Abi::Unknown, None).unwrap();
        assert!(
            matches!(&ir.blocks[0].terminator.exit, IrExit::Branch { condition, taken, .. }
            if condition == &format!("ult.{} a2, a0", mode.bitness()) && *taken == table.default_target)
        );
        assert!(ir.blocks.iter().any(|block| {
            block.terminator.address == jump
                && matches!(&block.terminator.exit, IrExit::Switch { selector: Some(selector), case_targets, default_target, .. }
                    if selector.first_case == 9 && case_targets == &table.case_targets && *default_target == table.default_target)
        }));
        assert!(
            ir.to_string()
                .contains(&format!("34:bb_{:x}", table.case_targets[25]))
        );
        let accesses: Vec<_> = ir
            .blocks
            .iter()
            .flat_map(|block| &block.operations)
            .filter_map(|operation| operation.stack_access)
            .collect();
        let word_bytes = i64::from(mode.bitness() / 8);
        assert_eq!(accesses.len(), 52);
        for (register, offset) in [(1, -word_bytes), (8, -2 * word_bytes)] {
            assert_eq!(
                accesses
                    .iter()
                    .filter(|access| {
                        access.offset == offset
                            && access.width == mode.bitness()
                            && access.entry_register == Some(register)
                    })
                    .count(),
                26
            );
        }
        let c = decompile_with_abi(&report, mode, entry, Abi::Unknown).unwrap();
        let text = c.to_string();
        let selector = format!("__selector_{jump:x}");
        let snapshot = text.find(&format!("{selector} =")).unwrap();
        let normalization = text.find("arg_0 = arg_0 - 0x9").unwrap();
        assert!(snapshot < normalization);
        for label in ["case 9:", "case 11:", "case 34:", "default:"] {
            assert!(text.contains(label), "missing {label} on {mode:?}");
        }
        assert!(!text.contains("case 14:")); // The hole shares the default destination.
    }
}

#[test]
fn riscv_ir_lifts_compressed_branch_operands() {
    for (encoding, predicate) in [(0xc111u16, "eq"), (0xe111, "ne")] {
        let code = [encoding, 0x8082, 0x8082].map(u16::to_le_bytes).concat();
        let image = Image::raw(&code, Mode::RiscV64, BASE).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        let ir = lift_ir(&report, Mode::RiscV64, BASE, Abi::Unknown, None).unwrap();
        assert!(
            matches!(&ir.blocks[0].terminator.exit, IrExit::Branch { condition, taken, other }
            if condition == &format!("{predicate}.64 a0, zero") && *taken == BASE + 4 && *other == BASE + 2)
        );
    }
}

#[test]
fn riscv_switch_rejects_signed_guards_writable_tables_and_bypassed_bounds() {
    use object::{
        LittleEndian, elf,
        read::elf::{FileHeader, ProgramHeader},
    };

    let image = Image::parse(RISCV64).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let (&jump, table) = report.jump_tables.first_key_value().unwrap();
    let dispatch = *report.blocks.range(..=jump).next_back().unwrap().0;
    let bypassed = analyze(&image, &[dispatch], Options::default()).unwrap();
    assert!(bypassed.jump_tables.is_empty());

    let mut signed = RISCV64.to_vec();
    let branch = file_offset(&image, dispatch - 4);
    signed[branch + 1] &= !0x20; // BLTU becomes BLT.
    let signed = analyze(&Image::parse(&signed).unwrap(), &[], Options::default()).unwrap();
    assert!(signed.jump_tables.is_empty());

    let mut invalid_slot = RISCV64.to_vec();
    let slot = file_offset(&image, table.address);
    invalid_slot[slot..slot + 4].copy_from_slice(&0x7fff_ffff_i32.to_le_bytes());
    let invalid = analyze(
        &Image::parse(&invalid_slot).unwrap(),
        &[],
        Options::default(),
    )
    .unwrap();
    assert!(invalid.jump_tables.is_empty());

    let header = elf::FileHeader64::<LittleEndian>::parse(RISCV64).unwrap();
    let segments = header.program_headers(LittleEndian, RISCV64).unwrap();
    let index = segments
        .iter()
        .position(|segment| {
            let start = segment.p_vaddr(LittleEndian);
            segment.p_type(LittleEndian) == elf::PT_LOAD
                && (start..start + segment.p_filesz(LittleEndian)).contains(&table.address)
        })
        .unwrap();
    let flags = header.e_phoff.get(LittleEndian) as usize
        + index * usize::from(header.e_phentsize.get(LittleEndian))
        + 4;
    let mut writable = RISCV64.to_vec();
    writable[flags] |= elf::PF_W as u8;
    let writable = analyze(&Image::parse(&writable).unwrap(), &[], Options::default()).unwrap();
    assert!(writable.jump_tables.is_empty());
}

#[test]
fn riscv_switch_checkpoint_resumes_after_discovery() {
    let bytes = without_sections(RISCV64);
    let image = Image::parse(&bytes).unwrap();
    let full = analyze(&image, &[], Options::default()).unwrap();
    assert_eq!(full.jump_tables.len(), 1);
    let options = Options {
        max_instructions: full.instructions.len() - 1,
        ..Options::default()
    };
    let (_, saved) = analyze_incremental(&image, &[], options, None, |_| Ok(())).unwrap();
    let stored = serde_json::to_value(saved.unwrap()).unwrap();
    assert!(stored["jump_tables"]["batches_started"].as_u64().unwrap() >= 1);
    let saved: Checkpoint = serde_json::from_value(stored).unwrap();
    let (resumed, next) =
        analyze_incremental(&image, &[], Options::default(), Some(&saved), |_| Ok(())).unwrap();
    assert!(next.is_none());
    let expected = serde_json::to_value(full).unwrap();
    let actual = serde_json::to_value(resumed).unwrap();
    for (field, expected) in expected.as_object().unwrap() {
        if let (Some(expected), Some(actual)) = (expected.as_object(), actual[field].as_object()) {
            assert_eq!(actual.len(), expected.len(), "{field}");
            for (key, value) in expected {
                assert_eq!(&actual[key], value, "{field}.{key}");
            }
        } else {
            assert_eq!(&actual[field], expected, "{field}");
        }
    }
}

#[test]
fn recovers_clang_aarch64_switch_labels_and_repeated_destinations() {
    for bytes in [ARM64_CLANG, &without_sections(ARM64_CLANG)] {
        let image = Image::parse(bytes).unwrap();
        let entry = image.resolve("dispatch_event").unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        let (&jump, table) = report.jump_tables.first_key_value().unwrap();
        assert_eq!(report.jump_tables.len(), 1);
        assert_eq!(table.case_targets.len(), 26);
        assert_eq!(table.case_targets[0], table.case_targets[2]);
        assert_eq!(table.case_targets[5], table.default_target);
        let selector = table.selector.as_ref().unwrap();
        assert_eq!(
            (
                selector.register.as_str(),
                selector.before,
                selector.first_case
            ),
            ("w0", entry, 9)
        );
        let block = &report.blocks.range(..=jump).next_back().unwrap().1;
        assert!(
            block
                .successors
                .iter()
                .all(|edge| edge.kind == EdgeKind::Case)
        );
        assert!(
            report
                .reachable_blocks(entry)
                .contains(&table.case_targets[25])
        );
        assert!(report.references_to(table.address).iter().any(|reference| {
            reference.source == jump && reference.kind == ReferenceKind::Memory
        }));
        let ir = lift_ir(&report, Mode::Arm64, entry, Abi::SystemV64, None).unwrap();
        let branch = ir
            .blocks
            .iter()
            .find(|block| block.terminator.address == jump)
            .unwrap();
        assert!(
            matches!(&branch.terminator.exit, IrExit::Switch { selector: Some(selector), case_targets, .. }
            if selector.first_case == 9 && case_targets.len() == 26)
        );
        assert!(
            ir.to_string()
                .contains(&format!("34:bb_{:x}", table.case_targets[25]))
        );
    }
}

#[test]
fn recovers_clang_aarch64_switches_in_windows_and_macos_images() {
    let slice_offset = 16_384;
    let mut universal = vec![0; slice_offset];
    for (field, value) in [
        0xcafe_babe,
        1,
        object::macho::CPU_TYPE_ARM64,
        0,
        slice_offset as u32,
        ARM64_MACHO.len() as u32,
        14,
    ]
    .into_iter()
    .enumerate()
    {
        universal[field * 4..field * 4 + 4].copy_from_slice(&value.to_be_bytes());
    }
    universal.extend_from_slice(ARM64_MACHO);
    for (bytes, entry) in [
        (ARM64_PE, "dispatch_event"),
        (ARM64_MACHO, "_dispatch_event"),
        (universal.as_slice(), "_dispatch_event"),
    ] {
        let image = Image::parse_as(bytes, Some(Mode::Arm64)).unwrap();
        let entry = image.resolve(entry).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        assert_eq!(report.jump_tables.len(), 1);
        let (&jump, table) = report.jump_tables.first_key_value().unwrap();
        assert_eq!(table.case_targets.len(), 26);
        assert_eq!(table.case_targets[0], table.case_targets[2]);
        assert_eq!(table.case_targets[5], table.default_target);
        let selector = table.selector.as_ref().unwrap();
        assert_eq!(
            (
                selector.register.as_str(),
                selector.before,
                selector.first_case
            ),
            ("w0", entry, 9)
        );
        let block = report.blocks.range(..=jump).next_back().unwrap().1;
        assert!(
            block
                .successors
                .iter()
                .all(|edge| edge.kind == EdgeKind::Case)
        );
        assert!(
            report
                .reachable_blocks(entry)
                .contains(&table.case_targets[25])
        );
        assert!(report.references_to(table.address).iter().any(|reference| {
            reference.source == jump && reference.kind == ReferenceKind::Memory
        }));
        let ir = lift_ir(&report, Mode::Arm64, entry, Abi::SystemV64, None).unwrap();
        let branch = ir
            .blocks
            .iter()
            .find(|block| block.terminator.address == jump)
            .unwrap();
        assert!(
            matches!(&branch.terminator.exit, IrExit::Switch { selector: Some(selector), case_targets, .. }
                if selector.first_case == 9 && case_targets.len() == 26)
        );

        let (_, checkpoint) = analyze_incremental(
            &image,
            &[],
            Options {
                max_instructions: report.instructions.len() - 1,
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
}

#[test]
fn aarch64_pe_rejects_tables_in_writable_or_relocated_data() {
    use object::pe;
    let image = Image::parse(ARM64_PE).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let table = report.jump_tables.values().next().unwrap();
    let pe_offset = u32::from_le_bytes(ARM64_PE[0x3c..0x40].try_into().unwrap()) as usize;
    let optional = pe_offset + 24;
    let optional_size =
        u16::from_le_bytes(ARM64_PE[pe_offset + 20..pe_offset + 22].try_into().unwrap());
    let section_table = optional + usize::from(optional_size);
    let rdata_characteristics = ARM64_PE[section_table..]
        .chunks_exact(40)
        .position(|section| section.starts_with(b".rdata\0"))
        .map(|index| section_table + index * 40 + 36)
        .unwrap();
    let mut writable = ARM64_PE.to_vec();
    let flags = u32::from_le_bytes(
        writable[rdata_characteristics..rdata_characteristics + 4]
            .try_into()
            .unwrap(),
    );
    writable[rdata_characteristics..rdata_characteristics + 4]
        .copy_from_slice(&(flags | pe::IMAGE_SCN_MEM_WRITE).to_le_bytes());

    // Redirect the fixture's legitimate pointer relocation into a table slot.
    let reloc_dir = optional + 112 + pe::IMAGE_DIRECTORY_ENTRY_BASERELOC * 8;
    let reloc_rva = u32::from_le_bytes(ARM64_PE[reloc_dir..reloc_dir + 4].try_into().unwrap());
    let offset = file_offset(&image, image.base + u64::from(reloc_rva));
    let mut relocated = ARM64_PE.to_vec();
    let table_rva = u32::try_from(table.address - image.base).unwrap();
    let slot = table_rva + 8;
    relocated[offset..offset + 4].copy_from_slice(&(slot & !0xfff).to_le_bytes());
    let relocation = pe::IMAGE_REL_BASED_DIR64 << 12 | (slot & 0xfff) as u16;
    relocated[offset + 8..offset + 10].copy_from_slice(&relocation.to_le_bytes());

    let iat_dir = optional + 112 + pe::IMAGE_DIRECTORY_ENTRY_IAT * 8;
    let mut imported = ARM64_PE.to_vec();
    imported[iat_dir..iat_dir + 4].copy_from_slice(&table_rva.to_le_bytes());
    imported[iat_dir + 4..iat_dir + 8].copy_from_slice(&8_u32.to_le_bytes());

    let mut malformed = ARM64_PE.to_vec();
    malformed[offset + 4..offset + 8].copy_from_slice(&7_u32.to_le_bytes());
    for bytes in [writable, relocated, imported, malformed] {
        let image = Image::parse(&bytes).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        assert!(report.jump_tables.is_empty());
    }
}

#[test]
fn aarch64_macho_rejects_tables_in_segments_that_can_be_written() {
    use object::macho;
    let mut bytes = ARM64_MACHO.to_vec();
    // The Zig fixture places __TEXT in its first segment command.
    assert_eq!(
        u32::from_le_bytes(bytes[32..36].try_into().unwrap()),
        macho::LC_SEGMENT_64
    );
    assert_eq!(&bytes[40..47], b"__TEXT\0");
    let maxprot = 32 + 56;
    let flags = u32::from_le_bytes(bytes[maxprot..maxprot + 4].try_into().unwrap());
    bytes[maxprot..maxprot + 4].copy_from_slice(&(flags | macho::VM_PROT_WRITE).to_le_bytes());
    let image = Image::parse(&bytes).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    assert!(report.jump_tables.is_empty());
}

#[test]
fn aarch64_signed_tables_preserve_default_cases_and_callbacks() {
    for bytes in [ARM64_FORMATS, &without_sections(ARM64_FORMATS)] {
        let image = Image::parse(bytes).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        assert_eq!(report.jump_tables.len(), 2);
        let (_, narrow) = report.jump_tables.first_key_value().unwrap();
        assert_eq!(narrow.selector.as_ref().unwrap().first_case, -3);
        assert_eq!(narrow.case_targets[0], narrow.case_targets[2]);
        let first = &report.blocks[&narrow.case_targets[0]];
        let (_, callback) = report.block_indirect_calls(first).next().unwrap();
        assert_eq!(callback.targets.len(), 1);
        assert!(
            report.functions[&callback.targets[0]]
                .sources
                .contains(&FunctionSource::IndirectCall)
        );
        let ir = lift_ir(
            &report,
            Mode::Arm64,
            image.resolve("switch_relative16").unwrap(),
            Abi::SystemV64,
            None,
        )
        .unwrap();
        assert!(
            ir.to_string()
                .contains(&format!("-3:bb_{:x}", narrow.case_targets[0]))
        );
        let c = xddis::decompile::decompile(&report, image.mode, ir.entry).unwrap();
        let text = c.to_string();
        assert!(text.contains("case -3:\n            case -1:"), "{text}");
        assert!(
            text.contains("case -2:") && text.contains("default:"),
            "{text}"
        );
        let (_, wide) = report.jump_tables.last_key_value().unwrap();
        assert_eq!(wide.case_targets[2], wide.default_target);
        assert_eq!(wide.selector.as_ref().unwrap().register, "x0");
    }
}

#[test]
fn aarch64_switch_proof_rejects_unbounded_upper_bits_and_bad_slots() {
    let bytes = without_sections(ARM64_FORMATS);
    let image = Image::parse(&bytes).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let (&jump, wide) = report.jump_tables.last_key_value().unwrap();
    let entry = image.resolve("switch_relative32").unwrap();
    // Narrowing the compare leaves the high half of the 64-bit load index unchecked.
    let mut changed = bytes.clone();
    changed[file_offset(&image, entry) + 3] &= 0x7f;
    let invalid = analyze(&Image::parse(&changed).unwrap(), &[], Options::default()).unwrap();
    assert!(!invalid.jump_tables.contains_key(&jump));
    let dispatch = report.blocks.range(..=jump).next_back().unwrap().0;
    let invalid = analyze(&image, &[*dispatch], Options::default()).unwrap();
    assert!(!invalid.jump_tables.contains_key(&jump));
    let mut changed = bytes.clone();
    let slot = file_offset(&image, wide.address);
    changed[slot..slot + 4].copy_from_slice(&0x7fff_ffffu32.to_le_bytes());
    let invalid = analyze(&Image::parse(&changed).unwrap(), &[], Options::default()).unwrap();
    assert!(!invalid.jump_tables.contains_key(&jump));
}

#[test]
fn aarch64_saved_analysis_resumes_both_switch_and_callback_discovery() {
    let bytes = without_sections(ARM64_FORMATS);
    let image = Image::parse(&bytes).unwrap();
    let full = analyze(&image, &[], Options::default()).unwrap();
    for budget in [8, 18, full.instructions.len() - 1] {
        let options = Options {
            max_instructions: budget,
            ..Options::default()
        };
        let (_, checkpoint) = analyze_incremental(&image, &[], options, None, |_| Ok(())).unwrap();
        let checkpoint = checkpoint.unwrap();
        assert_eq!(checkpoint.attempts(), budget);
        let stored = serde_json::to_vec(&checkpoint).unwrap();
        let checkpoint: Checkpoint = serde_json::from_slice(&stored).unwrap();
        let (resumed, next) =
            analyze_incremental(&image, &[], Options::default(), Some(&checkpoint), |_| {
                Ok(())
            })
            .unwrap();
        assert!(next.is_none());
        assert_eq!(
            serde_json::to_value(&resumed).unwrap(),
            serde_json::to_value(&full).unwrap(),
            "budget {budget}"
        );
    }
}

#[test]
fn aarch64_switch_recovers_a_stack_spill_across_a_join_and_frame_adjustment() {
    let bytes = without_sections(ARM64_STACK);
    let image = Image::parse(&bytes).unwrap();
    let entry = image.resolve("switch_spilled").unwrap();
    let jump = entry + 60;
    let full = analyze(&image, &[], Options::default()).unwrap();
    let table = &full.jump_tables[&jump];
    assert_eq!(table.case_targets, [entry + 64, entry + 72, entry + 80]);
    assert_eq!(table.default_target, entry + 80);
    assert!(full.reachable_blocks(entry).contains(&(entry + 64)));
    let ir = lift_ir(&full, Mode::Arm64, entry, Abi::SystemV64, None).unwrap();
    assert!(ir.blocks.iter().any(|block| {
        block.terminator.address == jump
            && matches!(&block.terminator.exit, IrExit::Switch { case_targets, .. }
                if case_targets == &table.case_targets)
    }));

    let budget = full.instructions.len() - 1;
    let options = Options {
        max_instructions: budget,
        ..Options::default()
    };
    let (_, checkpoint) = analyze_incremental(&image, &[], options, None, |_| Ok(())).unwrap();
    let serialized = serde_json::to_vec(&checkpoint.unwrap()).unwrap();
    let checkpoint = serde_json::from_slice(&serialized).unwrap();
    let (resumed, next) =
        analyze_incremental(&image, &[], Options::default(), Some(&checkpoint), |_| {
            Ok(())
        })
        .unwrap();
    assert!(next.is_none());
    assert_eq!(
        serde_json::to_value(&full).unwrap(),
        serde_json::to_value(&resumed).unwrap()
    );

    // Load in the guard's predecessor trace, before the register is used in the dispatch.
    let mut before_guard = bytes.clone();
    let offset = file_offset(&image, entry + 32);
    let load = file_offset(&image, entry + 44);
    before_guard.copy_within(load..load + 4, offset);
    before_guard[load..load + 4].copy_from_slice(&0xd503_201f_u32.to_le_bytes());
    let changed = Image::parse(&before_guard).unwrap();
    let report = analyze(&changed, &[], Options::default()).unwrap();
    assert_eq!(
        serde_json::to_value(&report.jump_tables[&jump]).unwrap(),
        serde_json::to_value(table).unwrap()
    );
}

#[test]
fn aarch64_switch_checks_stack_writes_and_all_incoming_paths() {
    let image = Image::parse(ARM64_STACK).unwrap();
    let entry = image.resolve("switch_spilled").unwrap();
    let other_path = entry + 24;
    let overwrite = file_offset(&image, other_path);
    let jump = entry + 60;
    assert!(
        !analyze(&image, &[other_path], Options::default())
            .unwrap()
            .jump_tables
            .contains_key(&jump)
    );
    for (replacement, description) in [
        (0xb800_c3e2_u32, "stur w2, [sp, #12], partial overlap"),
        (0xf900_07e3, "str x3, [sp, #8], unknown replacement"),
        (0xb900_0062, "str w2, [x3], possible alias"),
        (0xd63f_0060, "blr x3, possible write through an alias"),
        (0x9100_007f, "mov sp, x3, unknown stack pointer"),
    ] {
        let mut bytes = ARM64_STACK.to_vec();
        bytes[overwrite..overwrite + 4].copy_from_slice(&replacement.to_le_bytes());
        let changed = Image::parse(&bytes).unwrap();
        let report = analyze(&changed, &[], Options::default()).unwrap();
        assert!(!report.jump_tables.contains_key(&jump), "{description}");
    }
}

#[test]
fn aarch64_switch_keeps_case_edges_that_loop_to_the_guard() {
    let bytes = without_sections(ARM64_LOOP);
    let image = Image::parse(&bytes).unwrap();
    let start = image.resolve("switch_in_loop").unwrap();
    let guard = start + 16;
    let dispatch = start + 24;
    let jump = start + 36;
    let loop_case = start + 40;
    let full = analyze(&image, &[], Options::default()).unwrap();
    let table = &full.jump_tables[&jump];
    assert_eq!(table.case_targets, [loop_case, start + 52, start + 60]);
    assert_eq!(table.default_target, start + 60);
    assert!(
        full.blocks[&dispatch]
            .successors
            .iter()
            .any(|edge| edge.kind == EdgeKind::Case && edge.target == loop_case)
    );
    assert!(
        full.blocks[&loop_case]
            .successors
            .iter()
            .any(|edge| edge.target == guard)
    );
    let ir = lift_ir(&full, Mode::Arm64, start, Abi::SystemV64, None).unwrap();
    assert!(ir.blocks.iter().any(|block| {
        block.terminator.address == jump
            && matches!(&block.terminator.exit, IrExit::Switch { case_targets, .. }
                    if case_targets == &table.case_targets)
    }));
    for budget in 13..full.instructions.len() {
        let (_, checkpoint) = analyze_incremental(
            &image,
            &[],
            Options {
                max_instructions: budget,
                ..Options::default()
            },
            None,
            |_| Ok(()),
        )
        .unwrap();
        let stored = serde_json::to_value(checkpoint.unwrap()).unwrap();
        assert!(stored["jump_tables"]["arm64_case_origins"].is_object());
        let checkpoint = serde_json::from_value(stored).unwrap();
        let (resumed, next) =
            analyze_incremental(&image, &[], Options::default(), Some(&checkpoint), |_| {
                Ok(())
            })
            .unwrap();
        assert!(next.is_none());
        assert_eq!(
            serde_json::to_value(resumed).unwrap(),
            serde_json::to_value(&full).unwrap(),
            "budget {budget}"
        );
    }

    // A case can also enter the whole bounds check without a separate block.
    let mut direct = bytes.clone();
    direct[file_offset(&image, table.address)] = (-6_i8) as u8;
    let changed = Image::parse(&direct).unwrap();
    let report = analyze(&changed, &[], Options::default()).unwrap();
    assert_eq!(report.jump_tables[&jump].case_targets[0], guard);
    // Entering at the conditional branch would bypass its compare.
    direct[file_offset(&image, table.address)] = (-5_i8) as u8;
    let changed = Image::parse(&direct).unwrap();
    let report = analyze(&changed, &[], Options::default()).unwrap();
    assert!(report.jump_tables.is_empty());
}

#[test]
fn aarch64_switch_drops_a_table_if_a_case_changes_its_base() {
    let image = Image::parse(ARM64_LOOP).unwrap();
    let start = image.resolve("switch_in_loop").unwrap();
    let mut bytes = ARM64_LOOP.to_vec();
    let changed = file_offset(&image, start + 44);
    bytes[changed..changed + 4].copy_from_slice(&0xaa02_03f3_u32.to_le_bytes()); // mov x19, x2
    let image = Image::parse(&bytes).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    assert!(report.instructions.contains_key(&(start + 44)));
    assert!(report.jump_tables.is_empty());
}

#[test]
fn older_aarch64_checkpoint_can_resume_without_case_origins() {
    let image = Image::parse(ARM64_LOOP).unwrap();
    let (_, saved) = analyze_incremental(
        &image,
        &[],
        Options {
            max_instructions: 15,
            ..Options::default()
        },
        None,
        |_| Ok(()),
    )
    .unwrap();
    let mut stored = serde_json::to_value(saved.unwrap()).unwrap();
    let scan = stored["jump_tables"].as_object_mut().unwrap();
    assert!(scan.remove("arm64_case_origins").is_some());
    let legacy = serde_json::from_value(stored).unwrap();
    let (resumed, next) =
        analyze_incremental(&image, &[], Options::default(), Some(&legacy), |_| Ok(())).unwrap();
    let full = analyze(&image, &[], Options::default()).unwrap();
    assert!(next.is_none());
    assert_eq!(resumed.instructions, full.instructions);
    assert!(resumed.jump_tables.is_empty());
}

fn relative_table() -> Vec<u8> {
    let mut bytes = vec![0xcc; 0x51];
    let dispatch = [
        0x83, 0xf9, 2, // cmp ecx, 2
        0x77, 0x1b, // ja 0x1020
        0x89, 0xc8, // mov eax, ecx
        0x48, 0x8d, 0x15, 0x32, 0, 0, 0, // lea rdx, [0x1040]
        0x48, 0x63, 0x04, 0x82, // movsxd rax, dword [rdx + rax*4]
        0x48, 0x01, 0xd0, // add rax, rdx
        0xff, 0xe0, // jmp rax
    ];
    bytes[..dispatch.len()].copy_from_slice(&dispatch);
    for offset in [0x20, 0x28, 0x50] {
        bytes[offset] = 0xc3;
    }
    bytes[0x30..0x36].copy_from_slice(&[0xe8, 0x1b, 0, 0, 0, 0xc3]); // call 0x1050; ret
    for (index, offset) in [-24_i32, -16, -24].into_iter().enumerate() {
        let start = 0x40 + index * 4;
        bytes[start..start + 4].copy_from_slice(&offset.to_le_bytes());
    }
    bytes
}

#[test]
fn a_live_snapshot_keeps_pending_jump_table_targets() {
    let bytes = relative_table();
    let image = Image::raw(&bytes, Mode::X64, BASE).unwrap();
    let options = Options::default();
    let mut snapshot = None;
    let (complete, _) = analyze_with_checkpoints(
        &image,
        &[],
        options,
        AnalysisStart::Fresh,
        |progress, capture| {
            if progress.attempts > 0 && snapshot.is_none() {
                snapshot = capture.map(|capture| capture());
            }
            Ok(Control::Continue)
        },
    )
    .unwrap();
    assert!(snapshot.is_some());
    assert!(!complete.jump_tables.is_empty());
    let (resumed, next) =
        analyze_incremental(&image, &[], options, snapshot.as_ref(), |_| Ok(())).unwrap();
    assert!(next.is_none());
    assert_eq!(
        serde_json::to_value(resumed).unwrap(),
        serde_json::to_value(complete).unwrap()
    );
}

#[test]
fn resumes_a_saved_jump_table_analysis_at_the_original_decode_budget() {
    let bytes = relative_table();
    let image = Image::raw(&bytes, Mode::X64, BASE).unwrap();
    let complete = analyze(&image, &[], Options::default()).unwrap();
    for budget in [2, 8, 9, 10, 11] {
        let options = Options {
            max_instructions: budget,
            ..Options::default()
        };
        let (partial, checkpoint) =
            analyze_incremental(&image, &[], options, None, |_| Ok(())).unwrap();
        assert!(partial.instruction_limit_reached, "budget {budget}");
        let serialized = serde_json::to_vec(&checkpoint.unwrap()).unwrap();
        let checkpoint: Checkpoint = serde_json::from_slice(&serialized).unwrap();
        let (reopened, paused) =
            analyze_incremental(&image, &[], options, Some(&checkpoint), |progress| {
                assert_eq!(progress.attempts, budget);
                Ok(())
            })
            .unwrap();
        assert_eq!(
            serde_json::to_value(&reopened).unwrap(),
            serde_json::to_value(&partial).unwrap()
        );
        let (resumed, next) = analyze_incremental(
            &image,
            &[],
            Options::default(),
            paused.as_ref(),
            |progress| {
                assert!(progress.attempts >= budget);
                Ok(())
            },
        )
        .unwrap();
        assert!(next.is_none());
        assert_eq!(
            serde_json::to_value(&resumed).unwrap(),
            serde_json::to_value(&complete).unwrap(),
            "budget {budget}"
        );
    }
}

#[test]
fn relative_table_discovers_cfg_cases_references_and_a_hidden_callee() {
    let bytes = relative_table();
    let image = Image::raw(&bytes, Mode::X64, BASE).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let table = &report.jump_tables[&0x1015];
    assert_eq!(table.address, 0x1040);
    assert_eq!(table.default_target, 0x1020);
    assert_eq!(table.case_targets, [0x1028, 0x1030, 0x1028]);
    assert_eq!(
        report.instructions[&0x1015].flow,
        Flow::Jump { target: None }
    );
    assert_eq!(
        report.blocks[&0x1005]
            .successors
            .iter()
            .map(|edge| (edge.kind, edge.target))
            .collect::<Vec<_>>(),
        [(EdgeKind::Case, 0x1028), (EdgeKind::Case, 0x1030)]
    );
    assert!(report.reachable_blocks(BASE).contains(&0x1030));
    assert!(
        report.functions[&0x1050]
            .sources
            .contains(&FunctionSource::DirectCall)
    );
    assert!(
        report
            .references_to(0x1028)
            .iter()
            .any(|reference| reference.source == 0x1015 && reference.kind == ReferenceKind::Branch)
    );
    assert!(
        report
            .references_to(0x1040)
            .iter()
            .any(|reference| reference.source == 0x1015 && reference.kind == ReferenceKind::Memory)
    );
    assert!(!report.instructions.contains_key(&0x1040));
    let ir = lift_ir(&report, Mode::X64, BASE, Abi::WindowsX64, None).unwrap();
    assert!(
        matches!(&ir.blocks[1].terminator.exit, IrExit::Switch { table_address: 0x1040, case_targets, .. } if case_targets == &[0x1028, 0x1030, 0x1028])
    );
}

#[test]
fn rejects_tables_with_unproven_indices_bad_targets_or_alternate_entries() {
    let bytes = relative_table();
    let image = Image::raw(&bytes, Mode::X64, BASE).unwrap();
    assert!(
        analyze(&image, &[0x1005], Options::default())
            .unwrap()
            .jump_tables
            .is_empty()
    );

    let mut bypass = bytes.clone();
    bypass[0x30..0x32].copy_from_slice(&[0xeb, 0xd3]); // case jumps back to 0x1005, bypassing the guard
    let image = Image::raw(&bypass, Mode::X64, BASE).unwrap();
    assert!(
        analyze(&image, &[], Options::default())
            .unwrap()
            .jump_tables
            .is_empty()
    );

    let mut unproven = bytes.clone();
    unproven[5] = 0x88; // mov al, cl leaves the upper register bits unknown
    let image = Image::raw(&unproven, Mode::X64, BASE).unwrap();
    assert!(
        analyze(&image, &[], Options::default())
            .unwrap()
            .jump_tables
            .is_empty()
    );

    let mut invalid = bytes;
    invalid[0x44..0x48].copy_from_slice(&0x1000_i32.to_le_bytes());
    let image = Image::raw(&invalid, Mode::X64, BASE).unwrap();
    assert!(
        analyze(&image, &[], Options::default())
            .unwrap()
            .jump_tables
            .is_empty()
    );
}

#[test]
fn resolves_a_guarded_absolute_pointer_table() {
    let mut bytes = vec![0xcc; 0x50];
    let dispatch = [
        0x48, 0x83, 0xf9, 2, // cmp rcx, 2
        0x73, 0x18, // jae 0x101e
        0xff, 0x24, 0xcd, 0x40, 0x10, 0, 0, // jmp qword [rcx*8 + 0x1040]
    ];
    bytes[..dispatch.len()].copy_from_slice(&dispatch);
    for offset in [0x1e, 0x20, 0x28] {
        bytes[offset] = 0xc3;
    }
    bytes[0x40..0x48].copy_from_slice(&0x1020_u64.to_le_bytes());
    bytes[0x48..0x50].copy_from_slice(&0x1028_u64.to_le_bytes());
    let image = Image::raw(&bytes, Mode::X64, BASE).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    assert_eq!(report.jump_tables[&0x1006].case_targets, [0x1020, 0x1028]);
}

#[test]
fn resolves_unsigned_offsets_with_a_table_displaced_from_the_origin() {
    let mut bytes = relative_table();
    bytes[0x0a] = 0x12; // lea rdx, [0x1020]
    bytes[0x0e..0x12].copy_from_slice(&[0x8b, 0x44, 0x82, 0x20]); // mov eax, [rdx+rax*4+0x20]
    for (index, offset) in [8_u32, 16, 8].into_iter().enumerate() {
        let start = 0x40 + index * 4;
        bytes[start..start + 4].copy_from_slice(&offset.to_le_bytes());
    }
    let image = Image::raw(&bytes, Mode::X64, BASE).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    assert_eq!(report.jump_tables[&0x1015].address, 0x1040);
    assert_eq!(
        report.jump_tables[&0x1015].case_targets,
        [0x1028, 0x1030, 0x1028]
    );
}

#[test]
fn reconstructs_original_positive_and_negative_case_values_without_gotos() {
    let mut body = relative_table();
    body[0x28..0x2e].copy_from_slice(&[0xb8, 11, 0, 0, 0, 0xc3]);
    body.resize(0x56, 0xcc);
    body[0x50..0x56].copy_from_slice(&[0xb8, 12, 0, 0, 0, 0xc3]);
    for (normalization, labels) in [
        ([0x83, 0xe9, 10], ["10", "11", "12"]),   // sub ecx, 10
        ([0x83, 0xc1, 3], ["-3", "-2", "-1"]),    // add ecx, 3
        ([0x8d, 0x49, 0xf6], ["10", "11", "12"]), // lea ecx, [rcx - 10]
    ] {
        let bytes: Vec<_> = normalization
            .into_iter()
            .chain(body.iter().copied())
            .collect();
        let image = Image::raw(&bytes, Mode::X64, BASE).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        let code = decompile_with_abi(&report, Mode::X64, BASE, Abi::WindowsX64).unwrap();
        let text = code.to_string();
        assert!(
            text.contains("switch (") && text.contains("default:"),
            "{text}"
        );
        for label in labels {
            assert!(text.contains(&format!("case {label}:")), "{text}");
        }
        assert!(
            !code.uses_goto && !text.contains("__switch_") && !text.contains("__jump("),
            "{text}"
        );
    }
}

#[test]
fn recovers_negative_cases_when_dispatch_inherits_the_zero_extended_index() {
    let mut body = relative_table();
    body.copy_within(7..0x17, 5); // remove mov eax, ecx
    body[8] = 0x34; // update the RIP-relative table address after moving lea
    body[0x0f] = 0x8a; // movsxd rax, [rdx + rcx*4]
    body[0x15..0x17].fill(0xcc);
    body[0x28..0x2e].copy_from_slice(&[0xb8, 11, 0, 0, 0, 0xc3]);
    body.resize(0x56, 0xcc);
    body[0x50..0x56].copy_from_slice(&[0xb8, 12, 0, 0, 0, 0xc3]);
    let bytes: Vec<_> = [0x83, 0xc1, 3] // add ecx, 3
        .into_iter()
        .chain(body)
        .collect();
    let image = Image::raw(&bytes, Mode::X64, BASE).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let code = decompile_with_abi(&report, Mode::X64, BASE, Abi::WindowsX64).unwrap();
    let text = code.to_string();
    for label in ["case -3:", "case -2:", "case -1:", "default:"] {
        assert!(text.contains(label), "{text}");
    }
    assert!(!code.uses_goto && !text.contains("__jump("), "{text}");
}

#[test]
fn keeps_dispatch_effects_when_a_case_returns_the_computed_target_register() {
    let bytes = relative_table();
    let image = Image::raw(&bytes, Mode::X64, BASE).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let text = decompile_with_abi(&report, Mode::X64, BASE, Abi::WindowsX64)
        .unwrap()
        .to_string();
    assert!(
        text.contains("switch (__switch_1005)") && text.contains("default:"),
        "{text}"
    );
    assert!(text.contains("rax =") && text.contains("case 2:"), "{text}");
}
