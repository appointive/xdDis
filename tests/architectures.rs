use xddis::{
    analysis::{EdgeKind, FunctionSource, Options, ReferenceKind, analyze, analyze_incremental},
    decode::{Disassembler, Flow, Syntax},
    decompile::decompile,
    image::{Image, Mode},
};

#[test]
fn aarch64_tracks_branches_calls_and_pc_relative_data() {
    let bytes: Vec<_> = [
        0xb400_0060_u32, // cbz x0, 0x400c
        0x9400_0004,     // bl 0x4014
        0x1400_0002,     // b 0x4010
        0x5800_00a1,     // ldr x1, 0x4020
        0xd65f_03c0,     // ret
        0x9000_0002,     // adrp x2, 0x4000
        0x9100_8042,     // add x2, x2, #0x20
        0xd65f_03c0,     // ret
        0,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let image = Image::raw(&bytes, Mode::Arm64, 0x4000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let entry = &report.blocks[&0x4000];
    assert_eq!(entry.successors[0].target, 0x400c);
    assert_eq!(entry.successors[0].kind, EdgeKind::Taken);
    assert_eq!(entry.successors[1].target, 0x4004);
    assert!(
        report.functions[&0x4014]
            .sources
            .contains(&FunctionSource::DirectCall)
    );
    assert_eq!(report.instructions[&0x4004].text, "bl #0x4014");
    assert_eq!(report.instructions[&0x401c].flow, Flow::Return);
    assert_eq!(report.instructions[&0x4018].memory_target, Some(0x4020));
    assert_eq!(
        report
            .references_to(0x4020)
            .iter()
            .map(|reference| (reference.source, reference.kind))
            .collect::<Vec<_>>(),
        [
            (0x400c, ReferenceKind::Memory),
            (0x4018, ReferenceKind::Memory)
        ]
    );
    assert!(!report.instructions.contains_key(&0x4020));
    assert!(decompile(&report, Mode::Arm64, 0x4000).is_none());

    let split = analyze(&image, &[0x4018], Options::default()).unwrap();
    assert_eq!(split.instructions[&0x4018].memory_target, None);
}

#[test]
fn aarch64_signed_displacements_alignment_and_indirect_flow() {
    let mut decoder = Disassembler::new(Mode::Arm64, Syntax::Intel);
    let instruction = |word: u32| word.to_le_bytes();
    let branch = decoder.decode(&instruction(0x3607_ffc0), 0x4010).unwrap();
    assert_eq!(branch.flow, Flow::Conditional { target: 0x4008 });
    assert_eq!(branch.text, "tbz w0, #0, #0x4008");
    let call = decoder.decode(&instruction(0xd63f_0040), 0x4010).unwrap();
    assert_eq!(call.flow, Flow::Call { target: None });
    assert!(decoder.decode(&instruction(0xd65f_03c0), 0x4012).is_err());
    assert!(
        decoder
            .decode(&instruction(0xd65f_03c0)[..3], 0x4010)
            .is_err()
    );
    assert!(Image::raw(&[0; 4], Mode::Arm64, 0x1001).is_err());
}

#[test]
fn riscv64_combines_standard_and_compressed_code_with_exact_targets() {
    let mut bytes: Vec<_> = [
        0x0005_0463_u32, // beqz a0, 0x8008
        0x00c0_00ef,     // jal 0x8010
        0x0000_8067,     // ret
        0x0000_0013,     // unreachable nop
        0x0000_1517,     // auipc a0, 1
        0xffc5_0513,     // addi a0, a0, -4
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    bytes.extend([0x11, 0xc1, 0x01, 0x00, 0x82, 0x80]); // c.beqz a0, +4, c.nop, c.jr ra
    let image = Image::raw(&bytes, Mode::RiscV64, 0x8000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    assert_eq!(
        report.instructions[&0x8000].flow,
        Flow::Conditional { target: 0x8008 }
    );
    assert!(report.instructions[&0x8004].text.ends_with("0x8010"));
    assert!(
        report.functions[&0x8010]
            .sources
            .contains(&FunctionSource::DirectCall)
    );
    assert_eq!(report.instructions[&0x8014].memory_target, Some(0x900c));
    assert_eq!(
        report.instructions[&0x8018].flow,
        Flow::Conditional { target: 0x801c }
    );
    assert_eq!(report.instructions[&0x801c].flow, Flow::Return);
    assert!(!report.instructions.contains_key(&0x800c));
}

#[test]
fn riscv32_compressed_calls_and_branches_wrap_in_the_32_bit_address_space() {
    let mut decoder = Disassembler::new(Mode::RiscV32, Syntax::Intel);
    let call = decoder.decode(&[0x11, 0x20], 0xffff_fffc).unwrap(); // c.jal +4
    assert_eq!(call.flow, Flow::Call { target: Some(0) });
    assert!(call.text.ends_with("0x0"));
    let back = decoder.decode(&[0xfd, 0xbf], 0).unwrap(); // c.j -2
    assert_eq!(
        back.flow,
        Flow::Jump {
            target: Some(0xffff_fffe)
        }
    );
    assert!(decoder.decode(&[0x6f, 0], 0x1000).is_err());
    assert!(Image::raw(&[0; 2], Mode::RiscV32, 0x1_0000_0000).is_err());
}

#[test]
fn riscv_auipc_jalr_discovers_the_callee_and_respects_later_block_entries() {
    let fixture = |last| {
        [
            0x0000_0097_u32, // auipc ra, 0
            0x0100_80e7,     // jalr ra, ra, 16
            0x0000_8067,     // ret
            0x0000_0013,     // unreachable nop
            last,
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>()
    };
    let returned = fixture(0x0000_8067);
    let image = Image::raw(&returned, Mode::RiscV64, 0x1000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    assert_eq!(
        report.instructions[&0x1004].flow,
        Flow::Call {
            target: Some(0x1010)
        }
    );
    assert!(
        report.functions[&0x1010]
            .sources
            .contains(&FunctionSource::DirectCall)
    );
    assert!(report.blocks.contains_key(&0x1010));
    assert_eq!(report.references_to(0x1010)[0].kind, ReferenceKind::Call);

    let reentered = fixture(0xff5f_f06f); // jal zero, 0x1004
    let image = Image::raw(&reentered, Mode::RiscV64, 0x1000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    assert!(report.blocks.contains_key(&0x1004));
    assert_eq!(
        report.instructions[&0x1004].flow,
        Flow::Call { target: None }
    );
    assert!(!report.functions.contains_key(&0x1010));
    assert!(report.references_to(0x1010).is_empty());

    // At the lower budget the paired transfer is still tentative. A later
    // branch can make the JALR a separate entry when decoding resumes.
    let options = Options {
        max_instructions: 2,
        ..Options::default()
    };
    let (partial, checkpoint) =
        analyze_incremental(&image, &[], options, None, |_| Ok(())).unwrap();
    assert!(matches!(
        partial.instructions[&0x1004].flow,
        Flow::Call {
            target: Some(0x1010)
        }
    ));
    let (resumed, checkpoint) =
        analyze_incremental(&image, &[], Options::default(), checkpoint.as_ref(), |_| {
            Ok(())
        })
        .unwrap();
    assert!(checkpoint.is_none());
    assert_eq!(
        serde_json::to_value(&resumed).unwrap(),
        serde_json::to_value(&report).unwrap()
    );
}
