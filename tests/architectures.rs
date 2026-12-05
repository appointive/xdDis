use xddis::{
    analysis::{EdgeKind, FunctionSource, Options, ReferenceKind, analyze, analyze_incremental},
    decode::{Disassembler, Flow, Syntax},
    decompile::{Abi, RiscVIntegerEffect, decompile, lift_ir},
    image::{Image, Mode},
};

#[test]
fn riscv_ir_models_narrow_results_and_memory_side_effects() {
    // Assembled with `zig cc -target riscv64-linux-gnu -c`, using .option norvc
    // for the 32-bit instruction encodings and .option rvc for the halfwords.
    let words = [
        (0xfff5_851b_u32, "a0 = sext.32->64(add.32 a1, -0x1)"), // addiw
        (0x41f6_559b, "a1 = sext.32->64(ashr.32 a2, 0x1f)"),    // sraiw
        (0x01f6_d61b, "a2 = sext.32->64(lshr.32 a3, 0x1f)"),    // srliw
        (0x00f7_56bb, "a3 = sext.32->64(lshr.32 a4, (a5 & 0x1f))"), // srlw
        (0xffd1_4703, "a4 = zext.8->64(load.8 [sp - 0x3])"),    // lbu
        (0x0041_2783, "a5 = sext.32->64(load.32 [sp + 0x4])"),  // lw
        (0x0041_6803, "a6 = zext.32->64(load.32 [sp + 0x4])"),  // lwu
        (0x0081_2003, "load.32 [sp + 0x8]"),                    // lw x0
        (0xff01_1f23, "store.16 [sp - 0x2], a6"),               // sh
        (0x02c5_d53b, "a0 = sext.32->64(udiv.32 a1, a2)"),      // divuw
        (0x0230_000f, "asm \"fence r, rw\""),
        (0x0000_0017, "asm \"auipc zero, 0\""), // Shares its encoding with LPAD.
    ];
    let halves = [
        (0x713d_u16, "sp = add.64 sp, -0x20"),             // c.addi16sp
        (0xec06, "store.64 [sp + 0x18], ra"),              // c.sdsp
        (0x60e2, "ra = load.64 [sp + 0x18]"),              // c.ldsp
        (0x41e8, "a0 = sext.32->64(load.32 [a1 + 0x44])"), // c.lw
        (0xc1e8, "store.32 [a1 + 0x44], a0"),              // c.sw
        (0x9d2d, "a0 = sext.32->64(add.32 a0, a1)"),       // c.addw
    ];
    let code: Vec<_> = words
        .into_iter()
        .flat_map(|(word, _)| word.to_le_bytes())
        .chain(halves.into_iter().flat_map(|(word, _)| word.to_le_bytes()))
        .chain(0x8082_u16.to_le_bytes())
        .collect(); // c.jr ra
    let image = Image::raw(&code, Mode::RiscV64, 0x1000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let ir = lift_ir(&report, image.mode, 0x1000, Abi::Unknown, None).unwrap();
    let operations = &ir.blocks[0].operations;
    let expected = words
        .iter()
        .map(|(_, text)| *text)
        .chain(halves.iter().map(|(_, text)| *text));
    assert_eq!(
        operations
            .iter()
            .map(|op| op.text.as_str())
            .collect::<Vec<_>>(),
        expected.collect::<Vec<_>>()
    );
    assert!(matches!(
        operations[7].riscv_effect,
        Some(RiscVIntegerEffect::Load { destination: 0, .. })
    ));
    assert!(operations[10].riscv_effect.is_none() && operations[11].riscv_effect.is_none());
    let json = serde_json::to_value(&ir).unwrap();
    assert_eq!(
        json["blocks"][0]["operations"][6]["riscv_effect"],
        serde_json::json!({
            "kind": "load", "destination": 16, "base": 2, "offset": 4, "width": 32, "signed": false
        })
    );
}

#[test]
fn riscv_ir_wraps_rv32_addresses_and_keeps_compressed_float_loads_opaque() {
    let bytes = [0x17, 0x15, 0, 0, 0x88, 0x60, 0x82, 0x80]; // auipc a0,1; c.flw/c.ld a0,0(s1); ret
    for (mode, address, load) in [
        (
            Mode::RiscV32,
            "a0 = addr.32 0xff8",
            "asm \"c.flw fa0, 0(s1)\"",
        ),
        (
            Mode::RiscV64,
            "a0 = addr.64 0x100000ff8",
            "a0 = load.64 [s1]",
        ),
    ] {
        let entry = 0xffff_fff8;
        let image = Image::raw(&bytes, mode, entry).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        let ir = lift_ir(&report, mode, entry, Abi::Unknown, None).unwrap();
        assert_eq!(ir.blocks[0].operations[0].text, address);
        assert_eq!(ir.blocks[0].operations[1].text, load);
        assert_eq!(
            ir.blocks[0].operations[1].riscv_effect.is_some(),
            mode == Mode::RiscV64
        );
    }
}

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
