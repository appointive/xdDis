use xddis::{
    analysis::{EdgeKind, FunctionSource, Options, ReferenceKind, analyze, analyze_incremental},
    decode::{Disassembler, Flow, Syntax},
    decompile::{
        Abi, IrFunction, RiscVInput, RiscVIntegerEffect, RiscVResult, RiscVStackAccess, decompile,
        lift_ir,
    },
    image::{Image, Mode},
};

fn riscv_ir_words(words: &[u32], mode: Mode) -> IrFunction {
    let code: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    riscv_ir_bytes(&code, mode)
}

fn riscv_ir_bytes(code: &[u8], mode: Mode) -> IrFunction {
    let image = Image::raw(code, mode, 0x1000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    lift_ir(&report, mode, 0x1000, Abi::Unknown, None).unwrap()
}

#[test]
fn riscv_ir_recovers_sparse_register_and_stack_inputs_and_results() {
    // Clang -O2 for a ten-argument function using only a2, a6, and the ninth
    // argument. The two paths return 7 or the sum of a6 and the stack input.
    for (mode, saves, load, restores) in [
        (Mode::RiscV32, [0xc606, 0xc422], 0x4008, [0x40b2, 0x4422]),
        (Mode::RiscV64, [0xe406, 0xe022], 0x6008, [0x60a2, 0x6402]),
    ] {
        let code: Vec<_> = [
            0xe219u16,
            0x451d,
            0x8082,
            0x1141,
            saves[0],
            saves[1],
            0x0800,
            load,
            0x9542,
            restores[0],
            restores[1],
            0x0141,
            0x8082,
        ]
        .into_iter()
        .flat_map(u16::to_le_bytes)
        .collect();
        let ir = riscv_ir_bytes(&code, mode);
        assert_eq!(
            ir.riscv_inputs,
            [
                RiscVInput::Register {
                    register: 12,
                    first_use: 0x1000
                },
                RiscVInput::Register {
                    register: 16,
                    first_use: 0x1010
                },
                RiscVInput::Stack {
                    offset: 0,
                    width: mode.bitness(),
                    first_use: 0x100e
                },
            ]
        );
        let results: Vec<_> = ir
            .blocks
            .iter()
            .filter_map(|block| Some((block.terminator.address, block.terminator.riscv_result?)))
            .collect();
        assert_eq!(
            results,
            [
                (
                    0x1004,
                    RiscVResult {
                        register: 10,
                        high_register: None,
                        constant: Some(7)
                    }
                ),
                (
                    0x1018,
                    RiscVResult {
                        register: 10,
                        high_register: None,
                        constant: None
                    }
                ),
            ]
        );
        let json = serde_json::to_value(&ir).unwrap();
        assert_eq!(
            json["riscv_inputs"][2],
            serde_json::json!({"kind": "stack", "offset": 0, "width": mode.bitness(), "first_use": 0x100e})
        );
        assert!(ir.to_string().contains(&format!(
            "Observed ABI inputs (a2, a6, stack[0x0].{})",
            mode.bitness()
        )));
        let image = Image::raw(&code, mode, 0x1000).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        let c = decompile(&report, mode, 0x1000).unwrap();
        let text = c.to_string();
        assert!(text.contains("if (arg_2 != 0)"), "{text}");
        assert!(
            text.contains(&format!("return arg_stack_0_{} + arg_6;", mode.bitness())),
            "{text}"
        );
        assert!(text.contains("return 0x7"), "{text}");
        assert!(
            !c.uses_goto && c.locals.is_empty() && c.opaque_instructions == 0,
            "{text}"
        );
        for address in [0x1006, 0x100e, 0x1010, 0x1016] {
            assert_eq!(c.display_address(address), 0x1018);
        }
    }
}

#[test]
fn riscv_ir_merges_register_reads_and_rejects_overwritten_stack_inputs() {
    let ir = riscv_ir_words(
        &[
            0x0005_8663, // beqz a1, 0x100c
            0x0050_0693, // li a3, 5
            0x0001_2223, // sw zero, 4(sp) overwrites some of the first stack argument
            0x0001_3503, // ld a0, 0(sp) has an overwrite on one incoming path
            0x0081_3603, // ld a2, 8(sp) reads a surviving input
            0x00d5_0533, // add a0, a0, a3 reads incoming a3 on one path
            0x0000_8067, // ret
        ],
        Mode::RiscV64,
    );
    assert_eq!(
        ir.riscv_inputs,
        [
            RiscVInput::Register {
                register: 11,
                first_use: 0x1000
            },
            RiscVInput::Register {
                register: 13,
                first_use: 0x1014
            },
            RiscVInput::Stack {
                offset: 8,
                width: 64,
                first_use: 0x1010
            },
        ]
    );
    assert_eq!(
        ir.blocks.last().unwrap().terminator.riscv_result,
        Some(RiscVResult {
            register: 10,
            high_register: None,
            constant: None
        })
    );
}

#[test]
fn riscv_ir_keeps_inferred_results_separate_from_passthrough_and_calls() {
    let join = riscv_ir_words(
        &[
            0x0005_8463, // beqz a1, 0x1008
            0x0070_0513, // only one path writes a0
            0x0000_8067,
        ],
        Mode::RiscV64,
    );
    assert!(
        join.blocks
            .last()
            .unwrap()
            .terminator
            .riscv_result
            .is_none()
    );

    let pass = riscv_ir_words(&[0x0005_0513, 0x0000_8067], Mode::RiscV64); // mv a0, a0
    assert!(pass.riscv_inputs.is_empty());
    assert!(pass.blocks[0].terminator.riscv_result.is_none());

    let call = riscv_ir_words(
        &[
            0x00c0_00ef, // call 0x100c
            0x0005_02b3, // add t0, a0, zero reads the callee's value
            0x0000_8067,
            0x0000_8067,
        ],
        Mode::RiscV64,
    );
    assert!(call.riscv_inputs.is_empty());
    assert!(call.blocks[0].terminator.riscv_result.is_none());

    let indirect = riscv_ir_words(&[0x0005_8067], Mode::RiscV64); // jr a1
    assert_eq!(
        indirect.riscv_inputs,
        [RiscVInput::Register {
            register: 11,
            first_use: 0x1000
        }]
    );
}

#[test]
fn riscv_stack_matches_sp_and_frame_aliases_through_a_join_and_reload() {
    // Assembled using `zig cc -target riscv64-linux-gnu -c` and .option norvc.
    let ir = riscv_ir_words(
        &[
            0xfd01_0113, // addi sp, sp, -48
            0x0211_3423, // sd ra, 40(sp)
            0x0281_3023, // sd s0, 32(sp)
            0x0301_0413, // addi s0, sp, 48
            0x0005_1663, // bnez a0, 0x101c
            0x0181_0293, // addi t0, sp, 24
            0x0080_006f, // j 0x1020
            0xfe84_0293, // addi t0, s0, -24
            0xfe54_3023, // sd t0, -32(s0)
            0x0101_3303, // ld t1, 16(sp)
            0x00b3_2023, // sw a1, 0(t1)
            0xfe84_2503, // lw a0, -24(s0)
            0x0004_3603, // ld a2, 0(s0)
            0xff84_3083, // ld ra, -8(s0)
            0x0004_0113, // mv sp, s0
            0xff04_3403, // ld s0, -16(s0)
            0x0000_8067, // ret
        ],
        Mode::RiscV64,
    );
    let accesses: Vec<_> = ir
        .blocks
        .iter()
        .flat_map(|block| &block.operations)
        .filter_map(|op| {
            let access = op.stack_access?;
            Some((
                op.address,
                access.offset,
                access.width,
                access.entry_register,
            ))
        })
        .collect();
    assert_eq!(
        accesses,
        [
            (0x1004, -8, 64, Some(1)),
            (0x1008, -16, 64, Some(8)),
            (0x1020, -32, 64, None),
            (0x1024, -32, 64, None),
            (0x1028, -24, 32, None),
            (0x102c, -24, 32, None),
            (0x1030, 0, 64, None),
            (0x1034, -8, 64, Some(1)),
            (0x103c, -16, 64, Some(8)),
        ]
    );
    assert_eq!(ir.to_string().matches("// stack[-0x18]").count(), 2);
    assert_eq!(
        serde_json::to_value(&ir).unwrap()["blocks"][0]["operations"][1]["stack_access"],
        serde_json::json!({"offset": -8, "width": 64, "entry_register": 1})
    );
}

#[test]
fn riscv_stack_forgets_conflicting_frames_partial_writes_and_call_clobbers() {
    let conflict = riscv_ir_words(
        &[
            0xfe01_0113,
            0x0081_3c23,
            0x0201_0413,
            0x0005_0463,
            0xff01_0113, // only this path adjusts sp again
            0x0101_3583, // ld a1, 16(sp)
            0xff04_3603, // ld a2, -16(s0)
            0x0004_0113,
            0xff84_3403,
            0x0000_8067,
        ],
        Mode::RiscV64,
    );
    let access = |ir: &IrFunction, offset: u64| {
        ir.blocks
            .iter()
            .flat_map(|block| &block.operations)
            .find(|op| op.address == 0x1000 + offset)
            .unwrap()
            .stack_access
    };
    assert_eq!(access(&conflict, 20), None);
    assert_eq!(access(&conflict, 24).unwrap().offset, -16);

    let call = riscv_ir_words(
        &[
            0xfe01_0113,
            0x0081_3c23,
            0x0011_3823,
            0x0201_0413,
            0xff04_0293,
            0x0051_3023,
            0x0001_00a3, // sb zero, 1(sp) overwrites part of the pointer
            0x0001_3303,
            0x0003_2583, // ld t1, 0(sp); lw a1, 0(t1)
            0xff04_0e13,
            0x01c1_3023, // addi t3, s0, -16; sd t3, 0(sp)
            0x0240_00ef, // call
            0x000e_2603, // lw a2, 0(t3) uses a caller-saved register
            0x0001_3303,
            0x0003_2683, // ld t1, 0(sp); lw a3, 0(t1)
            0xff04_2703, // lw a4, -16(s0) still uses a preserved frame base
            0x0101_3083,
            0x0181_3403,
            0x0201_0113,
            0x0000_8067,
            0x0000_8067,
        ],
        Mode::RiscV64,
    );
    for offset in [32, 48, 56] {
        assert_eq!(access(&call, offset), None);
    }
    assert_eq!(
        access(&call, 60),
        Some(RiscVStackAccess {
            offset: -16,
            width: 32,
            entry_register: None
        })
    );
}

#[test]
fn riscv32_stack_keeps_word_spills_and_stops_at_decode_gaps() {
    let ir = riscv_ir_words(
        &[
            0xff01_0113, // addi sp, sp, -16
            0x0011_2623, // sw ra, 12(sp)
            0x00c1_2083, // lw ra, 12(sp)
            0x0000_000b, // unknown
            0x0001_2503, // lw a0, 0(sp)
            0x0101_0113, // addi sp, sp, 16
            0x0000_8067, // ret
        ],
        Mode::RiscV32,
    );
    assert_eq!(
        ir.blocks[0].operations[2].stack_access,
        Some(RiscVStackAccess {
            offset: -4,
            width: 32,
            entry_register: Some(1),
        })
    );
    let recovered = ir
        .blocks
        .iter()
        .find(|block| block.address == 0x1010)
        .unwrap();
    assert!(recovered.recovered);
    assert_eq!(recovered.operations[0].text, "a0 = load.32 [sp]");
    assert!(recovered.operations[0].stack_access.is_none());

    let words = [
        0xff01_0113u32,
        0x0011_2623,
        0x00c1_2083,
        0x0000_000b,
        0x0001_2503,
        0x0101_0113,
        0x0000_8067,
    ];
    let bytes: Vec<_> = words.into_iter().flat_map(u32::to_le_bytes).collect();
    let image = Image::raw(&bytes, Mode::RiscV32, 0x1000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let c = decompile(&report, image.mode, 0x1000).unwrap();
    assert!(c.lines.iter().any(|line| line.address == Some(0x100c)
        && line.decode_gap.is_some_and(|gap| gap.resume_at == 0x1010)));
    assert!(
        c.lines[c.recovered_lines]
            .iter()
            .any(|line| line.address == Some(0x1010))
    );
}

#[test]
fn riscv_stack_revisits_loop_headers_when_an_alias_changes() {
    let ir = riscv_ir_words(
        &[
            0xfe01_0113, // addi sp, sp, -32
            0x0201_0413, // addi s0, sp, 32
            0x0081_0293, // addi t0, sp, 8
            0x0002_a503, // lw a0, 0(t0)
            0xfe84_2583, // lw a1, -24(s0)
            0x0042_8293, // addi t0, t0, 4
            0xfe06_1ae3, // bnez a2, 0x100c
            0x0000_8067, // ret
        ],
        Mode::RiscV64,
    );
    let header = ir
        .blocks
        .iter()
        .find(|block| block.address == 0x100c)
        .unwrap();
    assert!(matches!(
        header.terminator.exit,
        xddis::decompile::IrExit::Branch { taken: 0x100c, .. }
    ));
    assert!(header.operations[0].stack_access.is_none());
    assert_eq!(header.operations[1].stack_access.unwrap().offset, -24);
}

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
    let c = decompile(&report, Mode::Arm64, 0x4000).unwrap().to_string();
    assert!(
        c.contains("__call(sub_4014);") && c.contains("__image_address(0x4020)"),
        "{c}"
    );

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
