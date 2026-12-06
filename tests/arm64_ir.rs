use xddis::{
    analysis::{Analysis, Options, analyze},
    decompile::{
        Abi, Arm64Address, Arm64Effect, Arm64Input, Arm64Operand, Arm64Predicate, Arm64Register,
        Arm64Result, Arm64StackAccess, DecompiledFunction, IrExit, IrFunction, decompile, lift_ir,
    },
    image::{Image, Mode},
};

const BASE: u64 = 0x4000;

fn arm64_ir(words: &[u32]) -> IrFunction {
    with_arm64(words, |report| {
        lift_ir(report, Mode::Arm64, BASE, Abi::Unknown, None).unwrap()
    })
}

fn arm64_c(words: &[u32]) -> DecompiledFunction {
    with_arm64(words, |report| {
        decompile(report, Mode::Arm64, BASE).unwrap()
    })
}

fn with_arm64<T>(words: &[u32], render: impl FnOnce(&Analysis) -> T) -> T {
    let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let image = Image::raw(&bytes, Mode::Arm64, BASE).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    render(&report)
}

#[test]
fn aarch64_c_lowers_bitfield_moves_and_extract_pairs() {
    for (word, expected) in [
        (0xd368_cc00, "((result >> 40) & 0xfff)"), // ubfx x0, x0, #40, #12
        (0x9368_bc00, "(((result >> 40) & 0xff) ^ 0x80) - 0x80"), // sbfx x0, x0, #40, #8
        (0x1310_1000, "(((result & 0x1f) ^ 0x10) - 0x10) << 16"), // sbfiz w0, w0, #16, #5
        (
            0xb352_1c20,
            "(result & 0xffc03fffffffffff) | ((arg_1 & 0xff) << 46)",
        ), // bfi x0, x1, #46, #8
        (0x3318_7c20, "(result & 0xffffff00) | (arg_1 >> 24)"), // bfxil w0, w1, #24, #8
        (
            0x93c2_ac20,
            "((uint64_t)(arg_1) << 21) | ((uint64_t)(arg_2) >> 43)",
        ), // extr x0, x1, x2, #43
        (
            0x93c0_ac00,
            "((uint64_t)(result) << 21) | ((uint64_t)(result) >> 43)",
        ), // ror x0, x0, #43
    ] {
        let c = arm64_c(&[word, 0xd65f_03c0]).to_string();
        assert!(c.contains(expected), "{word:#010x}\n{c}");
    }

    let words = [
        0x1382_0020, // extr w0, w1, w2, #0
        0xd65f_03c0, // ret
    ];
    let ir = arm64_ir(&words);
    assert_eq!(
        ir.arm64_inputs,
        [Arm64Input::Register {
            register: 2,
            width: 32,
            first_use: BASE
        }]
    );
    assert!(arm64_c(&words).to_string().contains("return arg_2;"));
}

#[test]
fn aarch64_c_fuses_boolean_sign_extraction_into_a_mask() {
    for (select, extract) in [
        (0x1a9f_17e0, 0x9340_0000), // cset w0, eq; sbfx x0, x0, #0, #1
        (0x1a9f_17e8, 0x9340_0100), // cset w8, eq; sbfx x0, x8, #0, #1
    ] {
        let c = arm64_c(&[
            0x6b01_001f, // cmp w0, w1
            0x7a47_1844, // ccmp w2, #7, #4, ne
            select,
            extract,
            0xd65f_03c0, // ret
        ])
        .to_string();
        assert!(
            c.contains("|| (arg_2 == 7) ? 0xffffffffffffffff : 0"),
            "{c}"
        );
        assert!(
            !c.contains("& 0x1") && !c.contains("nzcv") && !c.contains("w8 ="),
            "{c}"
        );
    }

    let c = arm64_c(&[
        0x6b01_001f, // cmp w0, w1
        0x1a9f_17e0, // cset w0, eq
        0x9340_0003, // sbfx x3, x0, #0, #1
        0x8b00_0060, // add x0, x3, x0
        0xd65f_03c0, // ret
    ])
    .to_string();
    assert!(c.contains("& 0x1") && !c.contains("nzcv"), "{c}");
}

#[test]
fn aarch64_carries_are_explicit_in_disassembly_ir_and_c() {
    let words = [
        0x6b05_009f, // cmp w4, w5
        0x3a01_0000, // adcs w0, w0, w1
        0x1a1f_0000, // adc w0, w0, wzr
        0xda02_0023, // sbc x3, x1, x2
        0x7a02_03e3, // ngcs w3, w2
        0xda02_03e0, // ngc x0, x2
        0xd65f_03c0, // ret
    ];
    with_arm64(&words, |report| {
        for (index, expected) in [
            "adcs w0, w0, w1",
            "adc w0, w0, wzr",
            "sbc x3, x1, x2",
            "ngcs w3, w2",
            "ngc x0, x2",
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                report.instructions[&(BASE + 4 + 4 * index as u64)].text,
                expected
            );
        }
    });
    let ir = arm64_ir(&words);
    let adcs = &ir.blocks[0].operations[1];
    assert!(matches!(
        &adcs.arm64_effect,
        Some(Arm64Effect::Compute { width: 32, operator: "adc", sets_flags: true, operands, .. })
            if matches!(operands[2], Arm64Operand::Condition { condition: "hs" })
    ));
    assert_eq!(adcs.text, "w0, nzcv = adc_flags.32 w0, w1, nzcv.hs");
    let c = arm64_c(&words).to_string();
    let snapshot = c.find("uint32_t carry_4004 = __nzcv_hs(nzcv);").unwrap();
    let flags = c.find("nzcv = __adc_flags32(").unwrap();
    let result = c.find("+ carry_4004)").unwrap();
    assert!(snapshot < flags && flags < result, "{c}");
    assert!(
        !c.contains("__arm64_read_nzcv()") && !c.contains("__asm"),
        "{c}"
    );

    let c = arm64_c(&[0x9a01_0000, 0xd65f_03c0]).to_string(); // adc x0, x0, x1; ret
    assert!(c.contains("uint32_t nzcv = __arm64_read_nzcv();"), "{c}");
    assert!(
        c.contains("return (result + arg_1 + __nzcv_hs(nzcv));"),
        "{c}"
    );
}

#[test]
fn aarch64_c_folds_carry_and_borrow_only_when_inputs_survive() {
    let c = arm64_c(&[
        0xab01_0042, // adds x2, x2, x1
        0x9a04_0060, // adc x0, x3, x4
        0xd65f_03c0, // ret
    ])
    .to_string();
    assert!(c.contains("+ (x2 < arg_1)"), "{c}");
    assert!(!c.contains("nzcv"), "{c}");

    let c = arm64_c(&[
        0xeb01_0048, // subs x8, x2, x1
        0xda04_0060, // sbc x0, x3, x4
        0xd65f_03c0, // ret
    ])
    .to_string();
    assert!(c.contains("- (arg_2 < arg_1)"), "{c}");
    assert!(!c.contains("nzcv"), "{c}");

    let c = arm64_c(&[
        0xeb01_0042, // subs x2, x2, x1
        0xda04_0060, // sbc x0, x3, x4
        0xd65f_03c0, // ret
    ])
    .to_string();
    assert!(c.contains("nzcv = __sub_flags64(x2, arg_1);"), "{c}");
    assert!(c.contains("- !__nzcv_hs(nzcv)"), "{c}");
}

#[test]
fn aarch64_recovers_wide_ordering_from_borrow_chains() {
    for (select, high, low) in [
        (0x1a9f_27e0, "arg_1 < arg_3", "result < arg_2"), // cset w0, lo
        (0x1a9f_37e0, "arg_1 > arg_3", "result >= arg_2"), // cset w0, hs
        (
            0x1a9f_a7e0,
            "(int64_t)(arg_1) < (int64_t)(arg_3)",
            "result < arg_2",
        ), // cset w0, lt
        (
            0x1a9f_b7e0,
            "(int64_t)(arg_1) > (int64_t)(arg_3)",
            "result >= arg_2",
        ), // cset w0, ge
    ] {
        let c = arm64_c(&[
            0xeb02_001f, // cmp x0, x2
            0xfa03_003f, // sbcs xzr, x1, x3
            select,
            0xd65f_03c0, // ret
        ])
        .to_string();
        let condition = format!("({high}) || ((arg_1 == arg_3) && ({low}))");
        assert!(c.contains(&condition) && !c.contains("nzcv"), "{c}");
    }

    let c = arm64_c(&[
        0x6b02_001f, // cmp w0, w2
        0x7a03_003f, // sbcs wzr, w1, w3
        0x5400_006b, // b.lt less
        0x5280_0000, // mov w0, #0
        0xd65f_03c0, // ret
        0x5280_0020, // mov w0, #1
        0xd65f_03c0, // ret
    ])
    .to_string();
    assert!(c.contains("(int32_t)(arg_1) < (int32_t)(arg_3)"), "{c}");
    assert!(c.contains("(arg_1 == arg_3) && (result < arg_2)"), "{c}");
    assert!(!c.contains("nzcv"), "{c}");
}

#[test]
fn aarch64_wide_ordering_preserves_live_flags_and_overwritten_inputs() {
    let c = arm64_c(&[
        0xeb02_001f, // cmp x0, x2
        0xfa03_003f, // sbcs xzr, x1, x3
        0x1a9f_27e4, // cset w4, lo
        0x1a9f_17e0, // cset w0, eq: tests Z of the high subtraction only
        0x2a04_0400, // orr w0, w0, w4, lsl #1
        0xd65f_03c0, // ret
    ])
    .to_string();
    assert!(c.contains("((arg_1 == arg_3) && (result < arg_2))"), "{c}");
    assert!(
        c.contains("__sbc_flags64") && c.contains("__nzcv_eq(nzcv)"),
        "{c}"
    );

    for changed in [
        [0xeb02_001f, 0x91000400, 0xfa03_003f], // cmp; add x0, x0, #1; sbcs
        [0xeb02_001f, 0xfa03_003f, 0x91000421], // cmp; sbcs; add x1, x1, #1
        [0xeb02_001f, 0xfa03_0021, 0xd503201f], // cmp; sbcs x1, x1, x3; nop
    ] {
        let c =
            arm64_c(&[changed[0], changed[1], changed[2], 0x1a9f_a7e0, 0xd65f_03c0]).to_string();
        assert!(
            c.contains("__sbc_flags64") && c.contains("__nzcv_lt(nzcv)"),
            "{c}"
        );
    }
}

#[test]
fn aarch64_wide_ordering_requires_the_same_borrow_at_control_flow_joins() {
    let mut words = [
        0xeb02_001f, // cmp x0, x2
        0x3400_0064, // cbz w4, join
        0x9100_04a5, // add x5, x5, #1
        0x1400_0001, // b join
        0xfa03_003f, // sbcs xzr, x1, x3
        0x1a9f_27e0, // cset w0, lo
        0xd65f_03c0, // ret
    ];
    let c = arm64_c(&words).to_string();
    assert!(
        c.contains("(arg_1 < arg_3) || ((arg_1 == arg_3) && (result < arg_2))"),
        "{c}"
    );
    assert!(!c.contains("nzcv"), "{c}");

    words[2] = 0x9100_0400; // add x0, x0, #1, so only one path retains the low input
    let c = arm64_c(&words).to_string();
    assert!(
        c.contains("__sbc_flags64") && c.contains("__nzcv_lo(nzcv)"),
        "{c}"
    );
}

#[test]
fn aarch64_conditional_compares_decode_and_fold_integer_guards() {
    let both = [
        0xeb01_001f, // cmp x0, x1
        0xfa43_3042, // ccmp x2, x3, #2, lo
        0x5400_0063, // b.lo pass
        0x5280_02e0, // mov w0, #23
        0xd65f_03c0, // ret
        0x5280_0220, // mov w0, #17
        0xd65f_03c0, // ret
    ];
    with_arm64(&both, |report| {
        assert_eq!(report.instructions[&(BASE + 4)].text, "ccmp x2, x3, #2, lo");
    });
    let ir = arm64_ir(&both);
    let operation = &ir.blocks[0].operations[1];
    assert!(matches!(
        operation.arm64_effect,
        Some(Arm64Effect::ConditionalCompare {
            width: 64,
            subtract: true,
            left: Arm64Operand::Register {
                register: Arm64Register::General { index: 2 },
                ..
            },
            right: Arm64Operand::Register {
                register: Arm64Register::General { index: 3 },
                ..
            },
            condition: "lo",
            else_nzcv: 2,
        })
    ));
    assert_eq!(
        operation.text,
        "nzcv = lo(nzcv) ? sub_flags.64 x2, x3 : nzcv(0x2)"
    );
    let c = arm64_c(&both).to_string();
    assert!(
        c.contains("if ((result < arg_1) && (arg_2 < arg_3))") && !c.contains("nzcv"),
        "{c}"
    );

    let mut either = both;
    either[..3].copy_from_slice(&[
        0x6b01_001f, // cmp w0, w1
        0x7a47_1844, // ccmp w2, #7, #4, ne
        0x5400_0060, // b.eq pass
    ]);
    let c = arm64_c(&either).to_string();
    assert!(
        c.contains("if ((result == arg_1) || (arg_2 == 7))") && !c.contains("nzcv"),
        "{c}"
    );
}

#[test]
fn aarch64_conditional_compares_preserve_flags_for_other_consumers() {
    let c = arm64_c(&[
        0x6b01_001f, // cmp w0, w1
        0x7a47_3840, // ccmp w2, #7, #0, lo
        0x1a9f_17e3, // cset w3, eq
        0x5280_02e2, // mov w2, #23
        0x5400_0060, // b.eq pass
        0x1a9f_37e0, // cset w0, hs
        0xd65f_03c0, // ret
        0x0b02_0060, // add w0, w3, w2
        0xd65f_03c0, // ret
    ])
    .to_string();
    assert!(c.contains("w3 = (result < arg_1) && (w2 == 7);"), "{c}");
    assert!(
        c.contains("nzcv = __nzcv_lo(nzcv) ? __sub_flags32(w2, 7) : __arm64_nzcv_bits(0x0);"),
        "{c}"
    );
    assert!(c.contains("return __nzcv_hs(nzcv)"), "{c}");

    let c = arm64_c(&[
        0x3a5f_f80f, // ccmn w0, #31, #15, nv
        0x1a9f_77e0, // cset w0, vs
        0xd65f_03c0, // ret
    ])
    .to_string();
    assert!(
        c.contains("return __nzcv_vs(__add_flags32(result, 31));") && !c.contains("nzcv ="),
        "{c}"
    );
}

#[test]
fn aarch64_conditional_selects_fold_flags_through_unrelated_register_writes() {
    let c = arm64_c(&[
        0xeb01_001f, // cmp x0, x1
        0x1100_0c42, // add w2, w2, #3
        0x7a47_3860, // ccmp w3, #7, #0, lo
        0x1100_0442, // add w2, w2, #1
        0x1a83_0040, // csel w0, w2, w3, eq
        0xd65f_03c0, // ret
    ])
    .to_string();
    assert!(
        c.contains("(result < arg_1) && (arg_3 == 7) ? w2 : arg_3"),
        "{c}"
    );
    assert!(!c.contains("nzcv"), "{c}");

    let mask = [
        0x6b01_001f, // cmp w0, w1
        0x7a47_1844, // ccmp w2, #7, #4, ne
        0xda9f_13e0, // csetm x0, eq
        0xd65f_03c0, // ret
    ];
    let c = arm64_c(&mask).to_string();
    assert!(
        c.contains("|| (arg_2 == 7) ? 0xffffffffffffffff : 0"),
        "{c}"
    );
    with_arm64(&mask, |report| {
        assert_eq!(report.instructions[&(BASE + 8)].text, "csetm x0, eq");
    });

    let c = arm64_c(&[
        0xeb01_001f, // cmp x0, x1
        0x2a02_03e0, // mov w0, w2
        0x1a9f_27e0, // cset w0, lo
        0xd65f_03c0, // ret
    ])
    .to_string();
    assert!(
        c.contains("nzcv = __sub_flags64(result, arg_1);") && c.contains("__nzcv_lo(nzcv)"),
        "{c}"
    );
}

#[test]
fn aarch64_conditional_selects_merge_equivalent_flag_sources_at_joins() {
    let mut words = [
        0xb400_0064, // cbz x4, second
        0xeb01_001f, // cmp x0, x1
        0x1400_0002, // b join
        0xeb01_001f, // second: cmp x0, x1
        0xfa43_3042, // join: ccmp x2, x3, #2, lo
        0x1a9f_27e0, // cset w0, lo
        0xd65f_03c0, // ret
    ];
    let c = arm64_c(&words).to_string();
    assert!(
        c.contains("(result < arg_1) && (arg_2 < arg_3)") && !c.contains("nzcv"),
        "{c}"
    );

    words[3] = 0xeb00_003f; // cmp x1, x0
    let c = arm64_c(&words).to_string();
    assert!(
        c.contains("nzcv = __sub_flags64(result, arg_1);")
            && c.contains("nzcv = __sub_flags64(arg_1, result);")
            && c.contains("__nzcv_lo(nzcv)"),
        "{c}"
    );
}

#[test]
fn aarch64_disassembly_uses_preferred_conditional_select_aliases() {
    let words = [
        0xeb01_001f, // cmp x0, x1
        0x9a82_1440, // cinc x0, x2, eq
        0xda80_2008, // cinv x8, x0, lo
        0xda88_3500, // cneg x0, x8, hs
        0x1a9f_27e0, // cset w0, lo
        0x1a9f_e7e0, // csinc w0, wzr, wzr, al
        0xd65f_03c0, // ret
    ];
    with_arm64(&words, |report| {
        for (index, expected) in [
            "cinc x0, x2, eq",
            "cinv x8, x0, lo",
            "cneg x0, x8, hs",
            "cset w0, lo",
            "csinc w0, wzr, wzr, al",
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                report.instructions[&(BASE + 4 + 4 * index as u64)].text,
                expected
            );
        }
    });
}

#[test]
fn aarch64_lifts_neon_vectors_and_scalar_reductions() {
    use xddis::decompile::{
        Arm64FloatWidth, Arm64VectorEffect, Arm64VectorKind, Arm64VectorLayout,
    };

    let words = [
        0x4e21_d400, // fadd v0.4s, v0.4s, v1.4s
        0xd65f_03c0, // ret
    ];
    let ir = arm64_ir(&words);
    let shape = Arm64VectorLayout {
        lane_bits: 32,
        lanes: 4,
    };
    assert!(matches!(
        ir.blocks[0].operations[0].arm64_vector,
        Some(Arm64VectorEffect::Binary { operator: "fadd", shape: lanes, element: Arm64VectorKind::Float, .. }) if lanes == shape
    ));
    assert_eq!(ir.blocks[0].terminator.arm64_vector_result, Some(shape));
    assert_eq!(ir.arm64_inputs.len(), 2);
    assert!(matches!(
        ir.arm64_inputs[0],
        Arm64Input::VectorRegister { register: 0, .. }
    ));
    let c = arm64_c(&words).to_string();
    assert!(
        c.contains("__neon_vec128 entry(") && c.contains("__neon_fadd_f32x4("),
        "{c}"
    );

    let words = [
        0xffff_ffff, // No supported encoding
        0x7e30_d800, // faddp s0, v0.2s
        0xd65f_03c0, // ret
    ];
    let ir = arm64_ir(&words);
    assert!(ir.blocks.iter().any(|block| block.recovered
        && block.terminator.arm64_float_result == Some(Arm64FloatWidth::F32)));

    let words = [
        0x6e21_dc00, // fmul v0.4s, v0.4s, v1.4s
        0x7e30_d800, // faddp s0, v0.2s
        0xd65f_03c0, // ret
    ];
    let ir = arm64_ir(&words);
    assert_eq!(
        ir.blocks[0].terminator.arm64_float_result,
        Some(Arm64FloatWidth::F32)
    );
    assert!(ir.blocks[0].terminator.arm64_vector_result.is_none());
    let c = arm64_c(&words).to_string();
    assert!(
        c.contains("float entry(") && c.contains("__neon_as_f32(v0)"),
        "{c}"
    );
}

#[test]
fn aarch64_preserves_neon_pair_registers_index_scaling_and_partial_lane_writes() {
    let words = [
        0x3ce4_7862, // ldr q2, [x3, x4, lsl #4]
        0xad41_1440, // ldp q0, q5, [x2, #32]
        0x0d40_0c00, // ld1 {v0.b}[3], [x0]
        0xd65f_03c0, // ret
    ];
    with_arm64(&words, |report| {
        assert_eq!(report.instructions[&BASE].text, "ldr q2, [x3, x4, lsl #4]");
        assert_eq!(
            report.instructions[&(BASE + 4)].text,
            "ldp q0, q5, [x2, #32]"
        );
    });
    let ir = arm64_ir(&words);
    assert_eq!(
        ir.blocks[0].operations[1].text,
        "v0, v5 = load_vec.128 [x2 + 0x20]"
    );
    let c = arm64_c(&words).to_string();
    assert!(c.contains("return __neon_load_lane8(arg_0, v0, 3);"), "{c}");
}

#[test]
fn aarch64_neon_mixed_width_operations_preserve_the_old_destination() {
    use xddis::decompile::{Arm64VectorDestinationRead, Arm64VectorEffect, Arm64VectorKind};

    let words = [
        0x6e21_4820, // uqxtn2 v0.16b, v1.8h
        0xd65f_03c0, // ret
    ];
    let ir = arm64_ir(&words);
    let operation = &ir.blocks[0].operations[0];
    assert_eq!(operation.text, "v0 = uqxtn2.u8x16 low64(v0), v1.u16x8");
    assert!(matches!(
        operation.arm64_vector,
        Some(Arm64VectorEffect::Transform {
            operator: "uqxtn2",
            left,
            result,
            destination_read: Some(Arm64VectorDestinationRead::PreserveLowHalf),
            ..
        }) if left.value_type.shape.lane_bits == 16 && result.element == Arm64VectorKind::Unsigned
    ));
    assert!(
        ir.arm64_inputs
            .iter()
            .any(|input| matches!(input, Arm64Input::VectorRegister { register: 0, .. }))
    );
    let c = arm64_c(&words).to_string();
    assert!(
        c.contains("return __neon_uqxtn2_u16x8_to_u8x16(vec_arg_0, vec_arg_1);"),
        "{c}"
    );

    let words = [
        0x4e65_c083, // smull2 v3.4s, v4.8h, v5.8h
        0x4e61_6af6, // fcvtn2 v22.4s, v23.2d
        0x4f40_0528, // sshr v8.2d, v9.2d, #64
        0xd65f_03c0, // ret
    ];
    let ir = arm64_ir(&words);
    let operations = &ir.blocks[0].operations;
    assert_eq!(operations[0].text, "v3 = smull2.i32x4 v4.i16x8, v5.i16x8");
    assert_eq!(
        operations[1].text,
        "v22 = fcvtn2.f32x4 low64(v22), v23.f64x2"
    );
    assert_eq!(operations[2].text, "v8 = sshr.i64x2 v9.i64x2, 64");

    let words = [
        0xbd40_0000, // ldr s0, [x0]
        0x5e21_d800, // scvtf s0, s0
        0xd65f_03c0, // ret
    ];
    let ir = arm64_ir(&words);
    assert_eq!(ir.blocks[0].operations[1].text, "s0 = scvtf.i32->f32 s0");
    let c = arm64_c(&words).to_string();
    assert!(c.contains("(float)(int32_t)(__f32_bits(s0))"), "{c}");
}

#[test]
fn aarch64_neon_interleaved_transfers_track_field_order_and_writeback() {
    let words = [
        0x4c40_895f, // ld2 {v31.4s, v0.4s}, [x10]
        0x4c9f_892f, // st2 {v15.4s, v16.4s}, [x9], #32
        0x0cdf_47fe, // ld3 {v30.4h, v31.4h, v0.4h}, [sp], #24
        0xd65f_03c0, // ret
    ];
    with_arm64(&words, |report| {
        assert_eq!(
            report.instructions[&BASE].text,
            "ld2 {v31.4s, v0.4s}, [x10]"
        );
        assert_eq!(
            report.instructions[&(BASE + 4)].text,
            "st2 {v15.4s, v16.4s}, [x9], #32"
        );
    });
    let ir = arm64_ir(&words);
    let operations = &ir.blocks[0].operations;
    assert_eq!(operations[0].text, "v31, v0 = load_interleaved.2x4s [x10]");
    assert!(
        operations[1]
            .text
            .starts_with("store_interleaved.2x4s [x9], v15, v16")
    );
    assert!(
        operations[2]
            .text
            .starts_with("v30, v31, v0 = load_interleaved.3x4h [sp]")
    );
    let c = arm64_c(&words).to_string();
    assert!(c.contains("v31 = __neon_ld2_u32x4_field(x10, 0);"), "{c}");
    assert!(c.contains("v0 = __neon_ld2_u32x4_field(x10, 1);"), "{c}");
    assert!(c.contains("__neon_st2_u32x4(x9, v15, v16);"), "{c}");
}

#[test]
fn aarch64_neon_rejects_reserved_vector_arrangements() {
    use xddis::decode::{Disassembler, Syntax};

    let mut decoder = Disassembler::new(Mode::Arm64, Syntax::Intel);
    for word in [
        0x0ee2_0153u32, // SADDL cannot widen 64-bit elements.
        0x0c40_8d5f,    // Interleaved LD2 does not support .1d.
        0x0f40_0528,    // SSHR needs two lanes for 64-bit vector elements.
        0x2f05_f62c,    // Vector FMOV of doubles requires Q.
        0x0eda_3b38,    // ZIP1 does not support .1d.
    ] {
        assert!(
            decoder.decode(&word.to_le_bytes(), BASE).is_err(),
            "{word:#010x}"
        );
    }
}

#[test]
fn aarch64_counted_loops_recover_indices_and_preserve_entry_conditions() {
    let copy_loop = [
        0xaa02_03e8, // mov x8, x2
        0xaa00_03e9, // mov x9, x0
        0xaa01_03ea, // mov x10, x1
        0x3840_154b, // ldrb w11, [x10], #1
        0xf100_0508, // subs x8, x8, #1
        0x3800_152b, // strb w11, [x9], #1
        0x54ff_ffa1, // b.ne copy_loop
        0xd65f_03c0, // ret
    ];
    let guarded: Vec<_> = [0xb400_0102].into_iter().chain(copy_loop).collect(); // cbz x2, ret
    let rendered = arm64_c(&guarded);
    let code = rendered.to_string();
    assert!(
        code.contains("for (uint64_t i = 0, end = arg_2; i != end; i += 1)"),
        "{code}"
    );
    assert!(
        code.contains("__read8(x10 + i)") && code.contains("__write8(x9 + i,"),
        "{code}"
    );
    assert!(!code.contains("x8 =") && !code.contains("nzcv"), "{code}");
    assert_eq!(rendered.source_aliases[&(BASE + 20)], BASE + 16);

    let code = arm64_c(&copy_loop).to_string();
    assert!(
        code.contains("end = (arg_2) - 1; ;") && code.contains("if (i == end) break;"),
        "{code}"
    );

    // The branch reads flags from the old value, and the counter copy reads the new value.
    let changed: Vec<_> = [0xf100_0442, 0x5400_0103]
        .into_iter()
        .chain(copy_loop)
        .collect();
    let code = arm64_c(&changed).to_string();
    assert!(
        code.contains("if (i == end) break;") && !code.contains("i != end"),
        "{code}"
    );
}

#[test]
fn aarch64_scaled_countdowns_normalize_only_divisible_byte_counts() {
    let mut words = [
        0xb400_00c2, // cbz x2, ret
        0xd37e_f448, // lsl x8, x2, #2
        0xb840_4429, // ldr w9, [x1], #4
        0xf100_1108, // subs x8, x8, #4
        0xf800_8409, // str x9, [x0], #8
        0x54ff_ffa1, // b.ne ldr
        0xd65f_03c0, // ret
    ];
    let rendered = arm64_c(&words);
    let code = rendered.to_string();
    assert!(
        code.contains("end = ((arg_2 << 2) - 1ULL) / 4 + 1; i < end; i += 1"),
        "{code}"
    );
    assert!(
        code.contains("__read32(x1 + i * 4)") && code.contains("__write64(x0 + i * 8,"),
        "{code}"
    );
    assert!(!code.contains("if (i == end)"), "{code}");
    assert_eq!(rendered.source_aliases[&(BASE + 12)], BASE + 8);

    words[1] = 0xd37f_f848; // lsl x8, x2, #1
    let code = arm64_c(&words).to_string();
    assert!(
        code.contains("end = ((arg_2 << 1)) - 4; ; i += 4")
            && code.contains("if (i == end) break;"),
        "{code}"
    );
}

#[test]
fn aarch64_pointer_end_loops_preserve_guards_and_first_iteration() {
    let rendered = arm64_c(&[
        0xaa00_03e9, // mov x9, x0
        0x8b02_080a, // add x10, x0, x2, lsl #2
        0xeb0a_013f, // cmp x9, x10
        0x5400_00e0, // b.eq ret
        0xb840_452c, // ldr w12, [x9], #4
        0x3400_004c, // cbz w12, str
        0x1100_098c, // add w12, w12, #2
        0xb800_442c, // str w12, [x1], #4
        0xeb0a_013f, // cmp x9, x10
        0x54ff_ff61, // b.ne ldr
        0xd65f_03c0, // ret
    ]);
    let code = rendered.to_string();
    assert!(
        code.contains("x9 = arg_0;") && code.contains("if (x9 != x10)"),
        "{code}"
    );
    assert!(
        code.contains("end = x10 - (arg_0); i != end; i += 4"),
        "{code}"
    );
    assert!(
        code.contains("__read32(arg_0 + i)") && code.contains("if (w12 != 0)"),
        "{code}"
    );
    assert!(
        code.contains("__write32(arg_1 + i, w12)") && !code.contains("goto "),
        "{code}"
    );
    assert_eq!(rendered.source_aliases[&(BASE + 32)], BASE + 16);

    let code = arm64_c(&[
        0xaa00_03e9, // mov x9, x0
        0x2a1f_03e8, // mov w8, wzr
        0xb840_452c, // ldr w12, [x9], #4
        0x0b0c_0108, // add w8, w8, w12
        0xeb01_013f, // cmp x9, x1
        0x54ff_ffa1, // b.ne ldr
        0x2a08_03e0, // mov w0, w8
        0xd65f_03c0, // ret
    ])
    .to_string();
    assert!(code.contains("end = arg_1 - (x9) - 4; ; i += 4"), "{code}");
    assert!(
        code.find("__read32").unwrap() < code.find("if (i == end) break;").unwrap(),
        "{code}"
    );
}

#[test]
fn aarch64_pointer_end_loops_preserve_observable_cursor_values() {
    let code = arm64_c(&[
        0xaa00_03e9, // mov x9, x0
        0xb840_452c, // ldr w12, [x9], #4
        0xeb01_013f, // cmp x9, x1
        0xb800_444c, // str w12, [x2], #4
        0x54ff_ffa1, // b.ne ldr
        0xaa09_03e0, // mov x0, x9
        0xd65f_03c0, // ret
    ])
    .to_string();
    assert!(
        code.contains("end = arg_1 - (x9) - 4; ; i += 4")
            && code.contains("x9 = arg_1;\n    return x9;"),
        "{code}"
    );

    let code = arm64_c(&[
        0xaa00_03e9, // mov x9, x0
        0xb940_012c, // ldr w12, [x9]
        0xeb01_013f, // cmp x9, x1
        0x9100_1129, // add x9, x9, #4
        0xb800_444c, // str w12, [x2], #4
        0x54ff_ff81, // b.ne ldr
        0xd65f_03c0, // ret
    ])
    .to_string();
    assert!(
        code.contains("end = arg_1 - (arg_0); ; i += 4") && code.contains("if (i == end) break;"),
        "{code}"
    );
    assert!(!code.contains("nzcv"), "{code}");
}

#[test]
fn aarch64_pointer_end_loops_capture_compare_offset_at_function_entry() {
    let words = [
        0xeb02_003f, // cmp x1, x2
        0xb840_4428, // ldr w8, [x1], #4
        0x1100_0d08, // add w8, w8, #3
        0xb800_4408, // str w8, [x0], #4
        0x54ff_ff81, // b.ne cmp
        0xaa01_03e0, // mov x0, x1
        0xd65f_03c0, // ret
    ];
    let code = arm64_c(&words).to_string();
    assert!(code.contains("end = arg_2 - (arg_1); ; i += 4"), "{code}");
    assert!(
        code.contains("__read32(arg_1 + i)") && code.contains("__write32(arg_0 + i,"),
        "{code}"
    );
    assert!(code.contains("x1 = arg_2 + 4;\n    return x1;"), "{code}");

    let mut flags = words;
    flags[5] = 0x1a9f_37e0; // cset w0, hs
    let code = arm64_c(&flags).to_string();
    assert!(
        code.contains("while (__nzcv_ne(nzcv))") && code.contains("__nzcv_hs(nzcv)"),
        "{code}"
    );
}

#[test]
fn aarch64_counted_loops_keep_flags_observed_after_the_loop() {
    let code = arm64_c(&[
        0xb400_00a2, // cbz x2, ret
        0xaa02_03e8, // mov x8, x2
        0xf100_0508, // subs x8, x8, #1
        0x54ff_ffe1, // b.ne subs
        0x1a9f_37e0, // cset w0, hs
        0xd65f_03c0, // ret
    ])
    .to_string();
    assert!(
        code.contains("do {") && code.contains("__sub_flags64(x8, 1)"),
        "{code}"
    );
    assert!(code.contains("__nzcv_hs(nzcv)"), "{code}");
}

#[test]
fn aarch64_counted_loops_keep_pointer_aliases_live_on_exit() {
    let words = [
        0xb400_0162, // cbz x2, ret
        0xaa02_03e8, // mov x8, x2
        0xaa00_03e9, // mov x9, x0
        0xaa01_03ea, // mov x10, x1
        0x3cc1_0540, // ldr q0, [x10], #16
        0xf100_2108, // subs x8, x8, #8
        0x9100_412d, // add x13, x9, #16
        0x9100_4129, // add x9, x9, #16
        0x3c9f_01a0, // stur q0, [x13, #-16]
        0x54ff_ff61, // b.ne ldr
        0xf900_000d, // str x13, [x0]
        0xd65f_03c0, // ret
    ];
    let code = arm64_c(&words).to_string();
    assert!(code.contains("__neon_load128(x10 + i * 2)"), "{code}");
    assert!(
        code.contains("x13 = x9 + 16;") && code.contains("x9 = x9 + 16;"),
        "{code}"
    );
    assert!(
        code.contains("__neon_store128(x13 - 16, v0);") && code.contains("__write64(arg_0, x13);"),
        "{code}"
    );
}

#[test]
fn aarch64_multiblock_counted_loop_merges_only_agreeing_cursor_phases() {
    let words = [
        0xb400_0242, // cbz x2, ret
        0xaa02_03e8, // mov x8, x2
        0xaa00_03e9, // mov x9, x0
        0xaa01_03ea, // mov x10, x1
        0xaa03_03eb, // mov x11, x3
        0x3840_856c, // ldrb w12, [x11], #8
        0x3cc1_0540, // ldr q0, [x10], #16
        0x3400_00cc, // cbz w12, second arm
        0xaa09_03ed, // mov x13, x9
        0x4f07_e7e1, // movi v1.16b, #255
        0x6e21_1c00, // eor v0.16b, v0.16b, v1.16b
        0x9100_4129, // add x9, x9, #16
        0x1400_0003, // b latch
        0xaa09_03ed, // mov x13, x9
        0x9100_4129, // add x9, x9, #16
        0x3d80_01a0, // str q0, [x13]
        0xf100_2108, // subs x8, x8, #8
        0x54ff_fe81, // b.ne loop
        0xd65f_03c0, // ret
    ];
    let rendered = arm64_c(&words);
    let code = rendered.to_string();
    assert!(
        code.contains("for (uint64_t i = 0, end = arg_2; i != end; i += 8)"),
        "{code}"
    );
    assert!(
        code.contains("if (w12 != 0)") && code.contains("__neon_eor_b8x16(v0, v1)"),
        "{code}"
    );
    assert!(
        code.contains("__neon_store128(x9 + i * 2, v0);") && !code.contains("x13 ="),
        "{code}"
    );
    assert_eq!(rendered.source_aliases[&(BASE + 52)], BASE + 20);
    let ir = arm64_ir(&words);
    assert!(ir.blocks.iter().any(|block| block.address == BASE + 52));

    for (position, variant) in [(13, 0x9100_412d), (14, 0x9100_8129)] {
        let mut words = words;
        words[position] = variant;
        let code = arm64_c(&words).to_string();
        assert!(code.contains("__neon_load128(x10 + i * 2)"), "{code}");
        assert!(
            code.contains("__neon_store128(x13, v0);") && code.contains("x13 = x9;"),
            "{code}"
        );
    }
}

#[test]
fn aarch64_multiblock_counted_loops_preserve_earlier_exits() {
    let words = [
        0xb400_0122, // cbz x2, ret
        0xaa02_03e8, // mov x8, x2
        0xaa00_03e9, // mov x9, x0
        0xaa01_03ea, // mov x10, x1
        0x3840_154c, // ldrb w12, [x10], #1
        0x3400_008c, // cbz w12, ret
        0x3800_152c, // strb w12, [x9], #1
        0xf100_0508, // subs x8, x8, #1
        0x54ff_ff81, // b.ne ldrb
        0xd65f_03c0, // ret
    ];
    let code = arm64_c(&words).to_string();
    assert!(
        code.contains("if (w12 == 0) break;") && code.contains("__write8(x9,"),
        "{code}"
    );
    assert!(!code.contains("end = arg_2"), "{code}");
}

#[test]
fn aarch64_counted_range_uses_only_cursors_based_on_the_same_start_version() {
    let words = [
        0xeb02_007f, // cmp x3, x2
        0x5400_0120, // b.eq ret
        0xcb03_0048, // sub x8, x2, x3
        0x8b03_0409, // add x9, x0, x3, lsl #1
        0x8b03_042a, // add x10, x1, x3, lsl #1
        0xaa1f_03e3, // mov x3, xzr
        0x3cc1_0540, // ldr q0, [x10], #16
        0x3c81_0520, // str q0, [x9], #16
        0xf100_2108, // subs x8, x8, #8
        0x54ff_ffa1, // b.ne ldr
        0xd65f_03c0, // ret
    ];
    let code = arm64_c(&words).to_string();
    assert!(code.contains("x8 = x3;"), "{code}");
    assert!(
        code.contains("for (uint64_t i = x8, end = arg_2; i != end; i += 8)"),
        "{code}"
    );
    assert!(
        code.contains("__neon_load128(arg_1 + i * 2)")
            && code.contains("__neon_store128(arg_0 + i * 2, v0)"),
        "{code}"
    );

    let mut different_stride = words;
    different_stride[3] = 0x8b03_0809; // add x9, x0, x3, lsl #2
    let code = arm64_c(&different_stride).to_string();
    assert!(code.contains("__neon_load128(arg_1 + i * 2)"), "{code}");
    assert!(
        code.contains("__neon_store128(x9, v0)") && code.contains("x9 = x9 + 16;"),
        "{code}"
    );

    let mut different_version = words;
    different_version[3..6].rotate_right(1); // Overwrite x3 before it forms the addresses.
    let code = arm64_c(&different_version).to_string();
    assert!(
        code.contains("for (uint64_t i = 0, end = x8; i != end; i += 8)"),
        "{code}"
    );
    assert!(
        code.contains("__neon_load128(x10 + i * 2)")
            && code.contains("__neon_store128(x9 + i * 2, v0)"),
        "{code}"
    );
}

#[test]
fn aarch64_counted_range_requires_a_nonempty_interval_on_each_entry_path() {
    let words = [
        0xb400_0084, // cbz x4, reset
        0xeb02_007f, // cmp x3, x2
        0x5400_0160, // b.eq ret
        0x1400_0003, // b setup
        0xaa1f_03e3, // reset: mov x3, xzr
        0xb400_0102, // cbz x2, ret
        0xcb03_0048, // setup: sub x8, x2, x3
        0x8b03_0409, // add x9, x0, x3, lsl #1
        0x8b03_042a, // add x10, x1, x3, lsl #1
        0x3cc1_0540, // ldr q0, [x10], #16
        0x3c81_0520, // str q0, [x9], #16
        0xf100_2108, // subs x8, x8, #8
        0x54ff_ffa1, // b.ne ldr
        0xd65f_03c0, // ret
    ];
    let code = arm64_c(&words).to_string();
    assert!(
        code.contains("for (uint64_t i = x3, end = arg_2; i != end; i += 8)"),
        "{code}"
    );

    let mut unguarded = words;
    unguarded[5] = 0xd503_201f; // nop: the reset path can enter with exactly zero work.
    let code = arm64_c(&unguarded).to_string();
    assert!(
        code.contains("for (uint64_t i = x3, end = (arg_2) - 8; ; i += 8)"),
        "{code}"
    );
    assert!(code.contains("if (i == end) break;"), "{code}");
}

#[test]
fn aarch64_decodes_and_lifts_half_precision_scalars() {
    use xddis::decompile::{Arm64FloatEffect, Arm64FloatWidth};

    let words = [
        0x1ee1_2800, // fadd h0, h0, h1
        0xd65f_03c0, // ret
    ];
    let ir = arm64_ir(&words);
    assert_eq!(ir.blocks[0].operations[0].text, "h0 = fadd.f16 h0, h1");
    assert_eq!(
        ir.blocks[0].terminator.arm64_float_result,
        Some(Arm64FloatWidth::F16)
    );
    let c = arm64_c(&words).to_string();
    assert!(
        c.contains("_Float16 entry(_Float16 fp_arg_0, _Float16 fp_arg_1)"),
        "{c}"
    );
    assert!(c.contains("return fp_arg_0 + fp_arg_1;"), "{c}");
    let c = arm64_c(&[0x1ee2_c000, 0xd65f_03c0]).to_string(); // fcvt d0, h0; ret
    assert!(
        c.contains("return (double)fp_arg_0;") && !c.contains("__f16"),
        "{c}"
    );

    let words = [
        0x1ee1_2000, // fcmp h0, h1
        0x1ee3_4440, // fccmp h2, h3, #0, mi
        0x1ee3_4c00, // fcsel h0, h0, h3, mi
        0xd65f_03c0, // ret
    ];
    let ir = arm64_ir(&words);
    assert!(matches!(
        ir.blocks[0].operations[1].arm64_float,
        Some(Arm64FloatEffect::ConditionalCompare {
            condition: "mi",
            else_nzcv: 0,
            signaling: false,
            ..
        })
    ));
    let c = arm64_c(&words).to_string();
    assert!(
        c.contains(
            "nzcv = __nzcv_mi(nzcv) ? __arm64_fcmp16(fp_arg_2, fp_arg_3) : __arm64_nzcv_bits(0x0);"
        ),
        "{c}"
    );
    assert!(c.contains("return __nzcv_mi(nzcv) ? "), "{c}");

    let words = [
        0x7c69_d907, // ldr h7, [x8, w9, sxtw #1]
        0x1ec2_e2f6, // scvtf h22, w23, #8
        0x1ed8_c083, // fcvtzs w3, h4, #16
        0x9ee6_00c5, // fmov x5, h6
        0xd65f_03c0, // ret
    ];
    with_arm64(&words, |report| {
        assert_eq!(report.instructions[&BASE].text, "ldr h7, [x8, w9, sxtw #1]");
        assert_eq!(report.instructions[&(BASE + 4)].text, "scvtf h22, w23, #8");
        assert_eq!(report.instructions[&(BASE + 8)].text, "fcvtzs w3, h4, #16");
        assert_eq!(report.instructions[&(BASE + 12)].text, "fmov x5, h6");
    });
    let ir = arm64_ir(&words);
    assert!(matches!(
        ir.blocks[0].operations[2].arm64_float,
        Some(Arm64FloatEffect::ToInteger {
            fractional_bits: Some(16),
            ..
        })
    ));
    assert!(ir.blocks[0].operations[3].text.contains("zext.16->64("));
    assert!(ir.arm64_inputs.iter().any(|input| matches!(
        input,
        Arm64Input::FloatRegister {
            register: 6,
            raw_bits: true,
            ..
        }
    )));
    with_arm64(&[0x1ec2_62f6, 0xd65f_03c0], |report| {
        // A W source cannot use the 40 fractional bits encoded by scale=24.
        assert!(!report.instructions.contains_key(&BASE));
    });
}

#[test]
fn aarch64_lifts_scalar_fused_arithmetic_and_float_arguments() {
    use xddis::decompile::{Arm64FloatEffect, Arm64FloatWidth};

    let words = [
        0x1f01_0800, // fmadd s0, s0, s1, s2
        0xd65f_03c0, // ret
    ];
    let ir = arm64_ir(&words);
    assert_eq!(ir.blocks[0].operations[0].text, "s0 = fmadd.f32 s0, s1, s2");
    assert!(matches!(
        ir.blocks[0].operations[0].arm64_float,
        Some(Arm64FloatEffect::Fused {
            operator: "fmadd",
            destination,
            addend,
            ..
        }) if destination.index == 0 && addend.index == 2 && addend.width == Arm64FloatWidth::F32
    ));
    assert_eq!(
        ir.blocks[0].terminator.arm64_float_result,
        Some(Arm64FloatWidth::F32)
    );
    assert_eq!(ir.arm64_inputs.len(), 3);
    assert!(matches!(
        ir.arm64_inputs[2],
        Arm64Input::FloatRegister {
            register: 2,
            width: Arm64FloatWidth::F32,
            first_use: BASE,
            raw_bits: false,
        }
    ));
    let c = arm64_c(&words);
    let text = c.to_string();
    assert!(text.contains("float fp_arg_2"), "{text}");
    assert!(
        text.contains("return fmaf(fp_arg_0, fp_arg_1, fp_arg_2);"),
        "{text}"
    );
    assert_eq!(c.display_address(BASE), BASE + 4);
    assert_eq!(c.opaque_instructions, 0);
}

#[test]
fn aarch64_preserves_unordered_float_conditions_and_scalar_memory_operands() {
    let words = [
        0x1e61_2000, // fcmp d0, d1
        0x1e61_cc00, // fcsel d0, d0, d1, gt
        0xd65f_03c0, // ret
    ];
    let text = arm64_c(&words).to_string();
    assert!(
        text.contains("return fp_arg_0 > fp_arg_1 ? fp_arg_0 : fp_arg_1;"),
        "{text}"
    );
    assert!(!text.contains("nzcv"), "{text}");

    let words = [
        0x1e61_2000, // fcmp d0, d1
        0x1e61_8c00, // fcsel d0, d0, d1, hi
        0xd65f_03c0, // ret
    ];
    let text = arm64_c(&words).to_string();
    assert!(
        text.contains("return !(fp_arg_0 <= fp_arg_1) ? fp_arg_0 : fp_arg_1;"),
        "{text}"
    );
    let words = [
        0x1e61_2000, // fcmp d0, d1
        0x1e61_2802, // fadd d2, d0, d1
        0x1e61_4c40, // fcsel d0, d2, d1, mi
        0xd65f_03c0, // ret
    ];
    let text = arm64_c(&words).to_string();
    assert!(
        text.contains("return fp_arg_0 < fp_arg_1 ? d2 : fp_arg_1;"),
        "{text}"
    );
    assert!(!text.contains("nzcv"), "{text}");

    let words = [
        0x1e61_2000, // fcmp d0, d1
        0x1e61_2800, // fadd d0, d0, d1
        0x1e61_4c00, // fcsel d0, d0, d1, mi
        0xd65f_03c0, // ret
    ];
    let text = arm64_c(&words).to_string();
    assert!(
        text.contains("nzcv = __arm64_fcmp64(d0, fp_arg_1);"),
        "{text}"
    );
    assert!(
        text.contains("return __nzcv_mi(nzcv) ? d0 : fp_arg_1;"),
        "{text}"
    );

    with_arm64(
        &[
            0xfc40_0c00, // ldr d0, [x0, #0]!
            0xfc40_0401, // ldr d1, [x0], #0
            0xd65f_03c0, // ret
        ],
        |report| {
            assert_eq!(report.instructions[&BASE].text, "ldr d0, [x0, #0]!");
            assert_eq!(report.instructions[&(BASE + 4)].text, "ldr d1, [x0], #0");
        },
    );
}

#[test]
fn aarch64_c_structures_scalar_conditions_and_loops() {
    let c = arm64_c(&[
        0x6b01_001f, // cmp w0, w1
        0x5400_0063, // b.lo alternate
        0x1100_0400, // add w0, w0, #1
        0xd65f_03c0, // ret
        0x4a01_0000, // alternate: eor w0, w0, w1
        0xd65f_03c0, // ret
    ]);
    let text = c.to_string();
    assert!(text.contains("if (result < arg_1)"), "{text}");
    assert!(
        text.contains("return result ^ arg_1;") && text.contains("return result + 1;"),
        "{text}"
    );
    assert!(!c.uses_goto && c.opaque_instructions == 0 && c.unresolved_conditions == 0);
    assert_eq!(c.display_address(BASE + 8), BASE + 12);

    let c = arm64_c(&[
        0x2a1f_03e8, // mov w8, wzr
        0x3400_0080, // cbz w0, exit
        0x0b00_0108, // loop: add w8, w8, w0
        0x7100_0400, // subs w0, w0, #1
        0x54ff_ffc1, // b.ne loop
        0x2a08_03e0, // exit: mov w0, w8
        0xd65f_03c0, // ret
    ]);
    let text = c.to_string();
    assert!(
        text.contains("do {") && text.contains("while (result != 0);"),
        "{text}"
    );
    assert!(text.contains("return w8;") && !c.uses_goto, "{text}");
}

#[test]
fn aarch64_c_reconstructs_stack_locals_and_disjoint_parameter_slots() {
    let c = arm64_c(&[
        0xd100_43ff, // sub sp, sp, #16
        0xb940_13e8, // ldr w8, [sp, #16]
        0x0b06_0108, // add w8, w8, w6
        0xb900_0fe8, // str w8, [sp, #12]
        0x3400_00c2, // cbz w2, alternate
        0xb940_1be8, // ldr w8, [sp, #24]
        0xb940_0fe9, // ldr w9, [sp, #12]
        0x0b08_0120, // add w0, w9, w8
        0x9100_43ff, // add sp, sp, #16
        0xd65f_03c0, // ret
        0x5280_0220, // alternate: mov w0, #17
        0x9100_43ff, // add sp, sp, #16
        0xd65f_03c0, // ret
    ]);
    let text = c.to_string();
    assert_eq!(c.locals.len(), 1);
    assert_eq!(c.locals[0].name, "local_4");
    assert!(text.contains("w8 = arg_stack_0_32 + arg_6;"), "{text}");
    assert!(text.contains("return local_4 + arg_stack_8_32;"), "{text}");
    assert!(text.contains("return 17;"), "{text}");
    assert!(!text.contains("sp =") && !text.contains("__read"), "{text}");
    assert_eq!(c.display_address(BASE), BASE + 8);

    let c = arm64_c(&[0xd100_43ff, 0x5280_0220, 0xd65f_03c0]);
    assert!(c.to_string().contains("sp = sp - 16;"));
}

#[test]
fn aarch64_c_preserves_inline_flags_and_navigation_after_decode_gaps() {
    let flags = arm64_c(&[
        0x6b01_001f, // cmp w0, w1
        0x1a81_2000, // csel w0, w0, w1, hs
        0xd65f_03c0, // ret
    ])
    .to_string();
    assert!(
        flags.contains("return result >= arg_1 ? result : arg_1;") && !flags.contains("nzcv"),
        "{flags}"
    );

    let recovered = arm64_c(&[
        0xa9bf_7bfd, // stp x29, x30, [sp, #-16]!
        0x5280_0120, // mov w0, #9
        0xffff_ffff, // unknown
        0xb940_13e9, // ldr w9, [sp, #16]
        0x0b09_0049, // add w9, w2, w9
        0xa8c1_7bfd, // ldp x29, x30, [sp], #16
        0xd65f_03c0, // ret
    ]);
    let gap = recovered
        .lines
        .iter()
        .find_map(|line| line.decode_gap)
        .unwrap();
    assert_eq!(gap.resume_at, BASE + 12);
    assert!(
        recovered.lines[recovered.recovered_lines]
            .iter()
            .any(|line| {
                line.address == Some(gap.resume_at) && line.text.contains("__read32(sp + 16)")
            })
    );
}

#[test]
fn aarch64_ir_recovers_frame_accesses_and_observed_inputs() {
    let ir = arm64_ir(&[
        0xd503_233f, // paciasp
        0xa9be_7bfd, // stp x29, x30, [sp, #-32]!
        0x9100_03fd, // mov x29, sp
        0x2902_07e0, // stp w0, w1, [sp, #16]
        0xb940_23a9, // ldr w9, [x29, #32]
        0x2945_2fea, // ldp w10, w11, [sp, #40]
        0x0b00_0120, // add w0, w9, w0
        0x0b0a_0000, // add w0, w0, w10
        0xa8c2_7bfd, // ldp x29, x30, [sp], #32
        0xd65f_0fff, // retab
    ]);
    assert_eq!(
        ir.arm64_inputs,
        [
            Arm64Input::Register {
                register: 0,
                width: 32,
                first_use: BASE + 12
            },
            Arm64Input::Register {
                register: 1,
                width: 32,
                first_use: BASE + 12
            },
            Arm64Input::Stack {
                offset: 0,
                width: 32,
                first_use: BASE + 16
            },
            Arm64Input::Stack {
                offset: 8,
                width: 32,
                first_use: BASE + 20
            },
            Arm64Input::Stack {
                offset: 12,
                width: 32,
                first_use: BASE + 20
            },
        ]
    );
    let block = &ir.blocks[0];
    let access = |index: usize| block.operations[index].arm64_stack_access.unwrap();
    assert_eq!(
        access(1),
        Arm64StackAccess {
            offset: -32,
            width: 64,
            count: 2
        }
    );
    assert_eq!(
        access(3),
        Arm64StackAccess {
            offset: -16,
            width: 32,
            count: 2
        }
    );
    assert_eq!(
        access(4),
        Arm64StackAccess {
            offset: 0,
            width: 32,
            count: 1
        }
    );
    assert_eq!(
        access(5),
        Arm64StackAccess {
            offset: 8,
            width: 32,
            count: 2
        }
    );
    assert_eq!(access(8), access(1));
    assert_eq!(
        block.terminator.arm64_result,
        Some(Arm64Result {
            width: 32,
            constant: None
        })
    );
    let text = ir.to_string();
    assert!(text.contains("Observed AArch64 integer inputs (w0, w1, stack[0x0].32"));
    assert!(text.contains("[entry_sp - 0x20].64 × 2"));
    assert!(text.contains("Integer result candidate w0"));
    let json = serde_json::to_value(ir).unwrap();
    assert_eq!(json["arm64_inputs"][2]["offset"], 0);
    assert_eq!(
        json["blocks"][0]["operations"][8]["arm64_stack_access"]["offset"],
        -32
    );
    assert_eq!(json["blocks"][0]["terminator"]["arm64_result"]["width"], 32);
}

#[test]
fn aarch64_ir_joins_return_candidates_and_partial_stack_writes() {
    let mut branch = [
        0x3500_0061, // cbnz w1, alternate
        0x5280_00e0, // mov w0, #7
        0x1400_0002, // b done
        0x5280_00e0, // alternate: mov w0, #7
        0xd65f_03c0, // done: ret
    ];
    for (alternate, expected) in [
        (
            0x5280_00e0,
            Some(Arm64Result {
                width: 32,
                constant: Some(7),
            }),
        ),
        (
            0x5280_0100,
            Some(Arm64Result {
                width: 32,
                constant: None,
            }),
        ),
        (0xd503_201f, None),
    ] {
        branch[3] = alternate;
        let ir = arm64_ir(&branch);
        assert_eq!(
            ir.arm64_inputs,
            [Arm64Input::Register {
                register: 1,
                width: 32,
                first_use: BASE
            }]
        );
        assert_eq!(ir.blocks.last().unwrap().terminator.arm64_result, expected);
    }

    let ir = arm64_ir(&[
        0x3500_0043, // cbnz w3, read
        0xb900_03e0, // str w0, [sp]
        0x2940_0be0, // read: ldp w0, w2, [sp]
        0xd65f_03c0, // ret
    ]);
    assert_eq!(
        ir.arm64_inputs,
        [
            Arm64Input::Register {
                register: 0,
                width: 32,
                first_use: BASE + 4
            },
            Arm64Input::Register {
                register: 3,
                width: 32,
                first_use: BASE
            },
            Arm64Input::Stack {
                offset: 4,
                width: 32,
                first_use: BASE + 8
            },
        ]
    );
}

#[test]
fn aarch64_ir_drops_stale_inputs_and_results_at_calls_and_gaps() {
    let ir = arm64_ir(&[
        0x5280_0540, // mov w0, #42
        0xd63f_00c0, // blr x6
        0x1100_0c29, // add w9, w1, #3
        0xb940_03e9, // ldr w9, [sp]
        0xd65f_03c0, // ret
    ]);
    assert_eq!(
        ir.arm64_inputs,
        [Arm64Input::Register {
            register: 6,
            width: 64,
            first_use: BASE + 4
        }]
    );
    let block = ir.blocks.last().unwrap();
    assert_eq!(
        block
            .operations
            .last()
            .unwrap()
            .arm64_stack_access
            .unwrap()
            .offset,
        0
    );
    assert!(block.terminator.arm64_result.is_none());

    let ir = arm64_ir(&[
        0xa9bf_7bfd, // stp x29, x30, [sp, #-16]!
        0x5280_0120, // mov w0, #9
        0xffff_ffff, // unknown
        0xb940_13e9, // ldr w9, [sp, #16]
        0x0b09_0049, // add w9, w2, w9
        0xa8c1_7bfd, // ldp x29, x30, [sp], #16
        0xd65f_03c0, // ret
    ]);
    assert!(
        ir.blocks
            .iter()
            .any(|block| matches!(block.terminator.exit, IrExit::DecodeGap { .. }))
    );
    let recovered = ir.blocks.last().unwrap();
    assert!(recovered.recovered);
    assert!(
        recovered
            .operations
            .iter()
            .all(|op| op.arm64_stack_access.is_none())
    );
    assert!(ir.arm64_inputs.is_empty());
    assert!(recovered.terminator.arm64_result.is_none());
}

#[test]
fn aarch64_ir_lifts_scalar_values_memory_and_conditions() {
    // Clang-assembled A64 encodings. The two unpredictable transfers are raw words.
    let words: [u32; 44] = [
        0x52824683, // movz w3, #0x1234
        0xf2d579a3, // movk x3, #0xabcd, lsl #32
        0x0b410c64, // add w4, w3, w1, lsr #3
        0xcb841c05, // sub x5, x0, x4, asr #7
        0x2b010086, // adds w6, w4, w1
        0xf10043ff, // cmp sp, #16
        0x927cecdf, // and sp, x6, #0xfffffffffffffff0
        0xeb21c89f, // cmp x4, w1, sxtw #2
        0xeac3449f, // ands xzr, x4, x3, ror #17
        0x9a83a085, // csel x5, x4, x3, ge
        0x93c474a6, // extr x6, x5, x4, #29
        0xd37df0c7, // lsl x7, x6, #3
        0x934544c4, // sbfx x4, x6, #5, #13
        0x331928a4, // bfi w4, w5, #7, #11
        0x9b041462, // madd x2, x3, x4, x5
        0x9b241462, // smaddl x2, w3, w4, x5
        0x9aca0d03, // sdiv x3, x8, x10
        0x5ac0118b, // clz w11, w12
        0xd503201f, // nop
        0x39000fe7, // strb w7, [sp, #3]
        0x78eb6947, // ldrsh w7, [x10, x11]
        0xb8abd949, // ldrsw x9, [x10, w11, sxtw #2]
        0xf81e0fe2, // str x2, [sp, #-32]!
        0xf84207ff, // ldr xzr, [sp], #32
        0x781fe928, // sttrh w8, [x9, #-2]
        0x3880492a, // ldtrsb x10, [x9, #4]
        0xa9bf7bfd, // stp x29, x30, [sp, #-16]!
        0x69411123, // ldpsw x3, x4, [x9, #8]
        0x294113e3, // ldp w3, w4, [sp, #8]
        0xa8c17bfd, // ldp x29, x30, [sp], #16
        0x58000184, // ldr x4, literal
        0x98000166, // ldrsw x6, literal
        0x18000167, // ldr w7, literal+4
        0xf8408400, // unpredictable writeback: ldr x0, [x0], #8
        0xa94010a4, // unpredictable pair: ldp x4, x4, [x5]
        0xd503233f, // paciasp
        0x35000085, // cbnz w5, bb_40a0
        0xb6480066, // tbz x6, #41, bb_40a0
        0x5400004a, // b.ge bb_40a0
        0x14000002, // b bb_40a4
        0xaa0603e5, // mov x5, x6
        0xd65f03c0, // ret
        0x87654321, 0x12345678, // literal at 0x40a8
    ];
    let ir = arm64_ir(&words);
    let op = |index: u64| {
        ir.blocks
            .iter()
            .flat_map(|block| &block.operations)
            .find(|op| op.address == BASE + index * 4)
            .unwrap()
    };

    assert_eq!(op(2).text, "x4 = zext.32->64(add.32 w3, lsr(w1, 3))");
    assert_eq!(op(3).text, "x5 = sub.64 x0, asr(x4, 7)");
    assert_eq!(op(4).text, "w6, nzcv = add_flags.32 w4, w1");
    assert_eq!(op(5).text, "nzcv = sub_flags.64 sp, 0x10");
    assert!(matches!(
        op(6).arm64_effect,
        Some(Arm64Effect::Compute {
            destination: Arm64Register::StackPointer,
            ..
        })
    ));
    assert_eq!(op(7).text, "nzcv = sub_flags.64 x4, lsl(sxt32(w1), 2)");
    assert_eq!(op(8).text, "nzcv = and_flags.64 x4, ror(x3, 17)");
    assert_eq!(op(9).text, "x5 = csel.64 x4, x3, nzcv.ge");
    assert_eq!(op(10).text, "x6 = extr.64 x5, x4, 0x1d");
    assert_eq!(op(11).text, "x7 = lsl.64 x6, 0x3");
    assert!(
        matches!(&op(13).arm64_effect, Some(Arm64Effect::Compute { operator: "bfm", operands, .. }) if matches!(operands[0], Arm64Operand::Register { register: Arm64Register::General { index: 4 }, .. }))
    );
    assert_eq!(op(15).text, "x2 = smaddl.64 w3, w4, x5");

    assert_eq!(op(19).text, "store.8 [sp + 0x3], w7");
    assert_eq!(
        op(20).text,
        "x7 = zext.32->64(sext.16->32(load.16 [x10 + x11]))"
    );
    assert_eq!(
        op(21).text,
        "x9 = sext.32->64(load.32 [x10 + lsl(sxt32(w11), 2)])"
    );
    assert_eq!(op(22).text, "store.64 [sp - 0x20], x2; sp = sp - 0x20");
    assert_eq!(op(23).text, "discard(load.64 [sp]); sp = sp + 0x20");
    assert!(matches!(
        op(24).arm64_effect,
        Some(Arm64Effect::Store {
            unprivileged: true,
            ..
        })
    ));
    assert_eq!(
        op(26).text,
        "store_pair.64 [sp - 0x10], x29, x30; sp = sp - 0x10"
    );
    assert_eq!(op(27).text, "x3, x4 = load_pair_signed.32->64 [x9 + 0x8]");
    assert_eq!(op(28).text, "w3, w4 = load_pair.32 [sp + 0x8]");
    assert_eq!(op(29).text, "x29, x30 = load_pair.64 [sp]; sp = sp + 0x10");
    assert!(matches!(
        op(31).arm64_effect,
        Some(Arm64Effect::Load {
            signed: true,
            address: Arm64Address::Literal { address: 0x40a8 },
            ..
        })
    ));
    for index in 33..=35 {
        assert!(op(index).text.starts_with("asm "));
        assert!(op(index).arm64_effect.is_none());
        assert!(
            serde_json::to_value(op(index))
                .unwrap()
                .get("arm64_effect")
                .is_none()
        );
    }

    let terms = |index: u64| {
        ir.blocks
            .iter()
            .map(|block| &block.terminator)
            .find(|terminal| terminal.address == BASE + index * 4)
            .unwrap()
    };
    assert!(matches!(
        terms(36).arm64_condition,
        Some(Arm64Predicate::Zero {
            width: 32,
            nonzero: true,
            ..
        })
    ));
    assert!(matches!(
        terms(37).arm64_condition,
        Some(Arm64Predicate::Bit {
            bit: 41,
            set: false,
            ..
        })
    ));
    assert!(matches!(
        terms(38).arm64_condition,
        Some(Arm64Predicate::Flags { condition: "ge" })
    ));
    assert!(terms(38).display_text().contains("branch nzcv.ge"));
    let json = serde_json::to_value(op(21)).unwrap();
    assert_eq!(json["arm64_effect"]["access_width"], 32);
    assert_eq!(
        json["arm64_effect"]["address"]["index"]["extension"]["signed"],
        true
    );
    assert_eq!(
        json["arm64_effect"]["address"]["index"]["shift"]["amount"],
        2
    );
    let json = serde_json::to_value(op(29)).unwrap();
    assert_eq!(
        json["arm64_effect"]["address"]["base"]["kind"],
        "stack_pointer"
    );
    assert_eq!(json["arm64_effect"]["address"]["offset"], 0);
    assert_eq!(json["arm64_effect"]["address"]["writeback"], 16);
}
