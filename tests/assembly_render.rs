use xddis::{
    decode::{Disassembler, Syntax},
    image::Mode,
};

#[test]
fn renders_aarch64_logical_immediates_and_rejects_reserved_masks() {
    let mut decoder = Disassembler::new(Mode::Arm64, Syntax::Intel);
    for (word, expected) in [
        (0x1200_0463u32, "and w3, w3, #3"),
        (0xb200_9d28, "orr x8, x9, #0xff00ff00ff00ff"),
        (0xd241_05ac, "eor x12, x13, #0x8000000000000001"),
        (0x7201_00ff, "tst w7, #0x80000000"),
    ] {
        assert_eq!(
            decoder.decode(&word.to_le_bytes(), 0x1000).unwrap().text,
            expected
        );
    }
    for reserved in [0x1240_0463u32, 0x1200_fc63] {
        assert!(decoder.decode(&reserved.to_le_bytes(), 0x1000).is_err());
    }
}

#[test]
fn renders_loongarch64_integer_memory_and_control_flow() {
    use xddis::decode::Flow;
    let mut decoder = Disassembler::new(Mode::LoongArch64, Syntax::Intel);
    for (word, text, flow) in [
        (0x0010_98a4_u32, "add.d $r4, $r5, $r6", Flow::Next),
        (0x28ff_c0a4, "ld.d $r4, $r5, -16", Flow::Next),
        (
            0x5400_0400,
            "bl 0x1004",
            Flow::Call {
                target: Some(0x1004),
            },
        ),
        (
            0x5800_0485,
            "beq $r4, $r5, 0x1004",
            Flow::Conditional { target: 0x1004 },
        ),
        (0x4c00_0020, "jirl $r0, $r1, 0", Flow::Return),
    ] {
        let decoded = decoder.decode(&word.to_le_bytes(), 0x1000).unwrap();
        assert_eq!((decoded.text.as_str(), decoded.flow), (text, flow));
    }
    assert!(
        decoder
            .decode(&0x0010_98a4_u32.to_le_bytes(), 0x1002)
            .is_err()
    );
}

#[test]
fn renders_ebpf_slots_and_distinguishes_helpers_from_local_calls() {
    use xddis::decode::Flow;
    let mut decoder = Disassembler::new(Mode::Ebpf, Syntax::Intel);
    let load = [
        0x18, 1, 0, 0, 0x88, 0x77, 0x66, 0x55, 0, 0, 0, 0, 0x44, 0x33, 0x22, 0x11,
    ];
    let decoded = decoder.decode(&load, 0x1000).unwrap();
    assert_eq!(decoded.text, "lddw r1, 0x1122334455667788");
    assert_eq!(decoded.end(), 0x1010);
    assert!(decoder.decode(&load[..8], 0x1000).is_err());
    for (bytes, text, flow) in [
        (
            [0x15, 1, 1, 0, 0, 0, 0, 0],
            "jeq r1, 0, 0x1020",
            Flow::Conditional { target: 0x1020 },
        ),
        (
            [0x85, 0, 0, 0, 1, 0, 0, 0],
            "call helper 1",
            Flow::Call { target: None },
        ),
        (
            [0x85, 0x10, 0, 0, 1, 0, 0, 0],
            "call 0x1020",
            Flow::Call {
                target: Some(0x1020),
            },
        ),
        ([0x95, 0, 0, 0, 0, 0, 0, 0], "exit", Flow::Return),
    ] {
        let decoded = decoder.decode(&bytes, 0x1010).unwrap();
        assert_eq!((decoded.text.as_str(), decoded.flow), (text, flow));
    }
}

#[test]
fn renders_added_x86_aarch64_and_riscv_encodings() {
    let mut x86 = Disassembler::new(Mode::X64, Syntax::Intel);
    for (bytes, expected) in [
        (
            &[0x48, 0x0f, 0x38, 0xf0, 0x01][..],
            "movbe rax, qword ptr [rcx]",
        ),
        (
            &[0x66, 0x0f, 0x38, 0xf1, 0x01][..],
            "movbe word ptr [rcx], ax",
        ),
        (&[0xf2, 0x48, 0x0f, 0x38, 0xf1, 0xc1][..], "crc32 rax, rcx"),
    ] {
        assert_eq!(x86.decode(bytes, 0x1000).unwrap().text, expected);
    }
    assert!(x86.decode(&[0x0f, 0x38, 0xf0, 0xc1], 0x1000).is_err());
    let mut arm = Disassembler::new(Mode::Arm64, Syntax::Intel);
    assert_eq!(
        arm.decode(&0x9b02_0c20_u32.to_le_bytes(), 0x1000)
            .unwrap()
            .text,
        "madd x0, x1, x2, x3"
    );
    assert_eq!(
        arm.decode(&0x1b02_fc20_u32.to_le_bytes(), 0x1000)
            .unwrap()
            .text,
        "mneg w0, w1, w2"
    );
    for mode in [Mode::RiscV32, Mode::RiscV64] {
        let mut riscv = Disassembler::new(mode, Syntax::Intel);
        for (word, expected) in [
            (0x0100_000f_u32, "pause"),
            (0x00d0_0073, "wrs.nto"),
            (0x01d0_0073, "wrs.sto"),
        ] {
            assert_eq!(
                riscv.decode(&word.to_le_bytes(), 0x1000).unwrap().text,
                expected
            );
        }
    }
}

#[test]
fn renders_aarch64_bitfields_and_extract_aliases() {
    let mut decoder = Disassembler::new(Mode::Arm64, Syntax::Intel);
    for (word, expected) in [
        (0xd351_7420_u32, "ubfx x0, x1, #17, #13"),
        (0x1318_38e6, "sbfiz w6, w7, #8, #15"),
        (0xb360_3d28, "bfi x8, x9, #32, #16"),
        (0xb36e_1fec, "bfc x12, #18, #8"),
        (0xd341_01ee, "lsl x14, x15, #63"),
        (0x9340_1eb4, "sxtb x20, w21"),
        (0x93c6_fca4, "extr x4, x5, x6, #63"),
        (0x1388_7d07, "ror w7, w8, #31"),
    ] {
        let decoded = decoder.decode(&word.to_le_bytes(), 0x1000).unwrap();
        assert_eq!(decoded.text, expected);
        assert_eq!(decoded.flow, xddis::decode::Flow::Next);
    }
    for reserved in [0x1388_8107_u32, 0x1351_7420, 0x7340_0000, 0xf340_0000] {
        assert!(
            decoder.decode(&reserved.to_le_bytes(), 0x1000).is_err(),
            "{reserved:#x}"
        );
    }
}

#[test]
fn renders_riscv_conditional_zeroing_and_extended_bit_operations() {
    for mode in [Mode::RiscV32, Mode::RiscV64] {
        let mut decoder = Disassembler::new(mode, Syntax::Intel);
        for (word, expected) in [
            (0x0ec5_d533_u32, "czero.eqz a0, a1, a2"),
            (0x0ec5_f533, "czero.nez a0, a1, a2"),
            (0x0ac5_a533, "clmulr a0, a1, a2"),
            (0x08c5_c533, "pack a0, a1, a2"),
            (0x6875_d513, "brev8 a0, a1"),
            (0x28c5_c533, "xperm8 a0, a1, a2"),
        ] {
            assert_eq!(
                decoder.decode(&word.to_le_bytes(), 0x1000).unwrap().text,
                expected
            );
        }
        for (word, encoding_mode, expected) in [
            (0x08f5_9513_u32, Mode::RiscV32, "zip a0, a1"),
            (0x08f5_d513, Mode::RiscV32, "unzip a0, a1"),
            (0x08c5_c53b, Mode::RiscV64, "packw a0, a1, a2"),
        ] {
            let result = decoder.decode(&word.to_le_bytes(), 0x1000);
            if mode == encoding_mode {
                assert_eq!(result.unwrap().text, expected);
            } else {
                assert!(result.is_err(), "{word:#x}");
            }
        }
    }
}

#[test]
fn renders_riscv_bitmanip_extensions_with_xlen_specific_encodings() {
    for (mode, cases) in [
        (
            Mode::RiscV32,
            &[
                (0x20c5c533_u32, "sh2add a0, a1, a2"),
                (0x6985d513, "rev8 a0, a1"),
                (0x61f5d513, "rori a0, a1, 31"),
                (0x49f59513, "bclri a0, a1, 31"),
            ][..],
        ),
        (
            Mode::RiscV64,
            &[
                (0x20c5e53b_u32, "sh3add.uw a0, a1, a2"),
                (0x0bf5951b, "slli.uw a0, a1, 63"),
                (0x6b85d513, "rev8 a0, a1"),
                (0x4bf5d513, "bexti a0, a1, 63"),
                (0x6005951b, "clzw a0, a1"),
            ][..],
        ),
    ] {
        let mut decoder = Disassembler::new(mode, Syntax::Intel);
        for &(word, expected) in cases {
            let decoded = decoder.decode(&word.to_le_bytes(), 0x1000).unwrap();
            assert_eq!(decoded.text, expected);
            assert_eq!(decoded.flow, xddis::decode::Flow::Next);
        }
    }
    let mut rv32 = Disassembler::new(Mode::RiscV32, Syntax::Intel);
    assert!(rv32.decode(&0x4bf5d513_u32.to_le_bytes(), 0x1000).is_err());
    let mut rv64 = Disassembler::new(Mode::RiscV64, Syntax::Intel);
    assert!(rv64.decode(&0x6985d513_u32.to_le_bytes(), 0x1000).is_err());
}

#[test]
fn renders_aarch64_scalar_bit_operations_and_division() {
    let mut decoder = Disassembler::new(Mode::Arm64, Syntax::Intel);
    for (word, expected) in [
        (0xdac0_0020_u32, "rbit x0, x1"),
        (0x5ac0_08e6, "rev w6, w7"),
        (0xdac0_08a4, "rev32 x4, x5"),
        (0x9ac5_0c83, "sdiv x3, x4, x5"),
        (0x1ad1_2e0f, "ror w15, w16, w17"),
    ] {
        assert_eq!(
            decoder.decode(&word.to_le_bytes(), 0x1000).unwrap().text,
            expected
        );
    }
    assert!(
        decoder
            .decode(&0x5ac0_0c00_u32.to_le_bytes(), 0x1000)
            .is_err()
    );
}

#[test]
fn renders_aarch64_widening_multiply_and_inverted_shifted_logic() {
    let mut decoder = Disassembler::new(Mode::Arm64, Syntax::Intel);
    for (word, expected) in [
        (0x9b22_0c20_u32, "smaddl x0, w1, w2, x3"),
        (0x9ba6_9ca4, "umsubl x4, w5, w6, x7"),
        (0x9b2a_7d28, "smull x8, w9, w10"),
        (0x9bad_fd8b, "umnegl x11, w12, w13"),
        (0x9b50_7dee, "smulh x14, x15, x16"),
        (0x9bd3_7e51, "umulh x17, x18, x19"),
        (0x0ae2_7c20, "bic w0, w1, w2, ror #0x1f"),
        (0xeaa5_fc83, "bics x3, x4, x5, asr #0x3f"),
        (0xaa68_10e6, "orn x6, x7, x8, lsr #4"),
        (0x4a2b_0149, "eon w9, w10, w11"),
    ] {
        assert_eq!(
            decoder.decode(&word.to_le_bytes(), 0x1000).unwrap().text,
            expected
        );
    }
    for unallocated in [0x9b50_79ee_u32, 0x1b2a_7d28, 0x0ae2_8020] {
        assert!(decoder.decode(&unallocated.to_le_bytes(), 0x1000).is_err());
    }
}

#[test]
fn renders_simd_reduction_shifts_lane_extraction_and_broadcast() {
    let mut decoder = Disassembler::new(Mode::X64, Syntax::Intel);
    for (bytes, text) in [
        (&[0x66, 0x0f, 0x73, 0xd8, 8][..], "psrldq xmm0, 8"),
        (&[0xc5, 0xf5, 0x73, 0xd8, 8][..], "vpsrldq ymm1, ymm0, 8"),
        (
            &[0xc4, 0xe3, 0x7d, 0x39, 0xc1, 1][..],
            "vextracti128 xmm1, ymm0, 1",
        ),
        (
            &[0xc4, 0xe2, 0x7d, 0x58, 0][..],
            "vpbroadcastd ymm0, dword ptr [rax]",
        ),
    ] {
        let instruction = decoder.decode(bytes, 0x1000).unwrap();
        assert_eq!(instruction.bytes, bytes);
        assert_eq!(instruction.text, text);
    }
}

#[test]
fn renders_fused_float_arithmetic_and_rejects_zeroing_on_a_memory_destination() {
    let mut decoder = Disassembler::new(Mode::X64, Syntax::Intel);
    for (bytes, expected) in [
        (
            &[0xc4, 0xa2, 0x7d, 0xa8, 0x24, 0x91][..],
            "vfmadd213ps ymm4, ymm0, ymmword ptr [rcx+r10*4]",
        ),
        (
            &[0xc4, 0xe2, 0x79, 0xa9, 0x0c, 0x81][..],
            "vfmadd213ss xmm1, xmm0, dword ptr [rcx+rax*4]",
        ),
    ] {
        let instruction = decoder.decode(bytes, 0x1000).unwrap();
        assert_eq!(instruction.bytes, bytes);
        assert_eq!(instruction.text, expected);
    }
    assert!(
        decoder
            .decode(&[0x62, 0xf1, 0x7c, 0xc9, 0x11, 0x01], 0x1000)
            .is_err()
    );
}

#[test]
fn renders_mixed_width_simd_conversions_and_evex_tuple_sizes() {
    let mut decoder = Disassembler::new(Mode::X64, Syntax::Intel);
    for (bytes, expected) in [
        (&[0x0f, 0x5a, 0x01][..], "cvtps2pd xmm0, qword ptr [rcx]"),
        (&[0xc5, 0xfc, 0x5a, 0xc1][..], "vcvtps2pd ymm0, xmm1"),
        (&[0xc5, 0xfd, 0xe6, 0xee][..], "vcvttpd2dq xmm5, ymm6"),
        (
            &[0xc4, 0xe1, 0xeb, 0x2a, 0x09][..],
            "vcvtsi2sd xmm1, xmm2, qword ptr [rcx]",
        ),
        (
            &[0x62, 0xc1, 0x7c, 0xcb, 0x5a, 0x5a, 0x03][..],
            "vcvtps2pd zmm19{k3}{z}, ymmword ptr [r10+0x60]",
        ),
        (
            &[0x62, 0xc1, 0xfd, 0x9a, 0x5a, 0x4a, 0x03][..],
            "vcvtpd2ps xmm17{k2}{z}, qword ptr [r10+0x18]{1to2}",
        ),
        (
            &[0x62, 0x81, 0xfd, 0x5a, 0x5a, 0xcb][..],
            "vcvtpd2ps ymm17{k2}, zmm27, {ru-sae}",
        ),
        (
            &[0x62, 0x11, 0x7f, 0x18, 0x2c, 0xd2][..],
            "vcvttsd2si r10d, xmm26, {sae}",
        ),
        (
            &[0x62, 0xf1, 0x7d, 0x4c, 0x78, 0xd3][..],
            "vcvttps2uqq zmm2{k4}, ymm3",
        ),
    ] {
        let instruction = decoder.decode(bytes, 0x1000).unwrap();
        assert_eq!(instruction.bytes, bytes);
        assert_eq!(instruction.text, expected);
    }
    for reserved in [
        [0x62, 0xc1, 0xfc, 0xcb, 0x5a, 0xda], // vcvtps2pd with W=1
        [0x62, 0xc1, 0x74, 0xcb, 0x5a, 0xda], // packed conversion with a vvvv operand
        [0x62, 0x11, 0x7f, 0x19, 0x2c, 0xd2], // opmask on a GPR destination
    ] {
        assert!(decoder.decode(&reserved, 0x1000).is_err(), "{reserved:x?}");
    }
}

#[test]
fn renders_x86_prefixes_pointers_and_avx512_decorators() {
    let mut decoder = Disassembler::new(Mode::X64, Syntax::Intel);
    for (bytes, expected) in [
        (
            &[0xf0, 0x83, 0x44, 0x8d, 0xf0, 1][..],
            "lock add dword ptr [rbp+rcx*4-0x10], 1",
        ),
        (
            &[0x48, 0x8b, 0x05, 0xf9, 0xff, 0xff, 0xff][..],
            "mov rax, qword ptr [0x1000]",
        ),
        (
            &[0x62, 0xf1, 0x74, 0xd9, 0x58, 0][..],
            "vaddps zmm0{k1}{z}, zmm1, dword ptr [rax]{1to16}",
        ),
        (
            &[0x62, 0xf1, 0x74, 0x19, 0x58, 0xc2][..],
            "vaddps zmm0{k1}, zmm1, zmm2, {rn-sae}",
        ),
        (&[0x3e, 0xff, 0x20][..], "notrack jmp qword ptr [rax]"),
        (&[0x66, 0x0f, 0xd7, 0xc0][..], "pmovmskb eax, xmm0"),
        (&[0x66, 0x0f, 0x6c, 0xda][..], "punpcklqdq xmm3, xmm2"),
        (&[0x66, 0x0f, 0xf4, 0xc1][..], "pmuludq xmm0, xmm1"),
        (&[0x66, 0x0f, 0x38, 0x00, 0xc1][..], "pshufb xmm0, xmm1"),
        (
            &[0xc4, 0xe2, 0x75, 0x00, 0xc2][..],
            "vpshufb ymm0, ymm1, ymm2",
        ),
        (
            &[0x66, 0x0f, 0x38, 0x31, 0x45, 0xf0][..],
            "pmovzxbd xmm0, dword ptr [rbp-0x10]",
        ),
        (
            &[0x66, 0x0f, 0x3a, 0x0f, 0xc1, 4][..],
            "palignr xmm0, xmm1, 4",
        ),
        (&[0x66, 0x0f, 0x6e, 0xc1][..], "movd xmm0, ecx"),
        (
            &[0xf3, 0x41, 0x0f, 0x7e, 0x1c, 0x10][..],
            "movq xmm3, qword ptr [r8+rdx]",
        ),
        (
            &[0x66, 0x0f, 0xc4, 0x7d, 0x54, 1][..],
            "pinsrw xmm7, word ptr [rbp+0x54], 1",
        ),
        (&[0x48, 0x0f, 0xba, 0xe0, 0x20][..], "bt rax, 0x20"),
    ] {
        assert_eq!(decoder.decode(bytes, 0x1000).unwrap().text, expected);
    }
}

#[test]
fn renders_att_source_order_immediates_and_indirect_targets() {
    let mut decoder = Disassembler::new(Mode::X64, Syntax::Att);
    for (bytes, expected) in [
        (
            &[0xf0, 0x83, 0x44, 0x8d, 0xf0, 1][..],
            "lock addl $1, -0x10(%rbp,%rcx,4)",
        ),
        (
            &[0x48, 0x63, 0x44, 0x8d, 0xf0][..],
            "movslq -0x10(%rbp,%rcx,4), %rax",
        ),
        (&[0xff, 0xd0][..], "call *%rax"),
    ] {
        assert_eq!(decoder.decode(bytes, 0x1000).unwrap().text, expected);
    }
    let mut decoder = Disassembler::new(Mode::X86, Syntax::Att);
    let far = decoder
        .decode(&[0x9a, 0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a], 0x1000)
        .unwrap();
    assert_eq!(far.text, "lcall $0x9abc, $0x12345678");
}

#[test]
fn renders_x86_opmask_destinations_broadcast_and_crypto_operands() {
    let mut decoder = Disassembler::new(Mode::X64, Syntax::Intel);
    for (bytes, expected) in [
        (
            &[0x62, 0xd1, 0x5d, 0x4a, 0x74, 0xde][..],
            "vpcmpeqb k3{k2}, zmm4, zmm14",
        ),
        (
            &[0x62, 0xd3, 0x6d, 0x54, 0x1f, 0x51, 0x1f, 6][..],
            "vpcmpd k2{k4}, zmm18, dword ptr [r9+0x7c]{1to16}, 6",
        ),
        (
            &[0x62, 0xd1, 0xe7, 9, 0xc2, 0x54, 0x24, 4, 4][..],
            "vcmpsd k2{k1}, xmm3, qword ptr [r12+0x20], 4",
        ),
        (
            &[0x62, 0xf1, 0x34, 0x18, 0xc2, 0xca, 0x11][..],
            "vcmpps k1, zmm9, zmm2, {sae}, 0x11",
        ),
        (&[0x66, 0x0f, 0x38, 0xde, 0xca][..], "aesdec xmm1, xmm2"),
        (
            &[0x66, 0x0f, 0x3a, 0x44, 0xd7, 0x11][..],
            "pclmulqdq xmm2, xmm7, 0x11",
        ),
    ] {
        assert_eq!(decoder.decode(bytes, 0x1000).unwrap().text, expected);
    }
    // Zero masking is reserved on an opmask destination.
    assert!(
        decoder
            .decode(&[0x62, 0xd1, 0x5d, 0xca, 0x74, 0xde], 0x1000)
            .is_err()
    );
}

#[test]
fn renders_x86_mask_register_arithmetic_transfers_and_tests() {
    let mut intel = Disassembler::new(Mode::X64, Syntax::Intel);
    let mut att = Disassembler::new(Mode::X64, Syntax::Att);
    for (bytes, expected, att_expected) in [
        (
            &[0xc5, 0xdd, 0x41, 0xdd][..],
            "kandb k3, k4, k5",
            "kandb %k5, %k4, %k3",
        ),
        (
            &[0xc4, 0xe1, 0xe4, 0x4b, 0xd4][..],
            "kunpckdq k2, k3, k4",
            "kunpckdq %k4, %k3, %k2",
        ),
        (
            &[0xc4, 0xc1, 0xf9, 0x91, 0x71, 0xf0][..],
            "kmovd dword ptr [r9-0x10], k6",
            "kmovd %k6, -0x10(%r9)",
        ),
        (
            &[0xc4, 0x61, 0xfb, 0x93, 0xf5][..],
            "kmovq r14, k5",
            "kmovq %k5, %r14",
        ),
        (
            &[0xc5, 0x79, 0x93, 0xe4][..],
            "kmovb r12d, k4",
            "kmovb %k4, %r12d",
        ),
        (
            &[0xc4, 0xe3, 0x79, 0x33, 0xde, 7][..],
            "kshiftld k3, k6, 7",
            "kshiftld $7, %k6, %k3",
        ),
        (
            &[0xc4, 0xe1, 0xf9, 0x99, 0xd3][..],
            "ktestd k2, k3",
            "ktestd %k3, %k2",
        ),
    ] {
        let instruction = intel.decode(bytes, 0x1000).unwrap();
        assert_eq!(instruction.bytes, bytes);
        assert_eq!(instruction.text, expected);
        assert_eq!(att.decode(bytes, 0x1000).unwrap().text, att_expected);
    }
    for invalid in [
        &[0xc5, 0xd9, 0x41, 0xdd][..],       // KAND requires L=1.
        &[0xc5, 0xb9, 0x99, 0xd3][..],       // KTEST has no VEX source.
        &[0xc4, 0xe3, 0x79, 0x33, 0xde][..], // Missing shift immediate.
    ] {
        assert!(intel.decode(invalid, 0x1000).is_err());
    }
}

#[test]
fn renders_sve_gather_scatter_and_sme_indexed_group_operands() {
    let mut decoder = Disassembler::new(Mode::Arm64, Syntax::Intel);
    for (word, expected) in [
        (0x84ec54e3_u32, "ld1h {z3.s}, p5/z, [x7, z12.s, sxtw #1]"),
        (0xc55f83e0, "ld1sw {z0.d}, p0/z, [sp, z31.d]"),
        (0xc58c54e3, "ld1d {z3.d}, p5/z, [x7, z12.d, uxtw]"),
        (0xe52cb4e3, "st1w {z3.d}, p5, [x7, z12.d, lsl #2]"),
        (0xa58f2be5, "ld1rqd {z5.d}, p2/z, [sp, #-16]"),
        (0xa52c14e3, "ld1row {z3.s}, p5/z, [x7, x12, lsl #2]"),
        (0xc1530400, "fmla za.s[w8, 0, vgx2], {z0.s-z1.s}, z3.s[1]"),
        (
            0xc155deb4,
            "udot za.s[w10, 4, vgx4], {z20.b-z23.b}, z5.b[3]",
        ),
        (
            0xc15ff79f,
            "bfdot za.s[w11, 7, vgx4], {z28.h-z31.h}, z15.h[1]",
        ),
        (
            0xc1a95284,
            "fdot za.s[w10, 4, vgx4], {z20.h-z23.h}, {z8.h-z11.h}",
        ),
    ] {
        assert_eq!(
            decoder.decode(&word.to_le_bytes(), 0x1000).unwrap().text,
            expected
        );
    }
}

#[test]
fn renders_x87_and_bmi_operands_in_their_native_register_classes() {
    let mut intel = Disassembler::new(Mode::X64, Syntax::Intel);
    let mut att = Disassembler::new(Mode::X64, Syntax::Att);
    for (bytes, expected_intel, expected_att) in [
        (
            &[0x41, 0xdb, 0x69, 0xf0][..],
            "fld tbyte ptr [r9-0x10]",
            "fldt -0x10(%r9)",
        ),
        (
            &[0xd8, 0xc2][..],
            "fadd st(0), st(2)",
            "fadd %st(2), %st(0)",
        ),
        (&[0xdf, 0xe0][..], "fnstsw ax", "fnstsw %ax"),
        (
            &[0xc4, 0x42, 0xb0, 0xf2, 0x42, 0x10][..],
            "andn r8, r9, qword ptr [r10+0x10]",
            "andn 0x10(%r10), %r9, %r8",
        ),
        (
            &[0xc4, 0xe2, 0x70, 0xf7, 0x07][..],
            "bextr eax, dword ptr [rdi], ecx",
            "bextr %ecx, (%rdi), %eax",
        ),
        (
            &[0xc4, 0x43, 0xfb, 0xf0, 0xc4, 9][..],
            "rorx r8, r12, 9",
            "rorx $9, %r12, %r8",
        ),
    ] {
        assert_eq!(intel.decode(bytes, 0x1000).unwrap().text, expected_intel);
        assert_eq!(att.decode(bytes, 0x1000).unwrap().text, expected_att);
    }
}

#[test]
fn renders_aarch64_addressing_lanes_conditions_and_system_operands() {
    let mut decoder = Disassembler::new(Mode::Arm64, Syntax::Intel);
    for (word, expected) in [
        (0x8b224820_u32, "add x0, x1, w2, uxtw #2"),
        (0x9a820020, "csel x0, x1, x2, eq"),
        (0x54000040, "b.eq #0x1008"),
        (0x0d400c20, "ld1 {v0.b}[3], [x1]"),
        (0x0e0b3c20, "umov w0, v1.b[5]"),
        (0xf8408420, "ldr x0, [x1], #8"),
        (0xf8408c20, "ldr x0, [x1, #8]!"),
        (0xf8400c20, "ldr x0, [x1, #0]!"),
        (0xd53b4200, "mrs x0, nzcv"),
        (0xd53fffe0, "mrs x0, s3_7_c15_c15_7"),
        (0x2598e3e1, "ptrue p1.s"),
        (0x04a20420, "sub z0.s, z1.s, z2.s"),
        (0x04800020, "add z0.s, p0/m, z0.s, z1.s"),
        (0xa540a020, "ld1w {z0.s}, p0/z, [x1]"),
        (0x85804020, "ldr z0, [x1]"),
        (0xa540a420, "ld1w {z0.s}, p1/z, [x1]"),
        (0xd503437f, "smstart sm"),
    ] {
        assert_eq!(
            decoder.decode(&word.to_le_bytes(), 0x1000).unwrap().text,
            expected
        );
    }
}

#[test]
fn renders_native_sve_and_sve2_encodings_with_predicates_and_address_forms() {
    let mut decoder = Disassembler::new(Mode::Arm64, Syntax::Intel);
    for (word, expected) in [
        (0x2559_e003_u32, "ptrues p3.h, pow2"),
        (0x25a5_1483, "whilelt p3.s, x4, x5"),
        (0x2525_0c93, "whilels p3.b, w4, w5"),
        (0x2559_c503, "pnext p3.h, p8, p3.h"),
        (0x65ec_14e3, "fmla z3.d, p5/m, z7.d, z12.d"),
        (0x44cc_44e3, "smlalt z3.d, z7.s, z12.s"),
        (0x05ec_74e3, "trn2 z3.d, z7.d, z12.d"),
        (0x05ac_94e3, "splice z3.s, p5, z3.s, z7.s"),
        (0xa45f_74e3, "ldff1b {z3.s}, p5/z, [x7]"),
        (0xa5fe_b7e3, "ldnf1d {z3.d}, p5/z, [sp, #-2, mul vl]"),
        (
            0xa5e1_f4fe,
            "ld4d {z30.d, z31.d, z0.d, z1.d}, p5/z, [x7, #4, mul vl]",
        ),
        (0xc56c_54e3, "ld1w {z3.d}, p5/z, [x7, z12.d, sxtw #2]"),
        (0xe56c_d4e3, "st1w {z3.s}, p5, [x7, z12.s, sxtw #2]"),
        (0x85b7_03e3, "ldr p3, [sp, #-72, mul vl]"),
        (0x04bf_5f87, "rdsvl x7, #-4"),
        (0x04b1_e507, "decw x7, vl8, mul #2"),
        (0x252c_9000, "setffr"),
        (0x2518_f0a3, "rdffr p3.b, p5/z"),
        (0x2599_94e3, "cmpeq p3.s, p5/z, z7.s, #-7"),
        (0x24b8_54f3, "cmphi p3.s, p5/z, z7.s, #97"),
        (0x658c_74e3, "fcmeq p3.s, p5/z, z7.s, z12.s"),
        (0x0427_3983, "eor3 z3.d, z3.d, z7.d, z12.d"),
        (0x0490_3461, "movprfx z1.s, p5/z, z3.s"),
        (
            0xe4cc_74e3,
            "st3h {z3.h, z4.h, z5.h}, p5, [x7, x12, lsl #1]",
        ),
    ] {
        let decoded = decoder
            .decode(&word.to_le_bytes(), 0x1000)
            .unwrap_or_else(|error| panic!("{word:#010x}: {error}"));
        assert_eq!(decoded.text, expected, "{word:#010x}");
        assert_eq!(decoded.end(), 0x1004);
    }
}

#[test]
fn renders_native_sme_and_sme2_tiles_outer_products_and_register_groups() {
    let mut decoder = Disassembler::new(Mode::Arm64, Syntax::Intel);
    for (word, expected) in [
        (0xd503_447f_u32, "smstop za"),
        (0xc008_00ff, "zero {za}"),
        (0xc008_0011, "zero {za0.s}"),
        (0x8086_8ca1, "fmopa za1.s, p3/m, p4/m, z5.s, z6.s"),
        (0x80de_f5a3, "fmopa za3.d, p5/m, p7/m, z13.d, z30.d"),
        (0xa0be_f5a2, "sumopa za2.s, p5/m, p7/m, z13.b, z30.b"),
        (0xc0d1_f5a2, "addva za2.d, p5/m, p7/m, z13.d"),
        (0xc080_04a7, "mova za1h.s[w12, 3], p1/m, z5.s"),
        (0xc0c3_f1ff, "mova z31.q, p4/m, za15v.q[w15, 0]"),
        (
            0xe1cc_04ef,
            "ld1q {za15h.q[w12, 0]}, p1/z, [x7, x12, lsl #4]",
        ),
        (0xe120_63e3, "str za[w15, 3], [sp, #3, mul vl]"),
        (0xc086_2444, "mova {z4.s-z7.s}, za2h.s[w13, 0:3]"),
        (0xc084_e143, "mova za1v.s[w15, 2:3], {z10.s-z11.s}"),
        (0xc1a1_5e94, "add za.s[w10, 4, vgx4], {z20.s-z23.s}"),
        (0xc123_1800, "fmla za.s[w8, 0, vgx2], {z0.s-z1.s}, z3.s"),
        (
            0xc1a9_5a8c,
            "fmls za.s[w10, 4, vgx4], {z20.s-z23.s}, {z8.s-z11.s}",
        ),
    ] {
        let decoded = decoder
            .decode(&word.to_le_bytes(), 0x1000)
            .unwrap_or_else(|error| panic!("{word:#010x}: {error}"));
        assert_eq!(decoded.text, expected, "{word:#010x}");
    }
}

#[test]
fn renders_sve_shifts_predicates_and_sme2_dot_operands() {
    let mut decoder = Disassembler::new(Mode::Arm64, Syntax::Intel);
    for (word, expected) in [
        (0x04ff_9ce3_u32, "lsl z3.d, z7.d, #63"),
        (0x0481_9403, "lsr z3.d, p5/m, z3.d, #64"),
        (0x0460_90e3, "asr z3.s, z7.s, #32"),
        (0x250c_56e3, "eor p3.b, p5/z, p7.b, p12.b"),
        (0x05ac_4ce3, "uzp2 p3.s, p7.s, p12.s"),
        (0x658c_00e3, "fadd z3.s, z7.s, z12.s"),
        (0x6545_3583, "fminnmv h3, p5, z12.h"),
        (0xc123_1010, "bfdot za.s[w8, 0, vgx2], {z0.h-z1.h}, z3.h"),
        (
            0xc1a9_5694,
            "udot za.s[w10, 4, vgx4], {z20.b-z23.b}, {z8.b-z11.b}",
        ),
    ] {
        assert_eq!(
            decoder.decode(&word.to_le_bytes(), 0x1000).unwrap().text,
            expected,
            "{word:#010x}"
        );
    }
}

#[test]
fn renders_sve_table_narrowing_and_sme2_multi_vector_accumulation() {
    let mut decoder = Disassembler::new(Mode::Arm64, Syntax::Intel);
    for (word, expected) in [
        (0x056c_28e3_u32, "tbl z3.h, {z7.h, z8.h}, z12.h"),
        (0x0531_04e3, "ext z3.b, z3.b, z7.b, #137"),
        (0x05e6_94e3, "revw z3.d, p5/m, z7.d"),
        (0x4530_44e3, "sqxtnt z3.h, z7.s"),
        (0x04c9_34e3, "umaxv d3, p5, z7.d"),
        (
            0xc1a9_5a9c,
            "sub za.s[w10, 4, vgx4], {z20.s-z23.s}, {z8.s-z11.s}",
        ),
        (0xc163_0800, "smlal za.s[w8, 0:1, vgx2], {z0.h-z1.h}, z3.h"),
        (
            0xc1a9_4a92,
            "bfmlal za.s[w10, 4:5, vgx4], {z20.h-z23.h}, {z8.h-z11.h}",
        ),
    ] {
        let decoded = decoder
            .decode(&word.to_le_bytes(), 0x1000)
            .unwrap_or_else(|error| panic!("{word:#x}: {error}"));
        assert_eq!(decoded.text, expected, "{word:#x}");
    }
}

#[test]
fn renders_riscv_atomic_order_float_rounding_csrs_and_compressed_memory() {
    for mode in [Mode::RiscV32, Mode::RiscV64] {
        let mut decoder = Disassembler::new(mode, Syntax::Intel);
        for (word, expected) in [
            (0xc0002573_u32, "csrrs a0, cycle, zero"),
            (0x0330000f, "fence rw, rw"),
            (0x1405a52f, "lr.w.aq a0, (a1)"),
            (0x00b51553, "fadd.s fa0, fa0, fa1, rtz"),
        ] {
            assert_eq!(
                decoder.decode(&word.to_le_bytes(), 0x1000).unwrap().text,
                expected
            );
        }
    }
    let mut decoder = Disassembler::new(Mode::RiscV64, Syntax::Intel);
    assert_eq!(
        decoder.decode(&[0xa2, 0x60], 0x1000).unwrap().text,
        "c.ldsp ra, 8(sp)"
    );
    assert_eq!(
        decoder.decode(&[0x06, 0xe4], 0x1000).unwrap().text,
        "c.sdsp ra, 8(sp)"
    );
}
