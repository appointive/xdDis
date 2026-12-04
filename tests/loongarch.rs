use xddis::{
    analysis::{EdgeKind, Options, ReferenceKind, analyze},
    decode::{Disassembler, Flow, Syntax},
    image::{Image, Mode},
};

#[test]
fn renders_loongarch64_scalar_floating_point_operands() {
    let mut decoder = Disassembler::new(Mode::LoongArch64, Syntax::Intel);
    // Assembled using Zig's LLVM backend with `cc -target loongarch64-linux-gnu -c`.
    for (word, expected) in [
        (0x2b20_0080_u32, "fld.s $f0, $r4, -2048"),
        (0x2b9f_fc7f, "fld.d $f31, $r3, 2047"),
        (0x0100_f85f, "fadd.s $f31, $f2, $f30"),
        (0x0103_1cc5, "fsub.d $f5, $f6, $f7"),
        (0x0104_a928, "fmul.s $f8, $f9, $f10"),
        (0x0107_358b, "fdiv.d $f11, $f12, $f13"),
        (0x010d_0c85, "fmaxa.d $f5, $f4, $f3"),
        (0x0110_8829, "fscaleb.s $f9, $f1, $f2"),
        (0x0113_18a4, "fcopysign.d $f4, $f5, $f6"),
        (0x0822_0c41, "fmadd.d $f1, $f2, $f3, $f4"),
        (0x0855_2507, "fmsub.s $f7, $f8, $f9, $f10"),
        (0x0895_a928, "fnmadd.s $f8, $f9, $f10, $f11"),
        (0x08e7_b9ac, "fnmsub.d $f12, $f13, $f14, $f15"),
        (0x0d03_aba1, "fsel $f1, $f29, $f10, $fcc7"),
        (0x0114_04c5, "fabs.s $f5, $f6"),
        (0x0114_18c5, "fneg.d $f5, $f6"),
        (0x0114_3907, "fclass.d $f7, $f8"),
        (0x0114_483f, "fsqrt.d $f31, $f1"),
        (0x0114_58a4, "frecip.d $f4, $f5"),
        (0x0119_2528, "fcvt.d.s $f8, $f9"),
        (0x0119_196a, "fcvt.s.d $f10, $f11"),
        (0x011d_29ac, "ffint.d.l $f12, $f13"),
        (0x011a_85ee, "ftintrz.w.s $f14, $f15"),
        (0x011a_ea30, "ftintrne.l.d $f16, $f17"),
        (0x011e_4a72, "frint.d $f18, $f19"),
        (0x0114_9ab4, "fmov.d $f20, $f21"),
        (0x0114_a87f, "movgr2fr.d $f31, $r3"),
        (0x0114_ad2d, "movgr2frh.w $f13, $r9"),
        (0x0114_b40c, "movfr2gr.s $r12, $f0"),
        (0x0114_bfe4, "movfrh2gr.s $r4, $f31"),
        (0x0114_c163, "movgr2fcsr $fcsr3, $r11"),
        (0x0114_c85f, "movfcsr2gr $r31, $fcsr2"),
        (0x0114_d1e7, "movfr2cf $fcc7, $f15"),
        (0x0114_d4f0, "movcf2fr $f16, $fcc7"),
        (0x0114_da22, "movgr2cf $fcc2, $r17"),
        (0x0114_dcb2, "movcf2gr $r18, $fcc5"),
        (0x3830_1483, "fldx.s $f3, $r4, $r5"),
        (0x383c_187f, "fstx.d $f31, $r3, $r6"),
        (0x3874_912b, "fldgt.d $f11, $r9, $r4"),
        (0x3877_4105, "fstle.s $f5, $r8, $r16"),
        (0x2bff_e10d, "fst.d $f13, $r8, -8"),
        (0x0c15_7fc7, "fcmp.cult.s $fcc7, $f30, $f31"),
        (0x0c2c_e244, "fcmp.sune.d $fcc4, $f18, $f24"),
    ] {
        let instruction = decoder.decode(&word.to_le_bytes(), 0x1000).unwrap();
        assert_eq!(instruction.text, expected, "{word:#010x}");
        assert_eq!(instruction.end(), 0x1004);
        assert_eq!(instruction.flow, Flow::Next);
    }

    for word in [
        0x4800_02e0_u32, // Outside the FCC branch subopcodes.
        0x0c15_7fcf,     // Reserved comparison destination bit.
        0x0c19_0000,     // Reserved comparison predicate.
        0x0114_c167,     // FCSR destination outside 0–3.
        0x0114_d5f0,     // FCC source outside 0–7.
        0x0d04_0000,     // Reserved select bit.
    ] {
        assert!(
            decoder.decode(&word.to_le_bytes(), 0x1000).is_err(),
            "{word:#010x}"
        );
    }
}

#[test]
fn follows_loongarch64_floating_condition_branches() {
    let mut decoder = Disassembler::new(Mode::LoongArch64, Syntax::Intel);
    for (word, text, target) in [
        (0x4800_08e0_u32, "bceqz $fcc7, 0x1008", 0x1008),
        (0x4bff_fd5f, "bcnez $fcc2, 0xffc", 0x0ffc),
    ] {
        let instruction = decoder.decode(&word.to_le_bytes(), 0x1000).unwrap();
        assert_eq!(instruction.text, text);
        assert_eq!(instruction.flow, Flow::Conditional { target });
    }

    let bytes: Vec<_> = [
        0x2b80_0080_u32, // fld.d $f0, $r4, 0
        0x0c21_0403,     // fcmp.clt.d $fcc3, $f0, $f1
        0x4800_0c60,     // bceqz $fcc3, 0x1014
        0x0101_0400,     // fadd.d $f0, $f0, $f1
        0x5000_0800,     // b 0x1018
        0x0103_0400,     // fsub.d $f0, $f0, $f1
        0x4c00_0020,     // jirl $r0, $r1, 0
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let image = Image::raw(&bytes, Mode::LoongArch64, 0x1000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();

    assert!(report.issues.is_empty());
    assert_eq!(report.instructions.len(), 7);
    let edges: Vec<_> = report.blocks[&0x1000]
        .successors
        .iter()
        .map(|edge| (edge.kind, edge.target))
        .collect();
    assert_eq!(
        edges,
        [(EdgeKind::Taken, 0x1014), (EdgeKind::NotTaken, 0x100c)]
    );
    assert!(
        report
            .references
            .iter()
            .any(|reference| reference.source == 0x1008
                && reference.target == 0x1014
                && reference.kind == ReferenceKind::Branch)
    );
}

#[test]
fn tracks_loongarch64_data_addresses_until_the_register_or_block_changes() {
    let base = 0x1ffc;
    // Zig's LoongArch64 assembler produced these words.
    let bytes: Vec<_> = [
        0x1a00_0044_u32, // pcalau12i $r4, 2
        0x0010_2d49,     // add.w $r9, $r10, $r11
        0x29c0_0064,     // st.d $r4, $r3, 0
        0x0101_18a4,     // fadd.d $f4, $f5, $f6
        0x28ff_c085,     // ld.d $r5, $r4, -16
        0x02c2_c086,     // addi.d $r6, $r4, 176
        0x0380_2087,     // ori $r7, $r4, 8
        0x02c0_5008,     // addi.d $r8, $r0, 20
        0x380c_2087,     // ldx.d $r7, $r4, $r8
        0x3834_1108,     // fldx.d $f8, $r8, $r4
        0x28c0_00eb,     // ld.d $r11, $r7, 0
        0x0114_b904,     // movfr2gr.d $r4, $f8
        0x28c0_008c,     // ld.d $r12, $r4, 0
        0x28c0_20cc,     // ld.d $r12, $r6, 8
        0x1800_0540,     // pcaddi $r0, 42
        0x28c0_000d,     // ld.d $r13, $r0, 0
        0x4c00_0020,     // jirl $r0, $r1, 0
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let image = Image::raw(&bytes, Mode::LoongArch64, base).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();

    assert!(report.issues.is_empty());
    let mut targets: Vec<_> = report
        .references
        .iter()
        .filter(|reference| reference.kind == ReferenceKind::Memory)
        .map(|reference| (reference.source - base, reference.target))
        .collect();
    targets.sort_unstable();
    assert_eq!(
        targets,
        [
            (0x10, 0x2ff0),
            (0x14, 0x30b0),
            (0x18, 0x3008),
            (0x20, 0x3014),
            (0x24, 0x3014),
            (0x34, 0x30b8)
        ]
    );
    assert_eq!(
        report.instructions[&(base + 0x24)].memory_target,
        Some(0x3014)
    );
    assert_eq!(report.references_to(0x3014).len(), 2);

    let split = analyze(&image, &[base + 4], Options::default()).unwrap();
    assert!(split.references.is_empty());
}

#[test]
fn combines_loongarch64_extended_offsets_and_discards_values_after_calls() {
    let base = 0x1ffc;
    let bytes: Vec<_> = [
        0x1dff_ffe4_u32, // pcaddu12i $r4, -1
        0x02ff_e005,     // addi.d $r5, $r0, -8
        0x1600_0025,     // lu32i.d $r5, 1
        0x0300_04a5,     // lu52i.d $r5, $r5, 1
        0x380c_10a6,     // ldx.d $r6, $r5, $r4
        0x0010_9487,     // add.d $r7, $r4, $r5
        0x0041_fd08,     // slli.d $r8, $r8, 63
        0x28c0_20e9,     // ld.d $r9, $r7, 8
        0x381c_00e5,     // stx.d $r5, $r7, $r0
        0x19ff_ffcd,     // pcaddi $r13, -2
        0x5400_0800,     // bl 8
        0x28c0_01a9,     // ld.d $r9, $r13, 0
        0x4c00_0020,     // jirl $r0, $r1, 0
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let image = Image::raw(&bytes, Mode::LoongArch64, base).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();

    assert!(report.issues.is_empty());
    assert_eq!(
        report.instructions[&(base + 0x18)].text,
        "slli.d $r8, $r8, 63"
    );
    let address = 0x0010_0002_0000_0ff4;
    for (offset, expected) in [
        (0x10, address),
        (0x14, address),
        (0x1c, address + 8),
        (0x20, address),
        (0x24, base + 0x1c),
    ] {
        assert_eq!(
            report.instructions[&(base + offset)].memory_target,
            Some(expected)
        );
    }
    assert_eq!(report.instructions[&(base + 0x2c)].memory_target, None);
}

#[test]
fn renders_loongarch64_lsx_and_lasx_operands() {
    let mut decoder = Disassembler::new(Mode::LoongArch64, Syntax::Intel);
    // Assembled using Zig's LLVM backend with `cc -target loongarch64-linux-gnu -mlasx -c`.
    for (word, expected) in [
        (0x2c20_00ff_u32, "vld $vr31, $r7, -2048"),
        (0x2cdf_ffe1, "xvst $xr1, $r31, 2047"),
        (0x3840_1543, "vldx $vr3, $r10, $r5"),
        (0x384c_7ba2, "xvstx $xr2, $r29, $r30"),
        (0x3050_020f, "vldrepl.h $vr15, $r16, -2048"),
        (0x3213_fc9f, "xvldrepl.d $xr31, $r4, 2040"),
        (0x312e_0236, "vstelm.w $vr22, $r17, -512, 3"),
        (0x33fd_fd24, "xvstelm.b $xr4, $r9, 127, 31"),
        (0x337e_0124, "xvstelm.h $xr4, $r9, -256, 15"),
        (0x700b_50bf, "vadd.w $vr31, $vr5, $vr20"),
        (0x740d_fc20, "xvsub.d $xr0, $xr1, $xr31"),
        (0x704c_24e3, "vssub.bu $vr3, $vr7, $vr9"),
        (0x7405_ded5, "xvsle.du $xr21, $xr22, $xr23"),
        (0x7477_358b, "xvmin.wu $xr11, $xr12, $xr13"),
        (0x7116_8d98, "vpackev.h $vr24, $vr12, $vr3"),
        (0x751c_4a62, "xvilvh.b $xr2, $xr19, $xr18"),
        (0x7127_147d, "vxor.v $vr29, $vr3, $vr5"),
        (0x0d2e_8e2d, "xvbitsel.v $xr13, $xr17, $xr3, $xr29"),
        (0x732c_3fe8, "vslli.b $vr8, $vr31, 7"),
        (0x7735_fdc3, "xvsrai.d $xr3, $xr14, 63"),
        (0x76a0_7de9, "xvrotri.h $xr9, $xr15, 15"),
        (0x7330_fcc2, "vsrli.w $vr2, $vr6, 31"),
        (0x77d3_fe50, "xvandi.b $xr16, $xr18, 255"),
        (0x739b_913f, "vshuf4i.w $vr31, $vr9, 228"),
        (0x77e2_0006, "xvldi $xr6, -4096"),
        (0x729f_053b, "vreplgr2vr.h $vr27, $r9"),
        (0x769f_0e64, "xvreplgr2vr.d $xr4, $r19"),
        (0x72eb_bfe8, "vinsgr2vr.b $vr8, $r31, 15"),
        (0x76eb_dfb9, "xvinsgr2vr.w $xr25, $r29, 7"),
        (0x72f3_f5d5, "vpickve2gr.du $r21, $vr14, 1"),
        (0x76f3_de90, "xvpickve2gr.wu $r16, $xr20, 7"),
        (0x729c_9be7, "vseteqz.v $fcc7, $vr31"),
        (0x769c_9d06, "xvsetnez.v $fcc6, $xr8"),
        (0x7130_ad49, "vfadd.s $vr9, $vr10, $vr11"),
        (0x7541_7be0, "xvfmaxa.d $xr0, $xr31, $xr30"),
        (0x091b_0f6d, "vfmadd.s $vr13, $vr27, $vr3, $vr22"),
        (0x0ae2_64e3, "xvfnmsub.d $xr3, $xr7, $xr25, $xr4"),
        (0x0c55_30bf, "vfcmp.cult.s $vr31, $vr5, $vr12"),
        (0x0cac_af07, "xvfcmp.sune.d $xr7, $xr24, $xr11"),
        (0x729c_e862, "vfsqrt.d $vr2, $vr3"),
        (0x769d_6733, "xvfrintrz.s $xr19, $xr25"),
        (0x729d_ec20, "vfcvth.s.h $vr0, $vr1"),
        (0x769e_0d87, "xvffint.d.lu $xr7, $xr12"),
        (0x754b_4c88, "xvftintrz.w.d $xr8, $xr4, $xr19"),
    ] {
        let instruction = decoder.decode(&word.to_le_bytes(), 0x1000).unwrap();
        assert_eq!(instruction.text, expected, "{word:#010x}");
        assert_eq!(instruction.end(), 0x1004);
        assert_eq!(instruction.flow, Flow::Next);
    }

    for word in [
        0x732c_0000_u32, // Missing immediate shift size tag.
        0x76eb_8000,     // LASX insertion has no byte lane encoding here.
        0x72ef_f800,     // Reserved LSX extraction tag.
        0x729c_9808,     // Reserved vector condition destination bit.
        0x0ca9_0000,     // Reserved comparison predicate.
    ] {
        assert!(
            decoder.decode(&word.to_le_bytes(), 0x1000).is_err(),
            "{word:#010x}"
        );
    }
}

#[test]
fn tracks_loongarch64_vector_memory_and_invalidates_extracted_gprs() {
    let base = 0x1ffc;
    let bytes: Vec<_> = [
        0x1a00_0044_u32, // pcalau12i $r4, 2
        0x02c0_5005,     // addi.d $r5, $r0, 20
        0x700b_0c24,     // vadd.w $vr4, $vr1, $vr3
        0x2c3f_c084,     // vld $vr4, $r4, -16
        0x3848_10a4,     // xvldx $xr4, $r5, $r4
        0x3213_fc80,     // xvldrepl.d $xr0, $r4, 2040
        0x315e_0094,     // vstelm.h $vr20, $r4, -256, 7
        0x72ef_ec84,     // vpickve2gr.w $r4, $vr4, 3
        0x2c80_0082,     // xvld $xr2, $r4, 0
        0x1a00_0067,     // pcalau12i $r7, 3
        0x76f3_ed65,     // xvpickve2gr.du $r5, $xr11, 3
        0x2c40_80e1,     // vst $vr1, $r7, 32
        0x3844_14e1,     // vstx $vr1, $r7, $r5
        0x4c00_0020,     // jirl $r0, $r1, 0
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let image = Image::raw(&bytes, Mode::LoongArch64, base).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();

    assert!(report.issues.is_empty());
    let mut targets: Vec<_> = report
        .references
        .iter()
        .filter(|reference| reference.kind == ReferenceKind::Memory)
        .map(|reference| (reference.source - base, reference.target))
        .collect();
    targets.sort_unstable();
    assert_eq!(
        targets,
        [
            (0x0c, 0x2ff0),
            (0x10, 0x3014),
            (0x14, 0x37f8),
            (0x18, 0x2f00),
            (0x2c, 0x5020)
        ]
    );
    assert_eq!(report.instructions[&(base + 0x20)].memory_target, None);
    assert_eq!(report.instructions[&(base + 0x30)].memory_target, None);
}
