use super::{Decoded, Flow, bits, signed};

pub(super) fn decode(word: u32) -> Option<Decoded> {
    let (fd, fj, fk) = (bits(word, 0, 5), bits(word, 5, 5), bits(word, 10, 5));
    let next = |text| Some(Decoded::new(4, text, Flow::Next));

    if let Some(name) = arithmetic(word & 0xffff_8000) {
        return next(format!("{name} $f{fd}, $f{fj}, $f{fk}"));
    }

    let name = match word & 0xfff0_0000 {
        0x0810_0000 => Some("fmadd.s"),
        0x0820_0000 => Some("fmadd.d"),
        0x0850_0000 => Some("fmsub.s"),
        0x0860_0000 => Some("fmsub.d"),
        0x0890_0000 => Some("fnmadd.s"),
        0x08a0_0000 => Some("fnmadd.d"),
        0x08d0_0000 => Some("fnmsub.s"),
        0x08e0_0000 => Some("fnmsub.d"),
        _ => None,
    };
    if let Some(name) = name {
        let fa = bits(word, 15, 5);
        return next(format!("{name} $f{fd}, $f{fj}, $f{fk}, $f{fa}"));
    }
    if word & 0xfffc_0000 == 0x0d00_0000 {
        let ca = bits(word, 15, 3);
        return next(format!("fsel $f{fd}, $f{fj}, $f{fk}, $fcc{ca}"));
    }

    if matches!(word >> 20, 0x0c1 | 0x0c2) {
        if fd >= 8 {
            return None;
        }
        let condition = match bits(word, 16, 4) {
            0 => "af",
            1 => "lt",
            2 => "eq",
            3 => "le",
            4 => "un",
            5 => "ult",
            6 => "ueq",
            7 => "ule",
            8 => "ne",
            10 => "or",
            12 => "une",
            _ => return None,
        };
        let signaling = if bits(word, 15, 1) == 0 { 'c' } else { 's' };
        let precision = if word >> 20 == 0x0c1 { 's' } else { 'd' };
        return next(format!(
            "fcmp.{signaling}{condition}.{precision} $fcc{fd}, $f{fj}, $f{fk}"
        ));
    }

    let opcode = word & 0xffff_fc00;
    if let Some(name) = unary(opcode) {
        return next(format!("{name} $f{fd}, $f{fj}"));
    }
    let registers = match opcode {
        0x0114_a400 => Some(("movgr2fr.w", "f", "r")),
        0x0114_a800 => Some(("movgr2fr.d", "f", "r")),
        0x0114_ac00 => Some(("movgr2frh.w", "f", "r")),
        0x0114_b400 => Some(("movfr2gr.s", "r", "f")),
        0x0114_b800 => Some(("movfr2gr.d", "r", "f")),
        0x0114_bc00 => Some(("movfrh2gr.s", "r", "f")),
        0x0114_c000 if fd < 4 => Some(("movgr2fcsr", "fcsr", "r")),
        0x0114_c800 if fj < 4 => Some(("movfcsr2gr", "r", "fcsr")),
        0x0114_d000 if fd < 8 => Some(("movfr2cf", "fcc", "f")),
        0x0114_d400 if fj < 8 => Some(("movcf2fr", "f", "fcc")),
        0x0114_d800 if fd < 8 => Some(("movgr2cf", "fcc", "r")),
        0x0114_dc00 if fj < 8 => Some(("movcf2gr", "r", "fcc")),
        _ => None,
    };
    if let Some((name, dst, src)) = registers {
        return next(format!("{name} ${dst}{fd}, ${src}{fj}"));
    }

    let name = match word & 0xffc0_0000 {
        0x2b00_0000 => Some("fld.s"),
        0x2b40_0000 => Some("fst.s"),
        0x2b80_0000 => Some("fld.d"),
        0x2bc0_0000 => Some("fst.d"),
        _ => None,
    };
    if let Some(name) = name {
        let offset = signed(bits(word, 10, 12), 12);
        return next(format!("{name} $f{fd}, $r{fj}, {offset}"));
    }

    let name = match word & 0xffff_8000 {
        0x3830_0000 => "fldx.s",
        0x3834_0000 => "fldx.d",
        0x3838_0000 => "fstx.s",
        0x383c_0000 => "fstx.d",
        0x3874_0000 => "fldgt.s",
        0x3874_8000 => "fldgt.d",
        0x3875_0000 => "fldle.s",
        0x3875_8000 => "fldle.d",
        0x3876_0000 => "fstgt.s",
        0x3876_8000 => "fstgt.d",
        0x3877_0000 => "fstle.s",
        0x3877_8000 => "fstle.d",
        _ => return None,
    };
    next(format!("{name} $f{fd}, $r{fj}, $r{fk}"))
}

fn arithmetic(opcode: u32) -> Option<&'static str> {
    Some(match opcode {
        0x0100_8000 => "fadd.s",
        0x0101_0000 => "fadd.d",
        0x0102_8000 => "fsub.s",
        0x0103_0000 => "fsub.d",
        0x0104_8000 => "fmul.s",
        0x0105_0000 => "fmul.d",
        0x0106_8000 => "fdiv.s",
        0x0107_0000 => "fdiv.d",
        0x0108_8000 => "fmax.s",
        0x0109_0000 => "fmax.d",
        0x010a_8000 => "fmin.s",
        0x010b_0000 => "fmin.d",
        0x010c_8000 => "fmaxa.s",
        0x010d_0000 => "fmaxa.d",
        0x010e_8000 => "fmina.s",
        0x010f_0000 => "fmina.d",
        0x0110_8000 => "fscaleb.s",
        0x0111_0000 => "fscaleb.d",
        0x0112_8000 => "fcopysign.s",
        0x0113_0000 => "fcopysign.d",
        _ => return None,
    })
}

fn unary(opcode: u32) -> Option<&'static str> {
    Some(match opcode {
        0x0114_0400 => "fabs.s",
        0x0114_0800 => "fabs.d",
        0x0114_1400 => "fneg.s",
        0x0114_1800 => "fneg.d",
        0x0114_2400 => "flogb.s",
        0x0114_2800 => "flogb.d",
        0x0114_3400 => "fclass.s",
        0x0114_3800 => "fclass.d",
        0x0114_4400 => "fsqrt.s",
        0x0114_4800 => "fsqrt.d",
        0x0114_5400 => "frecip.s",
        0x0114_5800 => "frecip.d",
        0x0114_6400 => "frsqrt.s",
        0x0114_6800 => "frsqrt.d",
        0x0114_9400 => "fmov.s",
        0x0114_9800 => "fmov.d",
        0x0119_1800 => "fcvt.s.d",
        0x0119_2400 => "fcvt.d.s",
        0x011a_0400 => "ftintrm.w.s",
        0x011a_0800 => "ftintrm.w.d",
        0x011a_2400 => "ftintrm.l.s",
        0x011a_2800 => "ftintrm.l.d",
        0x011a_4400 => "ftintrp.w.s",
        0x011a_4800 => "ftintrp.w.d",
        0x011a_6400 => "ftintrp.l.s",
        0x011a_6800 => "ftintrp.l.d",
        0x011a_8400 => "ftintrz.w.s",
        0x011a_8800 => "ftintrz.w.d",
        0x011a_a400 => "ftintrz.l.s",
        0x011a_a800 => "ftintrz.l.d",
        0x011a_c400 => "ftintrne.w.s",
        0x011a_c800 => "ftintrne.w.d",
        0x011a_e400 => "ftintrne.l.s",
        0x011a_e800 => "ftintrne.l.d",
        0x011b_0400 => "ftint.w.s",
        0x011b_0800 => "ftint.w.d",
        0x011b_2400 => "ftint.l.s",
        0x011b_2800 => "ftint.l.d",
        0x011d_1000 => "ffint.s.w",
        0x011d_1800 => "ffint.s.l",
        0x011d_2000 => "ffint.d.w",
        0x011d_2800 => "ffint.d.l",
        0x011e_4400 => "frint.s",
        0x011e_4800 => "frint.d",
        _ => return None,
    })
}
