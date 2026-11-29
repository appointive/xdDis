use super::reg;
use crate::decode::builtin::{bits, signed};

const ELEMENT: [&str; 4] = ["b", "h", "s", "d"];

pub(super) fn decode(word: u32) -> Option<String> {
    match bits(word, 25, 4) {
        0 => matrix(word),
        2 => predicates(word)
            .or_else(|| comparisons(word))
            .or_else(|| immediate_shift(word))
            .or_else(|| integer_vector(word))
            .or_else(|| floating_vector(word))
            .or_else(|| scalable_memory(word))
            .or_else(|| vector_length(word)),
        _ => None,
    }
}

fn predicates(word: u32) -> Option<String> {
    let pd = bits(word, 0, 4);
    let pn = bits(word, 5, 4);
    let pg = bits(word, 10, 4);
    let size = bits(word, 22, 2) as usize;
    let element = ELEMENT[size];
    let pm = bits(word, 16, 4);
    if let Some(name) = match word & 0xfff0_e210 {
        0x2500_4000 => Some("and"),
        0x2580_4000 => Some("orr"),
        0x2500_4200 => Some("eor"),
        0x2500_4010 => Some("bic"),
        _ => None,
    } {
        return Some(format!("{name} p{pd}.b, p{pg}/z, p{pn}.b, p{pm}.b"));
    }
    if let Some(name) = match word & 0xff30_fe10 {
        0x0520_4000 => Some("zip1"),
        0x0520_4400 => Some("zip2"),
        0x0520_4800 => Some("uzp1"),
        0x0520_4c00 => Some("uzp2"),
        0x0520_5000 => Some("trn1"),
        0x0520_5400 => Some("trn2"),
        _ => None,
    } {
        return Some(format!(
            "{name} p{pd}.{element}, p{pn}.{element}, p{pm}.{element}"
        ));
    }
    match word {
        0x252c_9000 => return Some("setffr".into()),
        _ if word & 0xffff_fff0 == 0x2519_f000 => return Some(format!("rdffr p{pd}.b")),
        _ if word & 0xffff_fe10 == 0x2518_f000 => return Some(format!("rdffr p{pd}.b, p{pn}/z")),
        _ if word & 0xffff_fe1f == 0x2528_9000 => return Some(format!("wrffr p{pn}.b")),
        _ => {}
    }
    let name = match word {
        _ if word & 0xff3e_fc10 == 0x2518_e000 => {
            let name = if word & 0x1_0000 == 0 {
                "ptrue"
            } else {
                "ptrues"
            };
            let pattern = bits(word, 5, 5);
            let suffix = if pattern == 31 {
                String::new()
            } else {
                format!(", {}", predicate_pattern(pattern))
            };
            return Some(format!("{name} p{pd}.{element}{suffix}"));
        }
        _ if word & 0xffff_fff0 == 0x2518_e400 => return Some(format!("pfalse p{pd}.b")),
        _ if word & 0xff20_e400 == 0x2520_0400 => {
            let op = (bits(word, 11, 1) << 1) | bits(word, 4, 1);
            let name = ["whilelt", "whilele", "whilelo", "whilels"][op as usize];
            let wide = bits(word, 12, 1) != 0;
            let left = reg(bits(word, 5, 5), wide, false);
            let right = reg(bits(word, 16, 5), wide, false);
            return Some(format!("{name} p{pd}.{element}, {left}, {right}"));
        }
        _ if word & 0xffff_c21f == 0x2550_c000 => return Some(format!("ptest p{pg}, p{pn}.b")),
        _ if word & 0xffff_fc10 == 0x2558_c000 => {
            return Some(format!("pfirst p{pd}.b, p{pn}, p{pd}.b"));
        }
        _ if word & 0xff3f_fc10 == 0x2519_c400 => {
            return Some(format!("pnext p{pd}.{element}, p{pn}, p{pd}.{element}"));
        }
        _ if word & 0xff7f_c210 == 0x2510_4000 => {
            let name = if bits(word, 23, 1) == 0 {
                "brka"
            } else {
                "brkb"
            };
            return Some(format!("{name} p{pd}.b, p{pg}/z, p{pn}.b"));
        }
        _ if word & 0xff3f_c200 == 0x2520_8000 => "cntp",
        _ => return None,
    };
    Some(format!(
        "{name} {}, p{pg}, p{pn}.{element}",
        reg(bits(word, 0, 5), true, false)
    ))
}

fn comparisons(word: u32) -> Option<String> {
    let size = bits(word, 22, 2) as usize;
    let element = ELEMENT[size];
    let pd = bits(word, 0, 4);
    let pg = bits(word, 10, 3);
    let zn = bits(word, 5, 5);
    let zm = bits(word, 16, 5);
    let operation = word & 0xff20_e010;
    let (name, right) = match operation {
        0x2400_a000 | 0x2400_a010 | 0x2400_8010 | 0x2400_8000 | 0x2400_0010 | 0x2400_0000
        | 0x6500_6000 | 0x6500_4010 | 0x6500_4000 => {
            let name = match operation {
                0x2400_a000 => "cmpeq",
                0x2400_a010 => "cmpne",
                0x2400_8010 => "cmpgt",
                0x2400_8000 => "cmpge",
                0x2400_0010 => "cmphi",
                0x2400_0000 => "cmphs",
                0x6500_6000 if size != 0 => "fcmeq",
                0x6500_4010 if size != 0 => "fcmgt",
                0x6500_4000 if size != 0 => "fcmge",
                _ => return None,
            };
            (name, format!("z{zm}.{element}"))
        }
        0x2500_8000 | 0x2500_8010 | 0x2500_0010 | 0x2500_0000 => {
            let name = match operation {
                0x2500_8000 => "cmpeq",
                0x2500_8010 => "cmpne",
                0x2500_0010 => "cmpgt",
                _ => "cmpge",
            };
            (name, format!("#{}", signed(zm, 5)))
        }
        _ if word & 0xff20_2010 == 0x2420_0010 => ("cmphi", format!("#{}", bits(word, 14, 7))),
        _ if word & 0xff20_2010 == 0x2420_0000 => ("cmphs", format!("#{}", bits(word, 14, 7))),
        _ => return None,
    };
    Some(format!(
        "{name} p{pd}.{element}, p{pg}/z, z{zn}.{element}, {right}"
    ))
}

fn immediate_shift(word: u32) -> Option<String> {
    let unpredicated = match word & 0xff20_fc00 {
        0x0420_9000 => Some("asr"),
        0x0420_9400 => Some("lsr"),
        0x0420_9c00 => Some("lsl"),
        _ => None,
    };
    let (name, predicated) = if let Some(name) = unpredicated {
        (name, false)
    } else {
        let name = match word & 0xff3f_e000 {
            0x0400_8000 => "asr",
            0x0401_8000 => "lsr",
            0x0403_8000 => "lsl",
            _ => return None,
        };
        (name, true)
    };
    // The highest set bit of tszh:tszl:imm3 gives the element's width.
    let field = bits(word, 22, 2) << 5 | bits(word, if predicated { 5 } else { 16 }, 5);
    if field < 8 {
        return None;
    }
    let size = field.ilog2();
    let width = 1 << size;
    let element = ELEMENT[(size - 3) as usize];
    let amount = if name == "lsl" {
        field - width
    } else {
        width * 2 - field
    };
    let zd = bits(word, 0, 5);
    if predicated {
        let pg = bits(word, 10, 3);
        Some(format!(
            "{name} z{zd}.{element}, p{pg}/m, z{zd}.{element}, #{amount}"
        ))
    } else {
        let zn = bits(word, 5, 5);
        Some(format!(
            "{name} z{zd}.{element}, z{zn}.{element}, #{amount}"
        ))
    }
}

fn integer_vector(word: u32) -> Option<String> {
    let zd = bits(word, 0, 5);
    let zn = bits(word, 5, 5);
    let zm = bits(word, 16, 5);
    let pg = bits(word, 10, 3);
    let size = bits(word, 22, 2) as usize;
    let element = ELEMENT[size];
    if word & 0xffe0_e000 == 0x0520_0000 {
        let index = (zm << 3) | pg;
        return Some(format!("ext z{zd}.b, z{zd}.b, z{zn}.b, #{index}"));
    }
    match word & 0xff20_fc00 {
        0x0520_3000 => {
            return Some(format!(
                "tbl z{zd}.{element}, {{z{zn}.{element}}}, z{zm}.{element}"
            ));
        }
        0x0520_2800 => {
            let next = (zn + 1) & 31;
            return Some(format!(
                "tbl z{zd}.{element}, {{z{zn}.{element}, z{next}.{element}}}, z{zm}.{element}"
            ));
        }
        0x0520_2c00 => {
            return Some(format!(
                "tbx z{zd}.{element}, z{zn}.{element}, z{zm}.{element}"
            ));
        }
        _ => {}
    }
    let narrow_size = match word & 0xffff_e000 {
        0x4528_4000 => Some(0),
        0x4530_4000 => Some(1),
        0x4560_4000 => Some(2),
        _ => None,
    };
    if let Some(width) = narrow_size {
        let operation = bits(word, 10, 3) as usize;
        let mnemonic =
            ["sqxtnb", "sqxtnt", "uqxtnb", "uqxtnt", "sqxtunb", "sqxtunt"].get(operation)?;
        return Some(format!(
            "{mnemonic} z{zd}.{}, z{zn}.{}",
            ELEMENT[width],
            ELEMENT[width + 1]
        ));
    }
    if word & 0xffff_fc00 == 0x0420_bc00 {
        return Some(format!("movprfx z{zd}, z{zn}"));
    }
    if word & 0xff3e_e000 == 0x0410_2000 {
        let predicate = if bits(word, 16, 1) == 0 { 'z' } else { 'm' };
        return Some(format!(
            "movprfx z{zd}.{element}, p{pg}/{predicate}, z{zn}.{element}"
        ));
    }
    if let Some(name) = match word & 0xffe0_fc00 {
        0x0420_3800 => Some("eor3"),
        0x0460_3800 => Some("bcax"),
        0x0420_3c00 => Some("bsl"),
        _ => None,
    } {
        return Some(format!("{name} z{zd}.d, z{zd}.d, z{zm}.d, z{zn}.d"));
    }
    let op = match word & 0xff20_fc00 {
        0x0420_0000 => Some("add"),
        0x0420_0400 => Some("sub"),
        0x0420_6000 => Some("mul"),
        0x0420_1000 => Some("sqadd"),
        0x0420_1400 => Some("uqadd"),
        0x0420_1800 => Some("sqsub"),
        0x0420_1c00 => Some("uqsub"),
        0x0520_6000 => Some("zip1"),
        0x0520_6400 => Some("zip2"),
        0x0520_6800 => Some("uzp1"),
        0x0520_6c00 => Some("uzp2"),
        0x0520_7000 => Some("trn1"),
        0x0520_7400 => Some("trn2"),
        0x0420_3000 => {
            let name = ["and", "orr", "eor", "bic"][size];
            return Some(format!("{name} z{zd}.d, z{zn}.d, z{zm}.d"));
        }
        _ => None,
    };
    if let Some(op) = op {
        return Some(format!(
            "{op} z{zd}.{element}, z{zn}.{element}, z{zm}.{element}"
        ));
    }
    let op = match word & 0xff3f_e000 {
        0x0400_0000 => Some("add"),
        0x0401_0000 => Some("sub"),
        0x0403_0000 => Some("subr"),
        0x0410_0000 => Some("mul"),
        0x0414_0000 if size >= 2 => Some("sdiv"),
        0x0415_0000 if size >= 2 => Some("udiv"),
        0x0418_0000 => Some("orr"),
        0x0419_0000 => Some("eor"),
        0x041a_0000 => Some("and"),
        0x041b_0000 => Some("bic"),
        0x0410_8000 => Some("asr"),
        0x0411_8000 => Some("lsr"),
        0x0413_8000 => Some("lsl"),
        0x4418_8000 => Some("sqadd"),
        0x440b_8000 => Some("uqrshl"),
        _ => None,
    };
    if let Some(op) = op {
        return Some(format!(
            "{op} z{zd}.{element}, p{pg}/m, z{zd}.{element}, z{zn}.{element}"
        ));
    }
    let wide_op = match word & 0xff20_fc00 {
        0x4400_4000 => Some("smlalb"),
        0x4400_4400 => Some("smlalt"),
        0x4400_4800 => Some("umlalb"),
        0x4400_4c00 => Some("umlalt"),
        0x4500_0000 => Some("saddlb"),
        0x4500_0400 => Some("saddlt"),
        0x4500_0800 => Some("uaddlb"),
        0x4500_0c00 => Some("uaddlt"),
        0x4500_1000 => Some("ssublb"),
        0x4500_1400 => Some("ssublt"),
        0x4500_1800 => Some("usublb"),
        0x4500_1c00 => Some("usublt"),
        _ => None,
    };
    if let Some(op) = wide_op {
        let source = ELEMENT[size.checked_sub(1)?];
        return Some(format!(
            "{op} z{zd}.{element}, z{zn}.{source}, z{zm}.{source}"
        ));
    }
    if word & 0xff3f_fc00 == 0x0538_3800 {
        return Some(format!("rev z{zd}.{element}, z{zn}.{element}"));
    }
    match word & 0xff3f_e000 {
        key @ (0x0524_8000 | 0x0525_8000 | 0x0526_8000) => {
            let granularity = ((key >> 16) & 3) as usize;
            if size <= granularity {
                return None;
            }
            let name = ["revb", "revh", "revw"][granularity];
            return Some(format!("{name} z{zd}.{element}, p{pg}/m, z{zn}.{element}"));
        }
        key @ (0x0418_a000 | 0x0419_a000 | 0x041a_a000) => {
            let name = ["cls", "clz", "cnt"][((key >> 16) & 3) as usize];
            return Some(format!("{name} z{zd}.{element}, p{pg}/m, z{zn}.{element}"));
        }
        key @ (0x0408_2000 | 0x0409_2000 | 0x040a_2000 | 0x040b_2000) => {
            let name = ["smaxv", "umaxv", "sminv", "uminv"][((key >> 16) & 3) as usize];
            return Some(format!("{name} {element}{zd}, p{pg}, z{zn}.{element}"));
        }
        0x0521_8000 if size >= 2 => {
            return Some(format!("compact z{zd}.{element}, p{pg}, z{zn}.{element}"));
        }
        0x052c_8000 => {
            return Some(format!(
                "splice z{zd}.{element}, p{pg}, z{zd}.{element}, z{zn}.{element}"
            ));
        }
        0x0520_a000 | 0x0521_a000 => {
            let mnemonic = if bits(word, 16, 1) == 0 {
                "lasta"
            } else {
                "lastb"
            };
            return Some(format!(
                "{mnemonic} {}, p{pg}, z{zn}.{element}",
                reg(zd, size == 3, false)
            ));
        }
        0x0400_2000 if size < 3 => return Some(format!("saddv d{zd}, p{pg}, z{zn}.{element}")),
        0x0401_2000 => return Some(format!("uaddv d{zd}, p{pg}, z{zn}.{element}")),
        _ => {}
    }
    if word & 0xff3f_fc00 == 0x0520_3800 {
        return Some(format!(
            "dup z{zd}.{element}, {}",
            reg(zn, size == 3, false)
        ));
    }
    if word & 0xff3f_c000 == 0x2538_c000 {
        let imm = signed(bits(word, 5, 8), 8);
        let shift = if bits(word, 13, 1) != 0 {
            if size == 0 {
                return None;
            }
            ", lsl #8"
        } else {
            ""
        };
        return Some(format!("dup z{zd}.{element}, #{imm}{shift}"));
    }
    if word & 0xff20_c000 == 0x0520_c000 {
        let pg = bits(word, 10, 4);
        return Some(format!(
            "sel z{zd}.{element}, p{pg}, z{zn}.{element}, z{zm}.{element}"
        ));
    }
    if word & 0xff20_f000 == 0x0420_4000 {
        let operand = |field, register| {
            if register {
                reg(field, size == 3, false)
            } else {
                format!("#{}", signed(field, 5))
            }
        };
        return Some(format!(
            "index z{zd}.{element}, {}, {}",
            operand(zn, bits(word, 10, 1) != 0),
            operand(zm, bits(word, 11, 1) != 0)
        ));
    }
    None
}

fn floating_vector(word: u32) -> Option<String> {
    let element = *ELEMENT.get(bits(word, 22, 2) as usize)?;
    if element == "b" {
        return None;
    }
    let zd = bits(word, 0, 5);
    let zn = bits(word, 5, 5);
    let pg = bits(word, 10, 3);
    let zm = bits(word, 16, 5);
    match word & 0xff20_e000 {
        0x6520_0000 | 0x6520_2000 => {
            let name = if word & 0x2000 == 0 { "fmla" } else { "fmls" };
            return Some(format!(
                "{name} z{zd}.{element}, p{pg}/m, z{zn}.{element}, z{zm}.{element}"
            ));
        }
        _ => {}
    }
    if let Some(name) = match word & 0xff20_fc00 {
        0x6500_0000 => Some("fadd"),
        0x6500_0400 => Some("fsub"),
        0x6500_0800 => Some("fmul"),
        0x6500_1800 => Some("frecps"),
        0x6500_1c00 => Some("frsqrts"),
        _ => None,
    } {
        return Some(format!(
            "{name} z{zd}.{element}, z{zn}.{element}, z{zm}.{element}"
        ));
    }
    if let Some(name) = match word & 0xff3f_e000 {
        0x6500_2000 => Some("faddv"),
        0x6504_2000 => Some("fmaxnmv"),
        0x6505_2000 => Some("fminnmv"),
        0x6506_2000 => Some("fmaxv"),
        0x6507_2000 => Some("fminv"),
        _ => None,
    } {
        return Some(format!("{name} {element}{zd}, p{pg}, z{zn}.{element}"));
    }
    let name = match word & 0xff3f_e000 {
        0x6500_8000 => "fadd",
        0x6501_8000 => "fsub",
        0x6502_8000 => "fmul",
        0x6504_8000 => "fmaxnm",
        0x6505_8000 => "fminnm",
        0x6506_8000 => "fmax",
        0x6507_8000 => "fmin",
        0x650d_8000 => "fdiv",
        0x650d_a000 => return Some(format!("fsqrt z{zd}.{element}, p{pg}/m, z{zn}.{element}")),
        0x041c_a000 => return Some(format!("fabs z{zd}.{element}, p{pg}/m, z{zn}.{element}")),
        0x041d_a000 => return Some(format!("fneg z{zd}.{element}, p{pg}/m, z{zn}.{element}")),
        _ => return None,
    };
    Some(format!(
        "{name} z{zd}.{element}, p{pg}/m, z{zd}.{element}, z{zn}.{element}"
    ))
}

fn scalable_memory(word: u32) -> Option<String> {
    let rt = bits(word, 0, 5);
    let base = reg(bits(word, 5, 5), true, true);
    let class = word & 0xffc0_e000;
    if matches!(class, 0x8580_4000 | 0xe580_4000 | 0x8580_0000 | 0xe580_0000) {
        let name = if word >> 31 & 1 == 1 && word >> 30 & 1 == 1 {
            "str"
        } else {
            "ldr"
        };
        let predicate = word & 0x4000 == 0;
        if predicate && rt > 15 {
            return None;
        }
        let offset = signed(bits(word, 16, 6) << 3 | bits(word, 10, 3), 9);
        let address = vl_address(&base, offset);
        return Some(format!(
            "{name} {}{rt}, {address}",
            if predicate { 'p' } else { 'z' }
        ));
    }
    if let Some(text) = vector_indexed_memory(word, &base) {
        return Some(text);
    }
    let replicate = word & 0xfe40_e000;
    if matches!(replicate, 0xa400_0000 | 0xa400_2000) {
        let octaword = bits(word, 21, 1) != 0;
        let scale = bits(word, 23, 2) as usize;
        let index = bits(word, 16, 5);
        let address = if replicate == 0xa400_0000 {
            if index == 31 {
                return None;
            }
            register_address(&base, index, scale)
        } else {
            if index >= 16 {
                return None;
            }
            let offset = signed(index, 4) * if octaword { 32 } else { 16 };
            if offset == 0 {
                format!("[{base}]")
            } else {
                format!("[{base}, #{offset}]")
            }
        };
        let group = if octaword { 'o' } else { 'q' };
        let suffix = ["b", "h", "w", "d"][scale];
        let element = ELEMENT[scale];
        let pg = bits(word, 10, 3);
        return Some(format!(
            "ld1r{group}{suffix} {{z{rt}.{element}}}, p{pg}/z, {address}"
        ));
    }
    let class = word & 0xfe00_e000;
    if matches!(class, 0xa400_e000 | 0xa400_c000 | 0xe400_e000 | 0xe400_6000)
        && (class != 0xe400_e000 || bits(word, 20, 1) == 1)
    {
        let store = matches!(class, 0xe400_e000 | 0xe400_6000);
        let indexed = matches!(class, 0xa400_c000 | 0xe400_6000);
        let count = bits(word, 21, 2) + 1;
        let scale = bits(word, 23, 2) as usize;
        let element = ELEMENT[scale];
        let size = ["b", "h", "w", "d"][scale];
        let operation = if store { "st" } else { "ld" };
        let temporal = if count == 1 { "nt" } else { "" };
        let registers: Vec<_> = (0..count)
            .map(|i| format!("z{}.{element}", (rt + i) & 31))
            .collect();
        let address = if indexed {
            register_address(&base, bits(word, 16, 5), scale)
        } else {
            vl_address(&base, signed(bits(word, 16, 4), 4) * count as i32)
        };
        let pg = bits(word, 10, 3);
        let predicate = if store { "" } else { "/z" };
        return Some(format!(
            "{operation}{temporal}{count}{size} {{{}}}, p{pg}{predicate}, {address}",
            registers.join(", ")
        ));
    }
    let (store, indexed) = match word & 0xfe00_e000 {
        0xa400_a000 => (false, false),
        0xe400_e000 if bits(word, 20, 1) == 0 => (true, false),
        0xa400_4000 | 0xa400_6000 => (false, true),
        0xe400_4000 => (true, true),
        _ => return None,
    };
    let dtype = bits(word, 21, 4) as usize;
    let (name, element, scale) = if store {
        let scale = dtype >> 2;
        let size = dtype & 3;
        if size < scale {
            return None;
        }
        (
            ["st1b", "st1h", "st1w", "st1d"][scale],
            ELEMENT[size],
            scale,
        )
    } else {
        const LOADS: [(&str, &str, usize); 16] = [
            ("ld1b", "b", 0),
            ("ld1b", "h", 0),
            ("ld1b", "s", 0),
            ("ld1b", "d", 0),
            ("ld1sw", "d", 2),
            ("ld1h", "h", 1),
            ("ld1h", "s", 1),
            ("ld1h", "d", 1),
            ("ld1sh", "d", 1),
            ("ld1sh", "s", 1),
            ("ld1w", "s", 2),
            ("ld1w", "d", 2),
            ("ld1sb", "d", 0),
            ("ld1sb", "s", 0),
            ("ld1sb", "h", 0),
            ("ld1d", "d", 3),
        ];
        LOADS[dtype]
    };
    let address = if indexed {
        register_address(&base, bits(word, 16, 5), scale)
    } else {
        vl_address(&base, signed(bits(word, 16, 4), 4))
    };
    let pg = bits(word, 10, 3);
    let predicate = if store { "" } else { "/z" };
    let mut name = name.to_owned();
    if !store {
        let mode = if class == 0xa400_6000 {
            "ff"
        } else if !indexed && bits(word, 20, 1) != 0 {
            "nf"
        } else {
            ""
        };
        name.insert_str(2, mode);
    }
    Some(format!(
        "{name} {{z{rt}.{element}}}, p{pg}{predicate}, {address}"
    ))
}

fn vl_address(base: &str, offset: i32) -> String {
    if offset == 0 {
        format!("[{base}]")
    } else {
        format!("[{base}, #{offset}, mul vl]")
    }
}

fn vector_indexed_memory(word: u32, base: &str) -> Option<String> {
    let (name, wide, lsl, signed_index, qualifier) = if word & 0xbe00_2000 == 0x8400_0000 {
        let wide = bits(word, 30, 1) != 0;
        let lsl = bits(word, 15, 1) != 0;
        let signed_index = bits(word, 22, 1) != 0;
        if lsl && (!wide || !signed_index) {
            return None;
        }
        let size = bits(word, 23, 2) as usize;
        let name = if bits(word, 14, 1) != 0 {
            ["ld1b", "ld1h", "ld1w", "ld1d"][size]
        } else {
            let names = if wide {
                &["ld1sb", "ld1sh", "ld1sw"][..]
            } else {
                &["ld1sb", "ld1sh"][..]
            };
            *names.get(size)?
        };
        (name, wide, lsl, signed_index, "/z")
    } else if word & 0xfe00_8000 == 0xe400_8000 {
        let wide = bits(word, 22, 1) == 0;
        let lsl = bits(word, 13, 1) != 0;
        let signed_index = bits(word, 14, 1) != 0;
        if lsl && (!wide || signed_index) {
            return None;
        }
        let name = ["st1b", "st1h", "st1w", "st1d"][bits(word, 23, 2) as usize];
        (name, wide, lsl, signed_index, "")
    } else {
        return None;
    };
    let size = bits(word, 23, 2);
    let scaled = bits(word, 21, 1) != 0;
    if (!wide && size == 3) || (scaled && size == 0) {
        return None;
    }
    let rt = bits(word, 0, 5);
    let pg = bits(word, 10, 3);
    let index = bits(word, 16, 5);
    let element = if wide { 'd' } else { 's' };
    let modifier = match (lsl, scaled, signed_index) {
        (true, true, _) => format!(", lsl #{size}"),
        (true, false, _) => String::new(),
        (false, scaled, signed_index) => {
            let extension = if signed_index { "sxtw" } else { "uxtw" };
            if scaled {
                format!(", {extension} #{size}")
            } else {
                format!(", {extension}")
            }
        }
    };
    Some(format!(
        "{name} {{z{rt}.{element}}}, p{pg}{qualifier}, [{base}, z{index}.{element}{modifier}]"
    ))
}

fn register_address(base: &str, index: u32, scale: usize) -> String {
    if index == 31 {
        return format!("[{base}]");
    }
    if scale == 0 {
        format!("[{base}, x{index}]")
    } else {
        format!("[{base}, x{index}, lsl #{scale}]")
    }
}

fn vector_length(word: u32) -> Option<String> {
    let field = bits(word, 0, 5);
    let count = signed(bits(word, 5, 6), 6);
    let name = match word & 0xffff_f800 {
        0x04bf_5000 => Some("rdvl"),
        0x04bf_5800 => Some("rdsvl"),
        _ => None,
    };
    if let Some(name) = name {
        return Some(format!("{name} {}, #{count}", reg(field, true, false)));
    }
    let name = match word & 0xffe0_f800 {
        0x0420_5000 => Some("addvl"),
        0x0460_5000 => Some("addpl"),
        0x0420_5800 => Some("addsvl"),
        _ => None,
    };
    if let Some(name) = name {
        return Some(format!(
            "{name} {}, {}, #{count}",
            reg(field, true, true),
            reg(bits(word, 16, 5), true, true)
        ));
    }
    let action = match word & 0xff30_fc00 {
        0x0420_e000 => "cnt",
        0x0430_e000 => "inc",
        0x0430_e400 => "dec",
        _ => return None,
    };
    let element = ["b", "h", "w", "d"][bits(word, 22, 2) as usize];
    let dest = reg(field, true, false);
    let pattern = bits(word, 5, 5);
    let multiplier = bits(word, 16, 4) + 1;
    let suffix = if multiplier != 1 {
        format!(", {}, mul #{multiplier}", predicate_pattern(pattern))
    } else if pattern != 31 {
        format!(", {}", predicate_pattern(pattern))
    } else {
        String::new()
    };
    Some(format!("{action}{element} {dest}{suffix}"))
}

fn predicate_pattern(pattern: u32) -> String {
    match pattern {
        0 => "pow2".into(),
        1..=8 => format!("vl{pattern}"),
        9..=13 => format!("vl{}", 16 << (pattern - 9)),
        29 => "mul4".into(),
        30 => "mul3".into(),
        31 => "all".into(),
        _ => format!("#{pattern}"),
    }
}

fn matrix(word: u32) -> Option<String> {
    if word & 0xffff_ff00 == 0xc008_0000 {
        let mask = word as u8;
        if mask == 0xff {
            return Some("zero {za}".into());
        }
        let width = if mask == (mask & 3) * 0x55 {
            ("h", 2, 0x55)
        } else if mask & 15 == mask >> 4 {
            ("s", 4, 0x11)
        } else {
            ("d", 8, 1)
        };
        let tiles: Vec<_> = (0..width.1)
            .filter(|index| mask & (width.2 << index) != 0)
            .map(|index| format!("za{index}.{}", width.0))
            .collect();
        return Some(format!("zero {{{}}}", tiles.join(", ")));
    }
    if let Some(text) = outer_product(word) {
        return Some(text);
    }
    if let Some(text) = matrix_groups(word) {
        return Some(text);
    }
    let size = bits(word, 22, 2) as usize;
    let rd = bits(word, 0, 5);
    let rn = bits(word, 5, 5);
    let pg = bits(word, 10, 3);
    let shapes = ["b", "h", "s", "d", "q"];
    if matches!(word & 0xff3f_0010, 0xc000_0000 | 0xc001_0000) {
        let quad = bits(word, 16, 1) != 0;
        if quad && size != 3 {
            return None;
        }
        let size = if quad { 4 } else { size };
        let element = shapes[size];
        let tile = tile_slice(word, rd, size);
        return Some(format!("mova {tile}, p{pg}/m, z{rn}.{element}"));
    }
    if matches!(word & 0xff3f_0200, 0xc002_0000 | 0xc003_0000) {
        let quad = bits(word, 16, 1) != 0;
        if quad && size != 3 {
            return None;
        }
        let size = if quad { 4 } else { size };
        let element = shapes[size];
        let tile = tile_slice(word, rn, size);
        return Some(format!("mova z{rd}.{element}, p{pg}/m, {tile}"));
    }
    let tile_address = word & 0xff20_0010;
    let quad = matches!(tile_address, 0xe100_0000 | 0xe120_0000) && size == 3;
    if quad || matches!(tile_address, 0xe000_0000 | 0xe020_0000) {
        let size = if quad { 4 } else { size };
        let store = word & 0x0020_0000 != 0;
        let name = if store { "st1" } else { "ld1" };
        let suffix = ["b", "h", "w", "d", "q"][size];
        let qualifier = if store { "" } else { "/z" };
        let tile = tile_slice(word, rd, size);
        let base = reg(rn, true, true);
        let address = register_address(&base, bits(word, 16, 5), size);
        return Some(format!(
            "{name}{suffix} {{{tile}}}, p{pg}{qualifier}, {address}"
        ));
    }
    if word & 0xffdf_9c18 == 0xe100_0000 {
        let operation = if bits(word, 21, 1) == 0 { "ldr" } else { "str" };
        let select = 12 + bits(word, 13, 2);
        let offset = bits(word, 0, 3);
        let base = reg(rn, true, true);
        return Some(format!(
            "{operation} za[w{select}, {offset}], {}",
            vl_address(&base, offset as i32)
        ));
    }
    if word & 0xffbe_0018 == 0xc090_0000 {
        let double = bits(word, 22, 1) != 0;
        let kind = if double { "d" } else { "s" };
        let direction = if bits(word, 16, 1) == 0 { "h" } else { "v" };
        let tile = bits(word, 0, if double { 3 } else { 2 });
        let pm = bits(word, 13, 3);
        return Some(format!(
            "add{direction}a za{tile}.{kind}, p{pg}/m, p{pm}/m, z{rn}.{kind}"
        ));
    }
    None
}

fn matrix_groups(word: u32) -> Option<String> {
    let indexed = match word & 0xfff0_1038 {
        0xc150_0000 => Some(("fmla", "s")),
        0xc150_0010 => Some(("fmls", "s")),
        0xc150_1020 => Some(("sdot", "b")),
        0xc150_1030 => Some(("udot", "b")),
        0xc150_1008 => Some(("fdot", "h")),
        0xc150_1018 => Some(("bfdot", "h")),
        _ => None,
    };
    if let Some((op, element)) = indexed {
        let count = 2 << bits(word, 15, 1);
        let start = bits(word, 5, 5) & !1;
        if start % count != 0 {
            return None;
        }
        let select = 8 + bits(word, 13, 2);
        let slice = bits(word, 0, 3);
        let index = bits(word, 16, 4);
        let lane = bits(word, 10, 2);
        return Some(format!(
            "{op} za.s[w{select}, {slice}, vgx{count}], {}, z{index}.{element}[{lane}]",
            vector_group(start, count, element)
        ));
    }
    let subtract = bits(word, 3, 1) != 0;
    let op = match word & 0xffe0_9c10 {
        0xc120_1800 | 0xc1a0_1800 => Some((if !subtract { "fmla" } else { "fmls" }, "s", false)),
        0xc120_1010 | 0xc1a0_1010 => Some(("bfdot", "h", false)),
        0xc120_1000 | 0xc1a0_1000 => Some(("fdot", "h", false)),
        0xc120_1400 | 0xc1a0_1400 => Some(("sdot", "b", false)),
        0xc120_1410 | 0xc1a0_1410 => Some(("udot", "b", false)),
        0xc1a0_1810 => Some((if subtract { "sub" } else { "add" }, "s", false)),
        0xc160_0800 | 0xc1e0_0800 if !subtract => Some(("smlal", "h", true)),
        0xc160_0810 | 0xc1e0_0810 if !subtract => Some(("umlal", "h", true)),
        0xc120_0810 | 0xc1a0_0810 if !subtract => Some(("bfmlal", "h", true)),
        _ => None,
    };
    if let Some((op, element, pair_slice)) = op {
        let paired = bits(word, 23, 1) != 0;
        let count = 2 << bits(word, if paired { 16 } else { 20 }, 1);
        let select = 8 + bits(word, 13, 2);
        let start = bits(word, 5, 5);
        if start % count != 0 {
            return None;
        }
        let end_operand = if paired {
            let index = bits(word, 16, 5) & !1;
            if index % count != 0 {
                return None;
            }
            vector_group(index, count, element)
        } else {
            format!("z{}.{element}", bits(word, 16, 4))
        };
        let slice = bits(word, 0, 3);
        let slice = if pair_slice {
            format!("{}:{}", slice * 2, slice * 2 + 1)
        } else {
            slice.to_string()
        };
        return Some(format!(
            "{op} za.s[w{select}, {slice}, vgx{count}], {}, {end_operand}",
            vector_group(start, count, element)
        ));
    }
    let transfer = match word & 0xff3f_1800 {
        0xc004_0000 => Some(true),
        0xc006_0000 => Some(false),
        _ => None,
    };
    if let Some(to_matrix) = transfer {
        let log_count = 1 + bits(word, 10, 1);
        let count = 1 << log_count;
        let size = bits(word, 22, 2);
        let offset_bits = 4_u32.checked_sub(size + log_count)?;
        let element = ELEMENT[size as usize];
        let (slice, vector) = if to_matrix {
            (bits(word, 0, 5), bits(word, 5, 5))
        } else {
            (bits(word, 5, 5), bits(word, 0, 5))
        };
        if vector % count != 0 || slice >= 16 >> log_count {
            return None;
        }
        let tile = slice >> offset_bits;
        let start = (slice & ((1 << offset_bits) - 1)) * count;
        let end = start + count - 1;
        let select = 12 + bits(word, 13, 2);
        let orientation = if bits(word, 15, 1) == 0 { 'h' } else { 'v' };
        let tile = format!("za{tile}{orientation}.{element}[w{select}, {start}:{end}]");
        let vector = vector_group(vector, count, element);
        return Some(if to_matrix {
            format!("mova {tile}, {vector}")
        } else {
            format!("mova {vector}, {tile}")
        });
    }
    if word & 0xfffe_9c18 == 0xc1a0_1c10 {
        let count = 2 << bits(word, 16, 1);
        let start = bits(word, 5, 5);
        if start % count != 0 {
            return None;
        }
        let select = 8 + bits(word, 13, 2);
        let slice = bits(word, 0, 3);
        return Some(format!(
            "add za.s[w{select}, {slice}, vgx{count}], {}",
            vector_group(start, count, "s")
        ));
    }
    None
}

fn vector_group(start: u32, count: u32, element: &str) -> String {
    let end = start + count - 1;
    format!("{{z{start}.{element}-z{end}.{element}}}")
}

fn tile_slice(word: u32, slice: u32, size: usize) -> String {
    let offset_bits = 4 - size;
    let tile = slice >> offset_bits;
    let offset = slice & ((1 << offset_bits) - 1);
    let select = 12 + bits(word, 13, 2);
    let orientation = if bits(word, 15, 1) == 0 { 'h' } else { 'v' };
    let element = ["b", "h", "s", "d", "q"][size];
    format!("za{tile}{orientation}.{element}[w{select}, {offset}]")
}

fn outer_product(word: u32) -> Option<String> {
    let (name, source, dest) = match word & 0xffe0_0008 {
        0x8080_0000 => ("fmop", "s", "s"),
        0x80c0_0000 => ("fmop", "d", "d"),
        0x81a0_0000 => ("fmop", "h", "s"),
        0x8180_0000 => ("bfmop", "h", "s"),
        0xa080_0000 => ("smop", "b", "s"),
        0xa0c0_0000 => ("smop", "h", "d"),
        0xa1a0_0000 => ("umop", "b", "s"),
        0xa1e0_0000 => ("umop", "h", "d"),
        0xa0a0_0000 => ("sumop", "b", "s"),
        0xa180_0000 => ("usmop", "b", "s"),
        _ => return None,
    };
    let operation = if bits(word, 4, 1) == 0 { 'a' } else { 's' };
    let tile = bits(word, 0, 3);
    if dest == "s" && tile >= 4 {
        return None;
    }
    let zn = bits(word, 5, 5);
    let zm = bits(word, 16, 5);
    let pn = bits(word, 10, 3);
    let pm = bits(word, 13, 3);
    Some(format!(
        "{name}{operation} za{tile}.{dest}, p{pn}/m, p{pm}/m, z{zn}.{source}, z{zm}.{source}"
    ))
}
