use super::line;
pub(in crate::decode) fn system(word: u32) -> Option<String> {
    if let Some(name) = match word {
        0xd503_201f => Some("nop"),
        0xd503_203f => Some("yield"),
        0xd503_205f => Some("wfe"),
        0xd503_207f => Some("wfi"),
        0xd503_209f => Some("sev"),
        0xd503_20bf => Some("sevl"),
        0xd503_211f => Some("pacia1716"),
        0xd503_215f => Some("pacib1716"),
        0xd503_219f => Some("autia1716"),
        0xd503_21df => Some("autib1716"),
        0xd503_233f => Some("paciasp"),
        0xd503_237f => Some("pacibsp"),
        0xd503_23bf => Some("autiasp"),
        0xd503_23ff => Some("autibsp"),
        0xd503_241f => Some("bti"),
        0xd503_245f => Some("bti c"),
        0xd503_249f => Some("bti j"),
        0xd503_24df => Some("bti jc"),
        _ => None,
    } {
        return Some(name.to_owned());
    }
    let barrier = match word & 0xffff_f0ff {
        0xd503_309f => Some("dsb"),
        0xd503_30bf => Some("dmb"),
        0xd503_30df => Some("isb"),
        _ => None,
    };
    if let Some(name) = barrier {
        let domain = (word >> 8 & 15) as usize;
        if name == "isb" {
            return Some(if domain == 15 {
                name.to_owned()
            } else {
                format!("{name} #{domain}")
            });
        }
        const OPTIONS: [&str; 16] = [
            "", "oshld", "oshst", "osh", "", "nshld", "nshst", "nsh", "", "ishld", "ishst", "ish",
            "", "ld", "st", "sy",
        ];
        let label = OPTIONS[domain];
        return Some(if label.is_empty() {
            format!("{name} #{domain}")
        } else {
            format!("{name} {label}")
        });
    }
    if matches!(
        word,
        0xd503_427f | 0xd503_437f | 0xd503_447f | 0xd503_457f | 0xd503_467f | 0xd503_477f
    ) {
        let mnemonic = if word & 0x100 == 0 {
            "smstop"
        } else {
            "smstart"
        };
        return Some(match word >> 9 & 3 {
            1 => format!("{mnemonic} sm"),
            2 => format!("{mnemonic} za"),
            _ => mnemonic.to_owned(),
        });
    }
    // Implementation-defined system registers use the architectural field syntax.

    if word & 0xffd0_0000 == 0xd510_0000 {
        let rt = gpr(word & 31);
        let register = system_register((word >> 5) & 0xffff, word & 0x20_0000 != 0);
        return Some(if word & 0x20_0000 != 0 {
            line("mrs", [rt, register])
        } else {
            line("msr", [register, rt])
        });
    }
    if word & 0xffd8_0000 == 0xd508_0000 {
        let rt = gpr(word & 31);
        let op1 = word >> 16 & 7;
        let crn = word >> 12 & 15;
        let crm = word >> 8 & 15;
        let op2 = word >> 5 & 7;
        return Some(if word & 0x20_0000 != 0 {
            format!("sysl {rt}, #{op1}, c{crn}, c{crm}, #{op2}")
        } else {
            format!("sys #{op1}, c{crn}, c{crm}, #{op2}, {rt}")
        });
    }
    None
}

fn gpr(index: u32) -> String {
    if index == 31 {
        "xzr".into()
    } else {
        format!("x{index}")
    }
}

fn system_register(encoding: u32, read: bool) -> String {
    let name = match encoding {
        0x9828 if read => "dbgdtrrx_el0",
        0x9828 => "dbgdtrtx_el0",
        0xc080 => "sctlr_el1",
        0xc100 => "ttbr0_el1",
        0xc101 => "ttbr1_el1",
        0xc102 => "tcr_el1",
        0xc200 => "spsr_el1",
        0xc201 => "elr_el1",
        0xc212 => "currentel",
        0xc290 => "esr_el1",
        0xc300 => "far_el1",
        0xc600 => "vbar_el1",
        0xda10 => "nzcv",
        0xda11 => "daif",
        0xda20 => "fpcr",
        0xda21 => "fpsr",
        0xde82 => "tpidr_el0",
        0xde83 => "tpidrro_el0",
        0xdf00 => "cntfrq_el0",
        0xdf01 => "cntpct_el0",
        0xdf02 => "cntvct_el0",
        _ => {
            let op0 = encoding >> 14;
            let op1 = encoding >> 11 & 7;
            let crn = encoding >> 7 & 15;
            let crm = encoding >> 3 & 15;
            let op2 = encoding & 7;
            return format!("s{op0}_{op1}_c{crn}_c{crm}_{op2}");
        }
    };
    name.to_owned()
}
