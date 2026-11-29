pub(in crate::decode) fn fence(field: u32) -> String {
    let mut letters = String::new();
    for (index, letter) in ['w', 'r', 'o', 'i'].into_iter().enumerate().rev() {
        if field & (1 << index) != 0 {
            letters.push(letter);
        }
    }
    if letters.is_empty() {
        "0".into()
    } else {
        letters
    }
}

pub(in crate::decode) fn gpr(index: u32) -> &'static str {
    const NAMES: [&str; 32] = [
        "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
        "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
        "t5", "t6",
    ];
    NAMES[(index & 31) as usize]
}

pub(in crate::decode) fn floating(index: u32) -> String {
    match index {
        0..=7 => format!("ft{index}"),
        8..=9 => format!("fs{}", index - 8),
        10..=17 => format!("fa{}", index - 10),
        18..=27 => format!("fs{}", index - 16),
        _ => format!("ft{}", index - 20),
    }
}

pub(in crate::decode) fn csr_name(encoding: u32) -> String {
    let name = match encoding {
        0x001 => "fflags",
        0x002 => "frm",
        0x003 => "fcsr",
        0x100 => "sstatus",
        0x104 => "sie",
        0x105 => "stvec",
        0x140 => "sscratch",
        0x141 => "sepc",
        0x142 => "scause",
        0x143 => "stval",
        0x144 => "sip",
        0x180 => "satp",
        0x300 => "mstatus",
        0x301 => "misa",
        0x304 => "mie",
        0x305 => "mtvec",
        0x340 => "mscratch",
        0x341 => "mepc",
        0x342 => "mcause",
        0x343 => "mtval",
        0x344 => "mip",
        0xc00 => "cycle",
        0xc01 => "time",
        0xc02 => "instret",
        0xf14 => "mhartid",
        _ => return format!("{encoding:#x}"),
    };
    name.to_owned()
}
