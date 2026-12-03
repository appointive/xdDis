use super::{Decoded, bits, immediate, signed, signed_immediate};
use crate::{
    decode::{
        Flow,
        native::riscv as semantics,
        render::riscv::{csr_name, fence, floating, gpr as reg},
    },
    image::Mode,
};

mod bitmanip;

pub(super) fn decode(mode: Mode, bytes: &[u8], address: u64) -> Option<Decoded> {
    let first = u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?);
    if first & 3 != 3 {
        return compressed(mode, bytes, address, u32::from(first));
    }
    let raw = bytes.get(..4)?;
    let word = u32::from_le_bytes(raw.try_into().ok()?);
    let wide = mode == Mode::RiscV64;
    let rd = bits(word, 7, 5);
    let rs1 = bits(word, 15, 5);
    let rs2 = bits(word, 20, 5);
    let funct = bits(word, 12, 3);
    let variant = bits(word, 25, 7);
    let (dest, left, right) = (reg(rd), reg(rs1), reg(rs2));
    let imm = signed_immediate(i64::from(signed(bits(word, 20, 12), 12)));
    let next = |text| Decoded::new(4, text, Flow::Next);
    if let Some(text) = bitmanip::render(word, wide, dest, left, right) {
        return Some(next(text));
    }
    let branch = |prefix: &str| {
        let (flow, _) = semantics::flow(raw, address, mode, "")?;
        let target = flow.target()?;
        Some(Decoded::new(4, format!("{prefix}{target:#x}"), flow))
    };
    let text = match word & 0x7f {
        0x6f => {
            return branch(&match rd {
                0 => "j ".to_owned(),
                1 => "jal ".to_owned(),
                _ => format!("jal {dest}, "),
            });
        }
        0x63 => {
            let name = ["beq", "bne", "", "", "blt", "bge", "bltu", "bgeu"][funct as usize];
            if name.is_empty() {
                return None;
            }
            return if rs2 == 0 && funct <= 1 {
                branch(&format!("{name}z {left}, "))
            } else {
                branch(&format!("{name} {left}, {right}, "))
            };
        }
        0x67 if funct == 0 => {
            let (flow, _) = semantics::flow(raw, address, mode, "")?;
            let text = if rd == 0 && rs1 == 1 && bits(word, 20, 12) == 0 {
                "ret".to_owned()
            } else {
                format!("jalr {dest}, {imm}({left})")
            };
            return Some(Decoded::new(4, text, flow));
        }
        0x37 | 0x17 => {
            let name = if word & 0x7f == 0x37 { "lui" } else { "auipc" };
            format!("{name} {dest}, {}", immediate(u64::from(word >> 12)))
        }
        0x13 => {
            if matches!(funct, 1 | 5) {
                let count = bits(word, 20, if wide { 6 } else { 5 });
                let top = bits(word, if wide { 26 } else { 25 }, if wide { 6 } else { 7 });
                let name = match (funct, top) {
                    (1, 0) => "slli",
                    (5, 0) => "srli",
                    (5, 0x10) if wide => "srai",
                    (5, 0x20) if !wide => "srai",
                    _ => return None,
                };
                return Some(next(format!("{name} {dest}, {left}, {count}")));
            }
            let name = match funct {
                0 => "addi",
                2 => "slti",
                3 => "sltiu",
                4 => "xori",
                6 => "ori",
                7 => "andi",
                _ => return None,
            };
            if word == 0x0000_0013 {
                "nop".into()
            } else {
                format!("{name} {dest}, {left}, {imm}")
            }
        }
        0x1b if wide => {
            if funct == 0 {
                format!("addiw {dest}, {left}, {imm}")
            } else {
                let name = match (funct, variant) {
                    (1, 0) => "slliw",
                    (5, 0) => "srliw",
                    (5, 0x20) => "sraiw",
                    _ => return None,
                };
                format!("{name} {dest}, {left}, {rs2}")
            }
        }
        0x33 | 0x3b => {
            if word & 0x7f == 0x3b {
                if !wide {
                    return None;
                }
                let name = match (variant, funct) {
                    (0, 0) => "addw",
                    (0x20, 0) => "subw",
                    (0, 1) => "sllw",
                    (0, 5) => "srlw",
                    (0x20, 5) => "sraw",
                    (1, 0) => "mulw",
                    (1, 4) => "divw",
                    (1, 5) => "divuw",
                    (1, 6) => "remw",
                    (1, 7) => "remuw",
                    _ => return None,
                };
                return Some(next(format!("{name} {dest}, {left}, {right}")));
            }
            let name = match (variant, funct) {
                (0, 0) => "add",
                (0x20, 0) => "sub",
                (0, 1) => "sll",
                (0, 2) => "slt",
                (0, 3) => "sltu",
                (0, 4) => "xor",
                (0, 5) => "srl",
                (0x20, 5) => "sra",
                (0, 6) => "or",
                (0, 7) => "and",
                (1, operation) => [
                    "mul", "mulh", "mulhsu", "mulhu", "div", "divu", "rem", "remu",
                ][operation as usize],
                _ => return None,
            };
            format!("{name} {dest}, {left}, {right}")
        }
        0x03 => {
            let name = match funct {
                0 => "lb",
                1 => "lh",
                2 => "lw",
                3 if wide => "ld",
                4 => "lbu",
                5 => "lhu",
                6 if wide => "lwu",
                _ => return None,
            };
            format!("{name} {dest}, {imm}({left})")
        }
        0x23 => {
            let name = match funct {
                0 => "sb",
                1 => "sh",
                2 => "sw",
                3 if wide => "sd",
                _ => return None,
            };
            let offset = signed_immediate(i64::from(signed((bits(word, 25, 7) << 5) | rd, 12)));
            format!("{name} {right}, {offset}({left})")
        }
        0x07 | 0x27 if matches!(funct, 2 | 3) => {
            let suffix = if funct == 2 { "w" } else { "d" };
            if word & 0x7f == 0x07 {
                format!("fl{suffix} {}, {imm}({left})", floating(rd))
            } else {
                let offset = signed_immediate(i64::from(signed((bits(word, 25, 7) << 5) | rd, 12)));
                format!("fs{suffix} {}, {offset}({left})", floating(rs2))
            }
        }
        0x0f => match word {
            0x0100_000f => "pause".into(),
            0x0000_100f => "fence.i".into(),
            0x8330_000f => "fence.tso".into(),
            _ if funct == 0 && word >> 28 == 0 && rd == 0 && rs1 == 0 => {
                format!("fence {}, {}", fence(word >> 24), fence(word >> 20))
            }
            _ => return None,
        },
        0x2f if funct == 2 || wide && funct == 3 => {
            let name = match word >> 27 {
                0 => "amoadd",
                1 => "amoswap",
                2 if rs2 == 0 => "lr",
                3 => "sc",
                4 => "amoxor",
                8 => "amoor",
                12 => "amoand",
                16 => "amomin",
                20 => "amomax",
                24 => "amominu",
                28 => "amomaxu",
                _ => return None,
            };
            let size = if funct == 2 { "w" } else { "d" };
            let order = ["", ".rl", ".aq", ".aqrl"][bits(word, 25, 2) as usize];
            if name == "lr" {
                format!("{name}.{size}{order} {dest}, ({left})")
            } else {
                format!("{name}.{size}{order} {dest}, {right}, ({left})")
            }
        }
        0x43 | 0x47 | 0x4b | 0x4f | 0x53 => floating_operation(word)?,
        0x73 if word == 0x0000_0073 => "ecall".into(),
        0x73 if word == 0x0010_0073 => return Some(Decoded::new(4, "ebreak", Flow::Stop)),
        0x73 if matches!(funct, 1..=3 | 5..=7) => {
            let name = [
                "", "csrrw", "csrrs", "csrrc", "", "csrrwi", "csrrsi", "csrrci",
            ][funct as usize];
            let csr = csr_name(word >> 20);
            let source = if funct < 4 {
                left.to_owned()
            } else {
                rs1.to_string()
            };
            format!("{name} {dest}, {csr}, {source}")
        }
        0x73 => {
            let name = match word {
                0x0020_0073 => "uret",
                0x1020_0073 => "sret",
                0x3020_0073 => "mret",
                0x7b20_0073 => "dret",
                0x1050_0073 => return Some(next("wfi".into())),
                0x00d0_0073 => return Some(next("wrs.nto".into())),
                0x01d0_0073 => return Some(next("wrs.sto".into())),
                _ if word & 0xfe00_7fff == 0x1200_0073 => {
                    return Some(next(format!("sfence.vma {left}, {right}")));
                }
                _ => return None,
            };
            return Some(Decoded::new(4, name, Flow::Return));
        }
        _ => return None,
    };
    Some(next(text))
}

fn floating_operation(word: u32) -> Option<String> {
    let rd = bits(word, 7, 5);
    let rm = bits(word, 12, 3) as usize;
    let rs1 = bits(word, 15, 5);
    let rs2 = bits(word, 20, 5);
    let size = match bits(word, 25, 2) {
        0 => "s",
        1 => "d",
        2 => "h",
        3 => "q",
        _ => unreachable!(),
    };
    let (fd, fs1, fs2) = (floating(rd), floating(rs1), floating(rs2));
    let rounding = || {
        ["rne", "rtz", "rdn", "rup", "rmm", "", "", "dyn"]
            .get(rm)
            .filter(|x| !x.is_empty())
            .copied()
    };
    let opcode = word & 0x7f;
    if opcode != 0x53 {
        let name = ["fmadd", "fmsub", "fnmsub", "fnmadd"][((opcode - 0x43) >> 2) as usize];
        return Some(format!(
            "{name}.{size} {fd}, {fs1}, {fs2}, {}, {}",
            floating(bits(word, 27, 5)),
            rounding()?
        ));
    }
    let function = word >> 27;
    let text = match function {
        0..=3 => {
            let name = ["fadd", "fsub", "fmul", "fdiv"][function as usize];
            format!("{name}.{size} {fd}, {fs1}, {fs2}, {}", rounding()?)
        }
        4 if rm < 3 => format!(
            "{}.{size} {fd}, {fs1}, {fs2}",
            ["fsgnj", "fsgnjn", "fsgnjx"][rm]
        ),
        5 if rm < 2 => format!("{}.{size} {fd}, {fs1}, {fs2}", ["fmin", "fmax"][rm]),
        8 if rs2 < 4 && rs2 != bits(word, 25, 2) => {
            let precision = ["s", "d", "h", "q"][rs2 as usize];
            let widths = [32, 64, 16, 128];
            let suffix = if widths[bits(word, 25, 2) as usize] < widths[rs2 as usize] {
                format!(", {}", rounding()?)
            } else if rm == 0 {
                String::new()
            } else {
                return None;
            };
            format!("fcvt.{size}.{precision} {fd}, {fs1}{suffix}")
        }
        11 if rs2 == 0 => format!("fsqrt.{size} {fd}, {fs1}, {}", rounding()?),
        20 if rm < 3 => format!(
            "{}.{size} {}, {fs1}, {fs2}",
            ["fle", "flt", "feq"][rm],
            reg(rd)
        ),
        24 if rs2 < 4 => format!(
            "fcvt.{}.{size} {}, {fs1}, {}",
            ["w", "wu", "l", "lu"][rs2 as usize],
            reg(rd),
            rounding()?
        ),
        26 if rs2 < 4 => {
            let kind = ["w", "wu", "l", "lu"][rs2 as usize];
            let suffix = if size == "d" && rs2 < 2 || size == "q" {
                if rm != 0 {
                    return None;
                }
                String::new()
            } else {
                format!(", {}", rounding()?)
            };
            format!("fcvt.{size}.{kind} {fd}, {}{suffix}", reg(rs1))
        }
        28 if rs2 == 0 && rm == 1 => format!("fclass.{size} {}, {fs1}", reg(rd)),
        28 if rs2 == 0 && rm == 0 => {
            let source = if size == "s" { "w" } else { size };
            format!("fmv.x.{source} {}, {fs1}", reg(rd))
        }
        30 if rs2 == 0 && rm == 0 => {
            let dest = if size == "s" { "w" } else { size };
            format!("fmv.{dest}.x {fd}, {}", reg(rs1))
        }
        _ => return None,
    };
    Some(text)
}

fn compressed(mode: Mode, bytes: &[u8], address: u64, word: u32) -> Option<Decoded> {
    let funct = bits(word, 13, 3);
    let regfield = bits(word, 7, 5);
    let other = bits(word, 2, 5);
    let high = bits(word, 12, 1);
    let value = signed_immediate(i64::from(signed(high << 5 | other, 6)));
    let dest = reg(regfield);
    let flow = semantics::flow(bytes.get(..2)?, address, mode, "")?.0;
    let wide = mode == Mode::RiscV64;
    let text = match (word & 3, funct) {
        (0, 0) if word == 0 => return Some(Decoded::new(2, "c.unimp", Flow::Stop)),
        (0, 0) => {
            let amount = (bits(word, 11, 2) << 4)
                | (bits(word, 7, 4) << 6)
                | (bits(word, 6, 1) << 2)
                | (bits(word, 5, 1) << 3);
            if amount == 0 {
                return None;
            }
            format!(
                "c.addi4spn {}, sp, {}",
                reg(8 + bits(word, 2, 3)),
                immediate(u64::from(amount))
            )
        }
        (1, 5) => format!("c.j {:#x}", flow.target()?),
        (1, 1) if mode == Mode::RiscV32 => format!("c.jal {:#x}", flow.target()?),
        (1, 1) if regfield != 0 => format!("c.addiw {dest}, {value}"),
        (1, 6 | 7) => {
            let name = if funct == 6 { "c.beqz" } else { "c.bnez" };
            format!(
                "{name} {}, {:#x}",
                reg(8 + bits(word, 7, 3)),
                flow.target()?
            )
        }
        (1, 0) if word == 1 => "c.nop".into(),
        (1, 0) if regfield != 0 && (high != 0 || other != 0) => format!("c.addi {dest}, {value}"),
        (1, 2) if regfield != 0 => format!("c.li {dest}, {value}"),
        (1, 3) if regfield == 2 => {
            let field = (high << 9)
                | (bits(word, 6, 1) << 4)
                | (bits(word, 5, 1) << 6)
                | (bits(word, 3, 2) << 7)
                | (bits(word, 2, 1) << 5);
            if field == 0 {
                return None;
            }
            format!(
                "c.addi16sp sp, {}",
                signed_immediate(i64::from(signed(field, 10)))
            )
        }
        (1, 3) if regfield != 0 && high << 5 | other != 0 => {
            let value = signed(high << 5 | other, 6) as u32 & 0xfffff;
            format!("c.lui {dest}, {value:#x}")
        }
        (1, 4) => {
            let left = reg(8 + bits(word, 7, 3));
            let right = reg(8 + bits(word, 2, 3));
            match bits(word, 10, 2) {
                0 | 1 if wide || high == 0 => {
                    let name = if bits(word, 10, 1) == 0 {
                        "c.srli"
                    } else {
                        "c.srai"
                    };
                    format!("{name} {left}, {}", high << 5 | other)
                }
                2 => format!("c.andi {left}, {value}"),
                3 => {
                    let op = bits(word, 5, 2);
                    let name = match (high, op) {
                        (0, op) => ["c.sub", "c.xor", "c.or", "c.and"][op as usize],
                        (1, 0) if wide => "c.subw",
                        (1, 1) if wide => "c.addw",
                        _ => return None,
                    };
                    format!("{name} {left}, {right}")
                }
                _ => return None,
            }
        }
        (2, 0) if regfield != 0 && (wide || high == 0) => {
            format!("c.slli {dest}, {}", high << 5 | other)
        }
        (2, 4) if word == 0x9002 => "c.ebreak".into(),
        (2, 4) if regfield != 0 && other == 0 => {
            let name = if high == 0 { "c.jr" } else { "c.jalr" };
            format!("{name} {dest}")
        }
        (2, 4) if regfield != 0 => {
            let name = if high == 0 { "c.mv" } else { "c.add" };
            format!("{name} {dest}, {}", reg(other))
        }
        (0 | 2, 1..=3 | 5..=7) => compressed_memory(word, wide)?,
        _ => return None,
    };
    Some(Decoded::new(2, text, flow))
}

fn compressed_memory(word: u32, rv64: bool) -> Option<String> {
    let stack = word & 3 == 2;
    let function = bits(word, 13, 3);
    let store = function >= 5;
    let (operation, width, float) = match function & 3 {
        1 => (if store { "fsd" } else { "fld" }, 8, true),
        2 => (if store { "sw" } else { "lw" }, 4, false),
        3 if rv64 => (if store { "sd" } else { "ld" }, 8, false),
        3 => (if store { "fsw" } else { "flw" }, 4, true),
        _ => return None,
    };
    let field = if stack {
        if store {
            bits(word, 2, 5)
        } else {
            bits(word, 7, 5)
        }
    } else {
        8 + bits(word, 2, 3)
    };
    if stack && !store && !float && field == 0 {
        return None;
    }
    let regname = if float {
        floating(field)
    } else {
        reg(field).into()
    };
    let base = if stack {
        "sp"
    } else {
        reg(8 + bits(word, 7, 3))
    };
    let offset = match (stack, store, width) {
        (false, _, 4) => {
            (bits(word, 10, 3) << 3) | (bits(word, 6, 1) << 2) | (bits(word, 5, 1) << 6)
        }
        (false, _, _) => (bits(word, 10, 3) << 3) | (bits(word, 5, 2) << 6),
        (true, false, 4) => {
            (bits(word, 12, 1) << 5) | (bits(word, 4, 3) << 2) | (bits(word, 2, 2) << 6)
        }
        (true, false, _) => {
            (bits(word, 12, 1) << 5) | (bits(word, 5, 2) << 3) | (bits(word, 2, 3) << 6)
        }
        (true, true, 4) => (bits(word, 9, 4) << 2) | (bits(word, 7, 2) << 6),
        (true, true, _) => (bits(word, 10, 3) << 3) | (bits(word, 7, 3) << 6),
    };
    let suffix = if stack { "sp" } else { "" };
    Some(format!(
        "c.{operation}{suffix} {regname}, {}({base})",
        immediate(u64::from(offset))
    ))
}
