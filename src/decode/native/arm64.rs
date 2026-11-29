use super::{bits, signed};
use crate::decode::Flow;

pub(in crate::decode) fn flow(word: u32, address: u64, mnemonic: &str) -> Flow {
    let target =
        |start, width| address.wrapping_add_signed(signed(bits(word, start, width), width) * 4);
    if word & 0x7c00_0000 == 0x1400_0000 {
        let target = Some(target(0, 26));
        return if word >> 31 == 1 {
            Flow::Call { target }
        } else {
            Flow::Jump { target }
        };
    }
    if word & 0xff00_0000 == 0x5400_0000 {
        let target = target(5, 19);
        // Both AL and NV conditions are always true in A64.
        return if word & 0xf >= 0xe {
            Flow::Jump {
                target: Some(target),
            }
        } else {
            Flow::Conditional { target }
        };
    }
    match word & 0x7e00_0000 {
        0x3400_0000 => {
            return Flow::Conditional {
                target: target(5, 19),
            };
        }
        0x3600_0000 => {
            return Flow::Conditional {
                target: target(5, 14),
            };
        }
        _ => {}
    }
    match mnemonic {
        "blr" | "blraa" | "blrab" | "blraaz" | "blrabz" => Flow::Call { target: None },
        "br" | "braa" | "brab" | "braaz" | "brabz" => Flow::Jump { target: None },
        "ret" | "retaa" | "retab" | "eret" | "eretaa" | "eretab" | "drps" => Flow::Return,
        "brk" | "hlt" | "udf" | "dcps1" | "dcps2" | "dcps3" => Flow::Stop,
        _ => Flow::Next,
    }
}

pub(in crate::decode) fn memory_target(word: u32, address: u64) -> Option<u64> {
    if word & 0x9f00_0000 == 0x1000_0000 {
        return Some(address.wrapping_add_signed(adr_offset(word)));
    }
    if word & 0x3b00_0000 == 0x1800_0000 {
        return Some(address.wrapping_add_signed(signed(bits(word, 5, 19), 19) * 4));
    }
    None
}

pub(super) fn paired_memory_target(address: u64, adrp: u32, word: u32) -> Option<u64> {
    let base = bits(adrp, 0, 5);
    if adrp & 0x9f00_0000 != 0x9000_0000 || base == 31 || bits(word, 5, 5) != base {
        return None;
    }
    let shift = if word & 0xff80_0000 == 0x9100_0000 {
        bits(word, 22, 1) * 12 // ADD Xd, Xn, #imm{, LSL #12}
    } else if word & 0x3f00_0000 == 0x3900_0000 {
        bits(word, 30, 2) // Integer loads and stores with scaled unsigned immediate.
    } else {
        return None;
    };
    let page = (address & !0xfff).wrapping_add_signed(adr_offset(adrp) * 4096);
    Some(page.wrapping_add(u64::from(bits(word, 10, 12)) << shift))
}

pub(in crate::decode) fn adr_offset(word: u32) -> i64 {
    signed((bits(word, 5, 19) << 2) | bits(word, 29, 2), 21)
}
