use super::{Decoded, Flow, bits, signed};
use crate::decode::native::loongarch::{immediate_shift, indexed_integer_memory, vector};

mod float;

pub(super) fn decode(bytes: &[u8], address: u64) -> Option<Decoded> {
    let word = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
    let (rd, rj, rk) = (bits(word, 0, 5), bits(word, 5, 5), bits(word, 10, 5));
    let next = |text| Decoded::new(4, text, Flow::Next);
    let target = |raw, width| address.wrapping_add_signed(i64::from(signed(raw, width)) * 4);
    let offset16 = bits(word, 10, 16);
    match word >> 26 {
        0x04 => {
            return Some(next(format!(
                "addu16i.d $r{rd}, $r{rj}, {}",
                signed(offset16, 16)
            )));
        }
        0x14 | 0x15 => {
            let target = target(offset16 | bits(word, 0, 10) << 16, 26);
            let call = word >> 26 == 0x15;
            let flow = if call {
                Flow::Call {
                    target: Some(target),
                }
            } else {
                Flow::Jump {
                    target: Some(target),
                }
            };
            let name = if call { "bl" } else { "b" };
            return Some(Decoded::new(4, format!("{name} {target:#x}"), flow));
        }
        0x16..=0x1b => {
            let name = ["beq", "bne", "blt", "bge", "bltu", "bgeu"][(word >> 26) as usize - 0x16];
            let target = target(offset16, 16);
            return Some(Decoded::new(
                4,
                format!("{name} $r{rj}, $r{rd}, {target:#x}"),
                Flow::Conditional { target },
            ));
        }
        0x10 | 0x11 => {
            let name = if word >> 26 == 0x10 { "beqz" } else { "bnez" };
            let target = target(offset16 | bits(word, 0, 5) << 16, 21);
            return Some(Decoded::new(
                4,
                format!("{name} $r{rj}, {target:#x}"),
                Flow::Conditional { target },
            ));
        }
        0x12 => {
            let name = match bits(word, 8, 2) {
                0 => "bceqz",
                1 => "bcnez",
                _ => return None,
            };
            let condition = bits(word, 5, 3);
            let target = target(offset16 | bits(word, 0, 5) << 16, 21);
            return Some(Decoded::new(
                4,
                format!("{name} $fcc{condition}, {target:#x}"),
                Flow::Conditional { target },
            ));
        }
        0x13 => {
            let offset = signed(offset16, 16) * 4;
            let target = (rj == 0).then_some(offset as u64);
            let flow = match (rd, rj, offset) {
                (0, 1, 0) => Flow::Return,
                (1, _, _) => Flow::Call { target },
                _ => Flow::Jump { target },
            };
            return Some(Decoded::new(
                4,
                format!("jirl $r{rd}, $r{rj}, {offset}"),
                flow,
            ));
        }
        _ => {}
    }
    let tri = match word >> 15 {
        0x20 => Some("add.w"),
        0x21 => Some("add.d"),
        0x22 => Some("sub.w"),
        0x23 => Some("sub.d"),
        0x24 => Some("slt"),
        0x25 => Some("sltu"),
        0x28 => Some("nor"),
        0x29 => Some("and"),
        0x2a => Some("or"),
        0x2b => Some("xor"),
        0x2e => Some("sll.w"),
        0x2f => Some("srl.w"),
        0x30 => Some("sra.w"),
        0x31 => Some("sll.d"),
        0x32 => Some("srl.d"),
        0x33 => Some("sra.d"),
        0x38 => Some("mul.w"),
        0x3b => Some("mul.d"),
        _ => None,
    };
    if let Some(name) = tri {
        return Some(next(format!("{name} $r{rd}, $r{rj}, $r{rk}")));
    }
    if let Some((name, _)) = indexed_integer_memory(word) {
        return Some(next(format!("{name} $r{rd}, $r{rj}, $r{rk}")));
    }
    if let Some((name, amount)) = immediate_shift(word) {
        return Some(next(format!("{name} $r{rd}, $r{rj}, {amount}")));
    }
    let opcode = word >> 22;
    let imm12 = bits(word, 10, 12);
    let name = match opcode {
        0x0a => "addi.w",
        0x0b => "addi.d",
        0x0c => "lu52i.d",
        0x0d => "andi",
        0x0e => "ori",
        0x0f => "xori",
        0xa0..=0xaa => [
            "ld.b", "ld.h", "ld.w", "ld.d", "st.b", "st.h", "st.w", "st.d", "ld.bu", "ld.hu",
            "ld.wu",
        ][(opcode - 0xa0) as usize],
        _ => {
            let name = match word >> 25 {
                0x0a => "lu12i.w",
                0x0b => "lu32i.d",
                0x0c => "pcaddi",
                0x0d => "pcalau12i",
                0x0e => "pcaddu12i",
                0x0f => "pcaddu18i",
                _ => {
                    return float::decode(word).or_else(|| {
                        vector::decode(word).map(|instruction| next(instruction.to_string()))
                    });
                }
            };
            return Some(next(format!(
                "{name} $r{rd}, {}",
                signed(bits(word, 5, 20), 20)
            )));
        }
    };
    let imm = if matches!(opcode, 0x0d..=0x0f) {
        imm12 as i32
    } else {
        signed(imm12, 12)
    };
    Some(next(format!("{name} $r{rd}, $r{rj}, {imm}")))
}
