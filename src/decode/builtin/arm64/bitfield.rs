use super::{bits, reg};
use crate::decode::arm64_values::{Bitfield, bitfield};

pub(super) fn render(word: u32) -> Option<String> {
    let wide = word >> 31 != 0;
    let width = if wide { 64 } else { 32 };
    let rd = bits(word, 0, 5);
    let rn = bits(word, 5, 5);
    let dest = reg(rd, wide, false);
    let source = reg(rn, wide, false);
    let (op, rotate, end) = match bitfield(word)? {
        Bitfield::Extract { right, shift } => {
            return Some(if rn == u32::from(right) {
                format!("ror {dest}, {source}, #{shift}")
            } else {
                format!(
                    "extr {dest}, {source}, {}, #{shift}",
                    reg(u32::from(right), wide, false)
                )
            });
        }
        Bitfield::Move {
            operation,
            rotate,
            end,
        } => (operation, rotate, end),
    };
    let extension = match (op, rotate, end, wide) {
        (0, 0, 7, _) => Some("sxtb"),
        (0, 0, 15, _) => Some("sxth"),
        (0, 0, 31, true) => Some("sxtw"),
        (2, 0, 7, false) => Some("uxtb"),
        (2, 0, 15, false) => Some("uxth"),
        _ => None,
    };
    if let Some(name) = extension {
        return Some(format!("{name} {dest}, {}", reg(rn, false, false)));
    }
    if end == width - 1 && matches!(op, 0 | 2) {
        let name = if op == 0 { "asr" } else { "lsr" };
        return Some(format!("{name} {dest}, {source}, #{rotate}"));
    }
    if op == 2 && end + 1 == rotate {
        return Some(format!("lsl {dest}, {source}, #{}", width - rotate));
    }
    let (name, start, count) = if end < rotate {
        let name = match op {
            0 => "sbfiz",
            1 if rn == 31 => return Some(format!("bfc {dest}, #{}, #{}", width - rotate, end + 1)),
            1 => "bfi",
            2 => "ubfiz",
            _ => return None,
        };
        (name, width - rotate, end + 1)
    } else {
        let name = match op {
            0 => "sbfx",
            1 => "bfxil",
            2 => "ubfx",
            _ => return None,
        };
        (name, rotate, end - rotate + 1)
    };
    Some(format!("{name} {dest}, {source}, #{start}, #{count}"))
}
