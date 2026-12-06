use super::{bits, reg};
use crate::decode::arm64_values::{Bitfield, BitfieldKind, bitfield};

pub(super) fn render(word: u32) -> Option<String> {
    let wide = word >> 31 != 0;
    let rd = bits(word, 0, 5);
    let rn = bits(word, 5, 5);
    let dest = reg(rd, wide, false);
    let source = reg(rn, wide, false);
    let field = match bitfield(word)? {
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
        Bitfield::Move(field) => field,
    };
    use BitfieldKind::{Insert, Signed, Unsigned};
    let extension = match (field.kind, field.rotate, field.end, wide) {
        (Signed, 0, 7, _) => Some("sxtb"),
        (Signed, 0, 15, _) => Some("sxth"),
        (Signed, 0, 31, true) => Some("sxtw"),
        (Unsigned, 0, 7, false) => Some("uxtb"),
        (Unsigned, 0, 15, false) => Some("uxth"),
        _ => None,
    };
    if let Some(name) = extension {
        return Some(format!("{name} {dest}, {}", reg(rn, false, false)));
    }
    if field.end == field.width - 1 && field.kind != Insert {
        let name = if field.kind == Signed { "asr" } else { "lsr" };
        return Some(format!("{name} {dest}, {source}, #{}", field.rotate));
    }
    if field.kind == Unsigned && field.end + 1 == field.rotate {
        return Some(format!(
            "lsl {dest}, {source}, #{}",
            field.width - field.rotate
        ));
    }
    let range = field.range();
    let (name, start) = if field.end < field.rotate {
        let name = match field.kind {
            Signed => "sbfiz",
            Insert if rn == 31 => {
                return Some(format!(
                    "bfc {dest}, #{}, #{}",
                    range.destination_lsb, range.count
                ));
            }
            Insert => "bfi",
            Unsigned => "ubfiz",
        };
        (name, range.destination_lsb)
    } else {
        let name = match field.kind {
            Signed => "sbfx",
            Insert => "bfxil",
            Unsigned => "ubfx",
        };
        (name, range.source_lsb)
    };
    Some(format!(
        "{name} {dest}, {source}, #{start}, #{}",
        range.count
    ))
}
