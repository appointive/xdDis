use super::{bits, reg};

pub(super) fn render(word: u32) -> Option<String> {
    let extract = word & 0x7fa0_0000 == 0x1380_0000;
    if !extract && word & 0x1f80_0000 != 0x1300_0000 {
        return None;
    }
    let wide = word >> 31 != 0;
    let width = if wide { 64 } else { 32 };
    if bits(word, 22, 1) != u32::from(wide) {
        return None;
    }
    let rd = bits(word, 0, 5);
    let rn = bits(word, 5, 5);
    let dest = reg(rd, wide, false);
    let source = reg(rn, wide, false);
    if extract {
        let shift = bits(word, 10, 6);
        if shift >= width {
            return None;
        }
        let rm = bits(word, 16, 5);
        return Some(if rn == rm {
            format!("ror {dest}, {source}, #{shift}")
        } else {
            format!("extr {dest}, {source}, {}, #{shift}", reg(rm, wide, false))
        });
    }
    let rotate = bits(word, 16, 6);
    let end = bits(word, 10, 6);
    if rotate >= width || end >= width {
        return None;
    }
    let op = bits(word, 29, 2);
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
