use super::{
    Arm64VectorDestinationRead::{Accumulate, PreserveLowHalf},
    Arm64VectorEffect::{self, Transform},
    Arm64VectorKind::{Bits, Float, Signed, Unsigned},
    Arm64VectorLayout as Layout, Arm64VectorOperand as Operand, Arm64VectorType as Type,
    arm64_float,
};

pub(super) fn decode(word: u32) -> Option<Arm64VectorEffect> {
    if !matches!(word & 0x9f00_0000, 0x0e00_0000 | 0x0f00_0000) {
        return None;
    }
    let destination = (word & 31) as u8;
    let left = ((word >> 5) & 31) as u8;
    let right = ((word >> 16) & 31) as u8;
    let quad = word & (1 << 30) != 0;
    let unsigned = word & (1 << 29) != 0;
    let size = (word >> 22) & 3;
    let integer = if unsigned { Unsigned } else { Signed };
    let operand = |index, shape, element| Operand {
        index,
        value_type: Type { shape, element },
    };

    if let Some((operator, wide_left, accumulator)) = match word & 0x9f20_fc00 {
        0x0e20_0000 => Some(([["saddl", "saddl2"], ["uaddl", "uaddl2"]], false, false)),
        0x0e20_1000 => Some(([["saddw", "saddw2"], ["uaddw", "uaddw2"]], true, false)),
        0x0e20_2000 => Some(([["ssubl", "ssubl2"], ["usubl", "usubl2"]], false, false)),
        0x0e20_3000 => Some(([["ssubw", "ssubw2"], ["usubw", "usubw2"]], true, false)),
        0x0e20_8000 => Some(([["smlal", "smlal2"], ["umlal", "umlal2"]], false, true)),
        0x0e20_a000 => Some(([["smlsl", "smlsl2"], ["umlsl", "umlsl2"]], false, true)),
        0x0e20_c000 => Some(([["smull", "smull2"], ["umull", "umull2"]], false, false)),
        _ => None,
    } {
        if size == 3 {
            return None;
        }
        let narrow = Layout::new(8 << size, quad);
        let wide = Layout::new(16 << size, true);
        return Some(Transform {
            operator: operator[usize::from(unsigned)][usize::from(quad)],
            destination,
            result: Type {
                shape: wide,
                element: integer,
            },
            left: operand(left, if wide_left { wide } else { narrow }, integer),
            right: Some(operand(right, narrow, integer)),
            shift: None,
            destination_read: accumulator.then_some(Accumulate),
        });
    }

    let unary =
        |operator, source, source_element, result, result_element, shift, destination_read| {
            Transform {
                operator,
                destination,
                result: Type {
                    shape: result,
                    element: result_element,
                },
                left: operand(left, source, source_element),
                right: None,
                shift,
                destination_read,
            }
        };
    if word & 0x9f3f_bc00 == 0x0e20_2800 {
        if size == 3 {
            return None;
        }
        let accumulate = word & (1 << 14) != 0;
        let operator = [["saddlp", "sadalp"], ["uaddlp", "uadalp"]][usize::from(unsigned)]
            [usize::from(accumulate)];
        return Some(unary(
            operator,
            Layout::new(8 << size, quad),
            integer,
            Layout::new(16 << size, quad),
            integer,
            None,
            accumulate.then_some(Accumulate),
        ));
    }

    if let Some((operators, input, output)) = match word & 0xbf3f_fc00 {
        0x0e21_2800 => Some((["xtn", "xtn2"], Bits, Bits)),
        0x0e21_4800 => Some((["sqxtn", "sqxtn2"], Signed, Signed)),
        0x2e21_2800 => Some((["sqxtun", "sqxtun2"], Signed, Unsigned)),
        0x2e21_4800 => Some((["uqxtn", "uqxtn2"], Unsigned, Unsigned)),
        _ => None,
    } {
        if size == 3 {
            return None;
        }
        return Some(unary(
            operators[usize::from(quad)],
            Layout::new(16 << size, true),
            input,
            Layout::new(8 << size, quad),
            output,
            None,
            quad.then_some(PreserveLowHalf),
        ));
    }

    let immediate = ((word >> 16) & 127) as u8;
    if immediate >= 8
        && let Some((operator, element, left_shift)) = match word & 0xbf80_fc00 {
            0x0f00_5400 => Some(("shl", Bits, true)),
            0x0f00_0400 => Some(("sshr", Signed, false)),
            0x2f00_0400 => Some(("ushr", Unsigned, false)),
            _ => None,
        }
    {
        let lane = 1u8 << immediate.ilog2();
        if lane == 64 && !quad {
            return None;
        }
        let shape = Layout::new(lane, quad);
        let shift = if left_shift {
            immediate - lane
        } else {
            2 * lane - immediate
        };
        return Some(unary(
            operator,
            shape,
            element,
            shape,
            element,
            Some(shift),
            None,
        ));
    }
    if (8..64).contains(&immediate) {
        let lane = 1u8 << immediate.ilog2();
        if word & 0x9f80_fc00 == 0x0f00_a400 {
            let shift = immediate - lane;
            let operators = if shift == 0 {
                [["sxtl", "sxtl2"], ["uxtl", "uxtl2"]]
            } else {
                [["sshll", "sshll2"], ["ushll", "ushll2"]]
            };
            return Some(unary(
                operators[usize::from(unsigned)][usize::from(quad)],
                Layout::new(lane, quad),
                integer,
                Layout::new(2 * lane, true),
                integer,
                (shift != 0).then_some(shift),
                None,
            ));
        }
        if let Some((operators, input, output)) = match word & 0xbf80_fc00 {
            0x0f00_8400 => Some((["shrn", "shrn2"], Unsigned, Bits)),
            0x0f00_8c00 => Some((["rshrn", "rshrn2"], Unsigned, Bits)),
            0x0f00_9400 => Some((["sqshrn", "sqshrn2"], Signed, Signed)),
            0x0f00_9c00 => Some((["sqrshrn", "sqrshrn2"], Signed, Signed)),
            0x2f00_8400 => Some((["sqshrun", "sqshrun2"], Signed, Unsigned)),
            0x2f00_8c00 => Some((["sqrshrun", "sqrshrun2"], Signed, Unsigned)),
            0x2f00_9400 => Some((["uqshrn", "uqshrn2"], Unsigned, Unsigned)),
            0x2f00_9c00 => Some((["uqrshrn", "uqrshrn2"], Unsigned, Unsigned)),
            _ => None,
        } {
            return Some(unary(
                operators[usize::from(quad)],
                Layout::new(2 * lane, true),
                input,
                Layout::new(lane, quad),
                output,
                Some(2 * lane - immediate),
                quad.then_some(PreserveLowHalf),
            ));
        }
    }

    let float_lane = 16 << (size & 1);
    let narrow = Layout::new(float_lane, quad);
    let wide = Layout::new(2 * float_lane, true);
    match word & 0xbfbf_fc00 {
        0x0e21_7800 => {
            return Some(unary(
                ["fcvtl", "fcvtl2"][usize::from(quad)],
                narrow,
                Float,
                wide,
                Float,
                None,
                None,
            ));
        }
        0x0e21_6800 => {
            return Some(unary(
                ["fcvtn", "fcvtn2"][usize::from(quad)],
                wide,
                Float,
                narrow,
                Float,
                None,
                quad.then_some(PreserveLowHalf),
            ));
        }
        _ => {}
    }

    let (operator, width) = arm64_float::simd_conversion(word)?;
    let lane = width.bits();
    if lane == 64 && !quad {
        return None;
    }
    let layout = Layout::new(lane, quad);
    let (source, result) = if matches!(operator, "scvtf" | "ucvtf") {
        (integer, Float)
    } else {
        (Float, integer)
    };
    Some(unary(operator, layout, source, layout, result, None, None))
}
