use super::{Operands, mask_bits, memory_address, operand};
use crate::decode::x86::{ConversionForm, OpKind, SimdConversion, SimdLane, VectorModifiers};

mod conversions;

pub(super) fn lower(
    view: &Operands<'_>,
    name: &str,
    modifiers: VectorModifiers,
    returned: &mut Option<String>,
) -> Option<String> {
    let instruction = view.instruction;
    if let Some(statement) = mask_instruction(view, name, returned) {
        return (modifiers.mask == 0).then_some(statement);
    }
    if let Some(conversion) = instruction.simd_conversion() {
        return conversions::lower(view, conversion, modifiers, returned);
    }
    let move_lane = view.site.simd_move_lane();
    let lane = move_lane.or_else(|| instruction.vector_lane())?;
    if instruction.op0_register().opmask_index().is_some() {
        return compare(view, name, lane, modifiers);
    }
    if matches!(name, "movss" | "movsd") {
        if name == "movsd" && lane == SimdLane::F32 {
            return narrow_memory_move(view, lane);
        }
        return scalar_move(view, lane, modifiers);
    }
    if matches!(name, "movd" | "movq") && move_lane.is_some() {
        return narrow_memory_move(view, lane);
    }
    if matches!(
        name,
        "movaps"
            | "movups"
            | "movapd"
            | "movupd"
            | "movdqa"
            | "movdqu"
            | "movdqa32"
            | "movdqa64"
            | "movdqu8"
            | "movdqu16"
            | "movdqu32"
            | "movdqu64"
    ) {
        return packed_move(
            view,
            lane,
            modifiers,
            name.starts_with("movap") || name.starts_with("movdqa"),
        );
    }
    if matches!(name, "broadcastss" | "broadcastsd" | "pbroadcastd") {
        let width = view.width(0);
        let expr = if view.instruction.op_kind(1) == OpKind::Memory {
            view.broadcast_memory(lane, width, modifiers.mask)?
        } else {
            let scalar = scalar_value(view, 1, lane)?;
            format!("__simd_broadcast_{}_{width}({scalar})", suffix(lane))
        };
        return mask_move_into_vector(view, lane, width, modifiers, &expr);
    }
    if let Some((operation, order)) = name
        .strip_prefix("fmadd")
        .map(|order| ("fmadd", order))
        .or_else(|| name.strip_prefix("fmsub").map(|order| ("fmsub", order)))
    {
        let (order, kind) = order.split_at_checked(3)?;
        if !matches!(order, "132" | "213" | "231") {
            return None;
        }
        if matches!(kind, "ss" | "sd") {
            if modifiers.mask != 0 {
                return None;
            }
            let mut args = (0..3)
                .map(|index| scalar_value(view, index, lane))
                .collect::<Option<Vec<_>>>()?;
            if let Some(rounding) = rounding(modifiers.rounding)? {
                args.push(rounding.to_owned());
            }
            let ty = suffix(lane);
            let template = view.read(0, 128, false)?;
            let value = format!("__simd_{operation}{order}_{ty}({})", args.join(", "));
            return view.write(
                128,
                &format!("__simd_put_low_{ty}({template}, {value})"),
                false,
            );
        }
        let width = view.width(0);
        let mut args = mask_arguments(view, width, modifiers)?;
        // The helper uses x86 operand order, including NaN propagation.
        for index in [0, 1, 2] {
            args.push(view.typed_read(index, lane, width, false, modifiers)?);
        }
        if let Some(rounding) = rounding(modifiers.rounding)? {
            args.push(rounding.to_owned());
        }
        let mask = mask_prefix(modifiers);
        return view.write(
            width,
            &format!(
                "__simd_{mask}{operation}{order}_{}_{width}({})",
                suffix(lane),
                args.join(", ")
            ),
            false,
        );
    }
    let (operation, scalar) = match name {
        "addps" | "addpd" | "paddb" | "paddw" | "paddd" | "paddq" => ("add", false),
        "subps" | "subpd" | "psubb" | "psubw" | "psubd" | "psubq" => ("sub", false),
        "mulps" | "mulpd" => ("mul", false),
        "divps" | "divpd" => ("div", false),
        "sqrtps" | "sqrtpd" => ("sqrt", false),
        "minps" | "minpd" => ("min_x86", false),
        "maxps" | "maxpd" => ("max_x86", false),
        "pandd" | "pandq" => ("and", false),
        "pandnd" | "pandnq" => ("and_not_first", false),
        "pord" | "porq" => ("or", false),
        "pxord" | "pxorq" => ("xor", false),
        "addss" | "addsd" => ("add", true),
        "subss" | "subsd" => ("sub", true),
        "mulss" | "mulsd" => ("mul", true),
        "divss" | "divsd" => ("div", true),
        "sqrtss" | "sqrtsd" => ("sqrt", true),
        "minss" | "minsd" => ("min_x86", true),
        "maxss" | "maxsd" => ("max_x86", true),
        _ => return None,
    };
    if scalar {
        scalar_arithmetic(view, lane, modifiers, operation)
    } else if modifiers.mask == 0
        && !matches!(lane, SimdLane::F32 | SimdLane::F64)
        && modifiers.broadcast == 0
        && modifiers.rounding.is_empty()
    {
        // Keep the established unmasked integer lowering.
        None
    } else {
        packed_arithmetic(view, lane, modifiers, operation)
    }
}

fn packed_arithmetic(
    view: &Operands<'_>,
    lane: SimdLane,
    modifiers: VectorModifiers,
    operation: &str,
) -> Option<String> {
    let width = view.width(0);
    let it = view.instruction;
    let right = it.op_count().checked_sub(1)?;
    let rhs = view.typed_read(right, lane, width, !it.vector_zeroes_upper(), modifiers)?;
    let lhs = if operation == "sqrt" {
        None
    } else {
        Some(view.typed_read(
            right.checked_sub(1)?,
            lane,
            width,
            !it.vector_zeroes_upper(),
            modifiers,
        )?)
    };
    let mut arguments = mask_arguments(view, width, modifiers)?;
    if let Some(lhs) = lhs {
        arguments.push(lhs);
    }
    arguments.push(rhs);
    if let Some(rounding) = rounding(modifiers.rounding)? {
        arguments.push(rounding.to_owned());
    }
    let mask = mask_prefix(modifiers);
    let ty = suffix(lane);
    view.write(
        width,
        &format!(
            "__simd_{mask}{operation}_{ty}_{width}({})",
            arguments.join(", ")
        ),
        false,
    )
}

fn packed_move(
    view: &Operands<'_>,
    lane: SimdLane,
    modifiers: VectorModifiers,
    aligned: bool,
) -> Option<String> {
    if modifiers.broadcast != 0 || !modifiers.rounding.is_empty() {
        return None;
    }
    let width = view.width(0);
    let input = view.typed_read(1, lane, width, aligned, modifiers)?;
    if view.instruction.op0_kind() == OpKind::Memory {
        if modifiers.zeroing || view.instruction.op1_kind() == OpKind::Memory {
            return None;
        }
        let address = view.pointer(lane, false);
        let mask = if modifiers.mask == 0 {
            String::new()
        } else {
            format!("__k{}, ", modifiers.mask)
        };
        let prefix = if modifiers.mask == 0 { "" } else { "mask_" };
        let a = if aligned { 'a' } else { 'u' };
        Some(format!(
            "__simd_{prefix}store{a}_{}_{width}({address}, {mask}{input});",
            suffix(lane)
        ))
    } else if modifiers.zeroing && view.instruction.op1_kind() == OpKind::Memory {
        // The masked load already zeros its inactive elements and skips their addresses.
        view.write(width, &input, aligned)
    } else {
        mask_move_into_vector(view, lane, width, modifiers, &input)
    }
}

fn mask_move_into_vector(
    view: &Operands<'_>,
    lane: SimdLane,
    width: usize,
    modifiers: VectorModifiers,
    input: &str,
) -> Option<String> {
    if modifiers.mask == 0 {
        return view.write(width, input, false);
    }
    let mut arguments = mask_arguments(view, width, modifiers)?;
    arguments.push(input.to_owned());
    let mask = mask_prefix(modifiers);
    view.write(
        width,
        &format!(
            "__simd_{mask}move_{}_{width}({})",
            suffix(lane),
            arguments.join(", ")
        ),
        false,
    )
}

fn mask_arguments(
    view: &Operands<'_>,
    width: usize,
    modifiers: VectorModifiers,
) -> Option<Vec<String>> {
    let mut arguments = Vec::new();
    if modifiers.mask != 0 {
        if !modifiers.zeroing {
            arguments.push(view.read(0, width, false)?);
        }
        arguments.push(format!("__k{}", modifiers.mask));
    }
    Some(arguments)
}

fn mask_prefix(modifiers: VectorModifiers) -> &'static str {
    match (modifiers.mask, modifiers.zeroing) {
        (0, _) => "",
        (_, true) => "maskz_",
        _ => "mask_",
    }
}

fn scalar_move(view: &Operands<'_>, lane: SimdLane, modifiers: VectorModifiers) -> Option<String> {
    if modifiers.mask != 0 || modifiers.broadcast != 0 || !modifiers.rounding.is_empty() {
        return None;
    }
    let it = view.instruction;
    let source = it.op_count().checked_sub(1)?;
    let value = scalar_value(view, source, lane)?;
    if it.op0_kind() == OpKind::Memory {
        let address = view.pointer(lane, false);
        return Some(format!(
            "__simd_store_{}({address}, {value});",
            suffix(lane)
        ));
    }
    let ty = suffix(lane);
    let packed = if it.op_kind(source) == OpKind::Memory {
        format!("__simd_from_{ty}({value})")
    } else {
        let template = view.read(if source == 2 { 1 } else { 0 }, 128, false)?;
        format!("__simd_put_low_{ty}({template}, {value})")
    };
    view.write(128, &packed, false)
}

fn narrow_memory_move(view: &Operands<'_>, lane: SimdLane) -> Option<String> {
    let it = view.instruction;
    let width = it.memory_size().size() * 8;
    let lane_type = suffix(lane);
    if it.op0_kind() == OpKind::Memory {
        let input = view.read(1, 128, false)?;
        let address = view.pointer(lane, false);
        Some(format!(
            "__simd_storeu_{lane_type}_{width}({address}, {input});"
        ))
    } else {
        let address = view.pointer(lane, true);
        view.write(
            128,
            &format!("__simd_loadu_{lane_type}_{width}({address})"),
            false,
        )
    }
}

fn scalar_arithmetic(
    view: &Operands<'_>,
    lane: SimdLane,
    modifiers: VectorModifiers,
    operation: &str,
) -> Option<String> {
    if modifiers.mask != 0 || modifiers.broadcast != 0 {
        return None;
    }
    let it = view.instruction;
    let right = it.op_count().checked_sub(1)?;
    let left = right.checked_sub(1)?;
    let template = view.read(left, 128, false)?;
    let mut arguments = Vec::new();
    if operation != "sqrt" {
        arguments.push(scalar_value(view, left, lane)?);
    }
    arguments.push(scalar_value(view, right, lane)?);
    if let Some(rounding) = rounding(modifiers.rounding)? {
        arguments.push(rounding.to_owned());
    }
    let ty = suffix(lane);
    let value = format!("__simd_{operation}_{ty}({})", arguments.join(", "));
    view.write(
        128,
        &format!("__simd_put_low_{ty}({template}, {value})"),
        false,
    )
}

fn scalar_value(view: &Operands<'_>, index: u32, lane: SimdLane) -> Option<String> {
    if view.instruction.op_kind(index) == OpKind::Memory {
        return (view.width(index) == lane.bytes() * 8)
            .then(|| format!("__simd_load_{}({})", suffix(lane), view.pointer(lane, true)));
    }
    let register = view.instruction.op_register(index).vector_index()?;
    Some(format!("__simd_low_{}(__v{register})", suffix(lane)))
}

fn compare(
    view: &Operands<'_>,
    name: &str,
    lane: SimdLane,
    modifiers: VectorModifiers,
) -> Option<String> {
    let it = view.instruction;
    let destination = it.op0_register().opmask_index()?;
    if modifiers.zeroing || matches!(name, "cmpss" | "cmpsd") {
        return None;
    }
    let width = view.width(1);
    let mut args = Vec::new();
    if modifiers.mask != 0 {
        args.push(format!("__k{}", modifiers.mask));
    }
    args.push(view.typed_read(1, lane, width, false, modifiers)?);
    args.push(view.typed_read(2, lane, width, false, modifiers)?);
    let mask = if modifiers.mask != 0 { "mask_" } else { "" };
    let op = match name {
        "cmpps" | "cmppd" => {
            args.push(format!(
                "__SIMD_CMP_{}",
                FP_PREDICATES[it.immediate(3) as usize & 31]
            ));
            "cmp"
        }
        n if n.starts_with("pcmpeq") => "cmp_eq",
        n if n.starts_with("pcmpgt") => "cmp_gt",
        n if n.starts_with("pcmp") => {
            const PREDICATES: [&str; 8] = ["EQ", "LT", "LE", "FALSE", "NE", "GE", "GT", "TRUE"];
            args.push(format!(
                "__SIMD_INT_{}",
                PREDICATES[it.immediate(3) as usize & 7]
            ));
            "cmp"
        }
        _ => return None,
    };
    if let Some(rounding) = rounding(modifiers.rounding)? {
        args.push(rounding.to_owned());
    }
    Some(format!(
        "__k{destination} = __simd_{mask}{op}_{}_{width}({});",
        suffix(lane),
        args.join(", ")
    ))
}

fn mask_instruction(
    view: &Operands<'_>,
    name: &str,
    returned: &mut Option<String>,
) -> Option<String> {
    let (operation, ending) = name.split_at(name.len().checked_sub(1)?);
    let bits = mask_bits(ending)?;
    let it = view.instruction;
    let operand_mask = |index| {
        it.op_register(index)
            .opmask_index()
            .map(|slot| format!("__k{slot}"))
    };
    if operation == "kmov" {
        let source = if let Some(mask) = operand_mask(1) {
            mask
        } else {
            operand(it, 1, view.mode, view.site)?.read(view.mode)
        };
        let source = format!("(uint{bits}_t)({source})");
        if let Some(destination) = operand_mask(0) {
            return Some(format!("{destination} = {source};"));
        }
        return operand(it, 0, view.mode, view.site)?.write(view.mode, &source, returned, false);
    }
    let destination = operand_mask(0)?;
    let left = operand_mask(1)?;
    let expression = match operation {
        "knot" => format!("~{left}"),
        "kand" => format!("{left} & {}", operand_mask(2)?),
        "kandn" => format!("~{left} & {}", operand_mask(2)?),
        "kor" => format!("{left} | {}", operand_mask(2)?),
        "kxor" => format!("{left} ^ {}", operand_mask(2)?),
        "kxnor" => format!("~({left} ^ {})", operand_mask(2)?),
        "kadd" => format!("{left} + {}", operand_mask(2)?),
        _ => return None,
    };
    Some(format!("{destination} = (uint{bits}_t)({expression});"))
}

impl Operands<'_> {
    fn pointer(&self, lane: SimdLane, read: bool) -> String {
        let address = memory_address(self.instruction, self.mode, self.site);
        let qualifier = if read { "const " } else { "" };
        format!("({qualifier}{} *)({address})", lane.c_name())
    }

    fn typed_read(
        &self,
        index: u32,
        lane: SimdLane,
        width: usize,
        aligned: bool,
        modifiers: VectorModifiers,
    ) -> Option<String> {
        if self.instruction.op_kind(index) != OpKind::Memory {
            return self.read(index, width, aligned);
        }
        if !matches!(width, 64 | 128 | 256 | 512) {
            return None;
        }
        if modifiers.broadcast != 0 {
            if modifiers.broadcast * lane.bytes() * 8 != width
                || self.width(index) != lane.bytes() * 8
            {
                return None;
            }
            return self.broadcast_memory(lane, width, modifiers.mask);
        }
        if self.width(index) != width {
            return None;
        }
        let address = self.pointer(lane, true);
        let a = if aligned { 'a' } else { 'u' };
        let ty = suffix(lane);
        Some(if modifiers.mask == 0 {
            format!("__simd_load{a}_{ty}_{width}({address})")
        } else {
            format!(
                "__simd_maskz_load{a}_{ty}_{width}({address}, __k{})",
                modifiers.mask
            )
        })
    }

    fn broadcast_memory(&self, lane: SimdLane, width: usize, mask: u8) -> Option<String> {
        if self.instruction.memory_size().size() != lane.bytes() {
            return None;
        }
        let address = self.pointer(lane, true);
        let ty = suffix(lane);
        Some(if mask == 0 {
            format!("__simd_broadcast_{ty}_{width}(__simd_load_{ty}({address}))")
        } else {
            format!("__simd_maskz_broadcast_{ty}_{width}({address}, __k{mask})")
        })
    }
}

fn rounding(mode: &str) -> Option<Option<&'static str>> {
    Some(Some(match mode {
        "" => return Some(None),
        "sae" => "__SIMD_SAE",
        "rn-sae" => "__SIMD_RN_SAE",
        "rd-sae" => "__SIMD_RD_SAE",
        "ru-sae" => "__SIMD_RU_SAE",
        "rz-sae" => "__SIMD_RZ_SAE",
        _ => return None,
    }))
}

fn suffix(lane: SimdLane) -> &'static str {
    use SimdLane::*;
    match lane {
        U8 => "u8",
        U16 => "u16",
        U32 => "u32",
        U64 => "u64",
        I8 => "i8",
        I16 => "i16",
        I32 => "i32",
        I64 => "i64",
        F32 => "f32",
        F64 => "f64",
    }
}

const FP_PREDICATES: [&str; 32] = [
    "EQ_OQ", "LT_OS", "LE_OS", "UNORD_Q", "NEQ_UQ", "NLT_US", "NLE_US", "ORD_Q", "EQ_UQ", "NGE_US",
    "NGT_US", "FALSE_OQ", "NEQ_OQ", "GE_OS", "GT_OS", "TRUE_UQ", "EQ_OS", "LT_OQ", "LE_OQ",
    "UNORD_S", "NEQ_US", "NLT_UQ", "NLE_UQ", "ORD_S", "EQ_US", "NGE_UQ", "NGT_UQ", "FALSE_OS",
    "NEQ_OS", "GE_OQ", "GT_OQ", "TRUE_US",
];
