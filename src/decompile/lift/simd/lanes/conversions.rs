use super::{
    ConversionForm, OpKind, Operands, SimdConversion, VectorModifiers, mask_arguments, mask_prefix,
    operand, rounding, scalar_value, suffix,
};

pub(super) fn lower(
    view: &Operands<'_>,
    conversion: SimdConversion,
    modifiers: VectorModifiers,
    returned: &mut Option<String>,
) -> Option<String> {
    use ConversionForm::*;

    let it = view.instruction;
    let source = it.op_count().checked_sub(1)?;
    let from = suffix(conversion.from);
    let to = suffix(conversion.to);
    let operation = if conversion.truncate { "trunc" } else { "cvt" };
    let rounding = rounding(modifiers.rounding)?;
    if conversion.form == Packed {
        let lanes = conversion.lanes;
        let width = view.width(0);
        let input_width = if it.op_kind(source) == OpKind::Memory {
            lanes * conversion.from.bytes() * 8
        } else {
            view.width(source)
        };
        // Load only active input lanes. A narrowing conversion may have fewer
        // result lanes than fit in its destination register; its helper zeros
        // that padding even when the mask merges the converted lanes.
        let mut args = mask_arguments(view, width, modifiers)?;
        let aligned = input_width == 128 && !it.vector_zeroes_upper();
        args.push(view.typed_read(source, conversion.from, input_width, aligned, modifiers)?);
        if let Some(mode) = rounding {
            args.push(mode.to_owned());
        }
        let prefix = mask_prefix(modifiers);
        let value = format!(
            "__simd_{prefix}{operation}_{from}_to_{to}_x{lanes}({})",
            args.join(", ")
        );
        return view.write(width, &value, false);
    }

    let input = if conversion.form == FromGpr {
        if it.op_kind(source) == OpKind::Memory {
            let address = view.pointer(conversion.from, true);
            format!("__simd_load_{from}({address})")
        } else {
            let value = operand(it, source, view.mode, view.site)?.read(view.mode);
            format!("({}){value}", conversion.from.c_name())
        }
    } else {
        scalar_value(view, source, conversion.from)?
    };
    let mode = rounding.map_or_else(String::new, |mode| format!(", {mode}"));
    let value = format!("__simd_{operation}_{from}_to_{to}({input}{mode})");
    if conversion.form == ToGpr {
        return operand(it, 0, view.mode, view.site)?.write(view.mode, &value, returned, false);
    }
    let template = view.read(if source == 2 { 1 } else { 0 }, 128, false)?;
    let value = if modifiers.mask == 0 {
        value
    } else {
        let inactive = if modifiers.zeroing {
            if conversion.to.bytes() == 4 {
                "0.0f"
            } else {
                "0.0"
            }
            .to_owned()
        } else {
            scalar_value(view, 0, conversion.to)?
        };
        format!("(__k{} & 1) ? {value} : {inactive}", modifiers.mask)
    };
    view.write(
        128,
        &format!("__simd_put_low_{to}({template}, {value})"),
        false,
    )
}
