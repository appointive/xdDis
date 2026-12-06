use super::{
    Block, Exit, Printer, Registers as GeneralRegisters, cast, machine_reads, ordinary_return,
    push, register_index,
};
use crate::{
    analysis::Analysis,
    debug::DebugType,
    decompile::{
        Arm64Call, Arm64CallLocation, Arm64Effect, Arm64FloatEffect as Effect,
        Arm64FloatRegister as Register, Arm64FloatWidth as Width, Arm64Register as General, IrExit,
        IrFunction, IrOperation, Line, ValueType, Variable,
    },
};
use std::collections::BTreeMap;

pub(super) fn width(ty: &DebugType) -> Option<Width> {
    ty.float_bits.and_then(Width::from_bits)
}

pub(super) fn constant(width: Width, bits: u64) -> String {
    let finite = match width {
        Width::F16 => bits & 0x7c00 != 0x7c00,
        Width::F32 => f32::from_bits(bits as u32).is_finite(),
        Width::F64 => f64::from_bits(bits).is_finite(),
    };
    if !finite {
        return format!("__f{}_from_bits({bits:#x})", width.bits());
    }
    let value = crate::decode::arm64_float::immediate(width, bits);
    match width {
        Width::F16 => format!("(_Float16){value}f"),
        Width::F32 => format!("{value}f"),
        Width::F64 => value,
    }
}

pub(super) fn result(ir: &IrFunction, report: &Analysis) -> Option<Width> {
    let mut result = None;
    for block in ir.blocks.iter().filter(|block| !block.recovered) {
        let terminal = &block.terminator;
        let width = if let Some(call) = &terminal.arm64_call {
            call.result.as_ref()?.float_width?
        } else if matches!(terminal.exit, IrExit::Return { .. }) {
            if terminal.arm64_result.is_some() || !ordinary_return(report, terminal.address) {
                return None;
            }
            terminal.arm64_float_result?
        } else {
            continue;
        };
        if result.is_some_and(|prior| prior != width) {
            return None;
        }
        result = Some(width);
    }
    result
}

#[derive(Default)]
pub(super) struct Registers {
    pub(super) widths: [u8; 32],
    pub(super) written: u32,
    pub(super) vectors: u32,
    pub(super) vector_parameters: [Option<usize>; 8],
    parameters: [Option<(usize, Width)>; 8],
}

fn width_bit(width: Width) -> u8 {
    match width {
        Width::F32 => 1,
        Width::F64 => 2,
        Width::F16 => 4,
    }
}

fn block_text(block: &mut Block) -> impl Iterator<Item = &mut String> {
    let exit = match &mut block.exit {
        Exit::Return(value) | Exit::Stop(value) => Some(value),
        Exit::Branch { condition, .. } => Some(condition),
        Exit::Switch(switch) => Some(&mut switch.selector),
        _ => None,
    };
    block.body.iter_mut().map(|line| &mut line.text).chain(exit)
}

fn raw_view(text: &str, name: &str, offset: usize) -> Option<Width> {
    [Width::F16, Width::F32, Width::F64]
        .into_iter()
        .find(|width| {
            let bits = width.bits();
            if offset == 0 {
                text[name.len()..].starts_with(&format!(" = __f{bits}_bits("))
                    && text.ends_with(");")
            } else {
                text[..offset].ends_with(&format!("__f{bits}_from_bits("))
                    && text[offset + name.len()..].starts_with(')')
            }
        })
}

impl Registers {
    pub(super) fn note_call(&mut self, call: &Arm64Call) {
        for argument in &call.arguments {
            if let Arm64CallLocation::FloatRegister { index } = argument.location {
                self.note(Register {
                    index,
                    width: argument.value_type.float_width.unwrap(),
                });
            }
            if let Arm64CallLocation::VectorRegister { index } = argument.location {
                self.vectors |= 1 << index;
            }
        }
        if let Some(width) = call.result.as_ref().and_then(|result| result.float_width) {
            self.note(Register { index: 0, width });
        }
        if call.result.as_ref().is_some_and(|result| result.vector) {
            self.vectors |= 1;
        }
    }

    pub(super) fn note(&mut self, register: Register) {
        self.widths[usize::from(register.index)] |= width_bit(register.width);
    }

    pub(super) fn note_effect(&mut self, effect: Effect) {
        for register in effect.sources().into_iter().flatten() {
            self.note(register);
        }
        for register in effect.destination().into_iter().chain(match effect {
            Effect::Load { second, .. } => second,
            _ => None,
        }) {
            self.note(register);
            self.written |= 1 << register.index;
        }
    }

    pub(super) fn storage(&self, index: usize) -> Option<(&'static str, String)> {
        if self.vectors & (1 << index) != 0 {
            return Some(("__neon_vec128", format!("v{index}")));
        }
        let register = index as u8;
        match self.widths[index] {
            1 => Some(("float", Width::F32.register(register))),
            2 => Some(("double", Width::F64.register(register))),
            4 => Some(("_Float16", Width::F16.register(register))),
            0 => None,
            _ => Some(("uint64_t", format!("v{index}"))),
        }
    }

    pub(super) fn initializer(&self, index: usize, parameters: &[Variable]) -> Option<String> {
        if let Some(position) = self.vector_parameters.get(index).copied().flatten() {
            return Some(parameters[position].name.clone());
        }
        let (position, width) = self.parameters.get(index).copied().flatten()?;
        let name = &parameters[position].name;
        Some(self.encode(
            Register {
                index: index as u8,
                width,
            },
            name,
        ))
    }

    fn encode(&self, register: Register, value: &str) -> String {
        if self.vectors & (1 << register.index) != 0 {
            return format!("__neon_from_f{}({value})", register.width.bits());
        }
        if self.widths[usize::from(register.index)].count_ones() > 1 {
            format!("__f{}_bits({value})", register.width.bits())
        } else {
            value.to_owned()
        }
    }
}

pub(super) fn advance_comparison(
    previous: Option<Effect>,
    operation: &IrOperation,
) -> Option<Effect> {
    match operation.arm64_float {
        compare @ Some(Effect::Compare {
            signaling: false, ..
        }) => compare,
        Some(Effect::Compare { .. } | Effect::ConditionalCompare { .. }) => None,
        Some(effect) => {
            let Some(Effect::Compare { left, right, .. }) = previous else {
                return None;
            };
            let second = match effect {
                Effect::Load { second, .. } => second,
                _ => None,
            };
            let changes_operand = effect
                .destination()
                .into_iter()
                .chain(second)
                .any(|written| {
                    written.index == left.index
                        || right.is_some_and(|right| written.index == right.index)
                });
            previous.filter(|_| !changes_operand)
        }
        None => match operation.arm64_effect {
            Some(
                Arm64Effect::Compute {
                    sets_flags: true, ..
                }
                | Arm64Effect::ConditionalCompare { .. },
            )
            | None => None,
            _ => previous,
        },
    }
}

pub(super) fn note_general_registers(
    registers: &mut GeneralRegisters,
    effect: Effect,
    previous: Option<Effect>,
) -> bool {
    match effect {
        Effect::FromInteger {
            source,
            integer_width,
            ..
        } => {
            registers.note(General::scalar_fp_gpr(source, false), integer_width);
        }
        Effect::ToInteger {
            destination,
            integer_width,
            ..
        } => {
            registers.write(General::scalar_fp_gpr(destination, false), integer_width);
        }
        Effect::Load { address, .. } | Effect::Store { address, .. } => {
            registers.address(&address.into());
        }
        Effect::Compare {
            signaling: true, ..
        }
        | Effect::ConditionalCompare { .. } => return true,
        Effect::Select { condition, .. } => {
            return !matches!(condition, "al" | "nv") && previous.is_none();
        }
        _ => {}
    }
    false
}

impl Printer<'_> {
    /// Once the call pass has removed unused moves, a mixed-width register can
    /// have only one remaining view. Only remove bit casts if every use agrees.
    pub(super) fn compact_float_storage(
        &mut self,
        blocks: &mut BTreeMap<u64, Block>,
        recovered: &mut BTreeMap<u64, Block>,
        incoming_reads: u128,
    ) {
        for index in 0..32 {
            if self.floats.vectors & (1 << index) != 0
                || self.floats.widths[index].count_ones() <= 1
            {
                continue;
            }
            let name = format!("v{index}");
            let mut view = None;
            let valid = blocks
                .values_mut()
                .chain(recovered.values_mut())
                .flat_map(block_text)
                .all(|text| {
                    super::super::word_offsets(text, &name).all(|offset| {
                        let Some(width) = raw_view(text, &name, offset) else {
                            return false;
                        };
                        if view.is_some_and(|seen| seen != width) {
                            return false;
                        }
                        view = Some(width);
                        true
                    })
                });
            let Some(width) = view.filter(|_| valid) else {
                continue;
            };
            if incoming_reads & machine_reads::float_bit(index) != 0
                && self
                    .floats
                    .parameters
                    .get(index)
                    .copied()
                    .flatten()
                    .is_some_and(|(_, incoming)| incoming != width)
            {
                continue;
            }
            self.floats.widths[index] = width_bit(width);
            let bits = width.bits();
            let register = width.register(index as u8);
            let assignment = format!("{name} = __f{bits}_bits(");
            let read = format!("__f{bits}_from_bits({name})");
            for text in blocks
                .values_mut()
                .chain(recovered.values_mut())
                .flat_map(block_text)
            {
                if let Some(value) = text
                    .strip_prefix(&assignment)
                    .and_then(|value| value.strip_suffix(");"))
                {
                    *text = format!("{register} = {value};");
                }
                if text.contains(&read) {
                    *text = text.replace(&read, &register);
                }
            }
        }
    }

    pub(super) fn float_parameter(&self, register: Register) -> Option<&Variable> {
        let (position, width) = self
            .floats
            .parameters
            .get(usize::from(register.index))
            .copied()
            .flatten()?;
        (width == register.width).then(|| &self.parameters[position])
    }

    pub(super) fn add_float_parameter(
        &mut self,
        register: Register,
        name: Option<&str>,
        source_type: Option<DebugType>,
    ) {
        self.floats.note(register);
        let slot = &mut self.floats.parameters[usize::from(register.index)];
        let value = Variable {
            name: name.map_or_else(|| format!("fp_arg_{}", register.index), str::to_owned),
            value_type: ValueType::Unsigned(u32::from(register.width.bits())),
            location: register.to_string(),
            source_type: source_type.or_else(|| Some(DebugType::floating(register.width.bits()))),
            source_name: None,
        };
        // A stripped function can read both views of the same physical register.
        // Preserve the full incoming register instead of giving it two arguments.
        if let Some((index, old_width)) = *slot {
            if old_width < register.width {
                self.parameters[index] = value;
                *slot = Some((index, register.width));
            }
        } else {
            *slot = Some((self.parameters.len(), register.width));
            self.parameters.push(value);
        }
    }

    pub(super) fn float_register(&self, register: Register) -> String {
        let index = usize::from(register.index);
        if self.floats.written & (1 << index) == 0 {
            if let Some((position, input_width)) =
                self.floats.parameters.get(index).copied().flatten()
            {
                let name = &self.parameters[position].name;
                if register.width == input_width {
                    return name.clone();
                }
                return format!(
                    "__f{}_from_bits(__f{}_bits({name}))",
                    register.width.bits(),
                    input_width.bits()
                );
            }
        }
        if self.floats.vectors & (1 << index) != 0 {
            return format!(
                "__neon_as_f{}({})",
                register.width.bits(),
                self.vector_register(register.index)
            );
        }
        let (_, name) = self
            .floats
            .storage(index)
            .expect("observed scalar FP register");
        if self.floats.widths[index].count_ones() > 1 {
            format!("__f{}_from_bits({name})", register.width.bits())
        } else {
            name
        }
    }

    fn float_register_bits(&self, register: Register) -> String {
        let index = usize::from(register.index);
        let bits = register.width.bits();
        if self.floats.written & (1 << index) == 0
            && let Some((position, input_width)) =
                self.floats.parameters.get(index).copied().flatten()
        {
            let value = format!(
                "__f{}_bits({})",
                input_width.bits(),
                self.parameters[position].name
            );
            return if input_width > register.width {
                cast(bits, false, &value)
            } else {
                value
            };
        }
        if self.floats.vectors & (1 << index) != 0 {
            return format!(
                "__neon_low_u{bits}({})",
                self.vector_register(register.index)
            );
        }
        if self.floats.widths[index].count_ones() > 1 {
            let (_, name) = self
                .floats
                .storage(index)
                .expect("observed scalar FP register");
            return if bits < 64 {
                cast(bits, false, &name)
            } else {
                name
            };
        }
        format!("__f{bits}_bits({})", self.float_register(register))
    }

    pub(super) fn fold_float_return(
        &self,
        body: &mut Vec<Line>,
        value: &mut String,
        straight_line: bool,
    ) {
        let Some(width) = self.float_result else {
            return;
        };
        let index = 0;
        if self.floats.vectors & 1 != 0 {
            return;
        }
        let (_, name) = self
            .floats
            .storage(index)
            .expect("observed scalar FP result");
        let mixed = self.floats.widths[index].count_ones() > 1;
        let read = if mixed {
            format!("__f{}_from_bits({name})", width.bits())
        } else {
            name.clone()
        };
        if *value == read
            && let Some(last) = body.last()
            && let Some((destination, expression)) = last.text.split_once(" = ")
            && destination == name
            && let Some(expression) = expression.strip_suffix(';')
        {
            let expression = if mixed {
                expression
                    .strip_prefix(&format!("__f{}_bits(", width.bits()))
                    .and_then(|expression| expression.strip_suffix(')'))
            } else {
                Some(expression)
            };
            if let Some(expression) = expression {
                *value = expression.to_owned();
                body.pop();
            }
        }
        if straight_line
            && let Some((position, input_width)) = self.floats.parameters[index]
            && !body.iter().any(|line| {
                line.text
                    .split_once(" = ")
                    .is_some_and(|(target, _)| target == name)
            })
        {
            let argument = &self.parameters[position].name;
            if mixed {
                let input = format!("__f{}_from_bits({name})", input_width.bits());
                if value.contains(&input) {
                    *value = value.replace(&input, argument);
                }
            } else if input_width == width {
                let offsets: Vec<_> = super::super::word_offsets(value, &name).collect();
                for offset in offsets.into_iter().rev() {
                    value.replace_range(offset..offset + name.len(), argument);
                }
            }
        }
    }

    pub(super) fn assign_float(
        &self,
        body: &mut Vec<Line>,
        address: u64,
        register: Register,
        value: &str,
    ) {
        let (_, name) = self
            .floats
            .storage(usize::from(register.index))
            .expect("observed scalar FP register");
        let value = self.floats.encode(register, value);
        if name != value {
            push(body, address, format!("{name} = {value};"));
        }
    }

    pub(super) fn float_condition(
        &self,
        effect: Option<Effect>,
        condition: &str,
    ) -> Option<String> {
        let Some(Effect::Compare {
            left,
            right,
            signaling: false,
        }) = effect
        else {
            return None;
        };
        let (left, right) = self.float_comparison_operands(left, right);
        Some(match condition {
            "eq" => format!("{left} == {right}"),
            "ne" => format!("{left} != {right}"),
            "lo" | "cc" | "mi" => format!("{left} < {right}"),
            "ls" => format!("{left} <= {right}"),
            "gt" => format!("{left} > {right}"),
            "ge" => format!("{left} >= {right}"),
            // These ARM conditions also include an unordered comparison.
            "hs" | "cs" | "pl" => format!("!({left} < {right})"),
            "hi" => format!("!({left} <= {right})"),
            "lt" => format!("!({left} >= {right})"),
            "le" => format!("!({left} > {right})"),
            "vs" => format!("isunordered({left}, {right})"),
            "vc" => format!("!isunordered({left}, {right})"),
            "al" | "nv" => "true".into(),
            _ => return None,
        })
    }

    fn float_comparison_operands(
        &self,
        left: Register,
        right: Option<Register>,
    ) -> (String, String) {
        let right = right.map_or_else(
            || {
                if left.width != Width::F64 {
                    "0.0f"
                } else {
                    "0.0"
                }
                .into()
            },
            |right| self.float_register(right),
        );
        (self.float_register(left), right)
    }

    pub(super) fn float_statement(
        &self,
        body: &mut Vec<Line>,
        operation: &IrOperation,
        effect: Effect,
        previous: Option<Effect>,
    ) {
        let address = operation.address;
        let read = |register| self.float_register(register);
        let (destination, value) = match effect {
            Effect::SimdConvert {
                operator,
                destination,
                source,
            } => {
                let bits = destination.width.bits();
                let value = if matches!(operator, "scvtf" | "ucvtf") {
                    let integer =
                        cast(bits, operator == "scvtf", &self.float_register_bits(source));
                    format!("({}){integer}", destination.width.name())
                } else {
                    format!(
                        "__f{bits}_from_bits(__arm64_{operator}_f{bits}_i{bits}({}))",
                        read(source)
                    )
                };
                (destination, value)
            }
            Effect::Unary {
                operator,
                destination,
                source,
            } => {
                let bits = destination.width.bits();
                let source = read(source);
                let suffix = if bits == 32 { "f" } else { "" };
                let value = match operator {
                    "fmov" => source,
                    "fneg" => format!("-{source}"),
                    "fabs" if bits != 16 => format!("fabs{suffix}({source})"),
                    "fsqrt" if bits != 16 => format!("sqrt{suffix}({source})"),
                    "fcvt" => format!("({}){source}", destination.width.name()),
                    _ => format!("__arm64_{operator}{bits}({source})"),
                };
                (destination, value)
            }
            Effect::Binary {
                operator,
                destination,
                left,
                right,
            } => {
                let (left, right) = (read(left), read(right));
                let value = match operator {
                    "fadd" => format!("{left} + {right}"),
                    "fsub" => format!("{left} - {right}"),
                    "fmul" => format!("{left} * {right}"),
                    "fdiv" => format!("{left} / {right}"),
                    _ => format!(
                        "__arm64_{operator}{}({left}, {right})",
                        destination.width.bits()
                    ),
                };
                (destination, value)
            }
            Effect::Fused {
                operator,
                destination,
                left,
                right,
                addend,
            } => {
                let (left, right, addend) = (read(left), read(right), read(addend));
                let bits = destination.width.bits();
                let value = if operator == "fmadd" && bits != 16 {
                    let suffix = if bits == 32 { "f" } else { "" };
                    format!("fma{suffix}({left}, {right}, {addend})")
                } else {
                    format!("__arm64_{operator}{bits}({left}, {right}, {addend})")
                };
                (destination, value)
            }
            Effect::Immediate { destination, bits } => {
                (destination, constant(destination.width, bits))
            }
            Effect::Compare {
                left,
                right,
                signaling,
            } => {
                if self.keep_flags {
                    let bits = left.width.bits();
                    let (left, right) = self.float_comparison_operands(left, right);
                    let mnemonic = if signaling { "fcmpe" } else { "fcmp" };
                    push(
                        body,
                        address,
                        format!("nzcv = __arm64_{mnemonic}{bits}({left}, {right});"),
                    );
                }
                return;
            }
            Effect::ConditionalCompare {
                left,
                right,
                condition,
                else_nzcv,
                signaling,
            } => {
                let bits = left.width.bits();
                let (left, right) = self.float_comparison_operands(left, Some(right));
                let mnemonic = if signaling { "fcmpe" } else { "fcmp" };
                let compare = format!("__arm64_{mnemonic}{bits}({left}, {right})");
                let value = if matches!(condition, "al" | "nv") {
                    compare
                } else {
                    let condition = super::flag_test(condition);
                    format!("{condition} ? {compare} : __arm64_nzcv_bits({else_nzcv:#x})")
                };
                push(body, address, format!("nzcv = {value};"));
                return;
            }
            Effect::Select {
                destination,
                left,
                right,
                condition,
            } => {
                let value = if matches!(condition, "al" | "nv") {
                    read(left)
                } else {
                    let condition = self
                        .float_condition(previous, condition)
                        .unwrap_or_else(|| super::flag_test(condition));
                    format!("{condition} ? {} : {}", read(left), read(right))
                };
                (destination, value)
            }
            Effect::FromInteger {
                operator,
                destination,
                source,
                integer_width,
                fractional_bits,
            } => {
                let source = General::scalar_fp_gpr(source, false);
                let value = if operator == "fmov" {
                    let source = self.register(source, integer_width);
                    format!("__f{}_from_bits({source})", destination.width.bits())
                } else {
                    let signed = operator == "scvtf";
                    let value_type = if signed {
                        ValueType::Signed(u32::from(integer_width))
                    } else {
                        ValueType::Unsigned(u32::from(integer_width))
                    };
                    let parameter = register_index(source)
                        .filter(|&index| self.registers.written & (1 << index) == 0)
                        .and_then(|index| self.parameter(index))
                        .filter(|parameter| parameter.value_type == value_type);
                    let source = parameter.map_or_else(
                        || cast(integer_width, signed, &self.register(source, integer_width)),
                        |parameter| parameter.name.clone(),
                    );
                    if let Some(bits) = fractional_bits {
                        format!(
                            "__arm64_{operator}_i{integer_width}_f{}_fixed({source}, {bits})",
                            destination.width.bits()
                        )
                    } else {
                        format!("({}){source}", destination.width.name())
                    }
                };
                (destination, value)
            }
            Effect::ToInteger {
                operator,
                destination,
                integer_width,
                source,
                fractional_bits,
            } => {
                let value = read(source);
                let bits = source.width.bits();
                let value = if operator == "fmov" {
                    self.float_register_bits(source)
                } else if let Some(fractional_bits) = fractional_bits {
                    format!(
                        "__arm64_{operator}_f{bits}_i{integer_width}_fixed({value}, {fractional_bits})"
                    )
                } else {
                    format!("__arm64_{operator}_f{bits}_i{integer_width}({value})")
                };
                self.assign(
                    body,
                    address,
                    General::scalar_fp_gpr(destination, false),
                    integer_width,
                    value,
                );
                return;
            }
            Effect::Load {
                destination,
                second,
                address: location,
                ..
            } => {
                if let Some(access) = self.frame.stack_access(operation) {
                    for (lane, register) in std::iter::once(destination).chain(second).enumerate() {
                        if let Some(slot) = self.frame.variable(access, lane) {
                            self.assign_float(body, address, register, slot);
                        }
                    }
                    return;
                }
                let location = location.into();
                let bits = destination.width.bits();
                if let Some(access) = self.typed_memory(
                    operation,
                    &location,
                    bits,
                    super::memory::Access::FloatLoad,
                    second.is_some(),
                ) {
                    for (register, element) in
                        std::iter::once(destination).chain(second).zip(access)
                    {
                        self.assign_float(body, address, register, &element.expression);
                    }
                } else if let Some(second) = second {
                    let memory = self.memory(&location);
                    let pair = format!("pair_{address:x}");
                    push(
                        body,
                        address,
                        format!("__pair_f{bits} {pair} = __load_pair_f{bits}({memory});"),
                    );
                    self.assign_float(body, address, destination, &format!("{pair}.first"));
                    self.assign_float(body, address, second, &format!("{pair}.second"));
                } else {
                    let memory = self.memory(&location);
                    self.assign_float(
                        body,
                        address,
                        destination,
                        &format!("__load_f{bits}({memory})"),
                    );
                }
                self.writeback(body, address, &location);
                return;
            }
            Effect::Store {
                source,
                second,
                address: location,
                ..
            } => {
                if let Some(access) = self.frame.stack_access(operation) {
                    for (lane, register) in std::iter::once(source).chain(second).enumerate() {
                        if let Some(slot) = self.frame.variable(access, lane) {
                            push(body, address, format!("{slot} = {};", read(register)));
                        }
                    }
                    return;
                }
                let location = location.into();
                let bits = source.width.bits();
                if let Some(access) = self.typed_memory(
                    operation,
                    &location,
                    bits,
                    super::memory::Access::FloatStore,
                    second.is_some(),
                ) {
                    for (register, element) in std::iter::once(source).chain(second).zip(access) {
                        push(
                            body,
                            address,
                            format!("{} = {};", element.expression, read(register)),
                        );
                    }
                    return;
                }
                let value = read(source);
                let memory = self.memory(&location);
                let statement = if let Some(second) = second {
                    format!("__store_pair_f{bits}({memory}, {value}, {});", read(second))
                } else {
                    format!("__store_f{bits}({memory}, {value});")
                };
                push(body, address, statement);
                self.writeback(body, address, &location);
                return;
            }
        };
        self.assign_float(body, address, destination, &value);
    }
}
