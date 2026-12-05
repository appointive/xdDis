use super::{
    Exit, Line, Printer, Register, Registers, ValueType, X0, cast, displacement, float, literal,
    push,
};
use crate::{
    decode::arm64_values as cpu,
    decompile::{
        Arm64Argument, Arm64Call, Arm64CallLocation, Arm64FloatRegister,
        arm64_calls::FLOAT_CALL_CLOBBERS,
    },
};

impl Registers {
    pub(super) fn note_call(&mut self, call: &Arm64Call) {
        for argument in &call.arguments {
            match argument.location {
                Arm64CallLocation::Register { index } => self.note(
                    Register::General { index },
                    argument.value_type.width.max(32),
                ),
                Arm64CallLocation::Stack { .. } => self.note(Register::StackPointer, 64),
                Arm64CallLocation::FloatRegister { .. }
                | Arm64CallLocation::VectorRegister { .. } => {}
            }
        }
        if let Some(result) = call
            .result
            .as_ref()
            .filter(|result| result.integer.is_some())
        {
            self.note(X0, result.width.max(32));
        }
    }
}

impl Printer<'_> {
    pub(super) fn render_call(&self, body: &mut Vec<Line>, address: u64, call: &Arm64Call) {
        let expression = self.call_expression(call);
        let mut clobbers = cpu::CALL_CLOBBERS;
        let mut float_clobbers = FLOAT_CALL_CLOBBERS;
        if let Some(result) = &call.result {
            if result.vector {
                push(body, address, format!("v0 = {expression};"));
                float_clobbers &= !1;
            } else if let Some(width) = result.float_width {
                self.assign_float(
                    body,
                    address,
                    Arm64FloatRegister { index: 0, width },
                    &expression,
                );
                float_clobbers &= !1;
            } else {
                let width = self.registers.widths[0];
                let value = if result.is_pointer() {
                    format!("(uintptr_t)({expression})")
                } else {
                    expression
                };
                let value = if result.width < width {
                    format!("__arm64_return_bits{width}({value}, {})", result.width)
                } else {
                    value
                };
                self.assign(body, address, X0, width, value);
                clobbers &= !1;
            }
        } else {
            push(body, address, format!("{expression};"));
        }
        self.read_machine_registers(body, address, clobbers, float_clobbers);
    }

    pub(super) fn tail_call(&self, address: u64, call: &Arm64Call, body: &mut Vec<Line>) -> Exit {
        let expression = self.call_expression(call);
        if self.result_type.is_some_and(|ty| ty.is_void) || call.result.is_none() {
            push(body, address, format!("{expression};"));
            let value = if (self.result_width.is_some()
                || self.float_result.is_some()
                || self.vector_result)
                && self.result_type.is_none_or(|ty| !ty.is_void)
            {
                "__unknown_return_value()".into()
            } else {
                String::new()
            };
            return Exit::Return(value);
        }
        let result = call.result.as_ref().unwrap();
        if result.vector {
            if self.float_result.is_some() || self.result_width.is_some() {
                push(body, address, format!("{expression};"));
                return Exit::Return("__unknown_return_value()".into());
            }
            return Exit::Return(expression);
        }
        if self.vector_result {
            push(body, address, format!("{expression};"));
            return Exit::Return("__unknown_return_value()".into());
        }
        if let Some(width) = result.float_width {
            if self.float_result.is_some_and(|expected| expected != width)
                || self.result_width.is_some()
            {
                push(body, address, format!("{expression};"));
                return Exit::Return("__unknown_return_value()".into());
            }
            return Exit::Return(expression);
        }
        if self.float_result.is_some() {
            push(body, address, format!("{expression};"));
            return Exit::Return("__unknown_return_value()".into());
        }
        let outer = self.result_type.and_then(|ty| ty.representation);
        let value = if result.is_pointer() && !outer.is_some_and(is_pointer) {
            format!("(uintptr_t)({expression})")
        } else if let Some(outer) = outer.filter(|ty| is_pointer(*ty) && !result.is_pointer()) {
            format!("({})(uintptr_t)({expression})", outer.c_name())
        } else {
            expression
        };
        Exit::Return(value)
    }

    fn call_expression(&self, call: &Arm64Call) -> String {
        let arguments = call
            .arguments
            .iter()
            .map(|arg| self.call_argument(arg))
            .collect::<Vec<_>>();
        format!("{}({})", call.name, arguments.join(", "))
    }

    fn call_argument(&self, argument: &Arm64Argument) -> String {
        let ty = &argument.value_type;
        if let Some(constant) = argument.constant {
            return if let Some(width) = ty.float_width {
                float::constant(width, constant)
            } else if ty.is_pointer() {
                format!("({})(uintptr_t){}", ty.c_type, literal(constant))
            } else if matches!(ty.integer, Some(ValueType::Signed(_))) {
                let shift = 64 - ty.width;
                let value = ((constant << shift) as i64) >> shift;
                if value == i64::MIN {
                    "INT64_MIN".to_owned()
                } else {
                    value.to_string()
                }
            } else {
                literal(constant)
            };
        }
        let value = match argument.location {
            Arm64CallLocation::VectorRegister { index } => {
                if argument.incoming_register
                    && let Some(parameter) = self.floats.vector_parameters[usize::from(index)]
                {
                    return self.parameters[parameter].name.clone();
                }
                return self.vector_register(index);
            }
            Arm64CallLocation::FloatRegister { index } => {
                let register = Arm64FloatRegister {
                    index,
                    width: ty.float_width.unwrap(),
                };
                let incoming = argument
                    .incoming_float_register
                    .or(argument.incoming_register.then_some(index));
                if let Some(index) = incoming
                    && let Some(parameter) =
                        self.float_parameter(Arm64FloatRegister { index, ..register })
                {
                    return parameter.name.clone();
                }
                return self.float_register(register);
            }
            Arm64CallLocation::Register { index } => {
                if argument.incoming_register {
                    if let Some(parameter) = self.parameter(usize::from(index)) {
                        if parameter.type_name() == ty.c_type {
                            return parameter.name.clone();
                        }
                        return typed_argument(
                            &ty.c_type,
                            ty.integer.unwrap(),
                            ty.width,
                            &super::parameter_value(parameter, ty.width.max(32)),
                        );
                    }
                }
                self.register(Register::General { index }, ty.width.max(32))
            }
            Arm64CallLocation::Stack { offset } => {
                if let Some(entry_offset) = argument.incoming_stack_offset {
                    if let Some(parameter) =
                        self.stack_parameter(entry_offset, ty.width, ty.float_width.is_some())
                    {
                        let name = &parameter.name;
                        if parameter.type_name() == ty.c_type {
                            return name.clone();
                        }
                        return ty.integer.map_or_else(
                            || name.clone(),
                            |integer| typed_argument(&ty.c_type, integer, ty.width, name),
                        );
                    }
                }
                if let Some(slot) = argument
                    .entry_sp_offset
                    .and_then(|offset| self.frame.slots.get(&(offset, ty.width)))
                {
                    return ty.integer.map_or_else(
                        || slot.clone(),
                        |integer| typed_argument(&ty.c_type, integer, ty.width, slot),
                    );
                }
                let address = displacement(self.register(Register::StackPointer, 64), offset);
                if ty.float_width.is_some() {
                    return format!("__load_f{}({address})", ty.width);
                }
                format!("__read{}({address})", ty.width)
            }
        };
        typed_argument(&ty.c_type, ty.integer.unwrap(), ty.width, &value)
    }
}

fn is_pointer(value: ValueType) -> bool {
    matches!(value, ValueType::Pointer | ValueType::TypedPointer { .. })
}

fn typed_argument(c_type: &str, ty: ValueType, width: u8, value: &str) -> String {
    match ty {
        ValueType::Pointer | ValueType::TypedPointer { .. } => {
            format!("({c_type})(uintptr_t)({value})")
        }
        ValueType::Signed(_) => cast(width, true, value),
        ValueType::Unsigned(bits) if bits < 32 => cast(width, false, value),
        ValueType::Unsigned(_) => value.to_owned(),
    }
}
