use super::{
    Exit, Line, Printer, Register, Registers, ValueType, X0, cast, displacement, literal, push,
};
use crate::{
    decode::arm64_values as cpu,
    decompile::{Arm64Argument, Arm64Call, Arm64CallLocation},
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
            }
        }
        if let Some(result) = &call.result {
            self.note(X0, result.width.max(32));
        }
    }
}

impl Printer<'_> {
    pub(super) fn render_call(&self, body: &mut Vec<Line>, address: u64, call: &Arm64Call) {
        let expression = self.call_expression(call);
        let mut clobbers = cpu::CALL_CLOBBERS;
        if let Some(result) = &call.result {
            let width = self.registers.widths[0];
            let value = if is_pointer(result.ty) {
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
        } else {
            push(body, address, format!("{expression};"));
        }
        self.read_machine_registers(body, address, clobbers);
    }

    pub(super) fn tail_call(&self, address: u64, call: &Arm64Call, body: &mut Vec<Line>) -> Exit {
        let expression = self.call_expression(call);
        if self.result_type.is_some_and(|ty| ty.is_void) || call.result.is_none() {
            push(body, address, format!("{expression};"));
            let value =
                if self.result_width.is_some() && self.result_type.is_none_or(|ty| !ty.is_void) {
                    "__unknown_return_value()".into()
                } else {
                    String::new()
                };
            return Exit::Return(value);
        }
        let result = call.result.as_ref().unwrap();
        let outer = self.result_type.and_then(|ty| ty.representation);
        let value = if is_pointer(result.ty) && !outer.is_some_and(is_pointer) {
            format!("(uintptr_t)({expression})")
        } else if let Some(outer) = outer.filter(|ty| is_pointer(*ty) && !is_pointer(result.ty)) {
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
            return if is_pointer(ty.ty) {
                format!("({})(uintptr_t){}", ty.c_type, literal(constant))
            } else if matches!(ty.ty, ValueType::Signed(_)) {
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
            Arm64CallLocation::Register { index } => {
                if argument.incoming_register {
                    if let Some(parameter) = self.parameter(usize::from(index)) {
                        if parameter.type_name() == ty.c_type {
                            return parameter.name.clone();
                        }
                        return typed_argument(
                            &ty.c_type,
                            ty.ty,
                            ty.width,
                            &super::parameter_value(parameter, ty.width.max(32)),
                        );
                    }
                }
                self.register(Register::General { index }, ty.width.max(32))
            }
            Arm64CallLocation::Stack { offset } => {
                if let Some(entry_offset) = argument.incoming_stack_offset {
                    let name = super::frame::stack_argument(entry_offset, ty.width);
                    if self
                        .parameters
                        .iter()
                        .any(|parameter| parameter.name == name)
                    {
                        return typed_argument(&ty.c_type, ty.ty, ty.width, &name);
                    }
                }
                if let Some(slot) = argument
                    .entry_sp_offset
                    .and_then(|offset| self.frame.slots.get(&(offset, ty.width)))
                {
                    return typed_argument(&ty.c_type, ty.ty, ty.width, slot);
                }
                let address = displacement(self.register(Register::StackPointer, 64), offset);
                format!("__read{}({address})", ty.width)
            }
        };
        typed_argument(&ty.c_type, ty.ty, ty.width, &value)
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
