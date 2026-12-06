use super::{Arm64Address, Arm64Operand, IrOperation, Printer, ValueType, cast, register_index};
use crate::debug::ScalarKind;

#[derive(Clone, Copy)]
pub(super) enum Access {
    IntegerLoad,
    IntegerStore,
    FloatLoad,
    FloatStore,
}

enum Index {
    Fixed(i64),
    Register(String),
}

pub(super) struct TypedAccess<'a> {
    name: &'a str,
    index: Index,
    pub(super) signed: bool,
}

impl TypedAccess<'_> {
    pub(super) fn element(&self, lane: usize) -> String {
        let index = match &self.index {
            Index::Fixed(index) => (index + lane as i64).to_string(),
            Index::Register(index) if lane == 0 => index.clone(),
            Index::Register(index) => format!("{index} + {lane}"),
        };
        format!("{}[{index}]", self.name)
    }
}

impl Printer<'_> {
    pub(super) fn typed_memory(
        &self,
        operation: &IrOperation,
        address: &Arm64Address,
        bits: u8,
        access: Access,
    ) -> Option<TypedAccess<'_>> {
        let Arm64Address::Base {
            offset,
            index,
            writeback: None,
            ..
        } = address
        else {
            return None;
        };
        let origin = operation.arm64_argument_address?;
        let parameter = self.parameter(usize::from(origin.register))?;
        let pointee = parameter.source_type.as_ref()?.scalar_pointee?;
        let floating = matches!(access, Access::FloatLoad | Access::FloatStore);
        let store = matches!(access, Access::IntegerStore | Access::FloatStore);
        if pointee.bits != bits
            || (pointee.kind == ScalarKind::Float) != floating
            || (store && pointee.read_only)
        {
            return None;
        }
        let offset = origin.offset.checked_add(*offset)?;
        let size = i64::from(bits / 8);
        let index = match index {
            None if offset % size == 0 => Index::Fixed(offset / size),
            Some(index) if offset == 0 => {
                Index::Register(self.element_index(index, size.trailing_zeros() as u8)?)
            }
            _ => return None,
        };
        Some(TypedAccess {
            name: &parameter.name,
            index,
            signed: matches!(pointee.kind, ScalarKind::Integer { signed: true }),
        })
    }

    fn element_index(&self, operand: &Arm64Operand, scale: u8) -> Option<String> {
        let Arm64Operand::Register {
            register,
            width,
            extension,
            shift,
            inverted: false,
        } = *operand
        else {
            return None;
        };
        match shift {
            Some(shift) if shift.operation == "lsl" && shift.amount == scale => {}
            None if scale == 0 => {}
            _ => return None,
        }
        let index = register_index(register)?;
        let (width, signed) = match extension {
            Some(extension) => (extension.from_width, extension.signed),
            None => (width, width == 64),
        };
        if self.registers.written & (1 << index) == 0
            && let Some(parameter) = self.parameter(index)
            && match parameter.value_type {
                ValueType::Signed(bits) => signed && bits == u32::from(width),
                ValueType::Unsigned(bits) => {
                    (!signed || extension.is_none()) && bits == u32::from(width)
                }
                _ => false,
            }
        {
            return Some(parameter.name.clone());
        }
        let value = self.register(register, width.max(32));
        Some(if signed || width < 32 {
            cast(width, signed, &value)
        } else {
            value
        })
    }
}
