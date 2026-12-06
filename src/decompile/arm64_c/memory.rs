use super::{Arm64Address, Arm64Operand, IrOperation, Printer, ValueType, cast, register_index};
use crate::debug::{ScalarKind, ScalarPointee};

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

pub(super) struct Element {
    pub(super) expression: String,
    pub(super) signed: bool,
}

impl Access {
    fn element(self, expression: String, pointee: ScalarPointee, bits: u8) -> Option<Element> {
        let floating = matches!(self, Self::FloatLoad | Self::FloatStore);
        if pointee.bits != bits
            || (pointee.kind == ScalarKind::Float) != floating
            || (self.store() && pointee.read_only)
        {
            return None;
        }
        Some(Element {
            expression,
            signed: matches!(pointee.kind, ScalarKind::Integer { signed: true }),
        })
    }

    fn store(self) -> bool {
        matches!(self, Self::IntegerStore | Self::FloatStore)
    }
}

impl Index {
    fn expression(&self, name: &str, lane: usize) -> String {
        let index = match self {
            Index::Fixed(index) => (index + lane as i64).to_string(),
            Index::Register(index) if lane == 0 => index.clone(),
            Index::Register(index) => format!("{index} + {lane}"),
        };
        format!("{name}[{index}]")
    }
}

impl Printer<'_> {
    pub(super) fn typed_memory(
        &self,
        operation: &IrOperation,
        address: &Arm64Address,
        bits: u8,
        access: Access,
        paired: bool,
    ) -> Option<impl Iterator<Item = Element>> {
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
        let ty = parameter.source_type.as_ref()?;
        let offset = origin.offset.checked_add(*offset)?;
        let size = i64::from(bits / 8);
        let name = &parameter.name;
        let (first, second) = if let Some(record) = ty
            .pointed_record(access.store())
            .filter(|_| index.is_none())
        {
            let stride = i64::try_from(record.size).ok()?;
            let field = |offset: i64| {
                let element = offset.div_euclid(stride);
                let (member, pointee) =
                    record.scalar_field(offset.rem_euclid(stride) as u64, bits, access.store())?;
                let expression = if element == 0 {
                    format!("{name}->{member}")
                } else {
                    format!("{name}[{element}].{member}")
                };
                access.element(expression, pointee, bits)
            };
            (
                field(offset)?,
                if paired {
                    Some(field(offset.checked_add(size)?)?)
                } else {
                    None
                },
            )
        } else {
            let pointee = ty.scalar_pointee?;
            let index = match index {
                None if offset % size == 0 => Index::Fixed(offset / size),
                Some(index) if offset == 0 => {
                    Index::Register(self.element_index(index, size.trailing_zeros() as u8)?)
                }
                _ => return None,
            };
            (
                access.element(index.expression(name, 0), pointee, bits)?,
                if paired {
                    Some(access.element(index.expression(name, 1), pointee, bits)?)
                } else {
                    None
                },
            )
        };
        Some(std::iter::once(first).chain(second))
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
