use super::{Arm64Address, Arm64Operand, IrOperation, Printer, ValueType, cast, register_index};
use crate::debug::{BitfieldAccess, DebugType, ScalarKind, ScalarPointee};
use crate::decompile::arm64_abi::{IndexWidth, ScaledArgument};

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

struct ArgumentMemory<'a> {
    ty: &'a DebugType,
    name: &'a str,
    offset: i64,
    index: Option<&'a Arm64Operand>,
    proven_index: Option<ScaledArgument>,
    dynamic_base: bool,
}

impl ArgumentMemory<'_> {
    fn member(&self, index: Option<&str>, element: i64, member: &str) -> String {
        let name = self.name;
        if let Some(index) = index {
            let index = biased_index(index, element);
            format!("{name}[{index}].{member}")
        } else if element == 0 {
            format!("{name}->{member}")
        } else {
            format!("{name}[{element}].{member}")
        }
    }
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
    fn argument_memory<'a>(
        &'a self,
        operation: &IrOperation,
        address: &'a Arm64Address,
    ) -> Option<ArgumentMemory<'a>> {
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
        let proven_index = match (index, operation.arm64_argument_index) {
            (Some(_), Some(index)) => origin.indexed(index)?.index,
            (Some(_), None) if origin.index.is_some() => return None,
            _ => origin.index,
        };
        Some(ArgumentMemory {
            ty,
            name: &parameter.name,
            offset,
            index: index.as_ref(),
            proven_index,
            dynamic_base: origin.index.is_some(),
        })
    }

    fn record_index(&self, argument: &ArgumentMemory<'_>, stride: u64) -> Option<Option<String>> {
        if let Some(term) = argument.proven_index {
            return Some(Some(self.argument_index(term, stride)?));
        }
        let Some(index) = argument.index else {
            return Some(None);
        };
        if !stride.is_power_of_two() {
            return None;
        }
        Some(Some(
            self.element_index(index, stride.trailing_zeros() as u8)?,
        ))
    }

    pub(super) fn bitfield_memory(
        &self,
        load: &IrOperation,
        address: &Arm64Address,
        access_width: u8,
        lsb: u8,
        width: u8,
        access: BitfieldAccess,
    ) -> Option<(String, bool)> {
        let store = matches!(access, BitfieldAccess::Write);
        let argument = self.argument_memory(load, address)?;
        let record = argument.ty.nonvolatile_record(store)?;
        let index = self.record_index(&argument, record.size)?;
        let stride = i64::try_from(record.size).ok()?;
        let offset = argument.offset.rem_euclid(stride) as u64;
        let end = offset.checked_add(u64::from(access_width / 8))?;
        if end > record.size || (store && record.overlaps_volatile(offset * 8..end * 8)) {
            return None;
        }
        let (member, signed) = record.bitfield(offset * 8 + u64::from(lsb), width, access)?;
        let expression = argument.member(
            index.as_deref(),
            argument.offset.div_euclid(stride),
            &member,
        );
        Some((expression, signed))
    }

    pub(super) fn typed_memory(
        &self,
        operation: &IrOperation,
        address: &Arm64Address,
        bits: u8,
        access: Access,
        paired: bool,
    ) -> Option<impl Iterator<Item = Element>> {
        let argument = self.argument_memory(operation, address)?;
        let ArgumentMemory {
            name,
            ty,
            offset,
            index,
            proven_index,
            dynamic_base,
        } = argument;
        let size = i64::from(bits / 8);
        let (first, second) = if let Some(record) = ty.pointed_record(access.store()) {
            let stride = i64::try_from(record.size).ok()?;
            let dynamic = self.record_index(&argument, record.size)?;
            let field = |offset: i64| {
                let element = offset.div_euclid(stride);
                let (member, pointee) =
                    record.scalar_field(offset.rem_euclid(stride) as u64, bits, access.store())?;
                let expression = argument.member(dynamic.as_deref(), element, &member);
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
            let index = match (index, proven_index) {
                (Some(index), _)
                    if !dynamic_base
                        && offset == 0
                        && let Some(index) =
                            self.element_index(index, size.trailing_zeros() as u8) =>
                {
                    Index::Register(index)
                }
                (_, Some(term)) if offset % size == 0 => {
                    let index = self.argument_index(term, size as u64)?;
                    Index::Register(biased_index(&index, offset / size))
                }
                (None, None) if offset % size == 0 => Index::Fixed(offset / size),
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

    fn argument_index(&self, term: ScaledArgument, stride: u64) -> Option<String> {
        if term.scale != stride {
            return None;
        }
        let parameter = self.parameter(usize::from(term.register))?;
        let (width, signed) = match parameter.value_type {
            ValueType::Signed(bits) => (bits, true),
            ValueType::Unsigned(bits) => (bits, false),
            _ => return None,
        };
        let name = &parameter.name;
        let (bits, sign) = match term.width {
            IndexWidth::Full if width == 64 => return Some(name.clone()),
            IndexWidth::Full => return None,
            IndexWidth::Signed(bits) => (bits, true),
            IndexWidth::Unsigned(bits) => (bits, false),
        };
        if !matches!(bits, 8 | 16 | 32 | 64) || width < u32::from(bits) {
            return None;
        }
        Some(if width == u32::from(bits) && signed == sign {
            name.clone()
        } else {
            cast(bits, sign, name)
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

fn biased_index(index: &str, elements: i64) -> String {
    if elements == 0 {
        index.to_owned()
    } else {
        let operator = if elements < 0 { '-' } else { '+' };
        format!(
            "{} {operator} {}",
            cast(64, true, index),
            elements.unsigned_abs()
        )
    }
}
