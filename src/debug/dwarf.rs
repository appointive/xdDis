use super::records::{RecordField, RecordLayout, RecordTypes};
use super::{DebugEntry, DebugFunction, DebugLocation, DebugType, DebugVariable, Storage, integer};
use crate::decode::x86::Register;
use anyhow::Result;
use gimli::{
    self, AttributeValue, DebuggingInformationEntry, EndianSlice, Operation, Unit, UnitOffset,
};
use object::{Object, ObjectSection};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;

type Data<'a> = EndianSlice<'a, gimli::LittleEndian>;
type Reference = (usize, UnitOffset);

pub(super) fn read(image: &object::File<'_>) -> Result<Option<BTreeMap<u64, DebugEntry>>> {
    let section = |id: gimli::SectionId| {
        let name = id.name();
        image
            .section_by_name(name)
            .or_else(|| {
                let name = match id {
                    gimli::SectionId::DebugStrOffsets => "__debug_str_offs".to_owned(),
                    _ => format!("__{}", name.trim_start_matches('.')),
                };
                image.section_by_name(&name)
            })
            .or_else(|| image.section_by_name(&name.replacen(".debug_", ".zdebug_", 1)))
    };
    if section(gimli::SectionId::DebugInfo).is_none() {
        return Ok(None);
    }
    let sections = gimli::DwarfSections::load(|id| -> Result<Cow<'_, [u8]>> {
        Ok(section(id)
            .map(|section| section.uncompressed_data())
            .transpose()?
            .unwrap_or(Cow::Borrowed(&[])))
    })?;
    let dwarf = sections.borrow(|section| Data::new(section, gimli::LittleEndian));
    let mut units = Vec::new();
    let mut headers = dwarf.units();
    while let Some(header) = headers.next()? {
        units.push(dwarf.unit(header)?);
    }
    let reader = Reader {
        dwarf: &dwarf,
        units,
        x64: image.is_64(),
        arm64: image.architecture() == object::Architecture::Aarch64,
        record_layouts: super::records::supports_layouts(image.architecture()),
        records: RefCell::default(),
    };
    Ok(Some(reader.functions()?))
}

struct Reader<'a, 'd> {
    dwarf: &'d gimli::Dwarf<Data<'a>>,
    units: Vec<Unit<Data<'a>>>,
    x64: bool,
    arm64: bool,
    record_layouts: bool,
    records: RefCell<BTreeMap<Reference, Option<Arc<RecordLayout>>>>,
}

impl<'a> Reader<'a, '_> {
    fn functions(&self) -> Result<BTreeMap<u64, DebugEntry>> {
        let mut functions = BTreeMap::new();
        for (index, unit) in self.units.iter().enumerate() {
            let mut entries = unit.entries();
            while let Some((_, entry)) = entries.next_dfs()? {
                if entry.tag() != gimli::DW_TAG_subprogram {
                    continue;
                }
                let key = (index, entry.offset());
                let ranges = self.ranges(index, entry)?;
                let Some(start) = ranges.iter().map(|range| range.start).min() else {
                    continue;
                };
                let address = entry
                    .attr_value(gimli::DW_AT_entry_pc)?
                    .map(|value| self.dwarf.attr_address(unit, value))
                    .transpose()?
                    .flatten()
                    .unwrap_or(start);
                if !ranges.iter().any(|range| range.contains(&address)) {
                    continue;
                }
                let Some(name) = self.name(key)? else {
                    continue;
                };
                let return_type = match self.attr(key, gimli::DW_AT_type, 0)? {
                    Some((unit, value)) => match self.reference(unit, value) {
                        Some(reference) => self.ty(reference, 0)?,
                        None => None,
                    },
                    // A subprogram without DW_AT_type has no return value.
                    None => Some(DebugType::named("void", None, Some(0))),
                };
                let frame = entry
                    .attr_value(gimli::DW_AT_frame_base)?
                    .and_then(|value| value.exprloc_value())
                    .map(|expr| self.expression(index, expr, None))
                    .transpose()?
                    .flatten();
                let mut tree = unit.entries_tree(Some(entry.offset()))?;
                let mut function = DebugFunction {
                    name,
                    return_type,
                    parameters: Vec::new(),
                    locals: Vec::new(),
                    variadic: false,
                    parameters_known: true,
                };
                self.scope(index, tree.root()?, &ranges, frame, 0, &mut function)?;
                // Some producers put parameter declarations on the abstract
                // subprogram and only materialized parameters in the concrete DIE.
                if let Some((origin_index, origin)) = self.origin(key)? {
                    self.complete_parameters(origin_index, origin, &mut function)?;
                }
                let score =
                    |function: &DebugFunction| function.parameters.len() + function.locals.len();
                if functions
                    .get(&address)
                    .is_none_or(|other: &DebugEntry| score(&other.function) < score(&function))
                {
                    let default_calling_convention = matches!(
                        self.attr(key, gimli::DW_AT_calling_convention, 0)?,
                        None | Some((_, AttributeValue::CallingConvention(gimli::DW_CC_normal)))
                    );
                    functions.insert(
                        address,
                        DebugEntry {
                            function,
                            default_calling_convention,
                        },
                    );
                }
            }
        }
        Ok(functions)
    }

    fn complete_parameters(
        &self,
        index: usize,
        origin: UnitOffset,
        function: &mut DebugFunction,
    ) -> Result<()> {
        let mut tree = self.units[index].entries_tree(Some(origin))?;
        let mut children = tree.root()?.children();
        let mut ordered = Vec::new();
        while let Some(child) = children.next()? {
            let entry = child.entry();
            if entry.tag() == gimli::DW_TAG_unspecified_parameters {
                function.variadic = true;
            }
            if entry.tag() != gimli::DW_TAG_formal_parameter {
                continue;
            }
            let key = (index, entry.offset());
            let Some(name) = self.name(key)? else {
                continue;
            };
            let concrete = function
                .parameters
                .iter()
                .position(|parameter| parameter.name == name);
            if let Some(position) = concrete {
                ordered.push(function.parameters.remove(position));
            } else {
                ordered.push(DebugVariable {
                    name,
                    value_type: self.variable_type(key, 0)?,
                    locations: Vec::new(),
                });
            }
        }
        ordered.append(&mut function.parameters);
        function.parameters = ordered;
        Ok(())
    }

    fn scope(
        &self,
        index: usize,
        node: gimli::EntriesTreeNode<'_, '_, '_, Data<'a>>,
        ranges: &[Range<u64>],
        frame: Option<Storage>,
        depth: usize,
        function: &mut DebugFunction,
    ) -> Result<()> {
        if depth >= 48 {
            return Ok(());
        }
        let mut children = node.children();
        while let Some(child) = children.next()? {
            let entry = child.entry();
            match entry.tag() {
                gimli::DW_TAG_formal_parameter | gimli::DW_TAG_variable => {
                    let key = (index, entry.offset());
                    let name = self.name(key)?.unwrap_or_default();
                    let value_type = self.variable_type(key, 0)?;
                    if name.is_empty() && value_type.is_none() {
                        continue;
                    }
                    let locations = match entry.attr_value(gimli::DW_AT_location)? {
                        Some(value) => self.locations(index, value, ranges, frame)?,
                        None => Vec::new(),
                    };
                    let variable = DebugVariable {
                        name,
                        value_type,
                        locations,
                    };
                    if entry.tag() == gimli::DW_TAG_variable {
                        function.locals.push(variable);
                    } else if depth == 0 {
                        function.parameters.push(variable);
                    }
                }
                gimli::DW_TAG_unspecified_parameters if depth == 0 => function.variadic = true,
                gimli::DW_TAG_lexical_block => {
                    let local = self.ranges(index, entry)?;
                    let scoped = if local.is_empty() {
                        ranges.to_vec()
                    } else {
                        local
                            .iter()
                            .flat_map(|range| intersect(range, ranges))
                            .collect()
                    };
                    self.scope(index, child, &scoped, frame, depth + 1, function)?;
                }
                // Inlined functions have their own parameter list.
                _ => {}
            }
        }
        Ok(())
    }

    fn ranges(
        &self,
        index: usize,
        entry: &DebuggingInformationEntry<'_, '_, Data<'a>>,
    ) -> Result<Vec<Range<u64>>> {
        let mut ranges = self.dwarf.die_ranges(&self.units[index], entry)?;
        let mut output = Vec::new();
        while let Some(range) = ranges.next()? {
            if range.begin < range.end {
                output.push(range.begin..range.end);
            }
        }
        Ok(output)
    }

    fn locations(
        &self,
        index: usize,
        value: AttributeValue<Data<'a>>,
        scope: &[Range<u64>],
        frame: Option<Storage>,
    ) -> Result<Vec<DebugLocation>> {
        let mut locations = Vec::new();
        if let Some(expr) = value.exprloc_value() {
            if let Some(storage) = self.expression(index, expr, frame)? {
                locations.extend(
                    scope
                        .iter()
                        .cloned()
                        .map(|range| DebugLocation { storage, range }),
                );
            }
        } else if let Some(mut list) = self.dwarf.attr_locations(&self.units[index], value)? {
            while let Some(item) = list.next()? {
                if let Some(storage) = self.expression(index, item.data, frame)? {
                    locations.extend(
                        intersect(&(item.range.begin..item.range.end), scope)
                            .map(|range| DebugLocation { storage, range }),
                    );
                }
            }
        }
        Ok(locations)
    }

    fn expression(
        &self,
        index: usize,
        expr: gimli::Expression<Data<'a>>,
        frame: Option<Storage>,
    ) -> Result<Option<Storage>> {
        let mut ops = expr.operations(self.units[index].encoding());
        let storage = match ops.next()? {
            Some(Operation::Register { register }) => {
                self.register(register.0).map(Storage::Register)
            }
            Some(Operation::RegisterOffset {
                register, offset, ..
            }) => self
                .register(register.0)
                .map(|reg| Storage::Relative(reg, offset)),
            Some(Operation::CallFrameCFA) => Some(Storage::Cfa(0)),
            Some(Operation::FrameOffset { offset }) => match frame {
                Some(Storage::Register(register)) => Some(Storage::Relative(register, offset)),
                Some(Storage::Relative(register, base)) => base
                    .checked_add(offset)
                    .map(|offset| Storage::Relative(register, offset)),
                Some(Storage::Cfa(base)) => base.checked_add(offset).map(Storage::Cfa),
                None => None,
            },
            _ => None,
        };
        Ok(if ops.next()?.is_none() { storage } else { None })
    }

    fn register(&self, number: u16) -> Option<Register> {
        use Register::*;
        let regs: &[Register] = if self.x64 {
            &[
                RAX, RDX, RCX, RBX, RSI, RDI, RBP, RSP, R8, R9, R10, R11, R12, R13, R14, R15,
            ]
        } else {
            &[EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI]
        };
        regs.get(usize::from(number)).copied()
    }

    fn name(&self, key: Reference) -> Result<Option<String>> {
        Ok(match self.attr(key, gimli::DW_AT_name, 0)? {
            Some((index, value)) => Some(
                self.dwarf
                    .attr_string(&self.units[index], value)?
                    .to_string_lossy()
                    .into_owned(),
            ),
            None => None,
        })
    }

    fn origin(&self, key: Reference) -> Result<Option<Reference>> {
        let entry = self.units[key.0].entry(key.1)?;
        Ok(entry
            .attr_value(gimli::DW_AT_abstract_origin)?
            .or(entry.attr_value(gimli::DW_AT_specification)?)
            .and_then(|value| self.reference(key.0, value)))
    }

    fn reference(&self, index: usize, value: AttributeValue<Data<'a>>) -> Option<Reference> {
        match value {
            AttributeValue::UnitRef(offset) => Some((index, offset)),
            AttributeValue::DebugInfoRef(offset) => {
                let index = self
                    .units
                    .partition_point(|unit| {
                        unit.header
                            .offset()
                            .as_debug_info_offset()
                            .is_some_and(|start| start.0 <= offset.0)
                    })
                    .checked_sub(1)?;
                Some((index, offset.to_unit_offset(&self.units[index].header)?))
            }
            _ => None,
        }
    }

    fn attr(
        &self,
        key: Reference,
        name: gimli::DwAt,
        depth: usize,
    ) -> Result<Option<(usize, AttributeValue<Data<'a>>)>> {
        let entry = self.units[key.0].entry(key.1)?;
        if let Some(value) = entry.attr_value(name)? {
            return Ok(Some((key.0, value)));
        }
        if depth < 12 {
            if let Some(origin) = self.origin(key)? {
                return self.attr(origin, name, depth + 1);
            }
        }
        Ok(None)
    }

    fn variable_type(&self, key: Reference, depth: usize) -> Result<Option<DebugType>> {
        self.underlying_type(key, depth, RecordTypes::All)
    }

    fn underlying_type(
        &self,
        key: Reference,
        depth: usize,
        records: RecordTypes,
    ) -> Result<Option<DebugType>> {
        let Some(referenced) = self
            .attr(key, gimli::DW_AT_type, 0)?
            .and_then(|(index, attr)| self.reference(index, attr))
        else {
            return Ok(None);
        };
        self.type_with_layout(referenced, depth + 1, records)
    }

    fn ty(&self, key: Reference, depth: usize) -> Result<Option<DebugType>> {
        self.type_with_layout(key, depth, RecordTypes::All)
    }

    fn record_layout(&self, key: Reference, size: u64, depth: usize) -> Option<Arc<RecordLayout>> {
        if let Some(layout) = self.records.borrow().get(&key) {
            return layout.clone();
        }
        // A placeholder prevents a malformed type cycle from reentering the layout.
        self.records.borrow_mut().insert(key, None);
        let layout = self
            .record_fields(key, depth)
            .ok()
            .and_then(|fields| RecordLayout::new(size, fields));
        self.records.borrow_mut().insert(key, layout.clone());
        layout
    }

    fn record_fields(&self, key: Reference, depth: usize) -> Result<Vec<RecordField>> {
        let mut tree = self.units[key.0].entries_tree(Some(key.1))?;
        let mut children = tree.root()?.children();
        let mut fields = Vec::new();
        while let Some(node) = children.next()? {
            let member = node.entry();
            if member.tag() != gimli::DW_TAG_member
                || matches!(
                    member.attr_value(gimli::DW_AT_declaration)?,
                    Some(AttributeValue::Flag(true))
                )
                || matches!(
                    member.attr_value(gimli::DW_AT_external)?,
                    Some(AttributeValue::Flag(true))
                )
            {
                continue;
            }
            let byte_offset = match member.attr_value(gimli::DW_AT_data_member_location)? {
                Some(value) => self.member_offset(key.0, value),
                None => Some(0),
            };
            let member_key = (key.0, member.offset());
            let Some(ty) = self.underlying_type(member_key, depth, RecordTypes::Embedded)? else {
                continue;
            };
            let byte_size = member
                .attr_value(gimli::DW_AT_byte_size)?
                .and_then(|attr| attr.udata_value());
            let data_bits = member.attr_value(gimli::DW_AT_data_bit_offset)?;
            let legacy_bits = member.attr_value(gimli::DW_AT_bit_offset)?;
            let name = self.name(member_key)?.unwrap_or_default();
            if let Some(width) = member.attr_value(gimli::DW_AT_bit_size)? {
                let Some(width) = width.udata_value() else {
                    continue;
                };
                let offset = if let Some(bits) = data_bits {
                    bits.udata_value()
                } else {
                    // Legacy little-endian DWARF counts from the storage unit's MSB.
                    let legacy_offset = || {
                        let high = legacy_bits?.udata_value()?;
                        let storage = byte_size.or(ty.size)?.checked_mul(8)?;
                        let low = storage.checked_sub(high)?.checked_sub(width)?;
                        byte_offset?.checked_mul(8)?.checked_add(low)
                    };
                    legacy_offset()
                };
                if let Some(offset) = offset {
                    fields.extend(RecordField::bitfield(name, offset, width, &ty));
                }
                continue;
            }
            if legacy_bits.is_some() || byte_size.is_some_and(|size| Some(size) != ty.size) {
                continue;
            }
            let offset = match data_bits {
                Some(bits) => bits
                    .udata_value()
                    .filter(|bits| bits % 8 == 0)
                    .map(|bits| bits / 8),
                None => byte_offset,
            };
            if let Some(offset) = offset {
                fields.extend(RecordField::new(name, offset, &ty));
            }
        }
        Ok(fields)
    }

    fn member_offset(&self, unit: usize, value: AttributeValue<Data<'a>>) -> Option<u64> {
        let expr = match value {
            AttributeValue::Exprloc(expr) => expr,
            AttributeValue::Block(bytes) => gimli::Expression(bytes),
            _ => return value.udata_value(),
        };
        let mut operations = expr.operations(self.units[unit].encoding());
        let Some(gimli::Operation::PlusConstant { value }) = operations.next().ok()? else {
            return None;
        };
        operations.next().ok()?.is_none().then_some(value)
    }

    fn type_with_layout(
        &self,
        key: Reference,
        depth: usize,
        records: RecordTypes,
    ) -> Result<Option<DebugType>> {
        if depth >= 24 {
            return Ok(None);
        }
        let unit = &self.units[key.0];
        let entry = unit.entry(key.1)?;
        let size = entry
            .attr_value(gimli::DW_AT_byte_size)?
            .and_then(|attr| attr.udata_value());
        let void = || DebugType::named("void", None, Some(0));
        let underlying = || self.underlying_type(key, depth, records);
        let ty = match entry.tag() {
            gimli::DW_TAG_base_type => {
                let Some(name) = self.name(key)? else {
                    return Ok(None);
                };
                let encoding = entry.attr_value(gimli::DW_AT_encoding)?;
                let repr = match encoding {
                    Some(AttributeValue::Encoding(
                        gimli::DW_ATE_signed | gimli::DW_ATE_signed_char,
                    )) => size.and_then(|size| integer(size, true)),
                    Some(AttributeValue::Encoding(
                        gimli::DW_ATE_unsigned
                        | gimli::DW_ATE_unsigned_char
                        | gimli::DW_ATE_boolean,
                    )) => size.and_then(|size| integer(size, false)),
                    Some(AttributeValue::Encoding(gimli::DW_ATE_address)) => {
                        Some(crate::decompile::ValueType::Pointer)
                    }
                    _ => None,
                };
                let mut ty = DebugType::named(&name, repr, size);
                ty.is_bool = matches!(
                    encoding,
                    Some(AttributeValue::Encoding(gimli::DW_ATE_boolean))
                );
                if matches!(
                    encoding,
                    Some(AttributeValue::Encoding(gimli::DW_ATE_float))
                ) {
                    ty.float_bits = match size {
                        Some(2)
                            if matches!(
                                name.as_str(),
                                "_Float16" | "__fp16" | "half" | "f16" | "float16" | "float16_t"
                            ) =>
                        {
                            Some(16)
                        }
                        Some(4) => Some(32),
                        Some(8) => Some(64),
                        _ => None,
                    };
                }
                ty
            }
            gimli::DW_TAG_pointer_type
            | gimli::DW_TAG_reference_type
            | gimli::DW_TAG_rvalue_reference_type => {
                let operator = match entry.tag() {
                    gimli::DW_TAG_reference_type => "&",
                    gimli::DW_TAG_rvalue_reference_type => "&&",
                    _ => "*",
                };
                self.underlying_type(key, depth, records.pointee())?
                    .unwrap_or_else(void)
                    .pointer(
                        size.unwrap_or(u64::from(unit.encoding().address_size)),
                        operator,
                    )
            }
            gimli::DW_TAG_const_type
            | gimli::DW_TAG_volatile_type
            | gimli::DW_TAG_restrict_type => {
                let qualifier = match entry.tag() {
                    gimli::DW_TAG_const_type => "const",
                    gimli::DW_TAG_volatile_type => "volatile",
                    _ => "restrict",
                };
                underlying()?.unwrap_or_else(void).qualified(qualifier)
            }
            gimli::DW_TAG_typedef => {
                let Some(name) = self.name(key)? else {
                    return underlying();
                };
                let target = underlying()?;
                let mut typedef = DebugType::named(
                    &name,
                    target.as_ref().and_then(|ty| ty.representation),
                    target.as_ref().and_then(|ty| ty.size).or(size),
                );
                typedef.float_bits = target.as_ref().and_then(|ty| ty.float_bits);
                typedef.neon_vector = target.as_ref().is_some_and(|ty| ty.neon_vector);
                typedef.is_bool = target.as_ref().is_some_and(|ty| ty.is_bool);
                typedef.is_const = target.as_ref().is_some_and(|ty| ty.is_const);
                typedef.is_volatile = target.as_ref().is_some_and(|ty| ty.is_volatile);
                typedef.pointee_size = target.as_ref().and_then(|ty| ty.pointee_size);
                typedef.scalar_pointee = target.as_ref().and_then(|ty| ty.scalar_pointee);
                typedef.record_layout = target.as_ref().and_then(|ty| ty.record_layout.clone());
                typedef.pointee_const = target.as_ref().is_some_and(|ty| ty.pointee_const);
                typedef.pointee_volatile = target.as_ref().is_some_and(|ty| ty.pointee_volatile);
                typedef.is_void = target.is_some_and(|ty| ty.is_void);
                typedef
            }
            gimli::DW_TAG_structure_type
            | gimli::DW_TAG_class_type
            | gimli::DW_TAG_union_type
            | gimli::DW_TAG_enumeration_type => {
                let keyword = match entry.tag() {
                    gimli::DW_TAG_union_type => "union",
                    gimli::DW_TAG_enumeration_type => "enum",
                    gimli::DW_TAG_class_type => "class",
                    _ => "struct",
                };
                let name = self
                    .name(key)?
                    .unwrap_or_else(|| format!("anonymous_{:x}", key.1.0));
                let repr = if entry.tag() == gimli::DW_TAG_enumeration_type {
                    underlying()?
                        .and_then(|ty| ty.representation)
                        .or_else(|| size.and_then(|size| integer(size, true)))
                } else {
                    None
                };
                let mut ty = DebugType::named(&format!("{keyword} {name}"), repr, size);
                if self.record_layouts
                    && records != RecordTypes::NamesOnly
                    && matches!(
                        entry.tag(),
                        gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type
                    )
                    && let Some(size) = size.filter(|&size| size != 0)
                {
                    ty.record_layout = self.record_layout(key, size, depth);
                }
                ty
            }
            gimli::DW_TAG_array_type => {
                let Some(mut element) = underlying()? else {
                    return Ok(None);
                };
                let mut dimensions = Vec::new();
                let mut tree = unit.entries_tree(Some(key.1))?;
                let mut children = tree.root()?.children();
                while let Some(child) = children.next()? {
                    let child = child.entry();
                    if child.tag() != gimli::DW_TAG_subrange_type {
                        continue;
                    }
                    let number = |attribute| -> gimli::Result<Option<u64>> {
                        Ok(child
                            .attr_value(attribute)?
                            .and_then(|value| value.udata_value()))
                    };
                    let count = match number(gimli::DW_AT_count)? {
                        Some(count) => Some(count),
                        None => number(gimli::DW_AT_upper_bound)?.and_then(|upper| {
                            let lower =
                                number(gimli::DW_AT_lower_bound).ok().flatten().unwrap_or(0);
                            upper.checked_sub(lower)?.checked_add(1)
                        }),
                    };
                    dimensions.push(count);
                }
                if self.arm64
                    && matches!(
                        entry.attr_value(gimli::DW_AT_GNU_vector)?,
                        Some(AttributeValue::Flag(true))
                    )
                    && let [Some(count)] = dimensions.as_slice()
                    && element.size.and_then(|size| size.checked_mul(*count)) == Some(16)
                {
                    return Ok(Some(DebugType::neon_vector()));
                }
                for count in dimensions.into_iter().rev() {
                    element = element.array(count);
                }
                element
            }
            gimli::DW_TAG_unspecified_type => DebugType::named(
                &self.name(key)?.unwrap_or_else(|| "void".to_owned()),
                None,
                size,
            ),
            _ => return Ok(None),
        };
        Ok(Some(ty))
    }
}

fn intersect<'a>(
    range: &'a Range<u64>,
    scope: &'a [Range<u64>],
) -> impl Iterator<Item = Range<u64>> + 'a {
    scope.iter().filter_map(move |part| {
        let start = range.start.max(part.start);
        let end = range.end.min(part.end);
        (start < end).then_some(start..end)
    })
}
