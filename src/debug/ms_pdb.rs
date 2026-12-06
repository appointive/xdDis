use super::records::{RecordField, RecordLayout, RecordTypes};
use super::{DebugEntry, DebugFunction, DebugLocation, DebugType, DebugVariable, Storage, integer};
use crate::decode::x86::Register;
use anyhow::{Result, ensure};
use object::Architecture;
use pdb::{FallibleIterator, SymbolData, TypeData, TypeIndex};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;

// CodeView records absent from pdb's typed SymbolData parser.
const FRAMEPROC: u16 = 0x1012;
const BPREL32: u16 = 0x110b;
const DEFRANGE_REGISTER: u16 = 0x1141;
const DEFRANGE_FRAME_REL: u16 = 0x1142;
const DEFRANGE_FRAME_REL_FULL: u16 = 0x1144;
const DEFRANGE_REGISTER_REL: u16 = 0x1145;
const CLASS_RECORDS: [u16; 5] = [0x1004, 0x1005, 0x1504, 0x1505, 0x1609];

type RecordKey<'a> = (u8, bool, &'a [u8]);

fn record_key<'a>(class: &pdb::ClassType<'a>) -> RecordKey<'a> {
    let name = class.unique_name.unwrap_or(class.name);
    (
        class.kind as u8,
        class.unique_name.is_some(),
        name.as_bytes(),
    )
}

pub(super) fn read(
    path: &Path,
    architecture: Architecture,
    base: u64,
    codeview: object::CodeView<'_>,
) -> Result<BTreeMap<u64, DebugEntry>> {
    let mut pdb = pdb::PDB::open(std::fs::File::open(path)?)?;
    let info = pdb.pdb_information()?;
    let dbi = pdb.debug_information()?;
    ensure!(
        info.guid.to_bytes_le() == codeview.guid()
            && dbi
                .age()
                .map_or(info.age >= codeview.age(), |age| age == codeview.age()),
        "PDB GUID or age does not match the executable"
    );
    let map = pdb.address_map()?;
    let types = pdb.type_information()?;
    let mut finder = types.finder();
    let mut entries = types.iter();
    let mut record_definitions = BTreeMap::new();
    while let Some(entry) = entries.next()? {
        finder.update(&entries);
        if super::records::supports_layouts(architecture)
            && CLASS_RECORDS.contains(&entry.raw_kind())
            && let Ok(TypeData::Class(class)) = entry.parse()
            && !class.properties.forward_reference()
            && class.fields.is_some()
        {
            record_definitions
                .entry(record_key(&class))
                .and_modify(|defined| *defined = None)
                .or_insert(Some(entry.index()));
        }
    }
    let ids = pdb.id_information().ok();
    let id_finder = if let Some(ids) = &ids {
        let mut finder = ids.finder();
        let mut entries = ids.iter();
        while entries.next()?.is_some() {
            finder.update(&entries);
        }
        Some(finder)
    } else {
        None
    };
    let reader = Reader {
        base,
        map: &map,
        architecture,
        types: &finder,
        ids: id_finder.as_ref(),
        record_definitions,
        records: RefCell::default(),
    };
    let mut modules = dbi.modules()?;
    let mut functions = BTreeMap::new();
    while let Some(module) = modules.next()? {
        let Some(module) = pdb.module_info(&module)? else {
            continue;
        };
        reader.functions(module.symbols()?, &mut functions)?;
    }
    Ok(functions)
}

struct Reader<'a, 'm, 't, 'i> {
    base: u64,
    map: &'a pdb::AddressMap<'m>,
    architecture: Architecture,
    types: &'a pdb::TypeFinder<'t>,
    ids: Option<&'a pdb::IdFinder<'i>>,
    record_definitions: BTreeMap<RecordKey<'t>, Option<TypeIndex>>,
    records: RefCell<BTreeMap<TypeIndex, Option<Arc<RecordLayout>>>>,
}

struct Procedure {
    function: DebugFunction,
    end: u32,
    range: Range<u64>,
    body: Range<u64>,
    scopes: Vec<(u32, Range<u64>)>,
    frames: Frame,
    pending: Option<(bool, usize)>,
    legacy: Vec<DebugVariable>,
    signature: Signature,
}

#[derive(Default)]
struct Signature {
    result: Option<DebugType>,
    arguments: Vec<Option<DebugType>>,
    variadic: bool,
    known: bool,
    default_calling_convention: bool,
}

#[derive(Default)]
struct Frame {
    size: i64,
    locals: Option<Register>,
    params: Option<Register>,
}

impl Reader<'_, '_, '_, '_> {
    fn functions(
        &self,
        mut symbols: pdb::SymbolIter<'_>,
        output: &mut BTreeMap<u64, DebugEntry>,
    ) -> Result<()> {
        let mut procedure: Option<Procedure> = None;
        let mut skip_inline = None;
        while let Some(symbol) = symbols.next()? {
            let index = symbol.index().0;
            if procedure.as_ref().is_some_and(|proc| index >= proc.end) {
                self.finish(procedure.take().unwrap(), output);
                skip_inline = None;
            }
            if let Some(end) = skip_inline {
                if index < end {
                    continue;
                }
                skip_inline = None;
            }
            let parsed = symbol.parse().ok();
            if let Some(SymbolData::Procedure(record)) = parsed {
                if let Some(old) = procedure.take() {
                    self.finish(old, output);
                }
                let Some(range) = self.range(record.offset, record.len) else {
                    continue;
                };
                let start = range
                    .start
                    .saturating_add(u64::from(record.dbg_start_offset))
                    .min(range.end);
                let signature = self.signature(record.type_index, symbol.raw_kind());
                let name = record.name.to_string().into_owned();
                procedure = Some(Procedure {
                    function: DebugFunction {
                        name,
                        return_type: signature.result.clone(),
                        parameters: Vec::new(),
                        locals: Vec::new(),
                        variadic: signature.variadic,
                        parameters_known: signature.known,
                    },
                    end: record.end.0,
                    body: start..range.end,
                    range,
                    scopes: Vec::new(),
                    frames: Frame::default(),
                    pending: None,
                    legacy: Vec::new(),
                    signature,
                });
                continue;
            }
            let Some(proc) = &mut procedure else { continue };
            while proc.scopes.last().is_some_and(|(end, _)| index >= *end) {
                proc.scopes.pop();
            }
            let raw = symbol.raw_bytes().get(2..).unwrap_or_default();
            let kind = symbol.raw_kind();
            if kind == FRAMEPROC {
                let flags = u32_at(raw, 22).unwrap_or_default();
                proc.frames = Frame {
                    size: i64::from(u32_at(raw, 0).unwrap_or_default()),
                    locals: self.frame_register((flags >> 14) & 3),
                    params: self.frame_register((flags >> 16) & 3),
                };
                continue;
            }
            let scope = proc
                .scopes
                .last()
                .map_or_else(|| proc.body.clone(), |(_, range)| range.clone());
            if matches!(
                kind,
                DEFRANGE_REGISTER
                    | DEFRANGE_FRAME_REL
                    | DEFRANGE_FRAME_REL_FULL
                    | DEFRANGE_REGISTER_REL
            ) {
                if let Some((parameter, index)) = proc.pending {
                    let locations = self.location_record(kind, raw, proc, parameter, &scope);
                    let list = if parameter {
                        &mut proc.function.parameters
                    } else {
                        &mut proc.function.locals
                    };
                    list[index].locations.extend(locations);
                }
                continue;
            }
            proc.pending = None;
            match parsed {
                Some(SymbolData::Local(local))
                    if !local.flags.compgenx && !local.flags.isretvalue =>
                {
                    let list = if local.flags.isparam {
                        &mut proc.function.parameters
                    } else {
                        &mut proc.function.locals
                    };
                    proc.pending = Some((local.flags.isparam, list.len()));
                    list.push(DebugVariable {
                        name: local.name.to_string().into_owned(),
                        value_type: self.ty(local.type_index, 0),
                        locations: Vec::new(),
                    });
                }
                Some(SymbolData::RegisterRelative(local)) => {
                    if let Some(register) = self.register(local.register.0) {
                        proc.legacy.push(self.legacy(
                            local.name.to_string().into_owned(),
                            local.type_index,
                            Storage::Relative(register, i64::from(local.offset)),
                            scope,
                        ));
                    } else {
                        proc.function.locals.push(DebugVariable {
                            name: local.name.to_string().into_owned(),
                            value_type: self.ty(local.type_index, 0),
                            locations: Vec::new(),
                        });
                    }
                }
                Some(SymbolData::RegisterVariable(local)) => {
                    let locations = self
                        .register(local.register.0)
                        .into_iter()
                        .map(|register| DebugLocation {
                            storage: Storage::Register(register),
                            range: scope.clone(),
                        })
                        .collect();
                    proc.function.locals.push(DebugVariable {
                        name: local.name.to_string().into_owned(),
                        value_type: self.ty(local.type_index, 0),
                        locations,
                    });
                }
                Some(SymbolData::Block(block)) => {
                    if let Some(range) = self.range(block.offset, block.len) {
                        proc.scopes.push((block.end.0, range));
                    }
                }
                Some(SymbolData::InlineSite(site)) => skip_inline = Some(site.end.0),
                _ if kind == BPREL32 && raw.len() >= 9 && self.has_x86_registers() => {
                    let bp = if self.architecture == Architecture::X86_64 {
                        Register::RBP
                    } else {
                        Register::EBP
                    };
                    let offset = i64::from(i32_at(raw, 0).unwrap());
                    let ty = TypeIndex(u32_at(raw, 4).unwrap());
                    let name = raw[8..].split(|byte| *byte == 0).next().unwrap();
                    proc.legacy.push(self.legacy(
                        String::from_utf8_lossy(name).into_owned(),
                        ty,
                        Storage::Relative(bp, offset),
                        scope,
                    ));
                }
                _ => {}
            }
        }
        if let Some(proc) = procedure {
            self.finish(proc, output);
        }
        Ok(())
    }

    fn legacy(
        &self,
        name: String,
        ty: TypeIndex,
        storage: Storage,
        range: Range<u64>,
    ) -> DebugVariable {
        DebugVariable {
            name,
            value_type: self.ty(ty, 0),
            locations: vec![DebugLocation { storage, range }],
        }
    }

    fn finish(&self, mut proc: Procedure, output: &mut BTreeMap<u64, DebugEntry>) {
        let x64 = self.architecture == Architecture::X86_64;
        let mut legacy_parameters = BTreeMap::new();
        for variable in proc.legacy {
            let candidate = match variable.locations.first().map(|location| location.storage) {
                Some(Storage::Relative(Register::RSP, offset)) if x64 => offset
                    .checked_sub(proc.frames.size + 8)
                    .filter(|offset| *offset >= 0 && offset % 8 == 0)
                    .map(|offset| offset / 8),
                Some(Storage::Relative(Register::EBP, offset)) if !x64 => offset
                    .checked_sub(8)
                    .filter(|offset| *offset >= 0 && offset % 4 == 0)
                    .map(|offset| offset / 4),
                Some(Storage::Relative(Register::ESP, offset)) if !x64 => offset
                    .checked_sub(proc.frames.size + 4)
                    .filter(|offset| *offset >= 0 && offset % 4 == 0)
                    .map(|offset| offset / 4),
                _ => None,
            };
            if let Some(index) = candidate.and_then(|index| usize::try_from(index).ok()) {
                if index < proc.signature.arguments.len() && proc.function.parameters.is_empty() {
                    match legacy_parameters.entry(index) {
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            entry.insert(variable);
                            continue;
                        }
                        std::collections::btree_map::Entry::Occupied(_) => {}
                    }
                }
            }
            proc.function.locals.push(variable);
        }
        for (index, ty) in proc.signature.arguments.into_iter().enumerate() {
            if let Some(parameter) = proc.function.parameters.get_mut(index) {
                if parameter.value_type.is_none() {
                    parameter.value_type = ty;
                }
            } else {
                proc.function
                    .parameters
                    .push(legacy_parameters.remove(&index).unwrap_or(DebugVariable {
                        name: String::new(),
                        value_type: ty,
                        locations: Vec::new(),
                    }));
            }
        }
        let score = |function: &DebugFunction| function.parameters.len() + function.locals.len();
        if output
            .get(&proc.range.start)
            .is_none_or(|other| score(&other.function) < score(&proc.function))
        {
            output.insert(
                proc.range.start,
                DebugEntry {
                    function: proc.function,
                    default_calling_convention: proc.signature.default_calling_convention,
                },
            );
        }
    }

    fn location_record(
        &self,
        kind: u16,
        data: &[u8],
        proc: &Procedure,
        parameter: bool,
        scope: &Range<u64>,
    ) -> Vec<DebugLocation> {
        let frame = if parameter {
            proc.frames.params
        } else {
            proc.frames.locals
        };
        let storage = match kind {
            DEFRANGE_REGISTER => u16_at(data, 0)
                .and_then(|reg| self.register(reg))
                .map(Storage::Register),
            DEFRANGE_FRAME_REL | DEFRANGE_FRAME_REL_FULL => frame
                .zip(i32_at(data, 0))
                .map(|(reg, offset)| Storage::Relative(reg, i64::from(offset))),
            DEFRANGE_REGISTER_REL if u16_at(data, 2) == Some(0) => u16_at(data, 0)
                .and_then(|reg| self.register(reg))
                .zip(i32_at(data, 4))
                .map(|(reg, offset)| Storage::Relative(reg, i64::from(offset))),
            _ => None,
        };
        let Some(storage) = storage else {
            return Vec::new();
        };
        if kind == DEFRANGE_FRAME_REL_FULL {
            return vec![DebugLocation {
                storage,
                range: scope.clone(),
            }];
        }
        let header = if kind == DEFRANGE_REGISTER_REL { 8 } else { 4 };
        let Some(data) = data.get(header..) else {
            return Vec::new();
        };
        let (Some(offset), Some(section), Some(size)) =
            (u32_at(data, 0), u16_at(data, 4), u16_at(data, 6))
        else {
            return Vec::new();
        };
        let Some(range) = self.range(
            pdb::PdbInternalSectionOffset { section, offset },
            u32::from(size),
        ) else {
            return Vec::new();
        };
        let mut ranges = Vec::new();
        let mut cursor = range.start;
        let clipped = |range: Range<u64>| {
            let begin = range.start.max(scope.start);
            let end = range.end.min(scope.end);
            (begin < end).then_some(DebugLocation {
                storage,
                range: begin..end,
            })
        };
        for gap in data[8..].chunks_exact(4) {
            let start = range
                .start
                .saturating_add(u64::from(u16_at(gap, 0).unwrap()))
                .min(range.end);
            let end = start
                .saturating_add(u64::from(u16_at(gap, 2).unwrap()))
                .min(range.end);
            if let Some(location) = clipped(cursor..start) {
                ranges.push(location);
            }
            cursor = cursor.max(end);
        }
        if let Some(location) = clipped(cursor..range.end) {
            ranges.push(location);
        }
        ranges
    }

    fn range(&self, offset: pdb::PdbInternalSectionOffset, length: u32) -> Option<Range<u64>> {
        let rva = offset.to_rva(self.map)?.0;
        let begin = self.base.checked_add(u64::from(rva))?;
        let end = begin.checked_add(u64::from(length))?;
        (begin < end).then_some(begin..end)
    }

    fn has_x86_registers(&self) -> bool {
        matches!(self.architecture, Architecture::I386 | Architecture::X86_64)
    }

    fn frame_register(&self, number: u32) -> Option<Register> {
        use Register::*;
        match (self.architecture, number) {
            (Architecture::X86_64, 1) => Some(RSP),
            (Architecture::X86_64, 2) => Some(RBP),
            (Architecture::X86_64, 3) => Some(R13),
            (Architecture::I386, 1) => Some(ESP),
            (Architecture::I386, 2) => Some(EBP),
            (Architecture::I386, 3) => Some(EBX),
            _ => Option::None,
        }
    }

    fn register(&self, number: u16) -> Option<Register> {
        use Register::*;
        if !self.has_x86_registers() {
            return Option::None;
        }
        let legacy = [EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI];
        if (17..=24).contains(&number) {
            return Some(legacy[usize::from(number - 17)]);
        }
        if self.architecture != Architecture::X86_64 {
            return Option::None;
        }
        let x64 = [
            RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP, R8, R9, R10, R11, R12, R13, R14, R15,
        ];
        match number {
            328..=343 => Some(x64[usize::from(number - 328)]),
            344..=367 => Some(x64[8 + usize::from((number - 344) % 8)]),
            _ => Option::None,
        }
    }

    fn signature(&self, index: TypeIndex, kind: u16) -> Signature {
        let index = if matches!(kind, 0x1146 | 0x1147) {
            match self
                .ids
                .and_then(|ids| ids.find(pdb::IdIndex(index.0)).ok())
                .and_then(|id| id.parse().ok())
            {
                Some(pdb::IdData::Function(function)) => function.function_type,
                Some(pdb::IdData::MemberFunction(function)) => function.function_type,
                _ => return Signature::default(),
            }
        } else {
            index
        };
        self.function_type(index, 0).unwrap_or_default()
    }

    fn function_type(&self, index: TypeIndex, depth: usize) -> Option<Signature> {
        let (result, argument_list, this, convention) =
            match self.types.find(index).ok()?.parse().ok()? {
                TypeData::Procedure(proc) => (
                    proc.return_type,
                    proc.argument_list,
                    None,
                    proc.attributes.calling_convention(),
                ),
                TypeData::MemberFunction(proc) => (
                    Some(proc.return_type),
                    proc.argument_list,
                    proc.this_pointer_type,
                    proc.attributes.calling_convention(),
                ),
                _ => return None,
            };
        let TypeData::ArgumentList(arguments) =
            self.types.find(argument_list).ok()?.parse().ok()?
        else {
            return None;
        };
        let variadic = arguments.arguments.last() == Some(&TypeIndex(0));
        let arguments = this
            .into_iter()
            .chain(arguments.arguments.into_iter().filter(|index| index.0 != 0))
            .map(|index| self.ty(index, depth + 1))
            .collect();
        let result = if let Some(index) = result {
            self.ty(index, depth + 1)
        } else {
            Some(DebugType::named("void", None, Some(0)))
        };
        Some(Signature {
            result,
            arguments,
            variadic,
            known: true,
            // CodeView CV_CALL_NEAR_C covers ordinary Windows x64 scalar calls.
            default_calling_convention: convention == 0,
        })
    }

    fn ty(&self, index: TypeIndex, depth: usize) -> Option<DebugType> {
        self.type_with_layout(index, depth, RecordTypes::All)
    }

    fn type_with_layout(
        &self,
        index: TypeIndex,
        depth: usize,
        records: RecordTypes,
    ) -> Option<DebugType> {
        if depth >= 24 {
            return None;
        }
        let nested = |index| self.type_with_layout(index, depth + 1, records);
        let ty = match self.types.find(index).ok()?.parse().ok()? {
            TypeData::Primitive(primitive) => primitive_type(primitive)?,
            TypeData::Pointer(pointer) => {
                let mode = pointer.attributes.pointer_mode();
                let operator = match mode {
                    pdb::PointerMode::LValueReference => "&",
                    pdb::PointerMode::RValueReference => "&&",
                    _ => "*",
                };
                let member_pointer = matches!(
                    mode,
                    pdb::PointerMode::Member | pdb::PointerMode::MemberFunction
                );
                let target_records = if member_pointer {
                    RecordTypes::NamesOnly
                } else {
                    records.pointee()
                };
                let size = u64::from(pointer.attributes.size());
                let mut ty = self
                    .type_with_layout(pointer.underlying_type, depth + 1, target_records)?
                    .pointer(
                        if size == 0 {
                            self.architecture
                                .address_size()
                                .map_or(4, |size| u64::from(size.bytes()))
                        } else {
                            size
                        },
                        operator,
                    );
                if member_pointer {
                    ty.pointee_size = None;
                    ty.scalar_pointee = None;
                }
                if pointer.attributes.is_const() {
                    ty = ty.qualified("const");
                }
                if pointer.attributes.is_volatile() {
                    ty = ty.qualified("volatile");
                }
                ty
            }
            TypeData::Modifier(modifier) => {
                let mut ty = nested(modifier.underlying_type)?;
                if modifier.constant {
                    ty = ty.qualified("const");
                }
                if modifier.volatile {
                    ty = ty.qualified("volatile");
                }
                ty
            }
            TypeData::Class(class) => {
                let kind = match class.kind {
                    pdb::ClassKind::Class => "class",
                    pdb::ClassKind::Interface => "interface",
                    _ => "struct",
                };
                let mut ty = DebugType::named(
                    &format!("{kind} {}", class.name),
                    None,
                    (class.size > 0).then_some(class.size),
                );
                if super::records::supports_layouts(self.architecture)
                    && records != RecordTypes::NamesOnly
                {
                    ty.record_layout = self.record_layout(index, class, depth);
                    ty.size = ty
                        .record_layout
                        .as_ref()
                        .map(|layout| layout.size)
                        .or(ty.size);
                }
                ty
            }
            TypeData::Union(union) => DebugType::named(
                &format!("union {}", union.name),
                None,
                (union.size > 0).then_some(union.size),
            ),
            TypeData::Enumeration(enumeration) => {
                let ty = nested(enumeration.underlying_type);
                DebugType::named(
                    &format!("enum {}", enumeration.name),
                    ty.as_ref().and_then(|ty| ty.representation),
                    ty.and_then(|ty| ty.size),
                )
            }
            TypeData::Array(array) => {
                let mut element = nested(array.element_type)?;
                let mut previous = element.size;
                let mut dimensions = Vec::new();
                for bytes in array.dimensions.into_iter().map(u64::from) {
                    dimensions.push(
                        previous
                            .filter(|&size| size != 0 && bytes % size == 0)
                            .map(|size| bytes / size),
                    );
                    previous = Some(bytes);
                }
                for count in dimensions {
                    element = element.array(count);
                }
                element
            }
            TypeData::Procedure(_) | TypeData::MemberFunction(_) => {
                let signature = self.function_type(index, depth + 1)?;
                let result = signature.result?;
                let mut arguments: Vec<_> = signature
                    .arguments
                    .into_iter()
                    .map(|arg| arg.map_or("?".to_owned(), |arg| arg.name()))
                    .collect();
                if signature.variadic {
                    arguments.push("...".to_owned());
                }
                if arguments.is_empty() {
                    arguments.push("void".to_owned());
                }
                DebugType {
                    declarator: result
                        .declarator
                        .replace('$', &format!("$({})", arguments.join(", "))),
                    ..DebugType::named("", None, None)
                }
            }
            _ => return None,
        };
        Some(ty)
    }

    fn record_layout(
        &self,
        index: TypeIndex,
        class: pdb::ClassType<'_>,
        depth: usize,
    ) -> Option<Arc<RecordLayout>> {
        let (index, class) = if class.properties.forward_reference() {
            let index = (*self.record_definitions.get(&record_key(&class))?)?;
            let TypeData::Class(definition) = self.types.find(index).ok()?.parse().ok()? else {
                return None;
            };
            (index, definition)
        } else {
            (index, class)
        };
        if let Some(layout) = self.records.borrow().get(&index) {
            return layout.clone();
        }
        self.records.borrow_mut().insert(index, None);
        let layout = self
            .record_fields(class.fields?, depth)
            .and_then(|fields| RecordLayout::new(class.size, fields));
        self.records.borrow_mut().insert(index, layout.clone());
        layout
    }

    fn record_fields(&self, mut index: TypeIndex, depth: usize) -> Option<Vec<RecordField>> {
        let mut fields = Vec::new();
        let mut visited = BTreeSet::new();
        while visited.insert(index) {
            let TypeData::FieldList(list) = self.types.find(index).ok()?.parse().ok()? else {
                return None;
            };
            for entry in list.fields {
                let TypeData::Member(member) = entry else {
                    continue;
                };
                let name = member.name.to_string().into_owned();
                if let Some(TypeData::Bitfield(field)) = self
                    .types
                    .find(member.field_type)
                    .ok()
                    .and_then(|ty| ty.parse().ok())
                {
                    let Some(ty) = self.type_with_layout(
                        field.underlying_type,
                        depth + 1,
                        RecordTypes::Embedded,
                    ) else {
                        continue;
                    };
                    let Some(offset) = member
                        .offset
                        .checked_mul(8)
                        .and_then(|offset| offset.checked_add(u64::from(field.position)))
                    else {
                        continue;
                    };
                    if ty
                        .size
                        .and_then(|size| size.checked_mul(8))
                        .is_some_and(|bits| {
                            u64::from(field.position) + u64::from(field.length) <= bits
                        })
                    {
                        fields.extend(RecordField::bitfield(
                            name,
                            offset,
                            u64::from(field.length),
                            &ty,
                        ));
                    }
                } else if let Some(ty) =
                    self.type_with_layout(member.field_type, depth + 1, RecordTypes::Embedded)
                {
                    fields.extend(RecordField::new(name, member.offset, &ty));
                }
            }
            let Some(next) = list.continuation else {
                return Some(fields);
            };
            index = next;
        }
        None
    }
}

fn primitive_type(primitive: pdb::PrimitiveType) -> Option<DebugType> {
    use pdb::PrimitiveKind::*;
    let (name, size, sign) = match primitive.kind {
        Void => ("void", 0, None),
        Char | I8 => ("signed char", 1, Some(true)),
        RChar => ("char", 1, Some(true)),
        UChar | U8 => ("unsigned char", 1, Some(false)),
        WChar => ("wchar_t", 2, Some(false)),
        RChar16 => ("char16_t", 2, Some(false)),
        RChar32 => ("char32_t", 4, Some(false)),
        Short | I16 => ("short", 2, Some(true)),
        UShort | U16 => ("unsigned short", 2, Some(false)),
        Long => ("long", 4, Some(true)),
        ULong => ("unsigned long", 4, Some(false)),
        I32 => ("int", 4, Some(true)),
        U32 => ("unsigned int", 4, Some(false)),
        Quad | I64 => ("long long", 8, Some(true)),
        UQuad | U64 => ("unsigned long long", 8, Some(false)),
        Octa | I128 => ("__int128", 16, None),
        UOcta | U128 => ("unsigned __int128", 16, None),
        F16 => ("_Float16", 2, None),
        F32 | F32PP => ("float", 4, None),
        F64 => ("double", 8, None),
        F80 => ("long double", 10, None),
        F128 => ("__float128", 16, None),
        Bool8 => ("bool", 1, Some(false)),
        Bool16 => ("bool", 2, Some(false)),
        Bool32 => ("bool", 4, Some(false)),
        Bool64 => ("bool", 8, Some(false)),
        HRESULT => ("HRESULT", 4, Some(true)),
        _ => return None,
    };
    let mut ty = DebugType::named(name, sign.and_then(|sign| integer(size, sign)), Some(size));
    ty.is_bool = matches!(primitive.kind, Bool8 | Bool16 | Bool32 | Bool64);
    ty.float_bits = match primitive.kind {
        F16 => Some(16),
        F32 | F32PP => Some(32),
        F64 => Some(64),
        _ => None,
    };
    let size = match primitive.indirection {
        Some(pdb::Indirection::Near16) => 2,
        Some(pdb::Indirection::Far16 | pdb::Indirection::Huge16 | pdb::Indirection::Near32) => 4,
        Some(pdb::Indirection::Far32) => 6,
        Some(pdb::Indirection::Near64) => 8,
        Some(pdb::Indirection::Near128) => 16,
        None => return Some(ty),
    };
    Some(ty.pointer(size, "*"))
}

fn u16_at(bytes: &[u8], index: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(index..index + 2)?.try_into().ok()?,
    ))
}

fn u32_at(bytes: &[u8], index: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(index..index + 4)?.try_into().ok()?,
    ))
}

fn i32_at(bytes: &[u8], index: usize) -> Option<i32> {
    Some(i32::from_le_bytes(
        bytes.get(index..index + 4)?.try_into().ok()?,
    ))
}
