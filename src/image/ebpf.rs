use super::{Format, Image, Import, Mode, Region, Symbol, lossy_name, read_section_region};
use crate::decode::{Flow, Instruction};
use anyhow::{Context, Result, ensure};
use object::{
    Object, ObjectSection, ObjectSymbol, Relocation, RelocationFlags, RelocationTarget,
    SectionFlags, SymbolKind, elf,
};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

const SLOT: u64 = 8;
const BASE: u64 = 0x1000;

type Sections = BTreeMap<usize, Section>;

struct Section {
    address: u64,
    size: u64,
    code_size: u64,
    name: String,
}

#[derive(Debug, Default)]
pub(super) struct Relocations(BTreeMap<u64, Operand>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Call,
    LoadAddress,
}

#[derive(Debug)]
struct Operand {
    kind: Kind,
    address: Option<u64>,
    name: Option<String>,
}

impl Operand {
    fn unresolved(kind: Kind) -> Self {
        Self {
            kind,
            address: None,
            name: None,
        }
    }
}

impl Relocations {
    pub(super) fn decode(&self, bytes: &[u8], address: u64) -> Option<Instruction> {
        let operand = self.0.get(&address)?;
        let bytes = instruction_bytes(bytes, bytes.len() as u64, 0, operand.kind)?;
        let label = match (operand.address, operand.name.as_deref()) {
            (Some(address), Some(name)) => format!("{address:#x} <{}>", name.escape_debug()),
            (Some(address), None) => format!("{address:#x}"),
            (None, Some(name)) => format!("{} <unresolved>", name.escape_debug()),
            (None, None) => "<unresolved relocation>".into(),
        };
        let (text, flow, memory_target) = match operand.kind {
            Kind::Call => (
                format!("call {label}"),
                Flow::Call {
                    target: operand.address,
                },
                None,
            ),
            Kind::LoadAddress => {
                let destination = bytes[1] & 15;
                let hint = crate::decode::ebpf_lddw_hint(bytes[1] >> 4)?;
                (
                    format!("lddw r{destination}, {hint}{label}"),
                    Flow::Next,
                    operand.address,
                )
            }
        };
        // Keep the original file bytes so listings and saved checkpoints match the object.
        Some(Instruction {
            address,
            bytes: bytes.to_vec(),
            text,
            flow,
            memory_target,
        })
    }
}

pub(super) fn read<'a>(file: &object::File<'a>) -> Result<Image<'a>> {
    let (regions, sections) = layout(file)?;
    let mut image = Image {
        format: Format::Elf,
        mode: Mode::Ebpf,
        riscv_ilp32e: false,
        base: regions.first().map_or(BASE, |region| region.address),
        entry: None,
        runtime_main: None,
        regions,
        symbols: symbols(file, &sections),
        exports: Vec::new(),
        imports: Vec::new(),
        import_slots: BTreeMap::new(),
        unwind_starts: Vec::new(),
        function_starts: Vec::new(),
        warnings: Vec::new(),
        arm64_code_pointers: BTreeMap::new(),
        readonly_ranges: Vec::new(),
        code_regions: Vec::new(),
        ebpf_relocations: None,
    };
    image.index_code()?;
    ensure!(
        image.default_start().is_some(),
        "eBPF object has no file-backed executable sections"
    );
    read_relocations(file, &sections, &mut image)?;
    Ok(image)
}

fn layout<'a>(file: &object::File<'a>) -> Result<(Vec<Region<'a>>, Sections)> {
    let mut regions = Vec::new();
    let mut sections = Sections::new();
    let mut cursor = BASE;
    for section in file.sections() {
        let SectionFlags::Elf { sh_flags } = section.flags() else {
            continue;
        };
        let code = sh_flags & u64::from(elf::SHF_EXECINSTR) != 0;
        if !code && sh_flags & u64::from(elf::SHF_ALLOC) == 0 {
            continue;
        }
        let mut region = read_section_region(&section, 0, code)?;
        if region.size == 0 {
            continue;
        }
        let align = section.align().max(SLOT);
        ensure!(
            align.is_power_of_two(),
            "invalid alignment for {}",
            region.name
        );
        let mask = align - 1;
        let address = cursor
            .checked_add(mask)
            .context("eBPF section addresses overflow")?
            & !mask;
        // A gap separates sections so linear decoding cannot fall into another section.
        cursor = address
            .checked_add(region.size)
            .and_then(|end| end.checked_add(SLOT))
            .context("eBPF section addresses overflow")?;
        region.address = address;
        sections.insert(
            section.index().0,
            Section {
                address,
                size: region.size,
                code_size: if code { region.file_size } else { 0 },
                name: region.name.clone(),
            },
        );
        regions.push(region);
    }
    Ok((regions, sections))
}

fn symbols(file: &object::File<'_>, sections: &Sections) -> Vec<Symbol> {
    let mut symbols: Vec<_> = file
        .symbols()
        .filter_map(|symbol| {
            let section = sections.get(&symbol.section_index()?.0)?;
            let offset = symbol.address();
            let function = symbol.kind() == SymbolKind::Text
                && offset % SLOT == 0
                && offset < section.code_size;
            if !(function || symbol.kind() == SymbolKind::Data && offset < section.size) {
                return None;
            }
            let name = symbol.name_bytes().ok().filter(|name| !name.is_empty())?;
            Some(Symbol {
                address: section.address + offset,
                name: lossy_name(name),
                function,
            })
        })
        .collect();
    symbols.sort_unstable();
    symbols.dedup();
    symbols
}

fn read_relocations(
    file: &object::File<'_>,
    sections: &Sections,
    image: &mut Image<'_>,
) -> Result<()> {
    let mut relocations = Relocations::default();
    let mut invalid = 0;
    let mut unsupported = 0;
    for section in file.sections() {
        let Some(mapped) = sections
            .get(&section.index().0)
            .filter(|section| section.code_size > 0)
        else {
            continue;
        };
        let code = section.data()?;
        for (offset, relocation) in section.relocations() {
            let kind = match relocation.flags() {
                RelocationFlags::Elf {
                    r_type: elf::R_BPF_64_32,
                } => Kind::Call,
                RelocationFlags::Elf {
                    r_type: elf::R_BPF_64_64,
                } => Kind::LoadAddress,
                RelocationFlags::Elf {
                    r_type: elf::R_BPF_NONE,
                } => continue,
                _ => {
                    unsupported += 1;
                    continue;
                }
            };
            let Some(bytes) = instruction_bytes(code, mapped.code_size, offset, kind) else {
                invalid += 1;
                continue;
            };
            let address = mapped.address + offset;
            match relocations.0.entry(address) {
                Entry::Vacant(slot) => {
                    let operand = resolve(file, sections, image, kind, bytes, relocation);
                    invalid += usize::from(operand.is_none());
                    slot.insert(operand.unwrap_or_else(|| Operand::unresolved(kind)));
                }
                Entry::Occupied(mut slot) => {
                    invalid += 1;
                    slot.insert(Operand::unresolved(kind));
                }
            }
        }
    }
    if invalid != 0 {
        image.warnings.push(format!(
            "could not resolve {invalid} invalid eBPF code relocations"
        ));
    }
    if unsupported != 0 {
        image.warnings.push(format!(
            "ignored {unsupported} unsupported eBPF code relocations"
        ));
    }
    let externals: BTreeSet<_> = relocations
        .0
        .values()
        .filter(|operand| operand.address.is_none())
        .filter_map(|operand| operand.name.clone())
        .collect();
    image.imports = externals
        .into_iter()
        .map(|name| Import {
            library: String::new(),
            name,
            version: None,
            function: None,
        })
        .collect();
    image.ebpf_relocations = Some(relocations);
    Ok(())
}

fn instruction_bytes(code: &[u8], code_size: u64, offset: u64, kind: Kind) -> Option<&[u8]> {
    let size = match kind {
        Kind::Call => SLOT,
        Kind::LoadAddress => SLOT * 2,
    };
    if offset % SLOT != 0 || offset.checked_add(size)? > code_size {
        return None;
    }
    let bytes = code.get(offset as usize..(offset + size) as usize)?;
    match (kind, bytes) {
        (Kind::Call, [0x85, 0x10 | 0x20, 0, 0, ..]) => Some(bytes),
        (Kind::LoadAddress, [0x18, registers, 0, 0, _, _, _, _, 0, 0, 0, 0, ..])
            if registers & 15 <= 9 && crate::decode::ebpf_lddw_hint(registers >> 4).is_some() =>
        {
            Some(bytes)
        }
        _ => None,
    }
}

fn resolve(
    file: &object::File<'_>,
    sections: &Sections,
    image: &Image<'_>,
    kind: Kind,
    bytes: &[u8],
    relocation: Relocation,
) -> Option<Operand> {
    let (section, symbol_offset, section_symbol, name) = match relocation.target() {
        RelocationTarget::Symbol(index) => {
            let symbol = file.symbol_by_index(index).ok()?;
            let name = symbol
                .name_bytes()
                .ok()
                .filter(|name| !name.is_empty())
                .map(lossy_name);
            if symbol.is_undefined() {
                let name = name?;
                return Some(Operand {
                    kind,
                    address: None,
                    name: Some(name),
                });
            }
            (
                symbol.section_index()?,
                symbol.address(),
                symbol.kind() == SymbolKind::Section,
                name,
            )
        }
        RelocationTarget::Section(index) => (index, 0, true, None),
        _ => return None,
    };

    let section = sections.get(&section.0)?;
    let addend = if relocation.has_implicit_addend() {
        let immediate = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
        match kind {
            // REL calls use slot indexes relative to the next instruction.
            Kind::Call => (i64::from(immediate as i32) + 1) * SLOT as i64,
            Kind::LoadAddress if section_symbol => i64::from(immediate),
            Kind::LoadAddress => i64::from(immediate as i32),
        }
    } else {
        relocation.addend()
    };
    let offset = symbol_offset.checked_add_signed(addend)?;
    if offset >= section.size
        || (kind == Kind::Call && (offset >= section.code_size || offset % SLOT != 0))
    {
        return None;
    }
    let address = section.address + offset;
    let name = image
        .symbols_at(address)
        .find(|symbol| kind != Kind::Call || symbol.function)
        .map(|symbol| symbol.name.clone())
        .unwrap_or_else(|| match name.filter(|_| !section_symbol) {
            Some(name) if addend == 0 => name,
            Some(name) => {
                let sign = if addend < 0 { '-' } else { '+' };
                format!("{name}{sign}{:#x}", addend.unsigned_abs())
            }
            None if offset == 0 => section.name.clone(),
            None => format!("{}+{offset:#x}", section.name),
        });
    Some(Operand {
        kind,
        address: Some(address),
        name: Some(name),
    })
}
