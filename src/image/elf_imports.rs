use super::{Image, Import, lossy_name};
use anyhow::Result;
use object::{
    Object, RelocationFlags, RelocationTarget, SymbolIndex, elf,
    read::elf::{ElfFile64, Sym},
};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

pub(super) fn read(
    image: &Image<'_>,
    file: &ElfFile64<'_>,
) -> Result<(Vec<Import>, BTreeMap<u64, Import>)> {
    let endian = file.endian();
    let symbols = file.elf_dynamic_symbol_table();
    let versions = file.elf_section_table().versions(endian, file.data())?;
    let mut imports = BTreeMap::new();
    for (index, symbol) in symbols.enumerate() {
        if !symbol.is_undefined(endian) {
            continue;
        }
        let name = symbol.name(endian, symbols.strings())?;
        if name.is_empty() {
            continue;
        }
        let version = match &versions {
            Some(table) => table.version(table.version_index(endian, index))?,
            None => None,
        };
        imports.insert(
            index.0,
            Import {
                name: lossy_name(name),
                library: version
                    .and_then(|version| version.file())
                    .map_or_else(String::new, lossy_name),
                version: version.map(|version| lossy_name(version.name())),
                function: match symbol.st_type() {
                    elf::STT_FUNC | elf::STT_GNU_IFUNC => Some(true),
                    elf::STT_OBJECT | elf::STT_TLS => Some(false),
                    _ => None,
                },
            },
        );
    }

    let mut slots = BTreeMap::new();
    let mut ambiguous = BTreeSet::new();
    if let Some(relocations) = file.dynamic_relocations() {
        for (address, relocation) in relocations {
            let RelocationFlags::Elf { r_type } = relocation.flags() else {
                continue;
            };
            if !matches!(r_type, elf::R_X86_64_JUMP_SLOT | elf::R_X86_64_GLOB_DAT)
                || relocation.addend() != 0
                || image.file_data_at(address, 8).is_none()
                || ambiguous.contains(&address)
            {
                continue;
            }
            let RelocationTarget::Symbol(SymbolIndex(index)) = relocation.target() else {
                continue;
            };
            let (Some(import), Ok(symbol)) =
                (imports.get(&index), symbols.symbol(SymbolIndex(index)))
            else {
                continue;
            };
            if !matches!(
                symbol.st_type(),
                elf::STT_NOTYPE | elf::STT_OBJECT | elf::STT_FUNC | elf::STT_GNU_IFUNC
            ) {
                continue;
            }
            let mut import = import.clone();
            // JUMP_SLOT identifies a function even if the assembler omitted STT_FUNC.
            if r_type == elf::R_X86_64_JUMP_SLOT {
                if import.function == Some(false) {
                    continue;
                }
                import.function = Some(true);
            }
            match slots.entry(address) {
                Entry::Vacant(slot) => {
                    slot.insert(import);
                }
                Entry::Occupied(slot) if slot.get() != &import => {
                    slot.remove();
                    ambiguous.insert(address);
                }
                Entry::Occupied(_) => {}
            }
        }
    }
    Ok((imports.into_values().collect(), slots))
}
