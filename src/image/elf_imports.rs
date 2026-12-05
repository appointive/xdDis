use super::{Image, Import, Mode, lossy_name};
use anyhow::Result;
use object::{
    Endianness, Object, RelocationFlags, RelocationTarget, SymbolIndex, elf,
    read::elf::{ElfFile, FileHeader, Sym},
};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

pub(super) fn read<Elf: FileHeader<Endian = Endianness>>(
    image: &Image<'_>,
    file: &ElfFile<'_, Elf>,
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
            import(
                name,
                version.and_then(|version| version.file()),
                version.map(|version| version.name()),
                symbol.st_type(),
            ),
        );
    }

    let mut slots = Slots::default();
    if let Some(relocations) = file.dynamic_relocations() {
        for (address, relocation) in relocations {
            let RelocationFlags::Elf { r_type } = relocation.flags() else {
                continue;
            };
            if relocation.addend() != 0 {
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
            slots.insert(image, address, r_type, symbol.st_type(), import);
        }
    }
    Ok((imports.into_values().collect(), slots.entries))
}

pub(super) fn import(
    name: &[u8],
    library: Option<&[u8]>,
    version: Option<&[u8]>,
    symbol_type: u8,
) -> Import {
    Import {
        name: lossy_name(name),
        library: library.map_or_else(String::new, lossy_name),
        version: version.map(lossy_name),
        function: match symbol_type {
            elf::STT_FUNC | elf::STT_GNU_IFUNC => Some(true),
            elf::STT_OBJECT | elf::STT_TLS => Some(false),
            _ => None,
        },
    }
}

#[derive(Default)]
pub(super) struct Slots {
    pub entries: BTreeMap<u64, Import>,
    ambiguous: BTreeSet<u64>,
}

impl Slots {
    pub fn insert(
        &mut self,
        image: &Image<'_>,
        address: u64,
        kind: u32,
        symbol_type: u8,
        import: &Import,
    ) {
        let (jump_slot, glob_dat) = match image.mode {
            Mode::X64 => (elf::R_X86_64_JUMP_SLOT, elf::R_X86_64_GLOB_DAT),
            Mode::Arm64 => (elf::R_AARCH64_JUMP_SLOT, elf::R_AARCH64_GLOB_DAT),
            Mode::RiscV32 => (elf::R_RISCV_JUMP_SLOT, elf::R_RISCV_32),
            Mode::RiscV64 => (elf::R_RISCV_JUMP_SLOT, elf::R_RISCV_64),
            _ => return,
        };
        if (kind != jump_slot && kind != glob_dat)
            || !matches!(
                symbol_type,
                elf::STT_NOTYPE | elf::STT_OBJECT | elf::STT_FUNC | elf::STT_GNU_IFUNC
            )
            || self.ambiguous.contains(&address)
            || image
                .file_data_at(address, image.mode.bitness() as usize / 8)
                .is_none()
        {
            return;
        }
        let mut import = import.clone();
        // JUMP_SLOT identifies a function even if the assembler omitted STT_FUNC.
        if kind == jump_slot {
            if import.function == Some(false) {
                return;
            }
            import.function = Some(true);
        }
        match self.entries.entry(address) {
            Entry::Vacant(slot) => {
                slot.insert(import);
            }
            Entry::Occupied(slot) if slot.get() != &import => {
                slot.remove();
                self.ambiguous.insert(address);
            }
            Entry::Occupied(_) => {}
        }
    }
}
