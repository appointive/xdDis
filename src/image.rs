use crate::decode::{Disassembler, Instruction, InvalidInstruction};
use anyhow::{Context, Result, anyhow, bail, ensure};
use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
use object::{
    Architecture, BinaryFormat, FileKind, Object, ObjectKind, ObjectSection, ObjectSegment,
    ObjectSymbol, SectionFlags, SegmentFlags, SymbolKind, elf, macho, pe,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub use crate::architecture::Mode;

mod arm64_data;
mod ebpf;
mod elf_dynamic;
mod elf_imports;
mod elf_startup;
mod metadata;
mod pe_imports;

const MACHO_MODES: [Mode; 3] = [Mode::X64, Mode::X86, Mode::Arm64];

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    Elf,
    Pe,
    MachO,
    Raw,
}

#[derive(Debug, Serialize)]
pub struct Region<'a> {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub file_offset: Option<u64>,
    pub file_size: u64,
    pub executable: bool,
    #[serde(skip)]
    bytes: &'a [u8],
}

impl<'a> Region<'a> {
    pub fn file_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    fn code(&self, address: u64) -> Option<&'a [u8]> {
        let offset = usize::try_from(address.checked_sub(self.address)?).ok()?;
        self.bytes.get(offset..).filter(|bytes| !bytes.is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Symbol {
    pub address: u64,
    pub name: String,
    pub function: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Import {
    pub library: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<bool>,
}

impl Import {
    pub fn display_name(&self) -> String {
        self.version.as_ref().map_or_else(
            || self.name.clone(),
            |version| format!("{}@{version}", self.name),
        )
    }
}

#[derive(Debug, Serialize)]
pub struct RuntimeMain {
    pub address: u64,
    pub transfer: u64,
}

#[derive(Debug, Serialize)]
pub struct Image<'a> {
    pub format: Format,
    pub mode: Mode,
    /// The ELF image uses the reduced RISC-V integer calling convention.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub riscv_ilp32e: bool,
    pub base: u64,
    pub entry: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_main: Option<RuntimeMain>,
    regions: Vec<Region<'a>>,
    symbols: Vec<Symbol>,
    #[serde(skip)]
    exports: Vec<Symbol>,
    pub imports: Vec<Import>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub import_slots: BTreeMap<u64, Import>,
    pub unwind_starts: Vec<u64>,
    pub function_starts: Vec<u64>,
    pub warnings: Vec<String>,
    #[serde(skip)]
    pub(crate) arm64_code_pointers: BTreeMap<u64, u64>,
    #[serde(skip)]
    readonly_ranges: Vec<std::ops::Range<u64>>,
    #[serde(skip)]
    code_regions: Vec<usize>,
    #[serde(skip)]
    ebpf_relocations: Option<ebpf::Relocations>,
}

impl<'a> Image<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        Self::parse_as(bytes, None)
    }

    pub fn parse_as(bytes: &'a [u8], preferred: Option<Mode>) -> Result<Self> {
        let (slice, slice_offset) = native_slice(bytes, preferred.map(Mode::object_architecture))?;
        let file = object::File::parse(slice).context("invalid binary image")?;
        let format = match file.format() {
            BinaryFormat::Elf => Format::Elf,
            BinaryFormat::Pe => Format::Pe,
            BinaryFormat::MachO => Format::MachO,
            other => bail!("unsupported binary format: {other:?}"),
        };
        let architecture = file.architecture();
        let mode = Mode::from_object(architecture)
            .with_context(|| format!("unsupported architecture: {architecture:?}"))?;
        ensure!(
            preferred.is_none_or(|preferred| preferred == mode),
            "file architecture is {}, expected {}",
            mode.label(),
            preferred.unwrap_or(mode).label()
        );
        ensure!(file.is_little_endian(), "expected a little-endian image");
        if matches!(format, Format::Elf)
            && mode == Mode::Ebpf
            && file.kind() == ObjectKind::Relocatable
        {
            return ebpf::read(&file);
        }
        ensure!(
            !matches!(file.kind(), ObjectKind::Relocatable | ObjectKind::Core),
            "expected a linked binary image, found {:?}",
            file.kind()
        );

        let base = match format {
            Format::Elf => file
                .segments()
                .map(|segment| segment.address())
                .min()
                .unwrap_or(0),
            Format::MachO => file
                .segments()
                .find(|segment| segment.name().ok().flatten() == Some("__TEXT"))
                .map_or(0, |segment| segment.address()),
            _ => file.relative_address_base(),
        };
        let entry = match (format, file.entry()) {
            (Format::Pe, address) => (address != base).then_some(address),
            (_, 0) => None,
            // LC_MAIN supplies an offset relative to __TEXT.
            (Format::MachO, offset) => Some(
                base.checked_add(offset)
                    .context("Mach-O entry address overflows")?,
            ),
            (_, address) => Some(address),
        };

        let mut image = Self {
            format,
            mode,
            riscv_ilp32e: mode == Mode::RiscV32
                && matches!(file.flags(), object::FileFlags::Elf { e_flags, .. }
                    if e_flags & elf::EF_RISCV_RVE != 0),
            base,
            entry: None,
            runtime_main: None,
            regions: read_regions(&file, slice_offset)?,
            symbols: Vec::new(),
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
        image.entry = entry.filter(|&address| image.code_at(address).is_some());
        image.load_metadata(&file);
        if mode == Mode::Arm64 || mode.is_riscv() {
            let readonly = match &file {
                object::File::Elf32(file) => Ok(elf_dynamic::readonly_ranges(file)),
                object::File::Elf64(file) => Ok(elf_dynamic::readonly_ranges(file)),
                object::File::Pe64(file) if mode == Mode::Arm64 => {
                    arm64_data::pe_readonly(file, image.base)
                }
                object::File::MachO64(file) if mode == Mode::Arm64 => {
                    arm64_data::macho_readonly(file)
                }
                _ => Ok(Vec::new()),
            };
            match readonly {
                Ok(ranges) => image.readonly_ranges = ranges,
                Err(error) => image.warnings.push(format!(
                    "could not validate {} read-only data: {error}",
                    mode.label()
                )),
            }
        }
        image.runtime_main = match &file {
            object::File::Elf32(file) if mode.is_riscv() => elf_startup::find_main(&image, file),
            object::File::Elf64(file) => elf_startup::find_main(&image, file),
            _ => None,
        };
        if let object::File::Elf64(file) = &file {
            if image.mode == Mode::Arm64 {
                match elf_dynamic::arm64_code_pointers(&image, file) {
                    Ok(pointers) => image.arm64_code_pointers = pointers,
                    Err(error) => image
                        .warnings
                        .push(format!("could not read AArch64 code pointers: {error}")),
                }
            }
        }
        image.read_platform_starts(&file);
        Ok(image)
    }

    pub fn universal_modes(bytes: &[u8]) -> Result<Vec<Mode>> {
        match FileKind::parse(bytes)? {
            FileKind::MachOFat32 => Ok(mach_modes(MachOFatFile32::parse(bytes)?.arches())),
            FileKind::MachOFat64 => Ok(mach_modes(MachOFatFile64::parse(bytes)?.arches())),
            _ => Ok(Vec::new()),
        }
    }

    pub fn raw(bytes: &'a [u8], mode: Mode, base: u64) -> Result<Self> {
        ensure!(!bytes.is_empty(), "raw input is empty");
        ensure!(
            base % mode.instruction_alignment() == 0,
            "{} instructions require {}-byte alignment",
            mode.label(),
            mode.instruction_alignment()
        );
        let size = bytes.len() as u64;
        let mut image = Self {
            format: Format::Raw,
            mode,
            riscv_ilp32e: false,
            base,
            entry: Some(base),
            runtime_main: None,
            regions: vec![Region {
                name: ".raw".into(),
                address: base,
                size,
                file_offset: Some(0),
                file_size: size,
                executable: true,
                bytes,
            }],
            symbols: Vec::new(),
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
        Ok(image)
    }

    fn index_code(&mut self) -> Result<()> {
        self.regions.sort_by_key(|region| region.address);
        let mut previous_end = 0;
        for (index, region) in self.regions.iter().enumerate() {
            if !region.executable || region.bytes.is_empty() {
                continue;
            }
            let end = region
                .address
                .checked_add(region.file_size)
                .with_context(|| {
                    format!(
                        "executable region {} overflows the address space",
                        region.name
                    )
                })?;
            ensure!(
                self.mode.bitness() != 32 || end <= 1u64 << 32,
                "executable region {} exceeds the 32-bit address space",
                region.name
            );
            ensure!(
                region.address >= previous_end,
                "overlapping executable region {}",
                region.name
            );
            self.code_regions.push(index);
            previous_end = end;
        }
        Ok(())
    }

    fn load_metadata(&mut self, file: &object::File<'a>) {
        let sectionless = match file {
            object::File::Elf32(file) if file.elf_section_table().is_empty() => {
                Some(elf_dynamic::read(self, file))
            }
            object::File::Elf64(file) if file.elf_section_table().is_empty() => {
                Some(elf_dynamic::read(self, file))
            }
            _ => None,
        };
        if let Some(result) = sectionless {
            if let Err(error) = result {
                self.warnings
                    .push(format!("could not read ELF dynamic symbols: {error}"));
            }
            return;
        }
        for symbol in file.symbols().chain(file.dynamic_symbols()) {
            if !symbol.is_definition()
                || !matches!(symbol.kind(), SymbolKind::Text | SymbolKind::Data)
            {
                continue;
            }
            if let Ok(name) = symbol.name_bytes() {
                if !name.is_empty() {
                    self.symbols.push(Symbol {
                        address: symbol.address(),
                        name: lossy_name(name),
                        function: symbol.kind() == SymbolKind::Text,
                    });
                }
            }
        }
        match file.exports() {
            Ok(exports) => {
                for export in exports {
                    let symbol = Symbol {
                        address: export.address(),
                        name: lossy_name(export.name()),
                        function: self.code_at(export.address()).is_some(),
                    };
                    self.symbols.push(symbol.clone());
                    self.exports.push(symbol);
                }
                self.exports.sort_unstable();
                self.exports.dedup();
            }
            Err(error) => self
                .warnings
                .push(format!("could not read exports: {error}")),
        }
        self.symbols.sort_unstable();
        self.symbols.dedup();

        let imports = match file {
            object::File::Pe32(file) => pe_imports::read(self, file),
            object::File::Pe64(file) => pe_imports::read(self, file),
            object::File::Elf32(file) if self.mode.is_riscv() => elf_imports::read(self, file),
            object::File::Elf64(file)
                if matches!(self.mode, Mode::X64 | Mode::Arm64) || self.mode.is_riscv() =>
            {
                elf_imports::read(self, file)
            }
            _ => file
                .imports()
                .map(|imports| {
                    let names = imports
                        .into_iter()
                        .map(|import| Import {
                            library: lossy_name(import.library()),
                            name: lossy_name(import.name()),
                            version: None,
                            function: None,
                        })
                        .collect();
                    (names, BTreeMap::new())
                })
                .map_err(Into::into),
        };
        match imports {
            Ok((mut names, slots)) => {
                names.sort_unstable();
                names.dedup();
                self.imports = names;
                self.import_slots = slots;
            }
            Err(error) => self
                .warnings
                .push(format!("could not read imports: {error}")),
        }

        if let object::File::Pe64(file) = file {
            if let Some(directory) = file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
                match directory.data(file.data(), &file.section_table()) {
                    Ok(data) => self.read_pe_unwind(data),
                    Err(error) => self
                        .warnings
                        .push(format!("could not read PE exception directory: {error}")),
                }
            }
        }
    }

    fn read_pe_unwind(&mut self, data: &[u8]) {
        let row_size = match self.mode {
            Mode::X64 => 12,
            Mode::Arm64 => 8,
            _ => return,
        };
        let rows = data.chunks_exact(row_size);
        if !rows.remainder().is_empty() {
            self.warnings
                .push("incomplete row in PE exception directory".into());
        }
        let x64_rows: BTreeSet<_> = if self.mode == Mode::X64 {
            rows.clone().collect()
        } else {
            BTreeSet::new()
        };
        self.unwind_starts = rows
            .filter_map(|row| {
                let begin = u32::from_le_bytes(row[0..4].try_into().unwrap());
                if begin == 0 {
                    return None;
                }
                // The second ARM64 word describes unwind information, not an end RVA.
                if self.mode == Mode::X64
                    && begin >= u32::from_le_bytes(row[4..8].try_into().unwrap())
                {
                    return None;
                }
                if self.mode == Mode::X64 {
                    let unwind = u32::from_le_bytes(row[8..12].try_into().unwrap());
                    if self.pe_unwind_parent(unwind).is_some_and(|parent| {
                        let parent_begin = u32::from_le_bytes(parent[..4].try_into().unwrap());
                        let parent_end = u32::from_le_bytes(parent[4..8].try_into().unwrap());
                        parent_begin != 0
                            && parent_begin < begin
                            && parent_begin < parent_end
                            && x64_rows.contains(parent)
                            && self
                                .base
                                .checked_add(u64::from(parent_begin))
                                .is_some_and(|address| self.code_at(address).is_some())
                    }) {
                        return None;
                    }
                }
                let address = self.base.checked_add(u64::from(begin))?;
                self.code_at(address)
                    .filter(|_| address % self.mode.instruction_alignment() == 0)
                    .map(|_| address)
            })
            .collect();
        self.unwind_starts.sort_unstable();
        self.unwind_starts.dedup();
    }

    fn pe_unwind_parent(&self, unwind: u32) -> Option<&'a [u8]> {
        let address = self.base.checked_add(u64::from(unwind))?;
        let header = self.file_data_at(address, 4)?;
        // CHAININFO is exclusive of the handler flags. The embedded runtime
        // function follows the unwind codes, which are padded to an even count.
        if header[0] >> 3 != 4 || !matches!(header[0] & 7, 1 | 2) {
            return None;
        }
        let codes = (u64::from(header[2]) + 1) & !1;
        self.file_data_at(address.checked_add(4 + 2 * codes)?, 12)
    }

    pub fn code_at(&self, address: u64) -> Option<&'a [u8]> {
        let index = self
            .code_regions
            .partition_point(|&index| self.regions[index].address <= address);
        let &region = self.code_regions.get(index.checked_sub(1)?)?;
        self.regions[region].code(address)
    }

    /// Decode from this image and resolve any instruction relocation at the address.
    pub fn decode_at(
        &self,
        decoder: &mut Disassembler,
        address: u64,
    ) -> Result<Instruction, InvalidInstruction> {
        let bytes = self
            .code_at(address)
            .ok_or(InvalidInstruction { address })?;
        self.decode_instruction(decoder, bytes, address)
    }

    pub(crate) fn decode_instruction(
        &self,
        decoder: &mut Disassembler,
        bytes: &[u8],
        address: u64,
    ) -> Result<Instruction, InvalidInstruction> {
        if !decoder.supports_image(self.mode) {
            return Err(InvalidInstruction { address });
        }
        if let Some(instruction) = self
            .ebpf_relocations
            .as_ref()
            .and_then(|relocations| relocations.decode(bytes, address))
        {
            return Ok(instruction);
        }
        decoder.decode(bytes, address)
    }

    pub fn is_relocatable(&self) -> bool {
        self.ebpf_relocations.is_some()
    }

    pub(crate) fn file_data_at(&self, address: u64, size: usize) -> Option<&'a [u8]> {
        let end = address.checked_add(size as u64)?;
        let mut matches = self.regions.iter().filter(|region| {
            !region.bytes.is_empty()
                && region.address < end
                && region.address.saturating_add(region.bytes.len() as u64) > address
        });
        let region = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        region.code(address)?.get(..size)
    }

    pub(crate) fn readonly_data(&self, address: u64, size: usize) -> Option<&'a [u8]> {
        let end = address.checked_add(size as u64)?;
        self.readonly_ranges
            .iter()
            .any(|range| range.start <= address && end <= range.end)
            .then(|| self.file_data_at(address, size))
            .flatten()
    }

    fn file_data_from(&self, address: u64) -> Option<&'a [u8]> {
        let next_region = self
            .regions
            .partition_point(|region| region.address <= address);
        let (previous, next) = self.regions.split_at(next_region);
        let mut matches = previous.iter().filter_map(|region| region.code(address));
        let data = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        let end = next
            .iter()
            .find(|region| region.file_size != 0)
            .map_or(u64::MAX, |region| region.address);
        Some(&data[..(end - address).min(data.len() as u64) as usize])
    }

    pub fn regions(&self) -> &[Region<'a>] {
        &self.regions
    }

    pub fn symbols(&self) -> &[Symbol] {
        &self.symbols
    }

    pub fn exports(&self) -> &[Symbol] {
        &self.exports
    }

    pub(crate) fn add_debug_functions<'b>(
        &mut self,
        functions: impl Iterator<Item = (u64, &'b str)>,
    ) {
        for (address, name) in functions {
            if self.code_at(address).is_some() {
                self.symbols.push(Symbol {
                    address,
                    name: name.to_owned(),
                    function: true,
                });
            }
        }
        self.symbols.sort_unstable();
        self.symbols.dedup();
    }

    pub fn default_start(&self) -> Option<u64> {
        self.entry.or_else(|| {
            self.code_regions
                .first()
                .map(|&index| self.regions[index].address)
        })
    }

    pub fn resolve(&self, query: &str) -> Result<u64> {
        if let Some(hex) = query
            .strip_prefix("0x")
            .or_else(|| query.strip_prefix("0X"))
        {
            return u64::from_str_radix(hex, 16)
                .with_context(|| format!("invalid hexadecimal address {query:?}"));
        }
        if let Ok(address) = query.parse() {
            return Ok(address);
        }
        let mut matches = self.symbols.iter().filter(|symbol| symbol.name == query);
        let address = if let Some(symbol) = matches.next() {
            symbol.address
        } else if let ("main", Some(main)) = (query, &self.runtime_main) {
            return Ok(main.address);
        } else {
            return Err(anyhow!("unknown symbol {query:?}"));
        };
        ensure!(
            matches.all(|symbol| symbol.address == address),
            "ambiguous symbol {query:?}; use its address"
        );
        Ok(address)
    }

    pub fn symbols_at(&self, address: u64) -> impl Iterator<Item = &Symbol> {
        let start = self
            .symbols
            .partition_point(|symbol| symbol.address < address);
        self.symbols[start..]
            .iter()
            .take_while(move |symbol| symbol.address == address)
    }
}

pub(crate) fn native_slice(bytes: &[u8], preferred: Option<Architecture>) -> Result<(&[u8], u64)> {
    match FileKind::parse(bytes).context("unrecognized binary format")? {
        FileKind::MachOFat32 => {
            mach_slice(bytes, MachOFatFile32::parse(bytes)?.arches(), preferred)
        }
        FileKind::MachOFat64 => {
            mach_slice(bytes, MachOFatFile64::parse(bytes)?.arches(), preferred)
        }
        _ => Ok((bytes, 0)),
    }
}

fn mach_slice<'a>(
    bytes: &'a [u8],
    arches: &[impl FatArch],
    preferred: Option<Architecture>,
) -> Result<(&'a [u8], u64)> {
    let find = |architecture| {
        arches
            .iter()
            .find(|arch| arch.architecture() == architecture)
    };
    let arch = match preferred {
        Some(architecture) => find(architecture)
            .with_context(|| format!("Mach-O universal binary has no {architecture:?} slice"))?,
        None => MACHO_MODES
            .into_iter()
            .map(Mode::object_architecture)
            .find_map(find)
            .context("Mach-O universal binary has no supported slice")?,
    };
    Ok((arch.data(bytes)?, arch.file_range().0))
}

fn mach_modes(arches: &[impl FatArch]) -> Vec<Mode> {
    MACHO_MODES
        .into_iter()
        .filter(|mode| {
            arches
                .iter()
                .any(|arch| arch.architecture() == mode.object_architecture())
        })
        .collect()
}

fn read_regions<'a>(file: &object::File<'a>, slice_offset: u64) -> Result<Vec<Region<'a>>> {
    let mut regions = Vec::new();
    for section in file.sections() {
        let executable = match section.flags() {
            SectionFlags::Elf { sh_flags } => {
                if sh_flags & u64::from(elf::SHF_ALLOC) == 0 {
                    continue;
                }
                sh_flags & u64::from(elf::SHF_EXECINSTR) != 0
            }
            SectionFlags::Coff { characteristics } => {
                characteristics & pe::IMAGE_SCN_MEM_EXECUTE != 0
            }
            SectionFlags::MachO { flags } => {
                if section.segment_name().ok().flatten() == Some("__DWARF") {
                    continue;
                }
                flags & (macho::S_ATTR_PURE_INSTRUCTIONS | macho::S_ATTR_SOME_INSTRUCTIONS) != 0
            }
            _ => false,
        };
        regions.push(read_section_region(&section, slice_offset, executable)?);
    }

    if file.format() == BinaryFormat::Elf
        && !regions
            .iter()
            .any(|region| region.executable && region.file_size > 0)
    {
        regions.clear();
        for (index, segment) in file.segments().enumerate() {
            let SegmentFlags::Elf { p_flags } = segment.flags() else {
                continue;
            };
            let bytes = segment.data().context("invalid ELF load segment")?;
            let size = segment.size();
            let file_size = (bytes.len() as u64).min(size);
            regions.push(Region {
                name: format!("LOAD_{index}"),
                address: segment.address(),
                size,
                file_offset: Some(segment.file_range().0),
                file_size,
                executable: p_flags & elf::PF_X != 0,
                bytes: &bytes[..file_size as usize],
            });
        }
    }
    Ok(regions)
}

fn read_section_region<'a>(
    section: &impl ObjectSection<'a>,
    slice_offset: u64,
    executable: bool,
) -> Result<Region<'a>> {
    let name = section
        .name_bytes()
        .map(lossy_name)
        .unwrap_or_else(|_| format!("section_{}", section.index().0));
    let bytes = section
        .data()
        .with_context(|| format!("invalid file data for {name}"))?;
    let size = section.size();
    let file_size = (bytes.len() as u64).min(size);
    Ok(Region {
        name,
        address: section.address(),
        size,
        file_offset: section
            .file_range()
            .and_then(|(offset, _)| slice_offset.checked_add(offset)),
        file_size,
        executable,
        bytes: &bytes[..file_size as usize],
    })
}

fn lossy_name(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pe_x64_chained_unwind_fragments_are_not_function_seeds() {
        let parent: Vec<_> = [0x10_u32, 0x20, 0x60]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let child: Vec<_> = [0x20_u32, 0x30, 0x64]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let mut directory = parent.clone();
        directory.extend(child);
        let mut bytes = [0; 0x80];
        bytes[0x60] = 1;
        bytes[0x64] = 0x21; // Version 1 with UNW_FLAG_CHAININFO.
        bytes[0x66] = 1; // One unwind code and its alignment padding.
        bytes[0x6c..0x78].copy_from_slice(&parent);
        let mut image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
        image.read_pe_unwind(&directory);
        assert_eq!(image.unwind_starts, [0x1010]);

        bytes[0x74] ^= 4; // The embedded record no longer matches the directory.
        let mut image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
        image.read_pe_unwind(&directory);
        assert_eq!(image.unwind_starts, [0x1010, 0x1020]);
    }
}
