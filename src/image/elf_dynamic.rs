use super::{Image, Mode, Symbol, elf_imports, lossy_name};
use anyhow::{Context, Result, bail, ensure};
use object::{
    Endianness, StringTable, elf,
    endian::U32,
    pod::{Pod, from_bytes, slice_from_all_bytes, slice_from_bytes},
    read::elf::{Dyn, ElfFile, ElfFile64, FileHeader, ProgramHeader, Rel, Rela, Sym},
};
use std::collections::{BTreeMap, btree_map::Entry};
use std::mem::size_of;
use std::ops::Range;

const TABLE_ADDRESSES: &[u32] = &[
    elf::DT_HASH,
    elf::DT_GNU_HASH,
    elf::DT_STRTAB,
    elf::DT_SYMTAB,
    elf::DT_RELA,
    elf::DT_REL,
    DT_RELR,
    elf::DT_JMPREL,
    elf::DT_VERSYM,
    elf::DT_VERNEED,
    elf::DT_VERDEF,
    elf::DT_INIT_ARRAY,
    elf::DT_FINI_ARRAY,
    elf::DT_PREINIT_ARRAY,
    elf::DT_PLTGOT,
];

// Standard ELF dynamic tags absent from the current object crate's constants.
const DT_RELRSZ: u32 = 35;
const DT_RELR: u32 = 36;
const DT_RELRENT: u32 = 37;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Version<'a> {
    library: &'a [u8],
    name: &'a [u8],
}

pub(super) fn read<'a, Elf: FileHeader<Endian = Endianness>>(
    image: &mut Image<'a>,
    file: &ElfFile<'a, Elf>,
) -> Result<()> {
    let endian = file.endian();
    let Some(tables) = Tables::read(file)? else {
        return Ok(());
    };
    if tables.get(elf::DT_SYMTAB).is_none() {
        return Ok(());
    }
    let count = tables.symbol_count::<Elf>(image)?;
    ensure!(
        tables.get(elf::DT_SYMENT) == Some(size_of::<Elf::Sym>() as u64),
        "invalid DT_SYMENT"
    );
    let symbols = tables.array::<Elf::Sym>(image, elf::DT_SYMTAB, count)?;
    let strings = tables.sized_bytes(image, elf::DT_STRTAB, tables.require(elf::DT_STRSZ)?)?;
    let strings = StringTable::new(strings, 0, strings.len() as u64);

    let (version_indices, versions) = match tables.import_versions(image, count, strings) {
        Ok(versions) => versions,
        Err(error) => {
            image.warnings.push(format!(
                "could not read ELF dynamic symbol versions: {error}"
            ));
            (&[][..], BTreeMap::new())
        }
    };
    let mut exports = Vec::new();
    let mut imports = BTreeMap::new();
    let mut invalid_names = false;
    for (index, symbol) in symbols.iter().enumerate().skip(1) {
        let name = match symbol.name(endian, strings) {
            Ok([]) => continue,
            Ok(name) => name,
            Err(_) => {
                invalid_names = true;
                continue;
            }
        };
        let symbol_type = symbol.st_type();
        if symbol.is_undefined(endian) {
            let version = version_indices
                .get(index)
                .and_then(|entry| versions.get(&(entry.0.get(endian) & elf::VERSYM_VERSION)));
            imports.insert(
                index,
                (
                    symbol_type,
                    elf_imports::import(
                        name,
                        version.map(|version| version.library),
                        version.map(|version| version.name),
                        symbol_type,
                    ),
                ),
            );
        } else if symbol.is_definition(endian)
            || (symbol_type == elf::STT_GNU_IFUNC && symbol.st_shndx(endian) < elf::SHN_LORESERVE)
        {
            let address = symbol.st_value(endian).into();
            exports.push(Symbol {
                name: lossy_name(name),
                address,
                function: matches!(
                    symbol_type,
                    elf::STT_FUNC | elf::STT_GNU_IFUNC | elf::STT_NOTYPE
                ) && image.code_at(address).is_some(),
            });
        }
    }

    if (matches!(image.mode, Mode::X64 | Mode::Arm64) && Elf::is_type_64_sized())
        || image.mode.is_riscv()
    {
        let mut slots = elf_imports::Slots::default();
        for (address, size) in RELOCATIONS
            .into_iter()
            .filter(|&(address, size)| address != elf::DT_REL && tables.get(size).unwrap_or(0) != 0)
        {
            match tables.relocation_type(address).and_then(|kind| {
                ensure!(kind == elf::DT_RELA, "invalid ELF DT_PLTREL");
                tables.relocations::<Elf::Rela>(image, address, size, elf::DT_RELAENT)
            }) {
                Ok(relocations) => {
                    for relocation in relocations {
                        if Into::<i64>::into(relocation.r_addend(endian)) != 0 {
                            continue;
                        }
                        let index = relocation.r_sym(endian, false) as usize;
                        if let Some((symbol_type, import)) = imports.get(&index) {
                            slots.insert(
                                image,
                                relocation.r_offset(endian).into(),
                                relocation.r_type(endian, false),
                                *symbol_type,
                                import,
                            );
                        }
                    }
                }
                Err(error) => image
                    .warnings
                    .push(format!("could not read ELF dynamic relocations: {error}")),
            }
        }
        image.import_slots = slots.entries;
    }
    if invalid_names {
        image
            .warnings
            .push("invalid ELF dynamic symbol name".into());
    }
    exports.sort_unstable();
    exports.dedup();
    image.symbols.clone_from(&exports);
    image.exports = exports;
    image.imports = imports.into_values().map(|(_, import)| import).collect();
    image.imports.sort_unstable();
    image.imports.dedup();
    Ok(())
}

pub(super) fn arm64_code_pointers(
    image: &Image<'_>,
    file: &ElfFile64<'_>,
) -> Result<BTreeMap<u64, u64>> {
    let Some(tables) = Tables::read(file)? else {
        return Ok(BTreeMap::new());
    };
    if tables.get(elf::DT_RELSZ).unwrap_or(0) != 0 {
        return Ok(BTreeMap::new());
    }
    let endian = file.endian();
    let immutable: Vec<_> = file
        .elf_program_headers()
        .iter()
        .filter_map(|segment| {
            let flags = segment.p_flags(endian);
            let kind = segment.p_type(endian);
            if kind != elf::PT_GNU_RELRO
                && !(kind == elf::PT_LOAD && flags & (elf::PF_W | elf::PF_X) == 0)
            {
                return None;
            }
            let start = segment.p_vaddr(endian);
            let size = segment.p_filesz(endian).min(segment.p_memsz(endian));
            Some(start..start.checked_add(size)?)
        })
        .collect();
    if immutable.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut pointers = BTreeMap::new();
    let mut insert = |slot: u64, target: Option<u64>| {
        let Some(end) = slot.checked_add(8) else {
            return;
        };
        if slot % 8 != 0
            || !immutable
                .iter()
                .any(|range| range.start <= slot && end <= range.end)
        {
            return;
        }
        let target = target.filter(|&target| {
            target != 0
                && target % 4 == 0
                && image.code_at(target).is_some()
                && image.file_data_at(slot, 8).is_some()
        });
        match pointers.entry(slot) {
            Entry::Vacant(entry) => {
                entry.insert(target);
            }
            Entry::Occupied(mut entry) => {
                entry.insert(None);
            }
        }
    };
    for row in tables
        .rela_tables::<elf::Rela64<_>>(image)?
        .into_iter()
        .flatten()
    {
        let target = (row.r_type(endian, false) == elf::R_AARCH64_RELATIVE
            && row.r_sym(endian, false) == 0)
            .then(|| row.r_addend(endian) as u64);
        insert(row.r_offset(endian), target);
    }
    tables.visit_packed_relative(image, |base, mut bits| {
        while bits != 0 {
            let slot = base + u64::from(bits.trailing_zeros()) * 8;
            bits &= bits - 1;
            if immutable.iter().any(|range| range.contains(&slot)) {
                let target = image
                    .file_data_at(slot, 8)
                    .map(|bytes| u64::from_le_bytes(bytes.try_into().unwrap()));
                insert(slot, target);
            }
        }
        Ok(())
    })?;
    Ok(pointers
        .into_iter()
        .filter_map(|(slot, target)| target.map(|target| (slot, target)))
        .collect())
}

pub(super) fn readonly_ranges<Elf: FileHeader<Endian = Endianness>>(
    file: &ElfFile<'_, Elf>,
) -> Vec<std::ops::Range<u64>> {
    let Ok(tables) = Tables::read(file) else {
        return Vec::new();
    };
    if tables.is_some_and(|tables| {
        tables.get(elf::DT_TEXTREL).is_some()
            || tables.get(elf::DT_FLAGS).unwrap_or(0) & u64::from(elf::DF_TEXTREL) != 0
    }) {
        return Vec::new();
    }
    let endian = file.endian();
    file.elf_program_headers()
        .iter()
        .filter_map(|segment| {
            let flags = segment.p_flags(endian);
            if segment.p_type(endian) != elf::PT_LOAD
                || flags & (elf::PF_R | elf::PF_W) != elf::PF_R
            {
                return None;
            }
            let start: u64 = segment.p_vaddr(endian).into();
            let file_size: u64 = segment.p_filesz(endian).into();
            let size = file_size.min(segment.p_memsz(endian).into());
            Some(start..start.checked_add(size)?)
        })
        .collect()
}

pub(super) fn relocated_code_pointer<Elf: FileHeader<Endian = Endianness>>(
    image: &Image<'_>,
    file: &ElfFile<'_, Elf>,
    slot: u64,
) -> Result<Option<u64>> {
    let Some(bytes) = image.file_data_at(slot, image.mode.bitness() as usize / 8) else {
        return Ok(None);
    };
    let Some(tables) = Tables::read(file)? else {
        return Ok(None);
    };
    // The supported ABIs use RELA for ordinary dynamic relocations.
    if tables.get(elf::DT_RELSZ).unwrap_or(0) != 0 {
        return Ok(None);
    }
    let kind = match image.mode {
        Mode::Arm64 => elf::R_AARCH64_RELATIVE,
        Mode::X64 => elf::R_X86_64_RELATIVE,
        Mode::RiscV32 | Mode::RiscV64 => elf::R_RISCV_RELATIVE,
        _ => return Ok(None),
    };
    let mut explicit = None;
    for row in tables
        .rela_tables::<Elf::Rela>(image)?
        .into_iter()
        .flatten()
        .filter(|row| Into::<u64>::into(row.r_offset(tables.endian)) == slot)
    {
        if explicit.is_some()
            || row.r_type(tables.endian, false) != kind
            || row.r_sym(tables.endian, false) != 0
        {
            return Ok(None);
        }
        let addend: i64 = row.r_addend(tables.endian).into();
        explicit = Some(image.mode.wrap_address(addend as u64));
    }
    let packed = tables.has_packed_relative_at(image, slot)?;
    match (explicit, packed) {
        (Some(address), false) => Ok(Some(address)),
        (None, true) => Ok(Some(elf_word(bytes))),
        _ => Ok(None),
    }
}

fn elf_word(bytes: &[u8]) -> u64 {
    let mut word = [0; 8];
    word[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(word)
}

struct Tables {
    values: BTreeMap<u32, u64>,
    endian: Endianness,
}

const RELOCATIONS: [(u32, u32); 3] = [
    (elf::DT_RELA, elf::DT_RELASZ),
    (elf::DT_REL, elf::DT_RELSZ),
    (elf::DT_JMPREL, elf::DT_PLTRELSZ),
];

impl Tables {
    fn read<Elf: FileHeader<Endian = Endianness>>(file: &ElfFile<'_, Elf>) -> Result<Option<Self>> {
        let endian = file.endian();
        let mut segments = file
            .elf_program_headers()
            .iter()
            .filter(|segment| segment.p_type(endian) == elf::PT_DYNAMIC);
        let Some(segment) = segments.next() else {
            return Ok(None);
        };
        ensure!(segments.next().is_none(), "multiple PT_DYNAMIC segments");
        let entries = segment
            .dynamic(endian, file.data())?
            .context("missing PT_DYNAMIC entries")?;
        Self::new(entries, endian).map(Some)
    }

    fn new<D: Dyn<Endian = Endianness>>(entries: &[D], endian: Endianness) -> Result<Self> {
        let mut values = BTreeMap::new();
        for entry in entries {
            let Some(tag) = entry.tag32(endian) else {
                continue;
            };
            if tag == elf::DT_NULL {
                return Ok(Self { values, endian });
            }
            if TABLE_ADDRESSES.contains(&tag)
                || matches!(
                    tag,
                    elf::DT_STRSZ
                        | elf::DT_SYMENT
                        | elf::DT_RELASZ
                        | elf::DT_RELAENT
                        | elf::DT_RELSZ
                        | elf::DT_RELENT
                        | elf::DT_PLTRELSZ
                        | elf::DT_PLTREL
                        | elf::DT_VERNEEDNUM
                        | DT_RELRSZ
                        | DT_RELRENT
                        | elf::DT_TEXTREL
                        | elf::DT_FLAGS
                )
            {
                let value = entry.d_val(endian).into();
                if let Some(previous) = values.insert(tag, value) {
                    ensure!(previous == value, "conflicting ELF dynamic tag {tag:#x}");
                }
            }
        }
        bail!("missing DT_NULL terminator")
    }

    fn get(&self, tag: u32) -> Option<u64> {
        self.values.get(&tag).copied()
    }

    fn require(&self, tag: u32) -> Result<u64> {
        self.get(tag)
            .with_context(|| format!("missing ELF dynamic tag {tag:#x}"))
    }

    fn mapped_bytes<'a>(&self, image: &Image<'a>, tag: u32) -> Result<&'a [u8]> {
        let address = self.require(tag)?;
        // The sectionless image's regions are PT_LOAD mappings. Never read
        // across ambiguous mappings or into a zero-filled segment tail.
        image
            .file_data_from(address)
            .with_context(|| format!("unmapped or ambiguous ELF dynamic address {address:#x}"))
    }

    fn bytes<'a>(&self, image: &Image<'a>, tag: u32) -> Result<&'a [u8]> {
        let address = self.require(tag)?;
        let data = self.mapped_bytes(image, tag)?;
        let max_size = TABLE_ADDRESSES
            .iter()
            .filter_map(|&tag| self.get(tag).and_then(|next| next.checked_sub(address)))
            .filter(|&distance| distance != 0)
            .min()
            .unwrap_or(u64::MAX);
        Ok(&data[..max_size.min(data.len() as u64) as usize])
    }

    fn sized_bytes<'a>(&self, image: &Image<'a>, tag: u32, size: u64) -> Result<&'a [u8]> {
        self.mapped_bytes(image, tag)?
            .get(..usize::try_from(size)?)
            .with_context(|| format!("truncated ELF dynamic table {tag:#x}"))
    }

    fn array<'a, T: Pod>(&self, image: &Image<'a>, tag: u32, count: usize) -> Result<&'a [T]> {
        slice_from_bytes(self.bytes(image, tag)?, count)
            .map(|(array, _)| array)
            .map_err(|_| anyhow::anyhow!("invalid ELF dynamic table {tag:#x}"))
    }

    fn symbol_count<Elf: FileHeader<Endian = Endianness>>(
        &self,
        image: &Image<'_>,
    ) -> Result<usize> {
        if self.get(elf::DT_HASH).is_some() {
            let data = self.bytes(image, elf::DT_HASH)?;
            let (header, tail) = from_bytes::<elf::HashHeader<_>>(data)
                .map_err(|_| anyhow::anyhow!("invalid DT_HASH header"))?;
            let count = header.chain_count.get(self.endian) as usize;
            let buckets = header.bucket_count.get(self.endian) as usize;
            ensure!(
                buckets > 0
                    && buckets <= tail.len() / 4
                    && count <= tail.len() / 4 - buckets
                    && count > 0,
                "invalid DT_HASH table size"
            );
            return Ok(count);
        }
        let data = self.bytes(image, elf::DT_GNU_HASH)?;
        let (header, tail) = from_bytes::<elf::GnuHashHeader<_>>(data)
            .map_err(|_| anyhow::anyhow!("invalid DT_GNU_HASH header"))?;
        let first = header.symbol_base.get(self.endian) as usize;
        let words = header.bloom_count.get(self.endian) as usize;
        let word_size = size_of::<Elf::Word>();
        ensure!(
            words.is_power_of_two() && header.bucket_count.get(self.endian) != 0,
            "invalid DT_GNU_HASH dimensions"
        );
        let tail = words
            .checked_mul(word_size)
            .and_then(|offset| tail.get(offset..))
            .context("invalid DT_GNU_HASH bloom size")?;
        let (buckets, chains) =
            slice_from_bytes::<U32<_>>(tail, header.bucket_count.get(self.endian) as usize)
                .map_err(|_| anyhow::anyhow!("invalid DT_GNU_HASH bucket count"))?;
        // GNU hash sorts hashed symbols by bucket. The highest nonempty bucket
        // starts the final chain. Its low-bit terminator gives the final index.
        let Some(last) = buckets
            .iter()
            .map(|bucket| bucket.get(self.endian) as usize)
            .filter(|&index| index != 0)
            .max()
        else {
            // GNU ld may set the symbol base to 1 in an empty hash even
            // when the binary has imports. Relocations prove how far to read.
            return self
                .referenced_symbol_count::<Elf>(image)
                .map(|count| count.max(first));
        };
        let chain_offset = last.checked_sub(first).context("invalid GNU hash bucket")?;
        let chains = slice_from_all_bytes::<U32<_>>(chains)
            .map_err(|_| anyhow::anyhow!("invalid DT_GNU_HASH chains"))?;
        let chain_len = chains
            .get(chain_offset..)
            .and_then(|chain| chain.iter().position(|hash| hash.get(self.endian) & 1 != 0))
            .context("unterminated DT_GNU_HASH chain")?;
        last.checked_add(chain_len + 1)
            .context("GNU symbol count overflows")
    }

    fn referenced_symbol_count<Elf: FileHeader<Endian = Endianness>>(
        &self,
        image: &Image<'_>,
    ) -> Result<usize> {
        let mut last = 0;
        for (address, size) in RELOCATIONS {
            if self.get(size).unwrap_or(0) == 0 {
                continue;
            }
            let candidate = match self.relocation_type(address)? {
                elf::DT_RELA => self
                    .relocations::<Elf::Rela>(image, address, size, elf::DT_RELAENT)?
                    .iter()
                    .map(|entry| entry.r_sym(self.endian, false))
                    .max(),
                elf::DT_REL => self
                    .relocations::<Elf::Rel>(image, address, size, elf::DT_RELENT)?
                    .iter()
                    .map(|entry| entry.r_sym(self.endian))
                    .max(),
                _ => bail!("invalid DT_PLTREL"),
            };
            last = last.max(candidate.unwrap_or(0));
        }
        (last as usize)
            .checked_add(1)
            .context("ELF symbol count overflows")
    }

    fn import_versions<'a>(
        &self,
        image: &Image<'a>,
        count: usize,
        strings: StringTable<'a>,
    ) -> Result<(&'a [elf::Versym<Endianness>], BTreeMap<u16, Version<'a>>)> {
        if self.get(elf::DT_VERNEED).is_none() {
            return Ok((&[], BTreeMap::new()));
        }
        let indices = self.array(image, elf::DT_VERSYM, count)?;
        let mut bytes = self.bytes(image, elf::DT_VERNEED)?;
        let count = usize::try_from(self.require(elf::DT_VERNEEDNUM)?)?;
        let mut versions = BTreeMap::new();
        for index in 0..count {
            let (need, _) = from_bytes::<elf::Verneed<_>>(bytes)
                .map_err(|_| anyhow::anyhow!("truncated ELF version requirement"))?;
            ensure!(
                need.vn_version.get(self.endian) == elf::VER_NEED_CURRENT,
                "invalid ELF version requirement revision"
            );
            let library = need.file(self.endian, strings)?;
            let next = need.vn_next.get(self.endian) as usize;
            let end = if index + 1 == count {
                ensure!(next == 0, "ELF version requirements exceed DT_VERNEEDNUM");
                bytes.len()
            } else {
                ensure!(
                    next >= size_of::<elf::Verneed<Endianness>>(),
                    "invalid ELF version record offset"
                );
                next
            };
            let offset = need.vn_aux.get(self.endian) as usize;
            ensure!(
                offset >= size_of::<elf::Verneed<Endianness>>(),
                "invalid ELF auxiliary version offset"
            );
            let mut aux_bytes = bytes
                .get(..end)
                .and_then(|record| record.get(offset..))
                .context("invalid ELF auxiliary version offset")?;
            let aux_count = usize::from(need.vn_cnt.get(self.endian));
            for index in 0..aux_count {
                let (aux, _) = from_bytes::<elf::Vernaux<_>>(aux_bytes)
                    .map_err(|_| anyhow::anyhow!("truncated ELF auxiliary version requirement"))?;
                let id = aux.vna_other.get(self.endian) & elf::VERSYM_VERSION;
                let version = Version {
                    library,
                    name: aux.name(self.endian, strings)?,
                };
                ensure!(id > elf::VER_NDX_GLOBAL, "invalid ELF version index");
                match versions.entry(id) {
                    Entry::Vacant(entry) => {
                        entry.insert(version);
                    }
                    Entry::Occupied(entry) => {
                        ensure!(*entry.get() == version, "conflicting ELF version index")
                    }
                }
                let next = aux.vna_next.get(self.endian) as usize;
                if index + 1 < aux_count {
                    ensure!(
                        next >= size_of::<elf::Vernaux<Endianness>>(),
                        "invalid ELF auxiliary record offset"
                    );
                    aux_bytes = aux_bytes
                        .get(next..)
                        .context("truncated ELF auxiliary version record")?;
                } else {
                    ensure!(next == 0, "ELF auxiliary versions exceed vn_cnt");
                }
            }
            bytes = &bytes[end..];
        }
        Ok((indices, versions))
    }

    fn relocation_type(&self, address: u32) -> Result<u32> {
        if address == elf::DT_JMPREL {
            Ok(u32::try_from(self.require(elf::DT_PLTREL)?)?)
        } else {
            Ok(address)
        }
    }

    fn relocations<'a, T: Pod>(
        &self,
        image: &Image<'a>,
        address: u32,
        size: u32,
        entry: u32,
    ) -> Result<&'a [T]> {
        let size = self.get(size).unwrap_or(0);
        if size == 0 {
            return Ok(&[]);
        }
        let width = size_of::<T>() as u64;
        ensure!(
            size % width == 0 && self.get(entry).is_none_or(|entry| entry == width),
            "invalid ELF relocation size"
        );
        slice_from_all_bytes(self.sized_bytes(image, address, size)?)
            .map_err(|_| anyhow::anyhow!("invalid ELF relocations"))
    }

    fn rela_tables<'a, T: Rela>(&self, image: &Image<'a>) -> Result<Vec<&'a [T]>> {
        let width = size_of::<T>() as u64;
        let range = |address, size| -> Result<Option<Range<u64>>> {
            let size = self.get(size).unwrap_or(0);
            if size == 0 {
                return Ok(None);
            }
            ensure!(
                self.relocation_type(address)? == elf::DT_RELA,
                "invalid ELF DT_PLTREL"
            );
            ensure!(
                size % width == 0 && self.get(elf::DT_RELAENT).is_none_or(|entry| entry == width),
                "invalid ELF relocation size"
            );
            let start = self.require(address)?;
            let end = start
                .checked_add(size)
                .context("ELF relocation range overflows")?;
            Ok(Some(start..end))
        };
        let ordinary = range(elf::DT_RELA, elf::DT_RELASZ)?;
        let plt = range(elf::DT_JMPREL, elf::DT_PLTRELSZ)?;
        let ranges = match (ordinary, plt) {
            (Some(ordinary), Some(plt)) if ordinary.start < plt.end && plt.start < ordinary.end => {
                // GNU ld can include .rela.plt in DT_RELASZ even when each section
                // has its own file mapping. Read those shared rows once.
                ensure!(
                    ordinary.start <= plt.start
                        && plt.end <= ordinary.end
                        && (plt.start - ordinary.start) % width == 0,
                    "inconsistent ELF relocation ranges"
                );
                vec![ordinary.start..plt.start, plt.end..ordinary.end, plt]
            }
            (ordinary, plt) => [ordinary, plt].into_iter().flatten().collect(),
        };
        ranges
            .into_iter()
            .filter(|range| !range.is_empty())
            .map(|range| {
                let size = usize::try_from(range.end - range.start)?;
                let bytes = image
                    .file_data_at(range.start, size)
                    .context("unmapped ELF relocations")?;
                slice_from_all_bytes(bytes).map_err(|_| anyhow::anyhow!("invalid ELF relocations"))
            })
            .collect()
    }

    fn has_packed_relative_at(&self, image: &Image<'_>, slot: u64) -> Result<bool> {
        let mut found = false;
        let width = u64::from(image.mode.bitness() / 8);
        let window = u64::from(image.mode.bitness() - 1) * width;
        self.visit_packed_relative(image, |base, bits| {
            let matches = slot.checked_sub(base).is_some_and(|offset| {
                offset < window && offset % width == 0 && bits & (1 << (offset / width)) != 0
            });
            ensure!(!found || !matches, "duplicate ELF RELR slot");
            found |= matches;
            Ok(())
        })?;
        Ok(found)
    }

    fn visit_packed_relative(
        &self,
        image: &Image<'_>,
        mut visit: impl FnMut(u64, u64) -> Result<()>,
    ) -> Result<()> {
        let size = self.get(DT_RELRSZ).unwrap_or(0);
        if size == 0 {
            return Ok(());
        }
        let width = u64::from(image.mode.bitness() / 8);
        ensure!(
            self.get(DT_RELRENT) == Some(width) && size % width == 0,
            "invalid ELF DT_RELRENT or DT_RELRSZ"
        );
        let entries = self.sized_bytes(image, DT_RELR, size)?;
        let mut next = None;
        for bytes in entries.chunks_exact(width as usize) {
            let entry = elf_word(bytes);
            let (base, bits, size) = if entry & 1 == 0 {
                (entry, 1, width)
            } else {
                let base = next.context("ELF RELR bitmap has no base address")?;
                (
                    base,
                    entry >> 1,
                    u64::from(image.mode.bitness() - 1) * width,
                )
            };
            next = Some(
                base.checked_add(size)
                    .context("ELF RELR address overflows")?,
            );
            visit(base, bits)?;
        }
        Ok(())
    }
}
