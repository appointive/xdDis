use anyhow::{Context, Result, bail, ensure};
use object::{
    LittleEndian as LE, Object, ObjectSection, SectionFlags, macho, pe,
    read::{
        macho::{MachOFile64, Segment as _},
        pe::PeFile64,
    },
};
use std::{mem::offset_of, ops::Range};

pub(super) fn pe_readonly(file: &PeFile64<'_>, base: u64) -> Result<Vec<Range<u64>>> {
    let mut ranges = Vec::new();
    let mut changed = Vec::new();
    for section in file.sections() {
        let SectionFlags::Coff { characteristics } = section.flags() else {
            continue;
        };
        let forbidden = pe::IMAGE_SCN_MEM_WRITE | pe::IMAGE_SCN_MEM_DISCARDABLE;
        if characteristics & (pe::IMAGE_SCN_MEM_READ | forbidden) == pe::IMAGE_SCN_MEM_READ {
            add_range(
                &mut ranges,
                section.address(),
                section.size().min(section.data()?.len() as u64),
            )?;
        } else {
            add_range(&mut changed, section.address(), section.size())?;
        }
    }

    let directories = file.data_directories();
    let sections = file.section_table();
    if let Some(mut blocks) = directories.relocation_blocks(file.data(), &sections)? {
        while let Some(block) = blocks.next()? {
            ensure!(
                block.virtual_address() & 0xfff == 0,
                "unaligned PE base-relocation page"
            );
            for relocation in block {
                let width = match relocation.typ {
                    pe::IMAGE_REL_BASED_ABSOLUTE => continue,
                    pe::IMAGE_REL_BASED_HIGH | pe::IMAGE_REL_BASED_LOW => 2,
                    pe::IMAGE_REL_BASED_HIGHLOW => 4,
                    pe::IMAGE_REL_BASED_DIR64 => 8,
                    kind => bail!("unsupported AArch64 PE base relocation {kind}"),
                };
                add_rva(&mut changed, base, relocation.virtual_address, width)?;
            }
        }
    }

    if let Some(iat) = file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_IAT) {
        let (rva, size) = iat.address_range();
        add_rva(&mut changed, base, rva, u64::from(size))?;
    }
    // The optional IAT directory is not the only source of import slots.
    if let Some(table) = file.import_table()? {
        let mut descriptors = table.descriptors()?;
        while let Some(descriptor) = descriptors.next()? {
            let iat = descriptor.first_thunk.get(LE);
            let lookup = match descriptor.original_first_thunk.get(LE) {
                0 => iat,
                rva => rva,
            };
            let mut list = table.thunks(lookup)?;
            let mut width = 0;
            while list.next::<pe::ImageNtHeaders64>()?.is_some() {
                width += 8;
            }
            add_rva(&mut changed, base, iat, width)?;
        }
    }
    if let Some(table) = directories.delay_load_import_table(file.data(), &sections)? {
        let mut descriptors = table.descriptors()?;
        while let Some(descriptor) = descriptors.next()? {
            ensure!(
                descriptor.attributes.get(LE) & 1 != 0,
                "invalid PE delay import RVA"
            );
            let mut list = table.thunks(descriptor.import_name_table_rva.get(LE))?;
            let mut width = 0;
            while list.next::<pe::ImageNtHeaders64>()?.is_some() {
                width += 8;
            }
            add_rva(
                &mut changed,
                base,
                descriptor.import_address_table_rva.get(LE),
                width,
            )?;
            add_rva(&mut changed, base, descriptor.module_handle_rva.get(LE), 8)?;
        }
    }
    pe_runtime_writes(file, &mut changed)?;
    Ok(exclude(ranges, changed))
}

fn pe_runtime_writes(file: &PeFile64<'_>, changed: &mut Vec<Range<u64>>) -> Result<()> {
    let sections = file.section_table();
    if let Some(directory) = file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_TLS) {
        let bytes = directory.data(file.data(), &sections)?;
        let index = read_u64(bytes, offset_of!(pe::ImageTlsDirectory64, address_of_index))
            .context("truncated PE TLS directory")?;
        if index != 0 {
            add_range(changed, index, 4)?;
        }
    }
    if let Some(directory) = file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
        let bytes = directory.data(file.data(), &sections)?;
        let size = u32::from_le_bytes(
            bytes
                .get(..4)
                .context("truncated PE load configuration")?
                .try_into()
                .unwrap(),
        ) as usize;
        ensure!(size >= 4, "invalid PE load configuration size");
        let bytes = bytes
            .get(..size)
            .context("invalid PE load configuration size")?;
        type Config = pe::ImageLoadConfigDirectory64;
        // Dynamic relocations can change instruction and data encodings in hybrid images.
        let dynamic_table =
            read_u64(bytes, offset_of!(Config, dynamic_value_reloc_table)).unwrap_or(0);
        let dynamic_section = offset_of!(Config, dynamic_value_reloc_table_offset);
        ensure!(
            dynamic_table == 0
                && bytes
                    .get(dynamic_section..)
                    .unwrap_or_default()
                    .iter()
                    .take(6)
                    .all(|&byte| byte == 0),
            "dynamic PE relocation table is present"
        );
        for offset in [
            offset_of!(Config, security_cookie),
            offset_of!(Config, guard_cf_check_function_pointer),
            offset_of!(Config, guard_cf_dispatch_function_pointer),
            offset_of!(Config, guard_rf_failure_routine_function_pointer),
            offset_of!(Config, guard_rf_verify_stack_pointer_function_pointer),
        ] {
            if let Some(address) = read_u64(bytes, offset).filter(|&address| address != 0) {
                add_range(changed, address, 8)?;
            }
        }
    }
    Ok(())
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

pub(super) fn macho_readonly(file: &MachOFile64<'_>) -> Result<Vec<Range<u64>>> {
    let mut ranges = Vec::new();
    let mut changed = Vec::new();
    let endian = file.endian();
    let mut commands = file.macho_load_commands()?;
    while let Some(command) = commands.next()? {
        let cryptid = match command.cmd() {
            macho::LC_ENCRYPTION_INFO_64 => command
                .data::<macho::EncryptionInfoCommand64<_>>()?
                .cryptid
                .get(endian),
            macho::LC_ENCRYPTION_INFO => command
                .data::<macho::EncryptionInfoCommand32<_>>()?
                .cryptid
                .get(endian),
            _ => 0,
        };
        ensure!(cryptid == 0, "encrypted Mach-O image");
        let Some((segment, section_data)) = command.segment_64()? else {
            continue;
        };
        let protection = segment.initprot.get(endian);
        let base = segment.vmaddr.get(endian);
        let mem_size = segment.vmsize.get(endian);
        // Both limits must deny writes. Data that dyld makes read-only after
        // rebasing was writable when the image was loaded.
        if protection & (macho::VM_PROT_READ | macho::VM_PROT_WRITE) != macho::VM_PROT_READ
            || segment.maxprot.get(endian) & macho::VM_PROT_WRITE != 0
            || segment.flags.get(endian) & macho::SG_HIGHVM != 0
        {
            add_range(&mut changed, base, mem_size)?;
            continue;
        }
        let file_offset = segment.fileoff.get(endian);
        let size = segment.filesize.get(endian).min(mem_size);
        for section in segment.sections(endian, section_data)? {
            let flags = section.flags.get(endian);
            if flags & macho::SECTION_TYPE != macho::S_REGULAR
                || flags & (macho::S_ATTR_EXT_RELOC | macho::S_ATTR_LOC_RELOC) != 0
                || section.nreloc.get(endian) != 0
            {
                continue;
            }
            let addr = section.addr.get(endian);
            let section_size = section.size.get(endian);
            let Some(offset) = addr.checked_sub(base) else {
                continue;
            };
            if file_offset.checked_add(offset) == Some(u64::from(section.offset.get(endian)))
                && section_size <= size.saturating_sub(offset)
            {
                add_range(&mut ranges, addr, section_size)?;
            }
        }
    }
    Ok(exclude(ranges, changed))
}

fn add_rva(ranges: &mut Vec<Range<u64>>, base: u64, rva: u32, size: u64) -> Result<()> {
    let address = base
        .checked_add(u64::from(rva))
        .context("PE data address overflows")?;
    add_range(ranges, address, size)
}

fn add_range(ranges: &mut Vec<Range<u64>>, start: u64, size: u64) -> Result<()> {
    if size != 0 {
        let end = start
            .checked_add(size)
            .context("binary data range overflows")?;
        ranges.push(start..end);
    }
    Ok(())
}

fn exclude(ranges: Vec<Range<u64>>, mut changed: Vec<Range<u64>>) -> Vec<Range<u64>> {
    changed.sort_unstable_by_key(|range| range.start);
    let mut merged: Vec<Range<u64>> = Vec::new();
    for changed in changed {
        if let Some(previous) = merged
            .last_mut()
            .filter(|previous| changed.start <= previous.end)
        {
            previous.end = previous.end.max(changed.end);
        } else {
            merged.push(changed);
        }
    }
    let mut readonly = Vec::new();
    for range in ranges {
        let mut start = range.start;
        let index = merged.partition_point(|changed| changed.end <= start);
        for changed in &merged[index..] {
            if changed.start >= range.end {
                break;
            }
            if start < changed.start {
                readonly.push(start..changed.start);
            }
            start = changed.end;
        }
        if start < range.end {
            readonly.push(start..range.end);
        }
    }
    readonly
}
