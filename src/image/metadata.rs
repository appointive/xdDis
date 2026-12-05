use super::{Format, Image};
use anyhow::{Context, Result, anyhow, bail};
use gimli::{BaseAddresses, CieOrFde, EhFrame, EhFrameHdr, LittleEndian, UnwindSection};
use object::{
    Bytes, Endianness, Object, ObjectSection, elf, macho,
    read::elf::{ElfFile, FileHeader, ProgramHeader},
};

impl<'a> Image<'a> {
    pub(super) fn read_platform_starts(&mut self, file: &object::File<'a>) {
        let (source, result) = match self.format {
            Format::Elf => {
                let result = self.read_elf_unwind(file);
                self.unwind_starts.sort_unstable();
                self.unwind_starts.dedup();
                ("ELF unwind metadata", result)
            }
            Format::MachO => ("LC_FUNCTION_STARTS", self.read_macho_starts(file)),
            _ => return,
        };
        if let Err(error) = result {
            self.warnings
                .push(format!("could not finish reading {source}: {error}"));
        }
    }

    fn read_elf_unwind(&mut self, file: &object::File<'a>) -> Result<()> {
        let Some(section) = file.section_by_name(".eh_frame") else {
            return match file {
                object::File::Elf32(file) => self.read_elf_unwind_header(file),
                object::File::Elf64(file) => self.read_elf_unwind_header(file),
                _ => Ok(()),
            };
        };
        let bytes = section.data()?;
        let mut frame = EhFrame::new(bytes, LittleEndian);
        frame.set_address_size((self.mode.bitness() / 8) as u8);
        let mut bases = BaseAddresses::default().set_eh_frame(section.address());
        if let Some(text) = file.section_by_name(".text") {
            bases = bases.set_text(text.address());
        }
        if let Some(got) = file.section_by_name(".got") {
            bases = bases.set_got(got.address());
        }
        let mut entries = frame.entries(&bases);
        let mut ignored = 0;
        while let Some(entry) = entries.next()? {
            if let CieOrFde::Fde(partial) = entry {
                match partial.parse(EhFrame::cie_from_offset) {
                    Ok(fde) => {
                        let address = fde.initial_address();
                        if fde.len() != 0 && self.code_at(address).is_some() {
                            self.unwind_starts.push(address);
                        }
                    }
                    Err(_) => ignored += 1,
                }
            }
        }
        if ignored > 0 {
            self.warnings
                .push(format!("could not decode {ignored} .eh_frame entries"));
        }
        Ok(())
    }

    fn read_elf_unwind_header<Elf: FileHeader<Endian = Endianness>>(
        &mut self,
        file: &ElfFile<'a, Elf>,
    ) -> Result<()> {
        let endian = file.endian();
        let Some(segment) = file
            .elf_program_headers()
            .iter()
            .find(|segment| segment.p_type(endian) == elf::PT_GNU_EH_FRAME)
        else {
            return Ok(());
        };
        let bytes = segment
            .data(endian, file.data())
            .map_err(|_| anyhow!("invalid PT_GNU_EH_FRAME file range"))?;
        let address_size = size_of::<Elf::Word>() as u8;
        let bases = BaseAddresses::default().set_eh_frame_hdr(segment.p_vaddr(endian).into());
        let header = EhFrameHdr::new(bytes, LittleEndian).parse(&bases, address_size)?;
        let Some(table) = header.table() else {
            return Ok(());
        };
        let address = header.eh_frame_ptr().direct()?;
        let bytes = self
            .file_data_from(address)
            .context("unmapped ELF unwind frame address")?;
        let bases = bases.set_eh_frame(address);
        let mut frame = EhFrame::new(bytes, LittleEndian);
        frame.set_address_size(address_size);
        let mut entries = table.iter(&bases);
        let mut ignored = 0;
        while let Some((start, pointer)) = entries.next()? {
            let Ok(start) = start.direct() else {
                ignored += 1;
                continue;
            };
            if self.code_at(start).is_none() {
                continue;
            }
            let fde = table
                .pointer_to_offset(pointer)
                .and_then(|offset| frame.fde_from_offset(&bases, offset, EhFrame::cie_from_offset));
            if fde.is_ok_and(|fde| fde.initial_address() == start && fde.len() != 0) {
                self.unwind_starts.push(start);
            } else {
                ignored += 1;
            }
        }
        if ignored != 0 {
            self.warnings.push(format!(
                "could not validate {ignored} ELF unwind index entries"
            ));
        }
        Ok(())
    }

    fn read_macho_starts(&mut self, file: &object::File<'a>) -> Result<()> {
        let (mut commands, data, endian) = match file {
            object::File::MachO32(file) => {
                (file.macho_load_commands()?, file.data(), file.endian())
            }
            object::File::MachO64(file) => {
                (file.macho_load_commands()?, file.data(), file.endian())
            }
            _ => return Ok(()),
        };
        while let Some(command) = commands.next()? {
            if command.cmd() != macho::LC_FUNCTION_STARTS {
                continue;
            }
            let table = command.data::<macho::LinkeditDataCommand<Endianness>>()?;
            let offset = table.dataoff.get(endian) as usize;
            let size = table.datasize.get(endian) as usize;
            if size == 0 {
                return Ok(());
            }
            let data = data
                .get(offset..)
                .and_then(|tail| tail.get(..size))
                .context("function starts table exceeds the Mach-O slice")?;
            let mut bytes = Bytes(data);
            let mut address = self.base;
            while !bytes.is_empty() {
                let delta = bytes
                    .read_uleb128()
                    .map_err(|_| anyhow!("invalid function start delta"))?;
                if delta == 0 {
                    return Ok(());
                }
                address = address
                    .checked_add(delta)
                    .context("function start address overflows")?;
                if self.code_at(address).is_some() {
                    self.function_starts.push(address);
                }
            }
            bail!("missing function starts terminator");
        }
        Ok(())
    }
}
