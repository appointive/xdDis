use super::{Format, Image};
use anyhow::{Context, Result, anyhow, bail};
use gimli::{BaseAddresses, CieOrFde, EhFrame, LittleEndian, UnwindSection};
use object::{Bytes, Endianness, Object, ObjectSection, macho};

impl<'a> Image<'a> {
    pub(super) fn read_platform_starts(&mut self, file: &object::File<'a>) {
        let (source, result) = match self.format {
            Format::Elf => {
                let result = self.read_elf_unwind(file);
                self.unwind_starts.sort_unstable();
                self.unwind_starts.dedup();
                (".eh_frame", result)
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
            return Ok(());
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
