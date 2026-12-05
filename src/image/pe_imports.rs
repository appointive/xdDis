use super::{Image, Import, lossy_name};
use anyhow::{Context, Result};
use object::{
    LittleEndian as LE,
    read::pe::{ImageNtHeaders, Import as PeImport, PeFile},
};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

pub(super) fn read<Pe: ImageNtHeaders>(
    image: &Image<'_>,
    file: &PeFile<'_, Pe>,
) -> Result<(Vec<Import>, BTreeMap<u64, Import>)> {
    let mut names = Vec::new();
    let mut slots = BTreeMap::new();
    let mut ambiguous = BTreeSet::new();
    let Some(table) = file.import_table()? else {
        return Ok((names, slots));
    };
    let width = u64::from(image.mode.bitness() / 8);
    let mut descriptors = table.descriptors()?;
    while let Some(descriptor) = descriptors.next()? {
        let library = lossy_name(table.name(descriptor.name.get(LE))?);
        let iat = u64::from(descriptor.first_thunk.get(LE));
        let lookup = match descriptor.original_first_thunk.get(LE) {
            0 => iat as u32,
            rva => rva,
        };
        let mut thunks = table.thunks(lookup)?;
        let mut offset = 0u64;
        while let Some(thunk) = thunks.next::<Pe>()? {
            let name = match table.import::<Pe>(thunk)? {
                PeImport::Name(_, name) => lossy_name(name),
                PeImport::Ordinal(ordinal) => format!("ordinal_{ordinal}"),
            };
            let import = Import {
                library: library.clone(),
                name,
                version: None,
                function: None,
            };
            let address = iat
                .checked_add(offset)
                .and_then(|rva| u32::try_from(rva).ok())
                .and_then(|rva| image.base.checked_add(u64::from(rva)));
            if let Some(address) = address.filter(|_| iat != 0).filter(|&address| {
                !ambiguous.contains(&address)
                    && image.file_data_at(address, width as usize).is_some()
            }) {
                match slots.entry(address) {
                    Entry::Vacant(slot) => {
                        slot.insert(import.clone());
                    }
                    Entry::Occupied(slot) if slot.get() != &import => {
                        slot.remove();
                        ambiguous.insert(address);
                    }
                    Entry::Occupied(_) => {}
                }
            }
            names.push(import);
            offset = offset
                .checked_add(width)
                .context("PE import address table offset overflows")?;
        }
    }
    Ok((names, slots))
}
