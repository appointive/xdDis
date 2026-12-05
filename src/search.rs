use crate::{
    analysis::Analysis,
    image::{Image, Import},
};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    String,
    Import,
    Export,
    Instruction,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub kind: Kind,
    pub text: String,
    pub address: Option<u64>,
    pub library: Option<String>,
}

#[derive(Default)]
pub struct Results {
    pub hits: Vec<Hit>,
    pub has_more: bool,
}

#[derive(Default)]
pub struct SearchIndex {
    entries: Vec<Hit>,
}

impl SearchIndex {
    pub fn new(image: &Image<'_>) -> Self {
        let mut entries = Vec::new();
        for region in image.regions().iter().filter(|region| !region.executable) {
            let data = region.file_bytes();
            let first = entries.len();
            collect_strings(data, region.address, 0, 1, &mut entries);
            // A UTF-16LE literal can start at either byte alignment.
            collect_strings(data, region.address, 0, 2, &mut entries);
            collect_strings(data, region.address, 1, 2, &mut entries);
            entries[first..].sort_unstable_by_key(|hit| hit.address);
        }
        let import_hit = |import: &Import, address| Hit {
            kind: Kind::Import,
            text: import.display_name(),
            address,
            library: (!import.library.is_empty()).then(|| import.library.clone()),
        };
        fn identity(import: &Import) -> (&str, &str, Option<&str>) {
            (
                import.name.as_str(),
                import.library.as_str(),
                import.version.as_deref(),
            )
        }
        let mut addressed = BTreeSet::new();
        for (&address, import) in &image.import_slots {
            addressed.insert(identity(import));
            entries.push(import_hit(import, Some(address)));
        }
        entries.extend(
            image
                .imports
                .iter()
                .filter(|import| !addressed.contains(&identity(import)))
                .map(|import| import_hit(import, None)),
        );
        entries.extend(image.exports().iter().map(|export| Hit {
            kind: Kind::Export,
            text: export.name.clone(),
            address: Some(export.address),
            library: None,
        }));
        Self { entries }
    }

    pub fn find(
        &self,
        analysis: &Analysis,
        query: &str,
        kind: Option<Kind>,
        limit: usize,
    ) -> Results {
        let query = query.trim();
        if query.is_empty() {
            return Results::default();
        }
        let entries = self
            .entries
            .iter()
            .filter(|hit| {
                kind.is_none_or(|kind| kind == hit.kind)
                    && (contains(&hit.text, query)
                        || hit
                            .library
                            .as_deref()
                            .is_some_and(|name| contains(name, query)))
            })
            .cloned();
        let instructions = analysis
            .instructions
            .values()
            .take(if kind.is_none_or(|kind| kind == Kind::Instruction) {
                usize::MAX
            } else {
                0
            })
            .filter(|instruction| contains(&instruction.text, query))
            .map(|instruction| Hit {
                kind: Kind::Instruction,
                text: instruction.text.clone(),
                address: Some(instruction.address),
                library: None,
            });
        let mut matches = entries.chain(instructions);
        Results {
            hits: matches.by_ref().take(limit).collect(),
            has_more: matches.next().is_some(),
        }
    }
}

fn contains(text: &str, query: &str) -> bool {
    text.as_bytes()
        .windows(query.len())
        .any(|window| window.eq_ignore_ascii_case(query.as_bytes()))
}

fn collect_strings(data: &[u8], base: u64, offset: usize, width: usize, entries: &mut Vec<Hit>) {
    let Some(data) = data.get(offset..) else {
        return;
    };
    let mut start = 0;
    for (index, unit) in data.chunks_exact(width).enumerate() {
        let byte = unit[0];
        let ascii = unit.get(1).is_none_or(|&high| high == 0);
        if ascii && (b' '..=b'~').contains(&byte) {
            continue;
        }
        if ascii && byte == 0 && index - start >= 5 {
            if let Some(address) = base.checked_add((offset + start * width) as u64) {
                let text = data[start * width..index * width]
                    .iter()
                    .step_by(width)
                    .map(|&byte| char::from(byte))
                    .collect();
                entries.push(Hit {
                    kind: Kind::String,
                    text,
                    address: Some(address),
                    library: None,
                });
            }
        }
        start = index + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{analysis, image::Mode};

    #[test]
    fn strings_require_a_terminator_and_keep_unaligned_wide_addresses() {
        let bytes = b"Hello world\0x\0\xffW\0i\0d\0e\0!\0\0\0\xffUnterminated";
        let mut entries = Vec::new();
        collect_strings(bytes, 0x4000, 0, 1, &mut entries);
        collect_strings(bytes, 0x4000, 1, 2, &mut entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].text, "Hello world");
        assert_eq!(entries[0].address, Some(0x4000));
        assert_eq!(entries[1].text, "Wide!");
        assert_eq!(entries[1].address, Some(0x400f));
    }

    #[test]
    fn search_filters_case_insensitively_and_indicates_the_result_limit() {
        let image = Image::raw(&[0x90, 0x90, 0xc3], Mode::X64, 0x1000).unwrap();
        let report = analysis::analyze(&image, &[], analysis::Options::default()).unwrap();
        let index = SearchIndex {
            entries: vec![Hit {
                kind: Kind::Import,
                text: "Sleep".into(),
                address: None,
                library: Some("Kernel32.dll".into()),
            }],
        };
        let result = index.find(&report, " NOP ", Some(Kind::Instruction), 1);
        assert_eq!(result.hits[0].address, Some(0x1000));
        assert!(result.has_more);
        assert!(
            index
                .find(&report, "nop", Some(Kind::String), 5)
                .hits
                .is_empty()
        );
        let result = index.find(&report, "kernel32", None, 5);
        assert_eq!(result.hits[0].text, "Sleep");
        assert!(!result.has_more);
        assert!(index.find(&report, "  ", None, 5).hits.is_empty());
    }
}
