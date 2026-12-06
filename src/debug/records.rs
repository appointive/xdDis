use super::{DebugType, ScalarKind, ScalarPointee};
use crate::decompile::is_c_identifier;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RecordTypes {
    All,
    Embedded,
    NamesOnly,
}

impl RecordTypes {
    pub(super) fn pointee(self) -> Self {
        if self == Self::All {
            Self::All
        } else {
            Self::NamesOnly
        }
    }
}

#[derive(Debug)]
pub(crate) struct RecordLayout {
    pub(crate) size: u64,
    fields: Vec<RecordField>,
}

#[derive(Debug)]
pub(super) struct RecordField {
    name: String,
    offset: u64,
    size: u64,
    read_only: bool,
    volatile: bool,
    kind: FieldKind,
}

#[derive(Debug)]
enum FieldKind {
    Scalar(ScalarPointee),
    Record(Arc<RecordLayout>),
    Bitfield { start: u8, width: u8, signed: bool },
    Opaque,
}

impl RecordField {
    pub(super) fn new(name: String, offset: u64, ty: &DebugType) -> Option<Self> {
        let size = ty.size.filter(|&size| size != 0)?;
        let kind = if !is_c_identifier(&name) {
            FieldKind::Opaque
        } else if let Some(scalar) = ty.scalar_storage() {
            FieldKind::Scalar(scalar)
        } else if ty.representation.is_none()
            && let Some(record) = &ty.record_layout
        {
            FieldKind::Record(Arc::clone(record))
        } else {
            FieldKind::Opaque
        };
        Some(Self {
            name,
            offset,
            size,
            read_only: ty.is_const,
            volatile: ty.is_volatile,
            kind,
        })
    }

    pub(super) fn bitfield(
        name: String,
        bit_offset: u64,
        bits: u64,
        ty: &DebugType,
    ) -> Option<Self> {
        let scalar = ty.scalar_storage()?;
        let ScalarKind::Integer { signed } = scalar.kind else {
            return None;
        };
        let width = u8::try_from(bits)
            .ok()
            .filter(|&bits| bits > 0 && bits <= scalar.bits)?;
        let start = (bit_offset % 8) as u8;
        Some(Self {
            name,
            offset: bit_offset / 8,
            size: (u64::from(start) + bits).div_ceil(8),
            read_only: ty.is_const,
            volatile: ty.is_volatile,
            kind: FieldKind::Bitfield {
                start,
                width,
                signed,
            },
        })
    }

    fn bit_range(&self) -> std::ops::Range<u64> {
        let start = self.offset * 8;
        match self.kind {
            FieldKind::Bitfield {
                start: lsb, width, ..
            } => {
                let start = start + u64::from(lsb);
                start..start + u64::from(width)
            }
            _ => start..start + self.size * 8,
        }
    }
}

impl RecordLayout {
    pub(super) fn new(size: u64, fields: Vec<RecordField>) -> Option<Arc<Self>> {
        if size.checked_mul(8).is_none()
            || fields.iter().any(|field| {
                field
                    .offset
                    .checked_add(field.size)
                    .is_none_or(|end| end > size)
            })
        {
            return None;
        }
        fields
            .iter()
            .any(|field| !matches!(field.kind, FieldKind::Opaque))
            .then(|| Arc::new(Self { size, fields }))
    }

    pub(crate) fn bitfield(&self, start: u64, width: u8, signed: bool) -> Option<String> {
        let end = start.checked_add(u64::from(width))?;
        let mut overlaps = self.fields.iter().filter(|field| {
            let range = field.bit_range();
            range.start < end && start < range.end
        });
        let field = overlaps.next()?;
        if overlaps.next().is_some() || field.volatile {
            return None;
        }
        let range = field.bit_range();
        match &field.kind {
            FieldKind::Bitfield { signed: actual, .. }
                if *actual == signed && range == (start..end) && is_c_identifier(&field.name) =>
            {
                Some(field.name.clone())
            }
            FieldKind::Record(record) => {
                let name = record.bitfield(start.checked_sub(range.start)?, width, signed)?;
                Some(format!("{}.{name}", field.name))
            }
            _ => None,
        }
    }

    pub(crate) fn scalar_field(
        &self,
        offset: u64,
        bits: u8,
        store: bool,
    ) -> Option<(String, ScalarPointee)> {
        let end = offset.checked_add(u64::from(bits / 8))?;
        let mut overlaps = self
            .fields
            .iter()
            .filter(|field| field.offset < end && offset < field.offset + field.size);
        let field = overlaps.next()?;
        if overlaps.next().is_some() || (store && field.read_only) {
            return None;
        }
        let inner_offset = offset.checked_sub(field.offset)?;
        match &field.kind {
            FieldKind::Scalar(scalar) if inner_offset == 0 && scalar.bits == bits => {
                Some((field.name.clone(), *scalar))
            }
            FieldKind::Record(record) => {
                let (name, scalar) = record.scalar_field(inner_offset, bits, store)?;
                Some((format!("{}.{name}", field.name), scalar))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        analysis::{Options, analyze},
        debug::{DebugEntry, DebugFormat, DebugFunction, DebugSymbols, DebugVariable, ScalarKind},
        decompile::{Abi, ValueType, decompile_with_debug},
        image::{Image, Mode},
    };
    use std::collections::BTreeMap;

    #[test]
    fn resolves_only_exact_non_overlapping_record_leaves() {
        let count = DebugType::named("int", Some(ValueType::Signed(32)), Some(4));
        let mut reading = DebugType::named("struct Reading", None, Some(4)).qualified("const");
        reading.record_layout = RecordLayout::new(
            4,
            vec![RecordField::new("count".into(), 0, &count).unwrap()],
        );
        let layout = RecordLayout::new(
            12,
            vec![
                RecordField::new("first".into(), 0, &count).unwrap(),
                RecordField::new("reading".into(), 4, &reading).unwrap(),
            ],
        )
        .unwrap();
        let (name, scalar) = layout.scalar_field(4, 32, false).unwrap();
        assert_eq!(name, "reading.count");
        assert_eq!(scalar.kind, ScalarKind::Integer { signed: true });
        assert!(layout.scalar_field(4, 32, true).is_none());
        assert!(layout.scalar_field(0, 64, false).is_none());
        assert!(layout.scalar_field(5, 8, false).is_none());
        assert!(layout.scalar_field(8, 32, false).is_none());

        let overlap = RecordLayout::new(
            4,
            vec![
                RecordField::new("first".into(), 0, &count).unwrap(),
                RecordField::new(
                    "other".into(),
                    0,
                    &DebugType::named("union Other", None, Some(4)),
                )
                .unwrap(),
            ],
        )
        .unwrap();
        assert!(overlap.scalar_field(0, 32, false).is_none());
    }

    #[test]
    fn aarch64_recovers_bitfield_reads_only_when_the_original_load_is_dead() {
        let u32_type = DebugType::named("unsigned int", Some(ValueType::Unsigned(32)), Some(4));
        let i32_type = DebugType::named("int", Some(ValueType::Signed(32)), Some(4));
        let mut flags = DebugType::named("struct Flags", None, Some(4));
        flags.record_layout = RecordLayout::new(
            4,
            vec![
                RecordField::bitfield("enabled".into(), 0, 3, &u32_type).unwrap(),
                RecordField::bitfield("delta".into(), 3, 5, &i32_type).unwrap(),
            ],
        );
        let render = |words: &[u32], ty: DebugType| {
            let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            let image = Image::raw(&bytes, Mode::Arm64, 0x1000).unwrap();
            let report = analyze(&image, &[], Options::default()).unwrap();
            let symbols = DebugSymbols {
                format: DebugFormat::Dwarf,
                path: "flags.elf".into(),
                functions: BTreeMap::from([(
                    0x1000,
                    DebugEntry {
                        function: DebugFunction {
                            name: "access".into(),
                            return_type: Some(i32_type.clone()),
                            parameters: [
                                ("field", ty.pointer(8, "*")),
                                ("branch", i32_type.clone()),
                            ]
                            .into_iter()
                            .map(|(name, ty)| DebugVariable {
                                name: name.into(),
                                value_type: Some(ty),
                                locations: Vec::new(),
                            })
                            .collect(),
                            locals: Vec::new(),
                            variadic: false,
                            parameters_known: true,
                        },
                        default_calling_convention: true,
                    },
                )]),
            };
            decompile_with_debug(&report, Mode::Arm64, 0x1000, Abi::Aapcs64, Some(&symbols))
                .unwrap()
                .to_string()
        };
        let load = 0x3940_0008; // ldrb w8, [x0]
        let extract = 0x1200_0900; // and w0, w8, #7
        let ret = 0xd65f_03c0;
        let c = render(&[load, extract, ret], flags.clone());
        assert!(c.contains("field->enabled") && !c.contains("__read"), "{c}");
        let c = render(&[load, 0x1303_1d00, ret], flags.clone()); // sbfx w0, w8, #3, #5
        assert!(
            c.contains("(uint32_t)(field->delta)") && !c.contains("__read"),
            "{c}"
        );

        let c = render(&[load, 0x1200_0100, ret], flags.clone()); // and w0, w8, #1
        assert!(c.contains("__read8") && !c.contains("field->"), "{c}");
        let c = render(&[load, 0x5303_1d00, ret], flags.clone()); // ubfx w0, w8, #3, #5
        assert!(c.contains("__read8") && !c.contains("field->"), "{c}");
        let c = render(&[load, extract, ret], flags.clone().qualified("volatile"));
        assert!(c.contains("__read8") && !c.contains("field->"), "{c}");

        let mut branch = [load, extract, 0x3400_0061, 0x0b08_0000, ret, ret]; // cbz w1, ret; add w0, w0, w8
        let c = render(&branch, flags.clone());
        assert!(c.contains("__read8") && !c.contains("field->"), "{c}");
        branch[3] = 0x1100_0400; // add w0, w0, #1 (no further use of w8)
        let c = render(&branch, flags);
        assert!(c.contains("field->enabled") && !c.contains("__read"), "{c}");
    }
}
