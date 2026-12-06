use super::{DebugType, ScalarKind, ScalarPointee};
use crate::decompile::is_c_identifier;
use std::{ops::Range, sync::Arc};

pub(super) fn supports_layouts(architecture: object::Architecture) -> bool {
    matches!(
        architecture,
        object::Architecture::X86_64 | object::Architecture::Aarch64
    )
}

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
    Bitfield {
        start: u8,
        width: u8,
        signed: Option<bool>,
    },
    Opaque,
}

#[derive(Clone, Copy)]
pub(crate) enum BitfieldAccess {
    Read { signed: bool },
    Write,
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
        let storage = ty.size?.checked_mul(8)?;
        let width = u8::try_from(bits)
            .ok()
            .filter(|&bits| bits > 0 && u64::from(bits) <= storage)?;
        let signed = match ty.scalar_storage().map(|scalar| scalar.kind) {
            Some(ScalarKind::Integer { signed }) => Some(signed),
            _ => None,
        };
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

    fn bit_range(&self) -> Range<u64> {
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

    pub(crate) fn bitfield(
        &self,
        start: u64,
        width: u8,
        access: BitfieldAccess,
    ) -> Option<(String, bool)> {
        let end = start.checked_add(u64::from(width))?;
        let mut overlaps = self.fields.iter().filter(|field| {
            let range = field.bit_range();
            range.start < end && start < range.end
        });
        let field = overlaps.next()?;
        if overlaps.next().is_some()
            || field.volatile
            || (matches!(access, BitfieldAccess::Write) && field.read_only)
        {
            return None;
        }
        let range = field.bit_range();
        match &field.kind {
            FieldKind::Bitfield {
                signed: Some(actual),
                ..
            } if range == (start..end)
                && is_c_identifier(&field.name)
                && !matches!(access, BitfieldAccess::Read { signed } if *actual != signed) =>
            {
                Some((field.name.clone(), *actual))
            }
            FieldKind::Record(record) => {
                let (name, signed) =
                    record.bitfield(start.checked_sub(range.start)?, width, access)?;
                Some((format!("{}.{name}", field.name), signed))
            }
            _ => None,
        }
    }

    pub(crate) fn overlaps_volatile(&self, access: Range<u64>) -> bool {
        self.fields.iter().any(|field| {
            let range = field.bit_range();
            let start = access.start.max(range.start);
            let end = access.end.min(range.end);
            start < end
                && (field.volatile
                    || matches!(&field.kind, FieldKind::Record(record)
                        if record.overlaps_volatile(start - range.start..end - range.start)))
        })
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

    fn x64_reading() -> DebugType {
        let integer = DebugType::named("int", Some(ValueType::Signed(32)), Some(4));
        let mut reading = DebugType::named("struct Reading", None, Some(8));
        reading.record_layout = RecordLayout::new(
            8,
            vec![
                RecordField::new("rax".into(), 0, &integer).unwrap(),
                RecordField::new("status".into(), 4, &integer).unwrap(),
            ],
        );
        reading
    }

    fn render_x64_members(bytes: &[u8], parameters: &[(&str, DebugType)]) -> String {
        let symbols = DebugSymbols {
            format: DebugFormat::Pdb,
            path: "records.pdb".into(),
            functions: BTreeMap::from([(
                0x1000,
                DebugEntry {
                    function: DebugFunction {
                        name: "access".into(),
                        return_type: Some(DebugType::named(
                            "int",
                            Some(ValueType::Signed(32)),
                            Some(4),
                        )),
                        parameters: parameters
                            .iter()
                            .map(|(name, ty)| DebugVariable {
                                name: (*name).into(),
                                value_type: Some(ty.clone()),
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
        let image = Image::raw(bytes, Mode::X64, 0x1000).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        decompile_with_debug(&report, Mode::X64, 0x1000, Abi::WindowsX64, Some(&symbols))
            .unwrap()
            .to_string()
    }

    #[test]
    fn x64_recovers_record_members_across_scaled_indices_and_matching_joins() {
        let integer = DebugType::named("int", Some(ValueType::Signed(32)), Some(4));
        let mut record = DebugType::named("struct Record", None, Some(12));
        record.record_layout = RecordLayout::new(
            12,
            vec![
                RecordField::new("header".into(), 0, &integer).unwrap(),
                RecordField::new("data".into(), 4, &x64_reading()).unwrap(),
            ],
        );
        let parameters = [
            ("p", record.pointer(8, "*")),
            (
                "i",
                DebugType::named("long long", Some(ValueType::Signed(64)), Some(8)),
            ),
        ];
        let render = |bytes: &[u8]| render_x64_members(bytes, &parameters);
        // lea r8, [rdx + rdx*2]; mov eax, [rcx + r8*4 + 4]; ret
        let c = render(&[0x4c, 0x8d, 0x04, 0x52, 0x42, 0x8b, 0x44, 0x81, 4, 0xc3]);
        assert!(c.contains("p[i].data.rax") && !c.contains("r8 ="), "{c}");
        let mut join = [
            0x85, 0xd2, 0x74, 6, // test edx, edx; je alternate
            0x48, 0x8d, 0x41, 4, 0xeb, 4, // lea rax, [rcx + 4]; jmp joined
            0x48, 0x8d, 0x41, 4, // alternate: lea rax, [rcx + 4]
            0x8b, 0, 0xc3, // joined: mov eax, [rax]; ret
        ];
        let c = render(&join);
        assert!(c.contains("p->data.rax"), "{c}");
        join[13] = 8;
        let c = render(&join);
        assert!(c.contains("*(uint32_t *)") && !c.contains("p->"), "{c}");
        let c = render(&[0x0f, 0xb6, 0x41, 4, 0xc3]); // movzx eax, byte ptr [rcx + 4]; ret
        assert!(c.contains("*(uint8_t *)") && !c.contains("p->"), "{c}");
    }

    #[test]
    fn x64_preserves_narrow_index_arithmetic_and_extension() {
        let unsigned = DebugType::named("unsigned int", Some(ValueType::Unsigned(32)), Some(4));
        let parameters = [
            ("p", x64_reading().pointer(8, "*")),
            ("i", unsigned.clone()),
            ("k", unsigned),
        ];
        let cases: [(&[u8], &str); 3] = [
            (&[0x8b, 0xc2], "p[i].status"),                // mov eax, edx
            (&[0x48, 0x63, 0xc2], "p[(int32_t)i].status"), // movsxd rax, edx
            (
                &[0x8b, 0xc2, 0x44, 0x01, 0xc0, 0x48, 0x98],
                "p[(int32_t)(i + k)].status",
            ), // mov; add eax, r8d; cdqe
        ];
        for (setup, field) in cases {
            let mut code = setup.to_vec();
            code.extend([0x8b, 0x44, 0xc1, 4, 0xc3]); // mov eax, [rcx + rax*8 + 4]; ret
            let c = render_x64_members(&code, &parameters);
            assert!(
                c.contains(field) && !c.contains("__asm") && !c.contains("__machine_result"),
                "{c}"
            );
        }

        let disagreeing_join = [
            0x45, 0x85, 0xc0, 0x74, 5, // test r8d, r8d; je unsigned
            0x48, 0x63, 0xc2, 0xeb, 2, // movsxd rax, edx; jmp access
            0x8b, 0xc2, // unsigned: mov eax, edx
            0x8b, 0x44, 0xc1, 4, 0xc3, // access: mov eax, [rcx + rax*8 + 4]; ret
        ];
        let wrapped_address = [0x48, 0x63, 0xc2, 0x67, 0x8b, 0x44, 0xc1, 4, 0xc3];
        for code in [&disagreeing_join[..], &wrapped_address[..]] {
            let c = render_x64_members(code, &parameters);
            assert!(c.contains("*(uint32_t *)") && !c.contains("p["), "{c}");
        }
    }

    fn flags_record() -> DebugType {
        let u32_type = DebugType::named("unsigned int", Some(ValueType::Unsigned(32)), Some(4));
        let i32_type = DebugType::named("int", Some(ValueType::Signed(32)), Some(4));
        let mut flags = DebugType::named("struct Flags", None, Some(4));
        flags.record_layout = RecordLayout::new(
            4,
            vec![
                RecordField::bitfield("enabled".into(), 0, 3, &u32_type).unwrap(),
                RecordField::bitfield("delta".into(), 3, 5, &i32_type).unwrap(),
                RecordField::bitfield("wide".into(), 8, 12, &u32_type).unwrap(),
            ],
        );
        flags
    }

    fn render_bitfields(words: &[u32], ty: DebugType) -> String {
        let i32_type = DebugType::named("int", Some(ValueType::Signed(32)), Some(4));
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
                            ("value", i32_type),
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
    }

    #[test]
    fn aarch64_recovers_bitfield_reads_only_when_the_original_load_is_dead() {
        let flags = flags_record();
        let load = 0x3940_0008; // ldrb w8, [x0]
        let extract = 0x1200_0900; // and w0, w8, #7
        let ret = 0xd65f_03c0;
        let c = render_bitfields(&[load, extract, ret], flags.clone());
        assert!(c.contains("field->enabled") && !c.contains("__read"), "{c}");
        let c = render_bitfields(&[load, 0x1303_1d00, ret], flags.clone()); // sbfx w0, w8, #3, #5
        assert!(
            c.contains("(uint32_t)(field->delta)") && !c.contains("__read"),
            "{c}"
        );

        let c = render_bitfields(&[load, 0x1200_0100, ret], flags.clone()); // and w0, w8, #1
        assert!(c.contains("__read8") && !c.contains("field->"), "{c}");
        let c = render_bitfields(&[load, 0x5303_1d00, ret], flags.clone()); // ubfx w0, w8, #3, #5
        assert!(c.contains("__read8") && !c.contains("field->"), "{c}");
        let c = render_bitfields(&[load, extract, ret], flags.clone().qualified("volatile"));
        assert!(c.contains("__read8") && !c.contains("field->"), "{c}");

        let mut branch = [load, extract, 0x3400_0061, 0x0b08_0000, ret, ret]; // cbz w1, ret; add w0, w0, w8
        let c = render_bitfields(&branch, flags.clone());
        assert!(c.contains("__read8") && !c.contains("field->"), "{c}");
        branch[3] = 0x1100_0400; // add w0, w0, #1 (no further use of w8)
        let c = render_bitfields(&branch, flags);
        assert!(c.contains("field->enabled") && !c.contains("__read"), "{c}");
    }

    #[test]
    fn aarch64_bitfield_stores_require_identical_storage_and_a_dead_temporary() {
        let flags = flags_record();
        let load = 0x3940_0008; // ldrb w8, [x0]
        let insert = 0x331d_1028; // bfi w8, w1, #3, #5
        let store = 0x3900_0008; // strb w8, [x0]
        let ret = 0xd65f_03c0;
        let words = [load, insert, store, ret];
        let c = render_bitfields(&words, flags.clone());
        assert!(
            c.contains("field->delta = branch;") && !c.contains("__read"),
            "{c}"
        );

        for (words, ty) in [
            (vec![load, insert, 0x3900_0408, ret], flags.clone()), // strb w8, [x0, #1]
            (vec![load, 0x331d_0c28, store, ret], flags.clone()),  // bfi w8, w1, #3, #4
            (vec![load, insert, store, 0x0b08_0040, ret], flags.clone()), // add w0, w2, w8
            (words.to_vec(), flags.clone().qualified("const")),
            (words.to_vec(), flags.clone().qualified("volatile")),
        ] {
            let c = render_bitfields(&words, ty);
            assert!(
                c.contains("__read8") && c.contains("__write8") && !c.contains("field->"),
                "{c}"
            );
        }
    }

    #[test]
    fn aarch64_packed_bitfield_stores_match_the_clear_and_insert_ranges() {
        let flags = flags_record();
        let load = 0x7940_0008; // ldrh w8, [x0]
        let insert = 0x531d_1029; // ubfiz w9, w1, #3, #5
        let clear = 0x1218_6908; // and w8, w8, #0xffffff07
        let merge = 0x2a09_0108; // orr w8, w8, w9
        let store = 0x7900_0008; // strh w8, [x0]
        let ret = 0xd65f_03c0;
        for leading in [[load, insert], [insert, load]] {
            let words = [leading[0], leading[1], clear, merge, store, ret];
            let c = render_bitfields(&words, flags.clone());
            assert!(
                c.contains("field->delta = branch;") && !c.contains("__read"),
                "{c}"
            );
        }

        for words in [
            vec![load, insert, clear, 0x2a09_0508, store, ret], // orr ..., w9, lsl #1
            vec![load, insert, clear, merge, store, 0x0b09_0040, ret], // add w0, w2, w9
        ] {
            let c = render_bitfields(&words, flags.clone());
            assert!(
                c.contains("__read16") && c.contains("__write16") && !c.contains("field->"),
                "{c}"
            );
        }
    }

    #[test]
    fn aarch64_combined_writes_require_disjoint_fields_with_independent_inputs() {
        let flags = flags_record();
        let ret = 0xd65f_03c0;
        let operations = [
            0x531d_1028, // ubfiz w8, w1, #3, #5
            0xb940_0009, // ldr w9, [x0]
            0x3318_2c48, // bfi w8, w2, #8, #12
            0x120c_3929, // and w9, w9, #0xfff00007
            0x2a09_0108, // orr w8, w8, w9
            0xb900_0008, // str w8, [x0]
        ];
        let mut words = operations.to_vec();
        words.push(ret);
        let c = render_bitfields(&words, flags.clone());
        assert!(
            c.contains("field->delta = branch;")
                && c.contains("field->wide = value;")
                && !c.contains("__write"),
            "{c}"
        );

        for insert in [0x331d_1048, 0x3318_2d28] {
            words[2] = insert;
            let c = render_bitfields(&words, flags.clone());
            assert!(c.contains("__write32") && !c.contains("field->"), "{c}");
        }
        let mut words = operations.to_vec();
        words.extend([0x0b08_0040, ret]); // add w0, w2, w8
        let c = render_bitfields(&words, flags);
        assert!(c.contains("__write32") && !c.contains("field->"), "{c}");
    }
}
