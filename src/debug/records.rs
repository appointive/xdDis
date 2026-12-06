use super::{DebugType, ScalarPointee};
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
    kind: FieldKind,
}

#[derive(Debug)]
enum FieldKind {
    Scalar(ScalarPointee),
    Record(Arc<RecordLayout>),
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
            kind,
        })
    }
}

impl RecordLayout {
    pub(super) fn new(size: u64, fields: Vec<RecordField>) -> Option<Arc<Self>> {
        if fields.iter().any(|field| {
            field
                .offset
                .checked_add(field.size)
                .is_none_or(|end| end > size)
        }) {
            return None;
        }
        fields
            .iter()
            .any(|field| !matches!(field.kind, FieldKind::Opaque))
            .then(|| Arc::new(Self { size, fields }))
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
    use crate::{debug::ScalarKind, decompile::ValueType};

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
}
