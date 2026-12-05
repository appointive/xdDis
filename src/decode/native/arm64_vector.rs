use super::{
    arm64,
    arm64_float::{self, Arm64FloatAddress, Arm64FloatWidth},
    arm64_values::{self, Offset},
};
use serde::Serialize;
use std::fmt;

mod transform;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Arm64VectorLayout {
    pub lane_bits: u8,
    pub lanes: u8,
}

impl Arm64VectorLayout {
    pub(crate) const QUAD: Self = Self {
        lane_bits: 8,
        lanes: 16,
    };

    fn new(lane_bits: u8, quad: bool) -> Self {
        Self {
            lane_bits,
            lanes: (64 << u8::from(quad)) / lane_bits,
        }
    }

    pub fn bits(self) -> u8 {
        self.lane_bits * self.lanes
    }
}

impl fmt::Display for Arm64VectorLayout {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}{}", self.lanes, lane_suffix(self.lane_bits))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Arm64VectorKind {
    Bits,
    Unsigned,
    Signed,
    Float,
}

impl Arm64VectorKind {
    pub(crate) fn prefix(self) -> &'static str {
        match self {
            Self::Bits => "b",
            Self::Unsigned => "u",
            Self::Signed => "i",
            Self::Float => "f",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Arm64VectorType {
    pub shape: Arm64VectorLayout,
    pub element: Arm64VectorKind,
}

impl fmt::Display for Arm64VectorType {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "{}{}x{}",
            self.element.prefix(),
            self.shape.lane_bits,
            self.shape.lanes
        )
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Arm64VectorOperand {
    pub index: u8,
    #[serde(flatten)]
    pub value_type: Arm64VectorType,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Arm64VectorDestinationRead {
    Accumulate,
    PreserveLowHalf,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Arm64VectorMemory {
    Quad,
    Structure { layout: Arm64VectorLayout },
    Interleaved { layout: Arm64VectorLayout },
    Lane { lane_bits: u8, lane: u8 },
}

impl Arm64VectorMemory {
    pub(crate) fn bits(self) -> u8 {
        match self {
            Self::Quad => 128,
            Self::Structure { layout } | Self::Interleaved { layout } => layout.bits(),
            Self::Lane { lane_bits, .. } => lane_bits,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Arm64VectorSource {
    General { index: u8 },
    Lane { index: u8, lane: u8 },
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Arm64VectorEffect {
    Binary {
        operator: &'static str,
        shape: Arm64VectorLayout,
        element: Arm64VectorKind,
        destination: u8,
        left: u8,
        right: u8,
        accumulator: bool,
    },
    Transform {
        operator: &'static str,
        destination: u8,
        result: Arm64VectorType,
        left: Arm64VectorOperand,
        #[serde(skip_serializing_if = "Option::is_none")]
        right: Option<Arm64VectorOperand>,
        #[serde(skip_serializing_if = "Option::is_none")]
        shift: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        destination_read: Option<Arm64VectorDestinationRead>,
    },
    Immediate {
        destination: u8,
        shape: Arm64VectorLayout,
        lane_value: u64,
        immediate: u64,
        shift: u8,
        shifting_ones: bool,
    },
    FloatImmediate {
        destination: u8,
        shape: Arm64VectorLayout,
        bits: u64,
    },
    Broadcast {
        destination: u8,
        shape: Arm64VectorLayout,
        source: Arm64VectorSource,
    },
    Insert {
        destination: u8,
        lane: u8,
        lane_bits: u8,
        source: Arm64VectorSource,
    },
    ExtractBytes {
        destination: u8,
        left: u8,
        right: u8,
        shape: Arm64VectorLayout,
        offset: u8,
    },
    Extract {
        destination: u8,
        width: u8,
        source: u8,
        lane_bits: u8,
        lane: u8,
        signed: bool,
    },
    Reduce {
        operator: &'static str,
        destination: u8,
        shape: Arm64VectorLayout,
        source: u8,
        element: Arm64VectorKind,
    },
    Memory {
        mnemonic: &'static str,
        load: bool,
        first: u8,
        count: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        second: Option<u8>,
        format: Arm64VectorMemory,
        address: Arm64FloatAddress,
        #[serde(skip_serializing_if = "Option::is_none")]
        post_register: Option<u8>,
    },
}

impl Arm64VectorEffect {
    pub(crate) fn result_layout(self) -> Option<Arm64VectorLayout> {
        match self {
            Self::Binary { shape, .. }
            | Self::Immediate { shape, .. }
            | Self::FloatImmediate { shape, .. }
            | Self::Broadcast { shape, .. }
            | Self::ExtractBytes { shape, .. } => Some(shape),
            Self::Transform { result, .. } => Some(result.shape),
            Self::Insert { .. } => Some(Arm64VectorLayout::new(8, true)),
            Self::Memory {
                load: true, format, ..
            } => Some(match format {
                Arm64VectorMemory::Structure { layout }
                | Arm64VectorMemory::Interleaved { layout } => layout,
                _ => Arm64VectorLayout::new(8, true),
            }),
            _ => None,
        }
    }

    pub(crate) fn registers(first: u8, count: u8, second: Option<u8>) -> impl Iterator<Item = u8> {
        (0..count).map(move |offset| {
            if offset == 1 {
                second.unwrap_or((first + offset) & 31)
            } else {
                (first + offset) & 31
            }
        })
    }

    pub(crate) fn memory_target(self) -> Option<u64> {
        match self {
            Self::Memory {
                address: Arm64FloatAddress::Literal { address },
                ..
            } => Some(address),
            _ => None,
        }
    }

    pub(crate) fn writes(self) -> u32 {
        let destination = match self {
            Self::Binary { destination, .. }
            | Self::Transform { destination, .. }
            | Self::Immediate { destination, .. }
            | Self::FloatImmediate { destination, .. }
            | Self::Broadcast { destination, .. }
            | Self::Insert { destination, .. }
            | Self::ExtractBytes { destination, .. }
            | Self::Reduce { destination, .. } => destination,
            Self::Memory {
                first,
                count,
                second,
                load: true,
                ..
            } => {
                return Self::registers(first, count, second)
                    .fold(0, |mask, index| mask | (1 << index));
            }
            _ => return 0,
        };
        1 << destination
    }

    pub(crate) fn reads(self) -> u32 {
        match self {
            Self::Binary {
                destination,
                left,
                right,
                accumulator,
                ..
            } => (1 << left) | (1 << right) | if accumulator { 1 << destination } else { 0 },
            Self::Transform {
                destination,
                left,
                right,
                destination_read,
                ..
            } => {
                (1 << left.index)
                    | right.map_or(0, |source| 1 << source.index)
                    | if destination_read.is_some() {
                        1 << destination
                    } else {
                        0
                    }
            }
            Self::Broadcast { source, .. } => source.vector_read(),
            Self::ExtractBytes { left, right, .. } => (1 << left) | (1 << right),
            Self::Insert {
                destination,
                source,
                ..
            } => (1 << destination) | source.vector_read(),
            Self::Extract { source, .. } | Self::Reduce { source, .. } => 1 << source,
            Self::Memory {
                first,
                count,
                second,
                load,
                format,
                ..
            } if !load || matches!(format, Arm64VectorMemory::Lane { .. }) => {
                Self::registers(first, count, second).fold(0, |mask, index| mask | (1 << index))
            }
            _ => 0,
        }
    }
}

impl Arm64VectorSource {
    fn vector_read(self) -> u32 {
        match self {
            Self::Lane { index, .. } => 1 << index,
            Self::General { .. } => 0,
        }
    }
}

pub(crate) fn decode(word: u32, pc: u64) -> Option<Arm64VectorEffect> {
    use Arm64VectorEffect::*;
    use Arm64VectorKind::*;

    let destination = (word & 31) as u8;
    let left = ((word >> 5) & 31) as u8;
    let right = ((word >> 16) & 31) as u8;
    let quad = word & (1 << 30) != 0;
    let size = ((word >> 22) & 3) as u8;
    let layout = |lane_bits| Arm64VectorLayout::new(lane_bits, quad);
    if let Some(memory) = decode_memory(word, pc, destination, left, quad) {
        return Some(memory);
    }
    if let Some(transform) = transform::decode(word) {
        return Some(transform);
    }
    if word & 0x9f20_fc00 == 0x0e20_1c00 {
        let op = (((word >> 29) & 1) << 2) | u32::from(size);
        let operator = ["and", "bic", "orr", "orn", "eor", "bsl", "bit", "bif"][op as usize];
        return Some(Binary {
            operator,
            shape: layout(8),
            element: Bits,
            destination,
            left,
            right,
            accumulator: matches!(operator, "bsl" | "bit" | "bif"),
        });
    }
    let integer = match word & 0xbf20_fc00 {
        0x0e20_8400 => Some(("add", Unsigned, false)),
        0x2e20_8400 => Some(("sub", Unsigned, false)),
        0x0e20_9c00 if size < 3 => Some(("mul", Unsigned, false)),
        0x0e20_9400 if size < 3 => Some(("mla", Unsigned, true)),
        0x2e20_9400 if size < 3 => Some(("mls", Unsigned, true)),
        0x0e20_bc00 => Some(("addp", Unsigned, false)),
        0x2e20_8c00 => Some(("cmeq", Unsigned, false)),
        0x0e20_3400 => Some(("cmgt", Signed, false)),
        0x0e20_3c00 => Some(("cmge", Signed, false)),
        0x2e20_3400 => Some(("cmhi", Unsigned, false)),
        0x2e20_3c00 => Some(("cmhs", Unsigned, false)),
        0x0e20_6400 if size < 3 => Some(("smax", Signed, false)),
        0x0e20_6c00 if size < 3 => Some(("smin", Signed, false)),
        0x2e20_6400 if size < 3 => Some(("umax", Unsigned, false)),
        0x2e20_6c00 if size < 3 => Some(("umin", Unsigned, false)),
        0x0e00_1800 => Some(("uzp1", Bits, false)),
        0x0e00_5800 => Some(("uzp2", Bits, false)),
        0x0e00_2800 => Some(("trn1", Bits, false)),
        0x0e00_6800 => Some(("trn2", Bits, false)),
        0x0e00_3800 => Some(("zip1", Bits, false)),
        0x0e00_7800 => Some(("zip2", Bits, false)),
        _ => None,
    };
    if let Some((operator, element, accumulator)) = integer {
        if size == 3 && !quad {
            return None;
        }
        return Some(Binary {
            operator,
            element,
            accumulator,
            shape: layout(8 << size),
            destination,
            left,
            right,
        });
    }
    let float = match word & 0xbfa0_fc00 {
        0x0e20_d400 => Some(("fadd", false)),
        0x0ea0_d400 => Some(("fsub", false)),
        0x2e20_dc00 => Some(("fmul", false)),
        0x2e20_fc00 => Some(("fdiv", false)),
        0x0e20_cc00 => Some(("fmla", true)),
        0x0ea0_cc00 => Some(("fmls", true)),
        0x0e20_f400 => Some(("fmax", false)),
        0x0ea0_f400 => Some(("fmin", false)),
        0x0e20_c400 => Some(("fmaxnm", false)),
        0x0ea0_c400 => Some(("fminnm", false)),
        0x2e20_d400 => Some(("faddp", false)),
        _ => None,
    };
    let half = match word & 0xbfe0_fc00 {
        0x0e40_1400 => Some(("fadd", false)),
        0x0ec0_1400 => Some(("fsub", false)),
        0x2e40_1c00 => Some(("fmul", false)),
        0x2e40_3c00 => Some(("fdiv", false)),
        0x0e40_0c00 => Some(("fmla", true)),
        0x0ec0_0c00 => Some(("fmls", true)),
        0x0e40_3400 => Some(("fmax", false)),
        0x0ec0_3400 => Some(("fmin", false)),
        0x0e40_0400 => Some(("fmaxnm", false)),
        0x0ec0_0400 => Some(("fminnm", false)),
        0x2e40_1400 => Some(("faddp", false)),
        _ => None,
    };
    if let Some((operator, accumulator, lane_bits)) = float
        .map(|(op, accum)| (op, accum, 32 << (size & 1)))
        .or_else(|| half.map(|(op, accum)| (op, accum, 16)))
    {
        if lane_bits == 64 && !quad {
            return None;
        }
        return Some(Binary {
            operator,
            shape: layout(lane_bits),
            element: Float,
            destination,
            left,
            right,
            accumulator,
        });
    }
    if word & 0xbf3f_fc00 == 0x0e31_b800 {
        if size == 3 || size == 2 && !quad {
            return None;
        }
        return Some(Reduce {
            operator: "addv",
            destination,
            shape: layout(8 << size),
            source: left,
            element: Unsigned,
        });
    }
    if matches!(word & 0xffff_fc00, 0x5e30_d800 | 0x7e30_d800 | 0x7e70_d800) {
        let lane_bits = if word & (1 << 29) == 0 {
            16
        } else {
            32 << (size & 1)
        };
        return Some(Reduce {
            operator: "faddp",
            destination,
            shape: Arm64VectorLayout {
                lane_bits,
                lanes: 2,
            },
            source: left,
            element: Float,
        });
    }
    if let Some(imm) = decode_immediate(word, destination, quad) {
        return Some(imm);
    }
    if word & 0xbfe0_8400 == 0x2e00_0000 {
        let shape = layout(8);
        let offset = ((word >> 11) & 15) as u8;
        if offset >= shape.lanes {
            return None;
        }
        return Some(ExtractBytes {
            destination,
            left,
            right,
            shape,
            offset,
        });
    }
    let element = right.trailing_zeros();
    if element > 3 {
        return None;
    }
    let lane_bits = 8 << element;
    let lane = right >> (element + 1);
    let source_lane = Arm64VectorSource::Lane { index: left, lane };
    let general = Arm64VectorSource::General { index: left };
    match word & 0xbfe0_fc00 {
        op @ (0x0e00_0400 | 0x0e00_0c00) if quad || lane_bits < 64 => {
            let source = if op == 0x0e00_0400 {
                source_lane
            } else {
                general
            };
            Some(Broadcast {
                destination,
                shape: layout(lane_bits),
                source,
            })
        }
        0x0e00_3c00 if quad == (lane_bits == 64) => Some(Extract {
            destination,
            width: if quad { 64 } else { 32 },
            source: left,
            lane_bits,
            lane,
            signed: false,
        }),
        0x0e00_2c00 if lane_bits <= if quad { 32 } else { 16 } => Some(Extract {
            destination,
            width: if quad { 64 } else { 32 },
            source: left,
            lane_bits,
            lane,
            signed: true,
        }),
        0x0e00_1c00 if quad => Some(Insert {
            destination,
            lane,
            lane_bits,
            source: general,
        }),
        _ if word & 0xffe0_8400 == 0x6e00_0400 => {
            let source_lane = ((word >> 11) & 15) as u8 >> element;
            Some(Insert {
                destination,
                lane,
                lane_bits,
                source: Arm64VectorSource::Lane {
                    index: left,
                    lane: source_lane,
                },
            })
        }
        _ => None,
    }
}

fn decode_immediate(word: u32, destination: u8, quad: bool) -> Option<Arm64VectorEffect> {
    if word & 0x9ff8_0400 != 0x0f00_0400 {
        return None;
    }
    let op = (word >> 29) & 1;
    let cmode = ((word >> 12) & 15) as u8;
    let imm = u64::from((((word >> 16) & 7) << 5) | ((word >> 5) & 31));
    let half = word & 0x800 != 0;
    if cmode == 15 {
        let width = match (op, half) {
            (0, true) => Arm64FloatWidth::F16,
            (0, false) => Arm64FloatWidth::F32,
            (1, false) if quad => Arm64FloatWidth::F64,
            _ => return None,
        };
        return Some(Arm64VectorEffect::FloatImmediate {
            destination,
            shape: Arm64VectorLayout::new(width.bits(), quad),
            bits: arm64_float::expand_immediate(width, imm as u8),
        });
    }
    if half {
        return None;
    }
    let (lane_bits, shift, shifting_ones, immediate, lane_value) = match (op, cmode) {
        (0, 0 | 2 | 4 | 6 | 8 | 10) => {
            let (lane_bits, shift) = if cmode < 8 {
                (32, cmode * 4)
            } else {
                (16, (cmode - 8) * 4)
            };
            (lane_bits, shift, false, imm, imm << shift)
        }
        (0, 12 | 13) => {
            let shift = (cmode - 11) * 8;
            (32, shift, true, imm, (imm << shift) | ((1 << shift) - 1))
        }
        (0, 14) => (8, 0, false, imm, imm),
        (1, 14) => {
            let value = (0..8).fold(0, |value, byte| {
                value | ((((imm >> byte) & 1) * 255) << (8 * byte))
            });
            (64, 0, false, value, value)
        }
        _ => return None,
    };
    Some(Arm64VectorEffect::Immediate {
        destination,
        shape: Arm64VectorLayout::new(lane_bits, quad),
        lane_value,
        immediate,
        shift,
        shifting_ones,
    })
}

fn decode_memory(word: u32, pc: u64, first: u8, base: u8, quad: bool) -> Option<Arm64VectorEffect> {
    use Arm64FloatAddress::{Base, Literal};
    use Arm64VectorMemory::*;

    let base_address = |offset, index, writeback, pre_indexed| Base {
        base,
        offset,
        index,
        writeback,
        pre_indexed,
    };
    let load = word & (1 << 22) != 0;
    let normal = |mnemonic, count, address| Arm64VectorEffect::Memory {
        mnemonic,
        load,
        first,
        count,
        second: None,
        format: Quad,
        address,
        post_register: None,
    };
    if word & 0xff00_0000 == 0x9c00_0000 {
        return Some(Arm64VectorEffect::Memory {
            mnemonic: "ldr",
            load: true,
            first,
            count: 1,
            second: None,
            format: Quad,
            address: Literal {
                address: arm64::memory_target(word, pc)?,
            },
            post_register: None,
        });
    }
    if word & 0xfe00_0000 == 0xac00_0000 {
        let second = ((word >> 10) & 31) as u8;
        if load && first == second {
            return None;
        }
        // Pair encodings have two independent register fields.
        let mode = (word >> 23) & 3;
        let displacement = i64::from((((word >> 15) & 127) as i32) << 25 >> 25) * 16;
        let address = base_address(
            if mode == 1 { 0 } else { displacement },
            None,
            matches!(mode, 1 | 3).then_some(displacement),
            mode == 3,
        );
        let mnemonic = match (load, mode == 0) {
            (true, false) => "ldp",
            (true, true) => "ldnp",
            (false, false) => "stp",
            (false, true) => "stnp",
        };
        return Some(Arm64VectorEffect::Memory {
            mnemonic,
            load,
            first,
            count: 2,
            second: Some(second),
            format: Quad,
            address,
            post_register: None,
        });
    }
    if word & 0xc480_0000 == 0x0480_0000
        && word & 0x3f20_0c00 != 0x3c00_0800
        && let Some((offset, writeback)) = arm64_values::memory_operand(word & !(1 << 26), 16)
    {
        let (offset, index) = match offset {
            Offset::Immediate(offset) => (offset, None),
            Offset::Register { reg, option, shift } => (
                0,
                Some(super::arm64_float::Arm64FloatIndex {
                    register: reg,
                    extension: option,
                    shift,
                }),
            ),
        };
        let mode = word & 0x3f20_0c00;
        let mnemonic = match (load, mode == 0x3c00_0000) {
            (true, true) => "ldur",
            (false, true) => "stur",
            (true, false) => "ldr",
            (false, false) => "str",
        };
        return Some(normal(
            mnemonic,
            1,
            base_address(offset, index, writeback, mode == 0x3c00_0c00),
        ));
    }
    let group = word & 0xbf20_0000;
    if matches!(group, 0x0c00_0000 | 0x0d00_0000) {
        let post = word & (1 << 23) != 0;
        let offset_register = ((word >> 16) & 31) as u8;
        if !post && offset_register != 0 {
            return None;
        }
        let (format, count, structure) = if group == 0x0c00_0000 {
            let (count, interleaved) = match (word >> 12) & 15 {
                7 => (1, false),
                10 => (2, false),
                6 => (3, false),
                2 => (4, false),
                8 => (2, true),
                4 => (3, true),
                0 => (4, true),
                _ => return None,
            };
            let layout = Arm64VectorLayout::new(8 << ((word >> 10) & 3), quad);
            if interleaved {
                if layout.lanes == 1 {
                    return None;
                }
                (Interleaved { layout }, count, count)
            } else {
                (Structure { layout }, count, 1)
            }
        } else {
            let s = ((word >> 10) & 7) as u8;
            let (lane_bits, lane_shift) = match (word >> 13) & 7 {
                0 => (8, 0),
                2 if s & 1 == 0 => (16, 1),
                4 if s & 3 == 0 => (32, 2),
                4 if s == 1 => (64, 3),
                _ => return None,
            };
            let lane =
                (u8::from(quad) << 3 | (s & if lane_bits == 64 { 0 } else { 7 })) >> lane_shift;
            (Lane { lane_bits, lane }, 1, 1)
        };
        let writeback =
            (post && offset_register == 31).then_some(i64::from(format.bits() / 8 * count));
        return Some(Arm64VectorEffect::Memory {
            mnemonic: if load {
                ["ld1", "ld2", "ld3", "ld4"][usize::from(structure - 1)]
            } else {
                ["st1", "st2", "st3", "st4"][usize::from(structure - 1)]
            },
            load,
            first,
            count,
            second: None,
            format,
            address: base_address(0, None, writeback, false),
            post_register: (post && offset_register != 31).then_some(offset_register),
        });
    }
    None
}

fn lane_suffix(bits: u8) -> char {
    match bits {
        8 => 'b',
        16 => 'h',
        32 => 's',
        64 => 'd',
        _ => unreachable!("invalid SIMD lane width"),
    }
}

fn gpr(index: u8, bits: u8) -> String {
    let prefix = if bits == 64 { 'x' } else { 'w' };
    if index == 31 {
        format!("{prefix}zr")
    } else {
        format!("{prefix}{index}")
    }
}

fn source_text(source: Arm64VectorSource, lane_bits: u8) -> String {
    match source {
        Arm64VectorSource::General { index } => gpr(index, lane_bits),
        Arm64VectorSource::Lane { index, lane } => {
            format!("v{index}.{}[{lane}]", lane_suffix(lane_bits))
        }
    }
}

impl fmt::Display for Arm64VectorEffect {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        use Arm64VectorEffect::*;
        match *self {
            Binary {
                operator: "orr",
                shape,
                destination,
                left,
                right,
                ..
            } if left == right => {
                write!(out, "mov v{destination}.{shape}, v{left}.{shape}")
            }
            Binary {
                operator,
                shape,
                destination,
                left,
                right,
                ..
            } => {
                write!(
                    out,
                    "{operator} v{destination}.{shape}, v{left}.{shape}, v{right}.{shape}"
                )
            }
            Transform {
                operator,
                destination,
                result,
                left,
                right,
                shift,
                ..
            } => {
                write!(
                    out,
                    "{operator} v{destination}.{}, v{}.{}",
                    result.shape, left.index, left.value_type.shape
                )?;
                if let Some(right) = right {
                    write!(out, ", v{}.{}", right.index, right.value_type.shape)?;
                }
                if let Some(shift) = shift {
                    write!(out, ", #{shift}")?;
                }
                Ok(())
            }
            FloatImmediate {
                destination,
                shape,
                bits,
            } => {
                let width = Arm64FloatWidth::from_bits(shape.lane_bits).unwrap();
                write!(
                    out,
                    "fmov v{destination}.{shape}, #{}",
                    arm64_float::immediate(width, bits)
                )
            }
            Immediate {
                destination,
                shape,
                immediate,
                shift,
                shifting_ones,
                ..
            } => {
                let target = if shape.lanes == 1 {
                    format!("d{destination}")
                } else {
                    format!("v{destination}.{shape}")
                };
                let immediate = if shape.lane_bits == 64 && immediate != 0 {
                    format!("{immediate:#x}")
                } else {
                    immediate.to_string()
                };
                write!(out, "movi {target}, #{immediate}")?;
                if shift != 0 {
                    let mnemonic = if shifting_ones { "msl" } else { "lsl" };
                    write!(out, ", {mnemonic} #{shift}")?;
                }
                Ok(())
            }
            Broadcast {
                destination,
                shape,
                source,
            } => write!(
                out,
                "dup v{destination}.{shape}, {}",
                source_text(source, shape.lane_bits)
            ),
            Insert {
                destination,
                lane,
                lane_bits,
                source,
            } => {
                write!(
                    out,
                    "mov v{destination}.{}[{lane}], {}",
                    lane_suffix(lane_bits),
                    source_text(source, lane_bits)
                )
            }
            ExtractBytes {
                destination,
                left,
                right,
                shape,
                offset,
            } => {
                write!(
                    out,
                    "ext v{destination}.{shape}, v{left}.{shape}, v{right}.{shape}, #{offset}"
                )
            }
            Extract {
                destination,
                width,
                source,
                lane_bits,
                lane,
                signed,
            } => {
                let operator = if signed { "smov" } else { "umov" };
                write!(
                    out,
                    "{operator} {}, v{source}.{}[{lane}]",
                    gpr(destination, width),
                    lane_suffix(lane_bits)
                )
            }
            Reduce {
                operator,
                destination,
                shape,
                source,
                ..
            } => {
                write!(
                    out,
                    "{operator} {}{destination}, v{source}.{shape}",
                    lane_suffix(shape.lane_bits)
                )
            }
            Memory {
                mnemonic,
                first,
                count,
                second,
                format,
                address,
                post_register,
                ..
            } => {
                match format {
                    Arm64VectorMemory::Quad => {
                        write!(out, "{mnemonic} q{first}")?;
                        if let Some(second) = second {
                            write!(out, ", q{second}")?;
                        }
                    }
                    Arm64VectorMemory::Structure { layout }
                    | Arm64VectorMemory::Interleaved { layout } => {
                        write!(out, "{mnemonic} {{")?;
                        for (offset, register) in Self::registers(first, count, second).enumerate()
                        {
                            if offset != 0 {
                                out.write_str(", ")?;
                            }
                            write!(out, "v{register}.{layout}")?;
                        }
                        out.write_str("}")?;
                    }
                    Arm64VectorMemory::Lane { lane_bits, lane } => {
                        write!(
                            out,
                            "{mnemonic} {{v{first}.{}}}[{lane}]",
                            lane_suffix(lane_bits)
                        )?;
                    }
                }
                write!(out, ", {address}")?;
                if let Some(register) = post_register {
                    write!(out, ", {}", gpr(register, 64))?;
                }
                Ok(())
            }
        }
    }
}
