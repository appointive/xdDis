use super::{
    arm64,
    arm64_values::{self, CONDITIONS, Offset},
};
use serde::Serialize;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Arm64FloatWidth {
    F16,
    F32,
    F64,
}

impl Arm64FloatWidth {
    pub(crate) fn from_bits(bits: u8) -> Option<Self> {
        match bits {
            16 => Some(Self::F16),
            32 => Some(Self::F32),
            64 => Some(Self::F64),
            _ => None,
        }
    }

    pub fn bits(self) -> u8 {
        match self {
            Self::F16 => 16,
            Self::F32 => 32,
            Self::F64 => 64,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::F16 => "_Float16",
            Self::F32 => "float",
            Self::F64 => "double",
        }
    }
    pub fn register(self, index: u8) -> String {
        let prefix = match self {
            Self::F16 => 'h',
            Self::F32 => 's',
            Self::F64 => 'd',
        };
        format!("{prefix}{index}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Arm64FloatRegister {
    pub index: u8,
    pub width: Arm64FloatWidth,
}

impl Arm64FloatRegister {
    fn new(index: u8, width: Arm64FloatWidth) -> Self {
        Self { index, width }
    }
}

impl fmt::Display for Arm64FloatRegister {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.width.register(self.index))
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Arm64FloatIndex {
    pub register: u8,
    pub extension: u8,
    pub shift: u8,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Arm64FloatAddress {
    Literal {
        address: u64,
    },
    Base {
        base: u8,
        offset: i64,
        #[serde(skip_serializing_if = "Option::is_none")]
        index: Option<Arm64FloatIndex>,
        #[serde(skip_serializing_if = "Option::is_none")]
        writeback: Option<i64>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        pre_indexed: bool,
    },
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Arm64FloatEffect {
    Unary {
        operator: &'static str,
        destination: Arm64FloatRegister,
        source: Arm64FloatRegister,
    },
    Binary {
        operator: &'static str,
        destination: Arm64FloatRegister,
        left: Arm64FloatRegister,
        right: Arm64FloatRegister,
    },
    Fused {
        operator: &'static str,
        destination: Arm64FloatRegister,
        left: Arm64FloatRegister,
        right: Arm64FloatRegister,
        addend: Arm64FloatRegister,
    },
    Immediate {
        destination: Arm64FloatRegister,
        bits: u64,
    },
    Compare {
        left: Arm64FloatRegister,
        right: Option<Arm64FloatRegister>,
        signaling: bool,
    },
    ConditionalCompare {
        left: Arm64FloatRegister,
        right: Arm64FloatRegister,
        condition: &'static str,
        else_nzcv: u8,
        signaling: bool,
    },
    Select {
        destination: Arm64FloatRegister,
        left: Arm64FloatRegister,
        right: Arm64FloatRegister,
        condition: &'static str,
    },
    FromInteger {
        operator: &'static str,
        destination: Arm64FloatRegister,
        source: u8,
        integer_width: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        fractional_bits: Option<u8>,
    },
    ToInteger {
        operator: &'static str,
        destination: u8,
        integer_width: u8,
        source: Arm64FloatRegister,
        #[serde(skip_serializing_if = "Option::is_none")]
        fractional_bits: Option<u8>,
    },
    SimdConvert {
        operator: &'static str,
        destination: Arm64FloatRegister,
        source: Arm64FloatRegister,
    },
    Load {
        destination: Arm64FloatRegister,
        second: Option<Arm64FloatRegister>,
        address: Arm64FloatAddress,
        mnemonic: &'static str,
    },
    Store {
        source: Arm64FloatRegister,
        second: Option<Arm64FloatRegister>,
        address: Arm64FloatAddress,
        mnemonic: &'static str,
    },
}

impl Arm64FloatEffect {
    pub(crate) fn destination(self) -> Option<Arm64FloatRegister> {
        match self {
            Self::Unary { destination, .. }
            | Self::Binary { destination, .. }
            | Self::Fused { destination, .. }
            | Self::Immediate { destination, .. }
            | Self::Select { destination, .. }
            | Self::FromInteger { destination, .. }
            | Self::SimdConvert { destination, .. }
            | Self::Load { destination, .. } => Some(destination),
            _ => None,
        }
    }

    pub(crate) fn sources(self) -> [Option<Arm64FloatRegister>; 3] {
        let some = Some;
        match self {
            Self::Unary { source, .. }
            | Self::ToInteger { source, .. }
            | Self::SimdConvert { source, .. } => [some(source), None, None],
            Self::Binary { left, right, .. }
            | Self::Select { left, right, .. }
            | Self::ConditionalCompare { left, right, .. } => [some(left), some(right), None],
            Self::Fused {
                left,
                right,
                addend,
                ..
            } => [some(left), some(right), some(addend)],
            Self::Compare { left, right, .. } => [some(left), right, None],
            Self::Store { source, second, .. } => [some(source), second, None],
            _ => [None; 3],
        }
    }
}

pub(crate) fn decode(word: u32, pc: u64) -> Option<Arm64FloatEffect> {
    use Arm64FloatEffect::*;
    use Arm64FloatWidth::*;

    if let Some(memory) = decode_memory(word, pc) {
        return Some(memory);
    }
    if word & 0xd000_0000 == 0x5000_0000
        && let Some((operator, width)) = simd_conversion(word & !(1 << 28))
    {
        return Some(SimdConvert {
            operator,
            destination: Arm64FloatRegister::new((word & 31) as u8, width),
            source: Arm64FloatRegister::new(((word >> 5) & 31) as u8, width),
        });
    }
    let width = match (word >> 22) & 3 {
        0 => F32,
        1 => F64,
        3 => F16,
        _ => return None,
    };
    let rd = (word & 31) as u8;
    let rn = ((word >> 5) & 31) as u8;
    let rm = ((word >> 16) & 31) as u8;
    let register = |index| Arm64FloatRegister::new(index, width);
    let destination = register(rd);
    let source = register(rn);
    let right = register(rm);
    if word & 0xff20_7c00 == 0x1e20_4000 {
        let (operator, target_width) = match (word >> 15) & 63 {
            0 => ("fmov", width),
            1 => ("fabs", width),
            2 => ("fneg", width),
            3 => ("fsqrt", width),
            4 if width != F32 => ("fcvt", F32),
            5 if width != F64 => ("fcvt", F64),
            7 if width != F16 => ("fcvt", F16),
            8 => ("frintn", width),
            9 => ("frintp", width),
            10 => ("frintm", width),
            11 => ("frintz", width),
            12 => ("frinta", width),
            14 => ("frintx", width),
            15 => ("frinti", width),
            _ => return None,
        };
        return Some(Unary {
            operator,
            destination: Arm64FloatRegister::new(rd, target_width),
            source,
        });
    }
    if word & 0xff20_0c00 == 0x1e20_0800 {
        let operator = [
            "fmul", "fdiv", "fadd", "fsub", "fmax", "fmin", "fmaxnm", "fminnm", "fnmul",
        ]
        .get(((word >> 12) & 15) as usize)?;
        return Some(Binary {
            operator,
            destination,
            left: source,
            right,
        });
    }
    if word & 0xff00_0000 == 0x1f00_0000 {
        let opcode = ((word >> 15) & 1) | ((word >> 20) & 2);
        return Some(Fused {
            operator: ["fmadd", "fmsub", "fnmadd", "fnmsub"][opcode as usize],
            destination,
            left: source,
            right,
            addend: register(((word >> 10) & 31) as u8),
        });
    }
    if word & 0xff20_fc07 == 0x1e20_2000 {
        let zero = word & 8 != 0;
        if zero && rm != 0 {
            return None;
        }
        return Some(Compare {
            left: source,
            right: (!zero).then_some(right),
            signaling: word & 16 != 0,
        });
    }
    if word & 0xff20_0c00 == 0x1e20_0400 {
        return Some(ConditionalCompare {
            left: source,
            right,
            condition: CONDITIONS[((word >> 12) & 15) as usize],
            else_nzcv: (word & 15) as u8,
            signaling: word & 16 != 0,
        });
    }
    if word & 0xff20_0c00 == 0x1e20_0c00 {
        return Some(Select {
            destination,
            left: source,
            right,
            condition: CONDITIONS[((word >> 12) & 15) as usize],
        });
    }
    if word & 0xff20_1fe0 == 0x1e20_1000 {
        let bits = expand_immediate(width, (word >> 13) as u8);
        return Some(Immediate { destination, bits });
    }
    let integer_width = if word >> 31 == 0 { 32 } else { 64 };
    if word & 0x7f20_0000 == 0x1e00_0000 {
        let fractional_bits = 64 - ((word >> 10) & 63) as u8;
        if fractional_bits > integer_width {
            return None;
        }
        let fractional_bits = Some(fractional_bits);
        return match (word >> 16) & 31 {
            op @ (2 | 3) => Some(FromInteger {
                operator: if op == 2 { "scvtf" } else { "ucvtf" },
                destination,
                source: rn,
                integer_width,
                fractional_bits,
            }),
            op @ (24 | 25) => Some(ToInteger {
                operator: if op == 24 { "fcvtzs" } else { "fcvtzu" },
                destination: rd,
                source,
                integer_width,
                fractional_bits,
            }),
            _ => None,
        };
    }
    match word & 0x7f3f_fc00 {
        code @ (0x1e22_0000 | 0x1e23_0000) => Some(FromInteger {
            operator: if code & (1 << 16) == 0 {
                "scvtf"
            } else {
                "ucvtf"
            },
            destination,
            source: rn,
            integer_width,
            fractional_bits: None,
        }),
        0x1e26_0000 if width == F16 || integer_width == width.bits() => Some(ToInteger {
            operator: "fmov",
            destination: rd,
            source,
            integer_width,
            fractional_bits: None,
        }),
        0x1e27_0000 if width == F16 || integer_width == width.bits() => Some(FromInteger {
            operator: "fmov",
            destination,
            source: rn,
            integer_width,
            fractional_bits: None,
        }),
        code => {
            let operator = match code {
                0x1e20_0000 => "fcvtns",
                0x1e21_0000 => "fcvtnu",
                0x1e24_0000 => "fcvtas",
                0x1e25_0000 => "fcvtau",
                0x1e28_0000 => "fcvtps",
                0x1e29_0000 => "fcvtpu",
                0x1e30_0000 => "fcvtms",
                0x1e31_0000 => "fcvtmu",
                0x1e38_0000 => "fcvtzs",
                0x1e39_0000 => "fcvtzu",
                _ => return None,
            };
            Some(ToInteger {
                operator,
                destination: rd,
                source,
                integer_width,
                fractional_bits: None,
            })
        }
    }
}

fn decode_memory(word: u32, pc: u64) -> Option<Arm64FloatEffect> {
    use Arm64FloatAddress::*;
    use Arm64FloatWidth::*;

    if word & (1 << 26) == 0 {
        return None;
    }
    let size = word >> 30;
    let index = (word & 31) as u8;
    let base = ((word >> 5) & 31) as u8;
    if word & 0x3f00_0000 == 0x1c00_0000 {
        let width = match size {
            0 => F32,
            1 => F64,
            _ => return None,
        };
        let address = arm64::memory_target(word, pc)?;
        return Some(Arm64FloatEffect::Load {
            destination: Arm64FloatRegister::new(index, width),
            second: None,
            address: Literal { address },
            mnemonic: "ldr",
        });
    }
    let pair = word & 0x3e00_0000 == 0x2c00_0000;
    let load = word & (1 << 22) != 0;
    let pair_mode = (word >> 23) & 3;
    let (width, second, offset, writeback) = if pair {
        let width = match size {
            0 => F32,
            1 => F64,
            _ => return None,
        };
        let second = ((word >> 10) & 31) as u8;
        if load && second == index {
            return None;
        }
        let imm7 = (((word >> 15) & 127) as i32) << 25 >> 25;
        let displacement = i64::from(imm7) * i64::from(width.bits() / 8);
        (
            width,
            Some(Arm64FloatRegister::new(second, width)),
            Offset::Immediate(if pair_mode == 1 { 0 } else { displacement }),
            matches!(pair_mode, 1 | 3).then_some(displacement),
        )
    } else {
        let width = match size {
            1 => F16,
            2 => F32,
            3 => F64,
            _ => return None,
        };
        if word & (1 << 23) != 0 || word & 0x3f20_0c00 == 0x3c00_0800 {
            return None;
        }
        let (offset, writeback) =
            arm64_values::memory_operand(word & !(1 << 26), width.bits() / 8)?;
        (width, None, offset, writeback)
    };
    let (offset, index_register) = match offset {
        Offset::Immediate(offset) => (offset, None),
        Offset::Register { reg, option, shift } => (
            0,
            Some(Arm64FloatIndex {
                register: reg,
                extension: option,
                shift,
            }),
        ),
    };
    let pre_indexed = if pair {
        pair_mode == 3
    } else {
        word & 0x3f20_0c00 == 0x3c00_0c00
    };
    let address = Base {
        base,
        offset,
        index: index_register,
        writeback,
        pre_indexed,
    };
    let register = Arm64FloatRegister::new(index, width);
    let unscaled = word & 0x3f20_0c00 == 0x3c00_0000;
    let mnemonic = match (load, pair, pair_mode == 0, unscaled) {
        (true, true, true, _) => "ldnp",
        (false, true, true, _) => "stnp",
        (true, true, false, _) => "ldp",
        (false, true, false, _) => "stp",
        (true, false, _, true) => "ldur",
        (false, false, _, true) => "stur",
        (true, false, _, false) => "ldr",
        (false, false, _, false) => "str",
    };
    Some(if load {
        Arm64FloatEffect::Load {
            destination: register,
            second,
            address,
            mnemonic,
        }
    } else {
        Arm64FloatEffect::Store {
            source: register,
            second,
            address,
            mnemonic,
        }
    })
}

pub(super) fn simd_conversion(word: u32) -> Option<(&'static str, Arm64FloatWidth)> {
    use Arm64FloatWidth::*;

    let (to_float, width) = match word & 0x9fff_fc00 {
        0x0e79_d800 => (true, F16),
        0x0ef9_b800 => (false, F16),
        0x0e21_d800 => (true, F32),
        0x0e61_d800 => (true, F64),
        0x0ea1_b800 => (false, F32),
        0x0ee1_b800 => (false, F64),
        _ => return None,
    };
    let operator = match (to_float, word & (1 << 29) != 0) {
        (true, false) => "scvtf",
        (true, true) => "ucvtf",
        (false, false) => "fcvtzs",
        (false, true) => "fcvtzu",
    };
    Some((operator, width))
}

pub(super) fn expand_immediate(width: Arm64FloatWidth, imm: u8) -> u64 {
    let exponent = (i32::from(imm) >> 4 & 3) + if imm & 64 == 0 { 1 } else { -3 };
    let fraction = u64::from(imm & 15);
    let sign = u64::from(imm >> 7);
    match width {
        Arm64FloatWidth::F16 => sign << 15 | ((exponent + 15) as u64) << 10 | fraction << 6,
        Arm64FloatWidth::F32 => sign << 31 | ((exponent + 127) as u64) << 23 | fraction << 19,
        Arm64FloatWidth::F64 => sign << 63 | ((exponent + 1023) as u64) << 52 | fraction << 48,
    }
}

pub(crate) fn immediate(width: Arm64FloatWidth, bits: u64) -> String {
    match width {
        Arm64FloatWidth::F16 => format!("{:?}", widen_half(bits as u16)),
        Arm64FloatWidth::F32 => format!("{:?}", f32::from_bits(bits as u32)),
        Arm64FloatWidth::F64 => format!("{:?}", f64::from_bits(bits)),
    }
}

fn widen_half(bits: u16) -> f32 {
    let sign = u32::from(bits & 0x8000) << 16;
    let exponent = u32::from((bits >> 10) & 31);
    let fraction = u32::from(bits & 1023);
    if exponent == 0 {
        let magnitude = f32::from(bits & 1023) * (1.0 / 16_777_216.0);
        return f32::from_bits(magnitude.to_bits() | sign);
    }
    let exponent = if exponent == 31 { 255 } else { exponent + 112 };
    f32::from_bits(sign | exponent << 23 | fraction << 13)
}

fn gpr(index: u8, width: u8) -> String {
    match (index, width) {
        (31, 32) => "wzr".into(),
        (31, _) => "xzr".into(),
        (_, 32) => format!("w{index}"),
        _ => format!("x{index}"),
    }
}

impl fmt::Display for Arm64FloatAddress {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self::Base {
            base,
            offset,
            index,
            writeback,
            pre_indexed,
        } = *self
        else {
            let Self::Literal { address } = *self else {
                unreachable!()
            };
            return write!(out, "#{address:#x}");
        };
        let base = if base == 31 {
            "sp".into()
        } else {
            gpr(base, 64)
        };
        write!(out, "[{base}")?;
        if let Some(index) = index {
            let width = if index.extension & 1 == 0 { 32 } else { 64 };
            let extension = match index.extension {
                2 => "uxtw",
                3 => "lsl",
                6 => "sxtw",
                7 => "sxtx",
                _ => unreachable!(),
            };
            write!(out, ", {}", gpr(index.register, width))?;
            if index.extension != 3 || index.shift != 0 {
                write!(out, ", {extension}")?;
            }
            if index.shift != 0 {
                write!(out, " #{}", index.shift)?;
            }
        }
        if let Some(displacement) = writeback {
            return if pre_indexed {
                write!(out, ", #{offset}]!")
            } else {
                write!(out, "], #{displacement}")
            };
        }
        if offset != 0 {
            write!(out, ", #{}", offset)?;
        }
        out.write_str("]")
    }
}

impl fmt::Display for Arm64FloatEffect {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        use Arm64FloatEffect::*;
        match *self {
            Unary {
                operator,
                destination,
                source,
            }
            | SimdConvert {
                operator,
                destination,
                source,
            } => {
                write!(out, "{operator} {destination}, {source}")
            }
            Binary {
                operator,
                destination,
                left,
                right,
            } => write!(out, "{operator} {destination}, {left}, {right}"),
            Fused {
                operator,
                destination,
                left,
                right,
                addend,
            } => write!(out, "{operator} {destination}, {left}, {right}, {addend}"),
            Immediate { destination, bits } => write!(
                out,
                "fmov {destination}, #{}",
                immediate(destination.width, bits)
            ),
            Compare {
                left,
                right,
                signaling,
            } => {
                write!(out, "{} {left}, ", if signaling { "fcmpe" } else { "fcmp" })?;
                if let Some(right) = right {
                    write!(out, "{right}")
                } else {
                    out.write_str("#0.0")
                }
            }
            ConditionalCompare {
                left,
                right,
                condition,
                else_nzcv,
                signaling,
            } => {
                let mnemonic = if signaling { "fccmpe" } else { "fccmp" };
                write!(out, "{mnemonic} {left}, {right}, #{else_nzcv}, {condition}")
            }
            Select {
                destination,
                left,
                right,
                condition,
            } => write!(out, "fcsel {destination}, {left}, {right}, {condition}"),
            FromInteger {
                operator,
                destination,
                source,
                integer_width,
                fractional_bits,
            } => {
                write!(
                    out,
                    "{operator} {destination}, {}",
                    gpr(source, integer_width)
                )?;
                if let Some(bits) = fractional_bits {
                    write!(out, ", #{bits}")?;
                }
                Ok(())
            }
            ToInteger {
                operator,
                destination,
                source,
                integer_width,
                fractional_bits,
            } => {
                write!(
                    out,
                    "{operator} {}, {source}",
                    gpr(destination, integer_width)
                )?;
                if let Some(bits) = fractional_bits {
                    write!(out, ", #{bits}")?;
                }
                Ok(())
            }
            Load {
                destination: first,
                second,
                address,
                mnemonic,
            }
            | Store {
                source: first,
                second,
                address,
                mnemonic,
            } => {
                write!(out, "{mnemonic} {first}, ")?;
                if let Some(second) = second {
                    write!(out, "{second}, ")?;
                }
                write!(out, "{address}")
            }
        }
    }
}
