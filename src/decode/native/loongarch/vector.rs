use super::{bits, compare_mnemonic, signed};
use std::fmt;

const LANES: [&str; 4] = [".b", ".h", ".w", ".d"];
const UNSIGNED_LANES: [&str; 4] = [".bu", ".hu", ".wu", ".du"];

#[derive(Clone, Copy)]
enum Bank {
    Lsx,
    Lasx,
}

impl Bank {
    fn from_bit(word: u32, mask: u32) -> Self {
        if word & mask == 0 {
            Self::Lsx
        } else {
            Self::Lasx
        }
    }
}

#[derive(Clone, Copy)]
pub(in crate::decode) enum Memory {
    Offset(i64),
    Indexed,
}

#[derive(Clone, Copy)]
enum Operands {
    Two,
    Three,
    Four,
    Immediate(i64),
    LoadImmediate(i64),
    Splat,
    Insert(u32),
    Extract(u32),
    Condition,
    Memory(Memory),
    StoreLane { offset: i64, lane: u32 },
}

pub(in crate::decode) struct Instruction {
    bank: Bank,
    name: &'static str,
    suffix: &'static str,
    word: u32,
    operands: Operands,
}

impl Instruction {
    pub(in crate::decode) fn memory(&self) -> Option<Memory> {
        match self.operands {
            Operands::Memory(memory) => Some(memory),
            Operands::StoreLane { offset, .. } => Some(Memory::Offset(offset)),
            _ => None,
        }
    }

    pub(in crate::decode) fn writes_gpr(&self) -> bool {
        matches!(self.operands, Operands::Extract(_))
    }
}

impl fmt::Display for Instruction {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (prefix, register) = match self.bank {
            Bank::Lsx => ("v", "vr"),
            Bank::Lasx => ("xv", "xr"),
        };
        let d = bits(self.word, 0, 5);
        let j = bits(self.word, 5, 5);
        let k = bits(self.word, 10, 5);
        let a = bits(self.word, 15, 5);
        write!(out, "{prefix}{}{} ", self.name, self.suffix)?;
        match self.operands {
            Operands::Two => write!(out, "${register}{d}, ${register}{j}"),
            Operands::Three => write!(out, "${register}{d}, ${register}{j}, ${register}{k}"),
            Operands::Four => write!(
                out,
                "${register}{d}, ${register}{j}, ${register}{k}, ${register}{a}"
            ),
            Operands::Immediate(value) => write!(out, "${register}{d}, ${register}{j}, {value}"),
            Operands::LoadImmediate(value) => write!(out, "${register}{d}, {value}"),
            Operands::Splat => write!(out, "${register}{d}, $r{j}"),
            Operands::Insert(lane) => write!(out, "${register}{d}, $r{j}, {lane}"),
            Operands::Extract(lane) => write!(out, "$r{d}, ${register}{j}, {lane}"),
            Operands::Condition => write!(out, "$fcc{d}, ${register}{j}"),
            Operands::Memory(Memory::Offset(offset)) => {
                write!(out, "${register}{d}, $r{j}, {offset}")
            }
            Operands::Memory(Memory::Indexed) => write!(out, "${register}{d}, $r{j}, $r{k}"),
            Operands::StoreLane { offset, lane } => {
                write!(out, "${register}{d}, $r{j}, {offset}, {lane}")
            }
        }
    }
}

pub(in crate::decode) fn decode(word: u32) -> Option<Instruction> {
    let (bank, name, suffix, operands) = match word >> 26 {
        0x1c | 0x1d => {
            // These ALU families share encodings across vector banks except for bit 26.
            let bank = Bank::from_bit(word, 0x0400_0000);
            let (name, suffix, operands) = arithmetic(bank, word & !0x0400_0000)?;
            (bank, name, suffix, operands)
        }
        0x0b | 0x0c | 0x0e => memory(word)?,
        0x02 | 0x03 => fused_compare_and_select(word)?,
        _ => return None,
    };
    Some(Instruction {
        bank,
        name,
        suffix,
        word,
        operands,
    })
}

type Operation = (&'static str, &'static str, Operands);

fn arithmetic(bank: Bank, opcode: u32) -> Option<Operation> {
    if let Some((name, suffix)) = integer_lanes(opcode) {
        return Some((name, suffix, Operands::Three));
    }
    let op = match opcode & 0xffff_8000 {
        0x7126_0000 => ("and", ".v"),
        0x7126_8000 => ("or", ".v"),
        0x7127_0000 => ("xor", ".v"),
        0x7127_8000 => ("nor", ".v"),
        0x7128_0000 => ("andn", ".v"),
        0x7128_8000 => ("orn", ".v"),
        0x7130_8000 => ("fadd", ".s"),
        0x7131_0000 => ("fadd", ".d"),
        0x7132_8000 => ("fsub", ".s"),
        0x7133_0000 => ("fsub", ".d"),
        0x7138_8000 => ("fmul", ".s"),
        0x7139_0000 => ("fmul", ".d"),
        0x713a_8000 => ("fdiv", ".s"),
        0x713b_0000 => ("fdiv", ".d"),
        0x713c_8000 => ("fmax", ".s"),
        0x713d_0000 => ("fmax", ".d"),
        0x713e_8000 => ("fmin", ".s"),
        0x713f_0000 => ("fmin", ".d"),
        0x7140_8000 => ("fmaxa", ".s"),
        0x7141_0000 => ("fmaxa", ".d"),
        0x7142_8000 => ("fmina", ".s"),
        0x7143_0000 => ("fmina", ".d"),
        0x7146_0000 => ("fcvt", ".h.s"),
        0x7146_8000 => ("fcvt", ".s.d"),
        0x7148_0000 => ("ffint", ".s.l"),
        0x714b_0000 => ("ftintrz", ".w.d"),
        _ => return unary(opcode).or_else(|| immediate_or_lane(bank, opcode)),
    };
    Some((op.0, op.1, Operands::Three))
}

fn integer_lanes(opcode: u32) -> Option<(&'static str, &'static str)> {
    let (name, unsigned) = match opcode & 0xfffe_0000 {
        0x7000_0000 => ("seq", false),
        0x7002_0000 => ("sle", false),
        0x7004_0000 => ("sle", true),
        0x7006_0000 => ("slt", false),
        0x7008_0000 => ("slt", true),
        0x700a_0000 => ("add", false),
        0x700c_0000 => ("sub", false),
        0x7046_0000 => ("sadd", false),
        0x7048_0000 => ("ssub", false),
        0x704a_0000 => ("sadd", true),
        0x704c_0000 => ("ssub", true),
        0x7070_0000 => ("max", false),
        0x7072_0000 => ("min", false),
        0x7074_0000 => ("max", true),
        0x7076_0000 => ("min", true),
        0x7084_0000 => ("mul", false),
        0x70a8_0000 => ("madd", false),
        0x70aa_0000 => ("msub", false),
        0x70e8_0000 => ("sll", false),
        0x70ea_0000 => ("srl", false),
        0x70ec_0000 => ("sra", false),
        0x70ee_0000 => ("rotr", false),
        0x7116_0000 => ("packev", false),
        0x7118_0000 => ("packod", false),
        0x711a_0000 => ("ilvl", false),
        0x711c_0000 => ("ilvh", false),
        0x711e_0000 => ("pickev", false),
        0x7120_0000 => ("pickod", false),
        _ => return None,
    };
    let lanes = if unsigned { UNSIGNED_LANES } else { LANES };
    Some((name, lanes[bits(opcode, 15, 2) as usize]))
}

fn unary(opcode: u32) -> Option<Operation> {
    let (name, suffix) = match opcode & 0xffff_fc00 {
        0x729c_9800 if bits(opcode, 0, 5) < 8 => {
            return Some(("seteqz", ".v", Operands::Condition));
        }
        0x729c_9c00 if bits(opcode, 0, 5) < 8 => {
            return Some(("setnez", ".v", Operands::Condition));
        }
        0x729c_d400 => ("fclass", ".s"),
        0x729c_d800 => ("fclass", ".d"),
        0x729c_e400 => ("fsqrt", ".s"),
        0x729c_e800 => ("fsqrt", ".d"),
        0x729d_3400 => ("frint", ".s"),
        0x729d_3800 => ("frint", ".d"),
        0x729d_6400 => ("frintrz", ".s"),
        0x729d_6800 => ("frintrz", ".d"),
        0x729d_e800 => ("fcvtl", ".s.h"),
        0x729d_ec00 => ("fcvth", ".s.h"),
        0x729d_f000 => ("fcvtl", ".d.s"),
        0x729d_f400 => ("fcvth", ".d.s"),
        0x729e_0000 => ("ffint", ".s.w"),
        0x729e_0400 => ("ffint", ".s.wu"),
        0x729e_0800 => ("ffint", ".d.l"),
        0x729e_0c00 => ("ffint", ".d.lu"),
        0x729e_4800 => ("ftintrz", ".w.s"),
        0x729e_4c00 => ("ftintrz", ".l.d"),
        0x729e_7000 => ("ftintrz", ".wu.s"),
        0x729e_7400 => ("ftintrz", ".lu.d"),
        _ => return None,
    };
    Some((name, suffix, Operands::Two))
}

fn immediate_or_lane(bank: Bank, opcode: u32) -> Option<Operation> {
    if opcode & 0xffff_f000 == 0x729f_0000 {
        let lane = bits(opcode, 10, 2) as usize;
        return Some(("replgr2vr", LANES[lane], Operands::Splat));
    }
    let kind = opcode & 0xffff_8000;
    if matches!(kind, 0x72eb_8000 | 0x72ef_8000 | 0x72f3_8000) {
        let (size, width) = match (bank, bits(opcode, 10, 5)) {
            (Bank::Lsx, 0..=15) => (0, 4),
            (Bank::Lsx, 16..=23) => (1, 3),
            (Bank::Lsx, 24..=27) => (2, 2),
            (Bank::Lsx, 28..=29) => (3, 1),
            (Bank::Lasx, 16..=23) => (2, 3),
            (Bank::Lasx, 24..=27) => (3, 2),
            _ => return None,
        };
        let lane = bits(opcode, 10, width);
        return Some(match kind {
            0x72eb_8000 => ("insgr2vr", LANES[size], Operands::Insert(lane)),
            0x72ef_8000 => ("pickve2gr", LANES[size], Operands::Extract(lane)),
            _ => ("pickve2gr", UNSIGNED_LANES[size], Operands::Extract(lane)),
        });
    }

    let (name, suffix) = match opcode & 0xfffc_0000 {
        0x7390_0000 => ("shuf4i", ".b"),
        0x7394_0000 => ("shuf4i", ".h"),
        0x7398_0000 => ("shuf4i", ".w"),
        0x73d0_0000 => ("andi", ".b"),
        0x73d4_0000 => ("ori", ".b"),
        0x73d8_0000 => ("xori", ".b"),
        0x73dc_0000 => ("nori", ".b"),
        0x73e0_0000 => {
            return Some((
                "ldi",
                "",
                Operands::LoadImmediate(signed(bits(opcode, 5, 13), 13)),
            ));
        }
        _ => return immediate_shift(opcode),
    };
    Some((
        name,
        suffix,
        Operands::Immediate(i64::from(bits(opcode, 10, 8))),
    ))
}

fn immediate_shift(opcode: u32) -> Option<Operation> {
    let name = match opcode & 0xfffe_0000 {
        0x72a0_0000 => "rotri",
        0x732c_0000 => "slli",
        0x7330_0000 => "srli",
        0x7334_0000 => "srai",
        _ => return None,
    };
    let tag = bits(opcode, 13, 4);
    if tag == 0 {
        return None;
    }
    // The highest tag bit selects the lane size. Lower bits belong to the shift amount.
    let size = tag.ilog2();
    let amount = i64::from(bits(opcode, 10, 3 + size));
    Some((name, LANES[size as usize], Operands::Immediate(amount)))
}

type VectorOperation = (Bank, &'static str, &'static str, Operands);

fn memory(word: u32) -> Option<VectorOperation> {
    let offset = |width| signed(bits(word, 10, width), width);
    let result = match word & 0xffc0_0000 {
        0x2c00_0000 => Some((Bank::Lsx, "ld")),
        0x2c40_0000 => Some((Bank::Lsx, "st")),
        0x2c80_0000 => Some((Bank::Lasx, "ld")),
        0x2cc0_0000 => Some((Bank::Lasx, "st")),
        _ => None,
    };
    if let Some((bank, name)) = result {
        return Some((bank, name, "", Operands::Memory(Memory::Offset(offset(12)))));
    }
    let result = match word & 0xffff_8000 {
        0x3840_0000 => Some((Bank::Lsx, "ldx")),
        0x3844_0000 => Some((Bank::Lsx, "stx")),
        0x3848_0000 => Some((Bank::Lasx, "ldx")),
        0x384c_0000 => Some((Bank::Lasx, "stx")),
        _ => None,
    };
    if let Some((bank, name)) = result {
        return Some((bank, name, "", Operands::Memory(Memory::Indexed)));
    }
    if word >> 26 != 0x0c {
        return None;
    }

    let bank = Bank::from_bit(word, 0x0200_0000);
    let opcode = word & !0x0200_0000;
    for (size, suffix) in LANES.into_iter().enumerate() {
        let size = size as u32;
        // The encoded displacement counts elements. Assembly and cross-references use bytes.
        let replicate = 0x3000_0000 | (0x0080_0000 >> size);
        let width = 12 - size;
        if opcode >> (10 + width) == replicate >> (10 + width) {
            let displacement = offset(width) << size;
            return Some((
                bank,
                "ldrepl",
                suffix,
                Operands::Memory(Memory::Offset(displacement)),
            ));
        }
        let lane_width = 4 + u32::from(matches!(bank, Bank::Lasx)) - size;
        let store = replicate | 0x0100_0000;
        if opcode >> (18 + lane_width) == store >> (18 + lane_width) {
            let lane = bits(word, 18, lane_width);
            return Some((
                bank,
                "stelm",
                suffix,
                Operands::StoreLane {
                    offset: offset(8) << size,
                    lane,
                },
            ));
        }
    }
    None
}

fn fused_compare_and_select(word: u32) -> Option<VectorOperation> {
    let opcode = word >> 20;
    let comparison = match opcode {
        0x0c5 => Some((Bank::Lsx, ".s")),
        0x0c6 => Some((Bank::Lsx, ".d")),
        0x0c9 => Some((Bank::Lasx, ".s")),
        0x0ca => Some((Bank::Lasx, ".d")),
        _ => None,
    };
    if let Some((bank, suffix)) = comparison {
        return Some((bank, compare_mnemonic(word)?, suffix, Operands::Three));
    }
    match opcode {
        0x0d1 => return Some((Bank::Lsx, "bitsel", ".v", Operands::Four)),
        0x0d2 => return Some((Bank::Lasx, "bitsel", ".v", Operands::Four)),
        _ => {}
    }
    let (bank, opcode) = match opcode {
        0x091..=0x09e => (Bank::Lsx, opcode - 0x090),
        0x0a1..=0x0ae => (Bank::Lasx, opcode - 0x0a0),
        _ => return None,
    };
    let (name, suffix) = match opcode {
        1 => ("fmadd", ".s"),
        2 => ("fmadd", ".d"),
        5 => ("fmsub", ".s"),
        6 => ("fmsub", ".d"),
        9 => ("fnmadd", ".s"),
        10 => ("fnmadd", ".d"),
        13 => ("fnmsub", ".s"),
        14 => ("fnmsub", ".d"),
        _ => return None,
    };
    Some((bank, name, suffix, Operands::Four))
}
