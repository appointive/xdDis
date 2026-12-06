use super::Analysis;
use crate::{
    decode::{
        Flow, Instruction,
        arm64_values::{
            CALL_CLOBBERS, CompareOperand, FLAGS, Offset, ValueOp, condition_holds, extend,
            extract_pair, register_mask, value_op, word,
        },
    },
    image::Image,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};

const STATE_LIMIT: usize = 150_000;
const HELPER_INSTRUCTIONS: usize = 2048;

#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
struct State {
    registers: [u64; 31],
    known: u32,
    nzcv: Option<u8>,
}

impl State {
    fn get(&self, reg: u8) -> Option<u64> {
        match reg {
            0..=30 if self.known & (1 << reg) != 0 => Some(self.registers[usize::from(reg)]),
            31 => Some(0),
            _ => None,
        }
    }

    fn set(&mut self, reg: u8, value: Option<u64>) {
        if reg >= 31 {
            return;
        }
        self.registers[usize::from(reg)] = value.unwrap_or(0);
        self.known = (self.known & !(1 << reg)) | (u32::from(value.is_some()) << reg);
    }

    fn clobber(&mut self, mut writes: u32) {
        while writes != 0 {
            self.set(writes.trailing_zeros() as u8, None);
            writes &= writes - 1;
        }
    }

    fn keep_live(&mut self, mask: u32) {
        self.clobber(self.known & !mask);
        if mask & FLAGS == 0 {
            self.nzcv = None;
        }
    }

    fn offset(&self, offset: Offset) -> Option<u64> {
        match offset {
            Offset::Immediate(value) => Some(value as u64),
            Offset::Register { reg, option, shift } => {
                Some(extend(self.get(reg)?, option) << shift)
            }
        }
    }

    fn step(&mut self, operation: ValueOp, image: &Image<'_>) -> Option<()> {
        match operation {
            ValueOp::Preserve => {}
            ValueOp::Clobber(writes) => self.clobber(writes),
            ValueOp::Unknown => return None,
            ValueOp::Constant { dst, value } => self.set(dst, Some(value)),
            ValueOp::Copy { dst, src, wide } => {
                self.set(dst, self.get(src).map(|value| truncate(value, wide)));
            }
            ValueOp::MovePart {
                dst,
                mask,
                value,
                wide,
            } => {
                self.set(
                    dst,
                    self.get(dst)
                        .map(|old| truncate((old & !mask) | value, wide)),
                );
            }
            ValueOp::ShiftRight {
                dst,
                src,
                shift,
                wide,
            } => {
                self.set(
                    dst,
                    self.get(src).map(|value| truncate(value, wide) >> shift),
                );
            }
            ValueOp::Bitfield { dst, src, field } => {
                let old = if field.reads_destination() {
                    self.get(dst)
                } else {
                    Some(0)
                };
                self.set(
                    dst,
                    old.zip(self.get(src))
                        .map(|(old, src)| field.evaluate(old, src)),
                );
            }
            ValueOp::Extract {
                dst,
                left,
                right,
                shift,
                wide,
            } => {
                let left = if shift == 0 { Some(0) } else { self.get(left) };
                let width = if wide { 64 } else { 32 };
                self.set(
                    dst,
                    left.zip(self.get(right))
                        .map(|(left, right)| extract_pair(width, shift, left, right)),
                );
            }
            ValueOp::Logic {
                dst,
                src,
                op,
                value,
                wide,
            } => {
                let result = self
                    .get(src)
                    .zip(value.value(wide, |reg| self.get(reg)))
                    .map(|(src, value)| {
                        truncate(
                            match op {
                                1 => src | value,
                                2 => src ^ value,
                                _ => src & value,
                            },
                            wide,
                        )
                    });
                if op == 3 {
                    let sign = if wide { 1 << 63 } else { 1 << 31 };
                    self.nzcv = result.map(|value| {
                        (u8::from(value & sign != 0) << 3) | (u8::from(value == 0) << 2)
                    });
                }
                self.set(dst, result);
            }
            ValueOp::Multiply(operation) => {
                self.set(
                    operation.dst,
                    operation.evaluate(|register| self.get(register)),
                );
            }
            ValueOp::Unary { dst, src, op, wide } => {
                self.set(dst, self.get(src).map(|value| op.evaluate(value, wide)));
            }
            ValueOp::AddSub {
                dst,
                left,
                right,
                wide,
                sub,
                flags,
            } => {
                let value = self
                    .get(left)
                    .zip(self.offset(right))
                    .map(|(left, right)| add_sub(left, right, wide, sub));
                if flags {
                    self.nzcv = value.map(|(_, flags)| flags);
                }
                self.set(dst, value.map(|(value, _)| value));
            }
            ValueOp::Carry(op) => {
                let value = self
                    .get(op.left)
                    .zip(self.get(op.right))
                    .zip(self.nzcv)
                    .map(|((left, right), flags)| {
                        add_with_carry(left, right, op.wide, op.subtract, flags & 2 != 0)
                    });
                if op.flags {
                    self.nzcv = value.map(|(_, flags)| flags);
                }
                self.set(op.dst, value.map(|(value, _)| value));
            }
            ValueOp::ConditionalCompare(compare) => {
                let evaluate = || {
                    let left = self.get(compare.left)?;
                    let right = match compare.right {
                        CompareOperand::Register(register) => self.get(register)?,
                        CompareOperand::Immediate(value) => u64::from(value),
                    };
                    Some(add_sub(left, right, compare.wide, compare.subtract).1)
                };
                self.nzcv = match self.test(compare.condition) {
                    Some(true) => evaluate(),
                    Some(false) => Some(compare.else_nzcv),
                    None => evaluate().filter(|&flags| flags == compare.else_nzcv),
                };
            }
            ValueOp::Load {
                dst,
                base,
                bytes,
                signed,
                wide,
                offset,
                writeback,
            } => {
                let original = self.get(base);
                let address = original
                    .zip(self.offset(offset))
                    .map(|(base, offset)| base.wrapping_add(offset));
                let value = address
                    .and_then(|address| image.readonly_data(address, usize::from(bytes)))
                    .map(|data| {
                        let mut raw = [0; 8];
                        raw[..data.len()].copy_from_slice(data);
                        let raw = u64::from_le_bytes(raw);
                        let value = if signed {
                            extend(raw, bytes.trailing_zeros() as u8 + 4)
                        } else {
                            raw
                        };
                        truncate(value, wide)
                    });
                if let Some(delta) = writeback {
                    if dst == base {
                        return None;
                    }
                    self.set(base, original.map(|base| base.wrapping_add_signed(delta)));
                }
                self.set(dst, value);
            }
        }
        Some(())
    }

    fn conditional(&self, word: u32) -> Option<bool> {
        let reg = (word & 31) as u8;
        let wide = word >> 31 != 0;
        match word & 0x7e00_0000 {
            0x3400_0000 => {
                let zero = truncate(self.get(reg)?, wide) == 0;
                return Some(zero ^ (word & 0x0100_0000 != 0));
            }
            0x3600_0000 => {
                let bit = ((word >> 19) & 31) | (u32::from(wide) << 5);
                let zero = self.get(reg)? & (1 << bit) == 0;
                return Some(zero ^ (word & 0x0100_0000 != 0));
            }
            _ => {}
        }
        if word & 0xff00_0000 != 0x5400_0000 {
            return None;
        }
        self.test((word & 15) as u8)
    }

    fn test(&self, condition: u8) -> Option<bool> {
        Some(condition >= 14 || condition_holds(condition, self.nzcv?))
    }
}

fn truncate(value: u64, wide: bool) -> u64 {
    if wide { value } else { u64::from(value as u32) }
}

fn add_sub(left: u64, right: u64, wide: bool, subtract: bool) -> (u64, u8) {
    add_with_carry(left, right, wide, subtract, subtract)
}

fn add_with_carry(left: u64, right: u64, wide: bool, subtract: bool, carry: bool) -> (u64, u8) {
    let left = truncate(left, wide);
    let right = truncate(if subtract { !right } else { right }, wide);
    let sum = u128::from(left) + u128::from(right) + u128::from(carry);
    let value = truncate(sum as u64, wide);
    let width = if wide { 64 } else { 32 };
    let sign = 1 << (width - 1);
    let carry = sum >> width != 0;
    let overflow = !(left ^ right) & (left ^ value) & sign != 0;
    let nzcv = (u8::from(value & sign != 0) << 3)
        | (u8::from(value == 0) << 2)
        | (u8::from(carry) << 1)
        | u8::from(overflow);
    (value, nzcv)
}

// Keep distinct proven constants at loop joins. Unknown branch conditions
// explore both paths, and an unknown return or exhausted budget ends the proof.
pub(super) fn values(image: &Image<'_>, report: &Analysis, entry: u64) -> Option<BTreeSet<u32>> {
    let instructions: BTreeMap<u64, &Instruction> = report
        .reachable_blocks(entry)
        .into_iter()
        .flat_map(|address| report.block_instructions(&report.blocks[&address]))
        .take(HELPER_INSTRUCTIONS + 1)
        .map(|instruction| (instruction.address, instruction))
        .collect();
    if instructions.len() > HELPER_INSTRUCTIONS {
        return None;
    }
    let live = liveness(&instructions, &report.non_returning_calls)?;
    let mut pending = vec![(entry, State::default())];
    let mut seen = HashSet::new();
    let mut returns = BTreeSet::new();
    while let Some((address, mut state)) = pending.pop() {
        state.keep_live(*live.get(&address)?);
        if !seen.insert((address, state)) {
            continue;
        }
        if seen.len() > STATE_LIMIT {
            return None;
        }
        let instruction = instructions.get(&address)?;
        let next = instruction.end();
        match instruction.flow {
            Flow::Next => {
                state.step(value_op(instruction), image)?;
                pending.push((next, state));
            }
            Flow::Call { .. } if report.non_returning_calls.contains(&address) => {}
            Flow::Call { .. } => {
                state.clobber(CALL_CLOBBERS);
                state.nzcv = None;
                pending.push((next, state));
            }
            Flow::Jump {
                target: Some(target),
            } => pending.push((target, state)),
            Flow::Jump { target: None } => return None,
            Flow::Conditional { target } => {
                let condition = state.conditional(word(instruction)?);
                if condition != Some(true) {
                    pending.push((next, state));
                }
                if condition != Some(false) {
                    pending.push((target, state));
                }
            }
            Flow::Return => {
                if !crate::decode::arm64_values::is_abi_return(word(instruction)?) {
                    return None;
                }
                returns.insert(state.get(0)? as u32);
            }
            Flow::Stop => {}
        }
    }
    (!returns.is_empty()).then_some(returns)
}

fn liveness(
    instructions: &BTreeMap<u64, &Instruction>,
    non_returning_calls: &BTreeSet<u64>,
) -> Option<BTreeMap<u64, u32>> {
    let mut live: BTreeMap<_, _> = instructions.keys().map(|&address| (address, 0)).collect();
    loop {
        let mut changed = false;
        for (&address, &instruction) in instructions.iter().rev() {
            let next = instruction.end();
            let get = |location: u64| live.get(&location).copied().unwrap_or(u32::MAX);
            let required = match instruction.flow {
                Flow::Next => {
                    let op = value_op(instruction);
                    let outputs = op.writes_mask();
                    let after = get(next);
                    (after & !outputs)
                        | if after & outputs != 0 {
                            op.reads_mask()
                        } else {
                            0
                        }
                }
                Flow::Call { .. } if non_returning_calls.contains(&address) => 0,
                Flow::Call { .. } => get(next) & !(CALL_CLOBBERS | FLAGS),
                Flow::Jump {
                    target: Some(target),
                } => get(target),
                Flow::Jump { target: None } => u32::MAX,
                Flow::Conditional { target } => {
                    let branch = word(instruction)?;
                    let tested = if matches!(branch & 0x7e00_0000, 0x3400_0000 | 0x3600_0000) {
                        register_mask((branch & 31) as u8)
                    } else {
                        FLAGS
                    };
                    tested | get(target) | get(next)
                }
                Flow::Return => 1,
                Flow::Stop => 0,
            };
            let old = live.get_mut(&address)?;
            changed |= *old != required;
            *old = required;
        }
        if !changed {
            return Some(live);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{analysis::Options, image::Mode};

    fn proven_returns(words: &[u32]) -> Option<BTreeSet<u32>> {
        let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let image = Image::raw(&bytes, Mode::Arm64, 0x1000).unwrap();
        let report = super::super::analyze(&image, &[], Options::default()).unwrap();
        values(&image, &report, 0x1000)
    }

    #[test]
    fn conditional_compare_selects_the_proven_constant_return() {
        let mut words = [
            0x5280_0120u32, // mov w0, #9
            0x7100_281f,    // cmp w0, #10
            0x7a49_3800,    // ccmp w0, #9, #0, lo
            0x5400_0060,    // b.eq pass
            0x5280_02e0,    // mov w0, #23
            0xd65f_03c0,    // ret
            0x5280_0220,    // mov w0, #17
            0xd65f_03c0,    // ret
        ];
        assert_eq!(proven_returns(&words), Some(BTreeSet::from([17])));
        words[1] = 0x7100_201f; // cmp w0, #8
        assert_eq!(proven_returns(&words), Some(BTreeSet::from([23])));
    }

    #[test]
    fn carry_arithmetic_follows_incoming_and_outgoing_flags() {
        let mut words = [
            0x1280_0000, // mov w0, #-1
            0x6b00_001f, // cmp w0, w0 (C = 1)
            0x3a1f_0000, // adcs w0, w0, wzr (result = 0, C = 1)
            0x1a1f_0000, // adc w0, w0, wzr (result = 1)
            0xd65f_03c0, // ret
        ];
        assert_eq!(proven_returns(&words), Some(BTreeSet::from([1])));
        words[1] = 0x3100_001f; // cmn w0, #0 (C = 0)
        assert_eq!(proven_returns(&words), Some(BTreeSet::from([u32::MAX])));
        words[2] = 0x7a00_03e0; // ngcs w0, w0 (result = 0, C = 0)
        assert_eq!(proven_returns(&words), Some(BTreeSet::from([0])));
        words[1] = 0x6b00_001f; // cmp w0, w0 (C = 1, so ngcs gives 1)
        assert_eq!(proven_returns(&words), Some(BTreeSet::from([1])));
        words[1] = 0xd503_201f; // nop leaves the incoming C unknown
        assert_eq!(proven_returns(&words), None);
    }

    #[test]
    fn bitfields_preserve_destination_bits_and_extract_zero_ignores_the_left_input() {
        assert_eq!(
            proven_returns(&[
                0x5280_0aa0, // mov w0, #0x55
                0x5280_1c01, // mov w1, #0xe0
                0x1305_1c21, // sbfx w1, w1, #5, #3
                0x3318_1c20, // bfi w0, w1, #8, #8
                0x1380_0040, // extr w0, w2, w0, #0
                0xd65f_03c0, // ret
            ]),
            Some(BTreeSet::from([0xff55]))
        );
    }
}
