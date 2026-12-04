use super::{Analyzer, RecoveryMethod};
use crate::{decode::x86_envelope_length, image::Mode};
use std::ops::Bound::{Excluded, Unbounded};

const MAX_FIXED_SKIP: usize = 32;
const MAX_X86_SKIP: usize = 15;

pub(super) fn find(analyzer: &mut Analyzer<'_, '_>, gap: u64) -> Option<(u64, RecoveryMethod)> {
    let mode = analyzer.image.mode;
    let code = analyzer.image.code_at(gap)?;
    let next = (Excluded(gap), Unbounded);
    let anchor = [
        analyzer.leaders.range(next).next().copied(),
        analyzer
            .report
            .instructions
            .range(next)
            .next()
            .map(|(&address, _)| address),
        analyzer
            .report
            .issues
            .range(next)
            .next()
            .map(|(&address, _)| address),
    ]
    .into_iter()
    .flatten()
    .min();
    let max_skip = if mode.is_x86() {
        MAX_X86_SKIP
    } else {
        MAX_FIXED_SKIP
    };
    let max_skip = max_skip.min(code.len().checked_sub(1)?);
    let max_skip = max_skip.min(anchor.map_or(usize::MAX, |address| {
        usize::try_from(address - gap).unwrap_or(usize::MAX)
    }));

    // Walk lengths that are available independently of operand decoding.
    let mut offset = 0;
    let mut structural_end = 0;
    while offset < max_skip {
        let Some(length) = encoded_length(mode, &code[offset..], gap.checked_add(offset as u64)?)
        else {
            break;
        };
        offset += length;
        if offset > max_skip {
            break;
        }
        structural_end = offset;
        if let Some(address) = candidate(analyzer, code, gap, offset, anchor) {
            return Some((address, RecoveryMethod::EncodedLength));
        }
    }
    if let Some(anchor) = anchor {
        if let Ok(offset) = usize::try_from(anchor - gap) {
            if offset <= max_skip && analyzer.report.instructions.contains_key(&anchor) {
                return Some((anchor, RecoveryMethod::KnownBoundary));
            }
        }
    }
    if !mode.is_x86() {
        return None;
    }

    // A single valid x86 opcode is common inside data and immediates. Require
    // two adjacent, nonoverlapping decodes before displaying a guessed path.
    for offset in structural_end.max(1)..=max_skip {
        let address = gap.checked_add(offset as u64)?;
        let Ok(first) = analyzer.decoder.decode(&code[offset..], address) else {
            continue;
        };
        if !first.flow.continues_block() || anchor.is_some_and(|anchor| first.end() > anchor) {
            continue;
        }
        let second_offset = offset + first.bytes.len();
        if candidate(analyzer, code, gap, second_offset, anchor).is_some() {
            return Some((address, RecoveryMethod::Heuristic));
        }
    }
    None
}

fn candidate(
    analyzer: &mut Analyzer<'_, '_>,
    code: &[u8],
    gap: u64,
    offset: usize,
    anchor: Option<u64>,
) -> Option<u64> {
    let address = gap.checked_add(offset as u64)?;
    if analyzer.report.issues.contains_key(&address) {
        return None;
    }
    if analyzer.report.instructions.contains_key(&address) {
        return Some(address);
    }
    // Honor decoded bytes after the candidate, including an instruction that
    // starts at the anchor when probing a second x86 opcode.
    let next = analyzer
        .report
        .instructions
        .range((Excluded(address), Unbounded))
        .next()
        .map(|(&next, _)| next);
    let bound = anchor
        .filter(|&anchor| anchor > address)
        .into_iter()
        .chain(next)
        .min();
    let decoded = analyzer
        .image
        .decode_instruction(&mut analyzer.decoder, code.get(offset..)?, address)
        .ok()?;
    bound
        .is_none_or(|bound| decoded.end() <= bound)
        .then_some(address)
}

fn encoded_length(mode: Mode, bytes: &[u8], address: u64) -> Option<usize> {
    if address % mode.instruction_alignment() != 0 {
        return None;
    }
    let length = match mode {
        Mode::Arm64 | Mode::LoongArch64 => 4,
        Mode::Ebpf => {
            if *bytes.first()? == 0x18 {
                16
            } else {
                8
            }
        }
        Mode::RiscV32 | Mode::RiscV64 => {
            let [first, second, ..] = *bytes else {
                return None;
            };
            if first & 3 != 3 {
                2
            } else if first & 0x1f != 0x1f {
                4
            } else if first & 0x3f == 0x1f {
                6
            } else if first & 0x7f == 0x3f {
                8
            } else {
                let units = usize::from(second >> 4 & 7);
                if units == 7 {
                    return None;
                }
                10 + 2 * units
            }
        }
        Mode::X86 | Mode::X64 => return x86_envelope_length(mode, bytes),
    };
    (length <= bytes.len()).then_some(length)
}
