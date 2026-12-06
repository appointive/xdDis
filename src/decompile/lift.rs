mod comparisons;
mod simd;
pub(super) use comparisons::incoming_comparisons;
use comparisons::{Comparison, Effects};
pub(super) use simd::Registers as SimdRegisters;

use super::{
    Block, Exit, Line, ValueType, X86Mode as Mode,
    calls::Call,
    identifier,
    recover::{Recovery, Site},
};
use crate::decode::x86::{
    ConditionCode, Decoder, DecoderOptions, Instruction, InstructionInfoFactory, Mnemonic, OpKind,
    Register,
};
use crate::{
    analysis::{Analysis, DecodeIssue},
    decode::Flow,
};
use std::collections::VecDeque;

#[derive(Default)]
pub(super) struct Coverage {
    pub opaque: usize,
    pub conditions: usize,
    pub simd_registers: SimdRegisters,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum View {
    Pseudocode,
    Ir,
}

fn machine(mode: Mode, decoded: &crate::decode::Instruction) -> Instruction {
    Decoder::with_ip(
        mode.bitness(),
        &decoded.bytes,
        decoded.address,
        DecoderOptions::NONE,
    )
    .decode()
}

pub(super) fn block(
    report: &Analysis,
    mode: Mode,
    block: &crate::analysis::Block,
    recovery: &Recovery,
    coverage: &mut Coverage,
    view: View,
    incoming: Option<Comparison>,
) -> Block {
    if let Some(DecodeIssue::Resynchronized { resume_at, method }) =
        report.issues.get(&block.address)
    {
        coverage.opaque += 1;
        return Block {
            body: Vec::new(),
            exit: Exit::DecodeGap {
                resume_at: *resume_at,
                method: *method,
            },
            exit_address: block.address,
        };
    }
    let mut body = Vec::new();
    let mut flags = incoming.map(Flags::Compare);
    let mut returned = None;
    let mut tail = VecDeque::new();
    let mut info = InstructionInfoFactory::new();
    let mut last = block.address;
    let mut instructions = report.block_instructions(block).peekable();
    while let Some(decoded) = instructions.next() {
        last = decoded.address;
        let origin = Some(last);
        let instruction = machine(mode, decoded);
        let site = recovery.site(last);
        let callee = recovery.calls.get(&last);
        let opaque = || format!("__asm({:?});", decoded.text);
        let plain = !instruction.has_lock_prefix()
            && !instruction.has_rep_prefix()
            && !instruction.has_repne_prefix();
        if matches!(
            instruction.mnemonic(),
            Mnemonic::Nop | Mnemonic::Endbr32 | Mnemonic::Endbr64
        ) {
            if view == View::Ir {
                body.push(Line {
                    address: origin,
                    decode_gap: None,
                    text: decoded.text.clone(),
                });
            }
            continue;
        }
        if view == View::Pseudocode && site.frame_operation() {
            flags = None;
            continue;
        }
        let previous_flags = flags.take();
        let exit = match decoded.flow {
            Flow::Return if instruction.mnemonic() == Mnemonic::Ret && plain => {
                let mut value = if recovery.return_void {
                    String::new()
                } else {
                    accumulator(mode).to_owned()
                };
                if let Some(expression) = returned.take().filter(|_| {
                    view == View::Pseudocode && !recovery.return_void && instruction.op_count() == 0
                }) {
                    let (folded, lines) = fold_return(&body, &tail, value);
                    if lines > 0 {
                        body.truncate(body.len() - lines);
                        value = folded;
                    } else {
                        body.pop();
                        value = expression;
                    }
                }
                if instruction.op_count() != 0 {
                    body.push(Line {
                        address: origin,
                        decode_gap: None,
                        text: format!("__ret_cleanup({});", instruction.immediate(0)),
                    });
                }
                Some(Exit::Return(value))
            }
            Flow::Jump { target } if instruction.mnemonic() == Mnemonic::Jmp && plain => Some(
                if let Some((expression, result)) =
                    callee.and_then(|call| call_expression(call, mode, site))
                {
                    if result.is_some() && !recovery.return_void {
                        Exit::Return(expression)
                    } else {
                        body.push(Line {
                            address: origin,
                            decode_gap: None,
                            text: format!("{expression};"),
                        });
                        Exit::Return(String::new())
                    }
                } else if let Some(callee) = callee {
                    Exit::Stop(format!("__jump({});", callee.name))
                } else if let Some(target) = target {
                    Exit::Goto(target)
                } else if let Some(target) = operand(&instruction, 0, mode, site) {
                    Exit::Stop(format!("__jump({});", target.read(mode)))
                } else {
                    coverage.opaque += 1;
                    Exit::Stop(opaque())
                },
            ),
            Flow::Jump {
                target: Some(target),
            } => Some(Exit::Goto(target)),
            Flow::Conditional { target } => {
                let folded = match previous_flags.as_ref() {
                    Some(Flags::Compare(compare))
                        if view == View::Pseudocode && site.flags_dead(compare.writes) =>
                    {
                        // Move the compare into its branch only when its original
                        // statement can disappear. A memory operand is then read once.
                        compare
                            .condition(instruction.condition_code(), true)
                            .zip(compare.address)
                            .map(|(condition, address)| (address, condition))
                    }
                    Some(Flags::Mask(test))
                        if view == View::Pseudocode && site.flags_dead(test.writes) =>
                    {
                        test.condition(instruction.condition_code())
                            .map(|condition| (test.address, condition))
                    }
                    _ => None,
                }
                .and_then(|(address, condition)| {
                    let index = body
                        .iter()
                        .rposition(|line| line.address == Some(address))?;
                    body.remove(index);
                    Some(condition)
                });
                let condition = folded.unwrap_or_else(|| {
                    let code = instruction.condition_code();
                    if view == View::Ir && code != ConditionCode::None
                        && matches!(&previous_flags, Some(Flags::Compare(compare)) if !compare.inline_safe())
                    {
                        return format!("flags.{code:?}");
                    }
                    condition(&instruction, previous_flags.as_ref(), &decoded.text, coverage)
                });
                Some(Exit::Branch {
                    condition,
                    taken: target,
                    other: decoded.fallthrough(mode.architecture()),
                })
            }
            Flow::Return | Flow::Stop | Flow::Jump { target: None } => {
                coverage.opaque += 1;
                Some(Exit::Stop(opaque()))
            }
            _ => None,
        };
        if let Some(exit) = exit {
            return Block {
                body,
                exit,
                exit_address: last,
            };
        }

        returned = None;
        if plain && view == View::Pseudocode && is_setcc(instruction.mnemonic()) {
            if let Some((next, statement, redundant)) =
                instructions.peek().copied().and_then(|next| {
                    let flags = previous_flags.as_ref()?;
                    let code = instruction.condition_code();
                    let compare = match flags {
                        Flags::Compare(compare) if site.flags_dead(compare.writes) => {
                            compare.address.and_then(|address| {
                                let index = body
                                    .iter()
                                    .rposition(|line| line.address == Some(address))?;
                                Some((index, compare.condition(code, true)?))
                            })
                        }
                        _ => None,
                    };
                    let (condition, redundant) = match compare {
                        Some((index, condition)) => (condition, Some(index)),
                        None => (flags.compare(code)?, None),
                    };
                    let statement =
                        widen_setcc(&instruction, next, mode, &condition, &mut returned)?;
                    Some((next, statement, redundant))
                })
            {
                instructions.next();
                last = next.address;
                tail.clear();
                if let Some(index) = redundant {
                    body.remove(index);
                }
                flags = previous_flags
                    .and_then(Flags::into_comparison)
                    .and_then(|comparison| {
                        Effects::from_instruction(&instruction, decoded.flow, &mut info)?
                            .apply(comparison)
                    })
                    .and_then(|comparison| {
                        Effects::from_instruction(&machine(mode, next), next.flow, &mut info)?
                            .apply(comparison)
                    })
                    .map(Flags::Compare);
                body.push(Line {
                    address: origin,
                    decode_gap: None,
                    text: statement,
                });
                continue;
            }
        }
        let mask_test = (plain && view == View::Pseudocode)
            .then(|| simd::MaskTest::new(&instruction, &mut coverage.simd_registers))
            .flatten();
        let statement = if !plain {
            None
        } else if let Flow::Call { target } = decoded.flow {
            call(
                report,
                &instruction,
                target,
                mode,
                site,
                callee,
                &mut returned,
            )
        } else if let Some(test) = mask_test {
            flags = Some(Flags::Mask(test));
            flags.as_ref().map(Flags::expression)
        } else if matches!(instruction.mnemonic(), Mnemonic::Cmp | Mnemonic::Test) {
            flags = Comparison::from_instruction(&instruction, mode, site).map(Flags::Compare);
            flags.as_ref().map(Flags::expression)
        } else if let Some(name) = instruction.bit_operation() {
            let written = instruction.rflags_modified();
            let bit_flags = (view == View::Pseudocode && written != 0)
                .then(|| {
                    bit_condition(
                        &instruction,
                        name,
                        instructions.peek().copied()?,
                        mode,
                        recovery,
                    )
                })
                .flatten();
            if written == 0 || site.flags_dead(written) || bit_flags.is_some() {
                let statement = lower_bit_operation(&instruction, name, mode, site, &mut returned);
                if statement.is_some() {
                    flags = bit_flags;
                }
                statement
            } else {
                None
            }
        } else {
            let statement = (view == View::Pseudocode)
                .then(|| {
                    simd::lower(
                        &instruction,
                        mode,
                        site,
                        &mut returned,
                        &mut coverage.simd_registers,
                    )
                })
                .flatten()
                .or_else(|| {
                    lower(
                        &instruction,
                        previous_flags.as_ref(),
                        &decoded.text,
                        mode,
                        site,
                        coverage,
                        &mut returned,
                    )
                });
            if statement.is_some() {
                let before = (instruction.mnemonic() == Mnemonic::Sub)
                    .then(|| subtraction_input(report, block.address, &instruction, mode, recovery))
                    .flatten();
                flags = Flags::from_result(&instruction, mode, site, before);
            }
            statement
        };
        let preserve = view == View::Pseudocode
            || statement.is_some()
                && instruction.rflags_read() == 0
                && instruction.rflags_modified() == 0;
        if preserve && matches!(flags, None | Some(Flags::Result { .. })) {
            let previous = previous_flags
                .and_then(Flags::into_comparison)
                .and_then(|comparison| {
                    Effects::from_instruction(&instruction, decoded.flow, &mut info)?
                        .apply(comparison)
                });
            if let Some(Flags::Result { comparison, .. }) = &mut flags {
                *comparison = previous.map(Box::new);
            } else {
                flags = previous.map(Flags::Compare);
            }
        }
        let statement = statement.unwrap_or_else(|| {
            coverage.opaque += 1;
            opaque()
        });
        if statement.is_empty() {
            if view == View::Ir {
                body.push(Line {
                    address: origin,
                    decode_gap: None,
                    text: opaque(),
                });
            }
            tail.clear();
            continue;
        }
        if let Some(register) = inlineable_assignment(&instruction, mode, site, &statement) {
            if tail.len() == 16 {
                tail.pop_front();
            }
            tail.push_back(register);
        } else {
            tail.clear();
        }
        body.push(Line {
            address: origin,
            decode_gap: None,
            text: statement,
        });
    }
    let exit = block
        .successors
        .first()
        .map(|edge| Exit::Goto(edge.target))
        .unwrap_or_else(|| Exit::Stop("/* Further code is unavailable. */".into()));
    Block {
        body,
        exit,
        exit_address: last,
    }
}

fn is_setcc(mnemonic: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(
        mnemonic,
        Seta | Setae
            | Setb
            | Setbe
            | Sete
            | Setg
            | Setge
            | Setl
            | Setle
            | Setne
            | Setno
            | Setnp
            | Setns
            | Seto
            | Setp
            | Sets
    )
}

fn widen_setcc(
    instruction: &Instruction,
    next: &crate::decode::Instruction,
    mode: Mode,
    condition: &str,
    returned: &mut Option<String>,
) -> Option<String> {
    if instruction.op0_kind() != OpKind::Register
        || next.address != instruction.ip().checked_add(instruction.len() as u64)?
        || !matches!(next.flow, Flow::Next)
    {
        return None;
    }
    let copy = Decoder::with_ip(
        mode.bitness(),
        &next.bytes,
        next.address,
        DecoderOptions::NONE,
    )
    .decode();
    let destination = copy.op0_register();
    let byte = instruction.op0_register();
    if copy.mnemonic() != Mnemonic::Movzx
        || copy.has_lock_prefix()
        || copy.has_rep_prefix()
        || copy.has_repne_prefix()
        || copy.op1_kind() != OpKind::Register
        || copy.op1_register() != byte
        || destination.size() < 4
        || destination.full_register() != byte.full_register()
    {
        return None;
    }
    // The widening write replaces the original byte and all other bits in the
    // same register. Neither instruction writes flags or touches memory.
    Operand::Register(destination, None).write(mode, condition, returned, false)
}

#[derive(Clone, Copy)]
struct TailAssignment {
    register: &'static str,
    discardable: bool,
    named_load: bool,
}

fn inlineable_assignment(
    instruction: &Instruction,
    mode: Mode,
    site: Site<'_>,
    statement: &str,
) -> Option<TailAssignment> {
    use Mnemonic::*;
    let destination = if instruction.mnemonic() == Cdqe && mode == Mode::X64 {
        Register::RAX
    } else {
        instruction.op0_register()
    };
    if !site.recovered()
        || !destination.is_gpr()
        || destination.size() < 4
        || !matches!(
            instruction.mnemonic(),
            Mov | Movsx
                | Movsxd
                | Movzx
                | Cdqe
                | Lea
                | Add
                | Sub
                | And
                | Or
                | Xor
                | Imul
                | Inc
                | Dec
                | Neg
                | Not
        )
    {
        return None;
    }
    let has_memory = instruction
        .op_kinds()
        .any(|operand| operand == OpKind::Memory);
    let address_calculation = instruction.mnemonic() == Lea;
    let named_load = has_memory
        && !address_calculation
        && site
            .integer_field(
                instruction.ip(),
                instruction.memory_size().size() as u32 * 8,
            )
            .is_some();
    if has_memory && !address_calculation && !named_load && site.stack().is_none() {
        return None;
    }
    let (register, _) = register_view(destination, mode);
    let name = site.temporary(register)?;
    assignment_value(statement, name)?;
    Some(TailAssignment {
        register: name,
        discardable: !has_memory || address_calculation,
        named_load,
    })
}

fn assignment_value<'a>(statement: &'a str, register: &str) -> Option<&'a str> {
    statement
        .strip_prefix(register)?
        .strip_prefix(" = ")?
        .strip_suffix(';')
}

fn fold_return(
    body: &[Line],
    tail: &VecDeque<TailAssignment>,
    mut expression: String,
) -> (String, usize) {
    let mut used = 0;
    let mut folded_named_load = false;
    for (line, assignment) in body.iter().rev().zip(tail.iter().rev()) {
        let register = assignment.register;
        let Some(value) = assignment_value(&line.text, register) else {
            break;
        };
        match super::word_offsets(&expression, register).count() {
            1 => {}
            0 if folded_named_load && assignment.discardable => {
                used += 1;
                continue;
            }
            _ => break,
        }
        let narrowed = format!("(uint32_t){register}");
        let word = if expression.contains(&narrowed) && value.starts_with("(uint32_t)") {
            narrowed.as_str()
        } else {
            register
        };
        let Some(inlined) = super::replace_word_once(&expression, word, value) else {
            break;
        };
        if inlined.len() > 360 {
            break;
        }
        expression = inlined;
        folded_named_load |= assignment.named_load;
        used += 1;
    }
    (expression, used)
}

fn call(
    report: &Analysis,
    instruction: &Instruction,
    target: Option<u64>,
    mode: Mode,
    site: Site<'_>,
    resolved: Option<&Call>,
    returned: &mut Option<String>,
) -> Option<String> {
    if instruction.mnemonic() != Mnemonic::Call {
        return None;
    }
    if let Some(call) = resolved {
        if let Some((expression, result)) = call_expression(call, mode, site) {
            if let Some(ty) = result {
                let register_type = if ty.is_pointer() {
                    "uintptr_t"
                } else {
                    unsigned(ty.bits(mode.bitness()))
                };
                let value = cast(register_type, &expression);
                *returned = Some(expression);
                return Some(format!("rax = {value};"));
            }
            return Some(format!("{expression};"));
        }
        return Some(format!("__call({});", call.name));
    }
    let callee = match target {
        Some(address) => report
            .functions
            .get(&address)
            .map(|function| identifier(&function.name, address))
            .unwrap_or_else(|| format!("{address:#x}")),
        None => operand(instruction, 0, mode, site)?.read(mode),
    };
    Some(format!("__call({callee});"))
}

fn call_expression(call: &Call, mode: Mode, site: Site<'_>) -> Option<(String, Option<ValueType>)> {
    let signature = call.signature.as_ref()?;
    let mut args = Vec::with_capacity(signature.params.len());
    for (argument, &register) in signature.params.iter().zip(site.argument_registers()) {
        let binding = site.register(register);
        let named = binding.filter(|variable| {
            variable.type_name() == argument.spelling
                || variable.value_type == argument.ty && !argument.ty.is_pointer()
        });
        let value = if let Some(variable) = named {
            variable.name.clone()
        } else if let Some(variable) =
            binding.filter(|variable| variable.value_type.is_pointer() && argument.ty.is_pointer())
        {
            cast(&argument.spelling, &variable.name)
        } else {
            let value = Operand::Register(register, binding).read(mode);
            cast(&argument.spelling, &value)
        };
        args.push(value);
    }
    Some((
        format!("{}({})", call.name, args.join(", ")),
        signature.result,
    ))
}

fn lower_bit_operation(
    instruction: &Instruction,
    name: &str,
    mode: Mode,
    site: Site<'_>,
    returned: &mut Option<String>,
) -> Option<String> {
    let dest = operand(instruction, 0, mode, site)?;
    let bits = dest.bits()?;
    let input = operand(instruction, 1, mode, site)?.read(mode);
    let third = || operand(instruction, 2, mode, site).map(|operand| operand.read(mode));
    let value = match name {
        "andn" => format!("~({input}) & {}", third()?),
        "blsr" => format!("__clear_lowest_bit{bits}({input})"),
        "blsmsk" => format!("__mask_through_lowest_bit{bits}({input})"),
        "blsi" => format!("__isolate_lowest_bit{bits}({input})"),
        name => {
            let operation = match name {
                "shlx" => "shl",
                "shrx" => "shr",
                "sarx" => "sar",
                "rorx" => "ror",
                _ => name,
            };
            format!("__{operation}{bits}({input}, {})", third()?)
        }
    };
    dest.write(mode, &value, returned, false)
}

fn bit_condition(
    instruction: &Instruction,
    name: &str,
    next: &crate::decode::Instruction,
    mode: Mode,
    recovery: &Recovery,
) -> Option<Flags> {
    use ConditionCode::{ae, b, e, ne};
    if !recovery
        .site(next.address)
        .flags_dead(instruction.rflags_modified())
    {
        return None;
    }
    let consumer = Decoder::with_ip(
        mode.bitness(),
        &next.bytes,
        next.address,
        DecoderOptions::NONE,
    )
    .decode();
    let supported_consumer = match consumer.mnemonic() {
        Mnemonic::Sete | Mnemonic::Setne | Mnemonic::Setb | Mnemonic::Setae => {
            operand(&consumer, 0, mode, recovery.site(next.address)).is_some()
        }
        Mnemonic::Cmove | Mnemonic::Cmovne | Mnemonic::Cmovb | Mnemonic::Cmovae => {
            consumer.op1_kind() == OpKind::Register
        }
        _ => matches!(next.flow, Flow::Conditional { .. }),
    };
    if !supported_consumer
        || consumer.has_lock_prefix()
        || consumer.has_rep_prefix()
        || consumer.has_repne_prefix()
    {
        return None;
    }
    let code = consumer.condition_code();
    let dest = Operand::Register(instruction.op0_register(), None);
    let value = match (name, code) {
        ("andn" | "blsr" | "blsi" | "bextr", e | ne) => {
            let operator = if code == e { "==" } else { "!=" };
            format!("{} {operator} 0", dest.read(mode))
        }
        ("blsr" | "blsmsk" | "blsi", b | ae)
            if instruction.op1_kind() == OpKind::Register
                && instruction.op1_register().full_register()
                    != instruction.op0_register().full_register() =>
        {
            // These carry flags depend on the input. Reading a distinct register
            // is safe after the result write. Memory and aliases stay opaque.
            let operator = if (code == b) == (name != "blsi") {
                "=="
            } else {
                "!="
            };
            let input = operand(instruction, 1, mode, recovery.site(instruction.ip()))?;
            format!("{} {operator} 0", input.read(mode))
        }
        _ => return None,
    };
    Some(Flags::BitCondition { code, value })
}

fn lower(
    instruction: &Instruction,
    previous_flags: Option<&Flags>,
    asm: &str,
    mode: Mode,
    site: Site<'_>,
    coverage: &mut Coverage,
    returned: &mut Option<String>,
) -> Option<String> {
    use Mnemonic::*;
    let mnemonic = instruction.mnemonic();
    if mnemonic == Cdqe && mode == Mode::X64 {
        let value = Operand::Register(Register::EAX, None).read(mode);
        return Operand::Register(Register::RAX, None).write(
            mode,
            &cast("int32_t", &value),
            returned,
            false,
        );
    }
    if mnemonic == Leave {
        let (sp, bp) = match mode {
            Mode::X86 => ("esp", "ebp"),
            Mode::X64 => ("rsp", "rbp"),
        };
        // Operand-size overrides use a different frame width.
        return match instruction.operand_width() {
            4 | 8 => Some(format!("{sp} = {bp}; {bp} = __pop{}();", mode.bitness())),
            _ => None,
        };
    }
    let dest = operand(instruction, 0, mode, site)?;
    if mnemonic == Push {
        return Some(format!(
            "__push{}({});",
            dest.bits().unwrap_or(mode.bitness()),
            dest.read(mode)
        ));
    }
    let bits = dest.bits()?;
    let source = |index| operand(instruction, index, mode, site);
    let rhs = || source(1).map(|src| src.read(mode));
    let value = match mnemonic {
        Mov => {
            let src = source(1)?;
            // A debug-described parameter can have a register and a home
            // slot. These are two machine locations of the same source object.
            if matches!((&dest, &src),
                (Operand::Stack(_, slot), Operand::Register(_, Some(register)))
                    if std::ptr::eq(*slot, *register))
            {
                return Some(String::new());
            }
            return dest.write(
                mode,
                &src.read(mode),
                returned,
                mode == Mode::X64 && src.is_unsigned_word(mode),
            );
        }
        Movsx | Movsxd => {
            let src = source(1)?;
            let width = src.bits()?;
            src.signed_name()
                .unwrap_or_else(|| cast(signed(width), &src.read(mode)))
        }
        Movzx => {
            let src = source(1)?;
            cast(unsigned(src.bits()?), &src.read(mode))
        }
        Lea if instruction.op1_kind() == OpKind::Memory => memory_address(instruction, mode, site),
        Add | Sub | And | Or | Xor => {
            let left = dest.read(mode);
            let right = rhs()?;
            if mnemonic == Xor
                && matches!((&dest, source(1)), (Operand::Register(a, _), Some(Operand::Register(b, _))) if *a == b)
            {
                "0".into()
            } else {
                let operator = match mnemonic {
                    Add => "+",
                    Sub => "-",
                    And => "&",
                    Or => "|",
                    _ => "^",
                };
                format!("{left} {operator} {right}")
            }
        }
        Imul if matches!(instruction.op_count(), 2 | 3) => {
            let (left, right) = if instruction.op_count() == 2 {
                (dest.read(mode), rhs()?)
            } else {
                (rhs()?, source(2)?.read(mode))
            };
            format!("{} * {right}", cast(unsigned(bits.max(32)), &left))
        }
        Inc => format!("{} + 1", dest.read(mode)),
        Dec => format!("{} - 1", dest.read(mode)),
        Neg => format!("0 - {}", dest.read(mode)),
        Not => format!("~{}", dest.read(mode)),
        Shl | Shr | Sar => {
            let op = match mnemonic {
                Shl => "shl",
                Shr => "shr",
                _ => "sar",
            };
            format!("__{op}{bits}({}, {})", dest.read(mode), rhs()?)
        }
        Pop if matches!(dest, Operand::Register(..)) => format!("__pop{bits}()"),
        mnemonic if is_setcc(mnemonic) => condition(instruction, previous_flags, asm, coverage),
        Cmova | Cmovae | Cmovb | Cmovbe | Cmove | Cmovg | Cmovge | Cmovl | Cmovle | Cmovne
        | Cmovno | Cmovnp | Cmovns | Cmovo | Cmovp | Cmovs => {
            // A memory CMOV source is read even when the condition is false.
            if !matches!(source(1), Some(Operand::Register(..))) {
                return None;
            }
            let assignment = dest.write(mode, &rhs()?, returned, false)?;
            *returned = None;
            let condition = condition(instruction, previous_flags, asm, coverage);
            return if bits == 32 && mode == Mode::X64 {
                let on_false = dest.write(mode, &dest.read(mode), &mut None, false)?;
                Some(format!("if ({condition}) {assignment} else {on_false}"))
            } else {
                Some(format!("if ({condition}) {assignment}"))
            };
        }
        _ => return None,
    };
    dest.write(mode, &value, returned, false)
}

fn subtraction_input(
    report: &Analysis,
    block_start: u64,
    instruction: &Instruction,
    mode: Mode,
    recovery: &Recovery,
) -> Option<String> {
    let (_, previous) = report
        .instructions
        .range(block_start..instruction.ip())
        .next_back()?;
    if previous.end() != instruction.ip() || recovery.site(previous.address).frame_operation() {
        return None;
    }
    let copy = Decoder::with_ip(
        mode.bitness(),
        &previous.bytes,
        previous.address,
        DecoderOptions::NONE,
    )
    .decode();
    let destination = instruction.op0_register();
    if copy.mnemonic() != Mnemonic::Mov
        || copy.op0_register() != destination
        || !destination.is_gpr()
        || copy.has_lock_prefix()
        || copy.has_rep_prefix()
        || copy.has_repne_prefix()
    {
        return None;
    }
    match operand(&copy, 1, mode, recovery.site(previous.address))? {
        source @ Operand::Immediate(..) => Some(source.read(mode)),
        source @ Operand::Register(register, _)
            if register.full_register() != destination.full_register() =>
        {
            Some(source.read(mode))
        }
        _ => None,
    }
}

enum Flags {
    Compare(Comparison),
    Mask(simd::MaskTest),
    BitCondition {
        code: ConditionCode,
        value: String,
    },
    Result {
        bits: u32,
        value: String,
        subtraction: Option<Subtraction>,
        comparison: Option<Box<Comparison>>,
    },
}

struct Subtraction {
    before: Option<String>,
    right: String,
}

impl Flags {
    fn into_comparison(self) -> Option<Comparison> {
        match self {
            Self::Compare(comparison) => Some(comparison),
            Self::Result { comparison, .. } => comparison.map(|comparison| *comparison),
            _ => None,
        }
    }

    fn from_result(
        instruction: &Instruction,
        mode: Mode,
        site: Site<'_>,
        before: Option<String>,
    ) -> Option<Self> {
        use Mnemonic::*;
        if !matches!(
            instruction.mnemonic(),
            Add | Sub | Xor | And | Or | Inc | Dec | Neg
        ) {
            return None;
        }
        // Result flags refer to the value after the write, so the incoming
        // argument alias must not be used for the updated destination.
        let mut dest = operand(instruction, 0, mode, site)?;
        if let Operand::Register(_, alias) = &mut dest {
            *alias = None;
            let subtraction = if instruction.mnemonic() == Sub {
                match operand(instruction, 1, mode, site) {
                    Some(source @ Operand::Immediate(..)) => Some(Subtraction {
                        before,
                        right: source.read(mode),
                    }),
                    Some(source @ Operand::Register(register, _))
                        if register.full_register()
                            != instruction.op0_register().full_register() =>
                    {
                        Some(Subtraction {
                            before,
                            right: source.read(mode),
                        })
                    }
                    _ => None,
                }
            } else {
                None
            };
            Some(Self::Result {
                bits: dest.bits()?,
                value: dest.read(mode),
                subtraction,
                comparison: None,
            })
        } else {
            None
        }
    }

    fn expression(&self) -> String {
        match self {
            Self::Compare(compare) => compare.expression(),
            Self::Mask(test) => test.expression(),
            Self::Result { .. } | Self::BitCondition { .. } => {
                unreachable!("result flags are implicit in the previous statement")
            }
        }
    }

    fn compare(&self, code: ConditionCode) -> Option<String> {
        match self {
            Self::Compare(compare) => compare.condition(code, false),
            Self::Mask(test) => test.condition(code),
            Self::BitCondition {
                code: consumer,
                value,
            } => (*consumer == code).then(|| value.clone()),
            Self::Result {
                bits,
                value,
                subtraction,
                comparison,
            } => (match code {
                ConditionCode::e => Some(format!("{value} == 0")),
                ConditionCode::ne => Some(format!("{value} != 0")),
                ConditionCode::s => Some(format!("{} < 0", cast(signed(*bits), value))),
                ConditionCode::ns => Some(format!("{} >= 0", cast(signed(*bits), value))),
                _ => subtraction
                    .as_ref()
                    .and_then(|subtraction| subtraction.condition(code, *bits, value)),
            })
            .or_else(|| comparison.as_ref()?.condition(code, false)),
        }
    }
}

impl Subtraction {
    fn condition(&self, code: ConditionCode, bits: u32, result: &str) -> Option<String> {
        let op = match code {
            ConditionCode::b => "<",
            ConditionCode::be => "<=",
            ConditionCode::a => ">",
            ConditionCode::ae => ">=",
            _ => return None,
        };
        let ty = unsigned(bits);
        let right = cast(ty, &self.right);
        // r = (a - b) modulo the operand width. Reconstruct a when the
        // destination was not just loaded from an independent source.
        let before = self.before.as_ref().map_or_else(
            || cast(ty, &format!("{result} + {right}")),
            |value| cast(ty, value),
        );
        Some(format!("{before} {op} {right}"))
    }
}

fn condition(
    instruction: &Instruction,
    flags: Option<&Flags>,
    asm: &str,
    coverage: &mut Coverage,
) -> String {
    let counter = match instruction.mnemonic() {
        Mnemonic::Jcxz => Some("cx"),
        Mnemonic::Jecxz => Some("ecx"),
        Mnemonic::Jrcxz => Some("rcx"),
        _ => None,
    };
    if let Some(counter) = counter {
        return format!("__read_{counter}() == 0");
    }
    flags
        .and_then(|flags| flags.compare(instruction.condition_code()))
        .unwrap_or_else(|| {
            coverage.conditions += 1;
            format!("__x86_condition({asm:?})")
        })
}

enum Operand<'a> {
    Register(Register, Option<&'a super::Variable>),
    Memory(u32, String),
    Field {
        bits: u32,
        name: String,
        signed: bool,
    },
    Stack(u32, &'a super::Variable),
    Immediate(u64, Option<u32>),
}

impl Operand<'_> {
    fn signed_name(&self) -> Option<String> {
        let (variable, bits) = match self {
            Self::Register(reg, Some(variable))
                if !matches!(
                    reg,
                    Register::AH | Register::BH | Register::CH | Register::DH
                ) =>
            {
                (*variable, reg.size() as u32 * 8)
            }
            Self::Stack(bits, variable) => (*variable, *bits),
            Self::Field {
                name, signed: true, ..
            } => return Some(name.clone()),
            _ => return None,
        };
        (variable.value_type == ValueType::Signed(bits)).then(|| variable.name.clone())
    }

    fn bits(&self) -> Option<u32> {
        match self {
            Self::Register(register, _) => Some(register.size() as u32 * 8),
            Self::Memory(size, _) | Self::Stack(size, _) => Some(*size),
            Self::Field { bits, .. } => Some(*bits),
            Self::Immediate(_, stack_size) => *stack_size,
        }
    }

    fn read(&self, mode: Mode) -> String {
        match self {
            Self::Register(reg, binding) => {
                if let Some(binding) = binding {
                    return read_binding(binding, *reg, mode);
                }
                let (full, offset) = register_view(*reg, mode);
                if full == *reg {
                    format!("{full:?}").to_ascii_lowercase()
                } else {
                    let full = format!("{full:?}").to_ascii_lowercase();
                    let value = if offset == 0 {
                        full
                    } else {
                        format!("{full} >> {offset}")
                    };
                    cast(unsigned(reg.size() as u32 * 8), &value)
                }
            }
            Self::Memory(bits, addr) => format!("*({} *)({addr})", unsigned(*bits)),
            Self::Field { bits, name, signed } => {
                if *signed {
                    cast(unsigned(*bits), name)
                } else {
                    name.clone()
                }
            }
            Self::Stack(bits, variable) => match variable.value_type {
                ValueType::Pointer | ValueType::TypedPointer { .. } => {
                    cast("uintptr_t", &variable.name)
                }
                ValueType::Signed(_) => cast(unsigned(*bits), &variable.name),
                _ => variable.name.clone(),
            },
            Self::Immediate(value, _) if *value <= 9 => value.to_string(),
            Self::Immediate(value, _) => format!("{value:#x}"),
        }
    }

    fn is_unsigned_word(&self, mode: Mode) -> bool {
        let width = mode.bitness();
        let is_unsigned = |variable: &super::Variable| {
            variable.value_type == ValueType::Unsigned(width)
                && variable
                    .source_type
                    .as_ref()
                    .is_none_or(|ty| ty.representation == Some(ValueType::Unsigned(width)))
        };
        match self {
            Self::Register(register, variable) => {
                register.size() as u32 * 8 == width && variable.is_none_or(is_unsigned)
            }
            Self::Stack(bits, variable) => *bits == width && is_unsigned(variable),
            Self::Memory(bits, _) => *bits == width,
            Self::Field { bits, signed, .. } => *bits == width && !signed,
            Self::Immediate(..) => false,
        }
    }

    fn write(
        &self,
        mode: Mode,
        expr: &str,
        returned: &mut Option<String>,
        native_copy: bool,
    ) -> Option<String> {
        match self {
            Self::Register(reg, _) => {
                let (full, offset) = register_view(*reg, mode);
                let name = format!("{full:?}").to_ascii_lowercase();
                let bits = self.bits()?;
                if full == *reg || bits == 32 && mode == Mode::X64 {
                    let value = if bits == mode.bitness()
                        && (native_copy
                            || expr
                                .strip_prefix("(uintptr_t)")
                                .is_some_and(is_cast_operand))
                    {
                        expr.to_owned()
                    } else {
                        cast(unsigned(bits), expr)
                    };
                    if name == accumulator(mode) {
                        *returned = Some(value.clone());
                    }
                    return Some(format!("{name} = {value};"));
                }
                let mask = ((1u64 << bits) - 1) << offset;
                let field = cast(unsigned(mode.bitness()), &cast(unsigned(bits), expr));
                let field = if offset == 0 {
                    field
                } else {
                    format!("({field} << {offset})")
                };
                let preserved = cast(unsigned(mode.bitness()), &format!("{mask:#x}"));
                Some(format!("{name} = ({name} & ~{preserved}) | {field};"))
            }
            Self::Memory(..) => Some(format!("{} = {expr};", self.read(mode))),
            Self::Field { name, .. } => Some(format!("{name} = {expr};")),
            Self::Stack(_, variable) => {
                if variable.value_type.is_pointer() {
                    Some(format!(
                        "{} = {};",
                        variable.name,
                        cast(variable.value_type.c_name(), expr)
                    ))
                } else {
                    Some(format!("{} = {expr};", variable.name))
                }
            }
            Self::Immediate(..) => None,
        }
    }
}

fn operand<'a>(
    instruction: &Instruction,
    index: u32,
    mode: Mode,
    site: Site<'a>,
) -> Option<Operand<'a>> {
    if index >= instruction.op_count() {
        return None;
    }
    let kind = instruction.op_kind(index);
    match kind {
        OpKind::Register => {
            let reg = instruction.op_register(index);
            reg.is_gpr()
                .then(|| Operand::Register(reg, site.register(reg)))
        }
        OpKind::Memory if !matches!(instruction.memory_segment(), Register::FS | Register::GS) => {
            let bits = instruction.memory_size().size() as u32 * 8;
            matches!(bits, 8 | 16 | 32 | 64).then(|| {
                if let Some(variable) = site.stack() {
                    Operand::Stack(bits, variable)
                } else if let Some((name, signed)) = site.integer_field(instruction.ip(), bits) {
                    Operand::Field { bits, name, signed }
                } else {
                    Operand::Memory(bits, memory_address(instruction, mode, site))
                }
            })
        }
        OpKind::Immediate8
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => {
            let stack_size = match kind {
                OpKind::Immediate16 | OpKind::Immediate8to16 => Some(16),
                OpKind::Immediate32 | OpKind::Immediate8to32 => Some(32),
                OpKind::Immediate64 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => Some(64),
                _ => None,
            };
            Some(Operand::Immediate(instruction.immediate(index), stack_size))
        }
        _ => None,
    }
}

fn memory_address(instruction: &Instruction, mode: Mode, site: Site<'_>) -> String {
    if let Some(variable) = site.stack() {
        return format!("(uintptr_t)&{}", variable.name);
    }
    if instruction.is_ip_rel_memory_operand() {
        return format!("{:#x}", instruction.ip_rel_memory_address());
    }
    let base = instruction.memory_base();
    let index = instruction.memory_index();
    let displacement = instruction.memory_displacement64();
    let mut parts = Vec::new();
    if base != Register::None {
        parts.push(Operand::Register(base, site.register(base)).read(mode));
    }
    if index != Register::None {
        let scale = instruction.memory_index_scale();
        let register = Operand::Register(index, site.register(index)).read(mode);
        parts.push(if scale == 1 {
            register
        } else {
            format!("{register} * {scale}")
        });
    }
    if parts.is_empty() {
        return format!("{displacement:#x}");
    }
    let bits = base.size().max(index.size()) as u32 * 8;
    let displacement = match bits {
        16 => i64::from(displacement as i16),
        32 => i64::from(displacement as i32),
        _ => displacement as i64,
    };
    let mut address = parts.join(" + ");
    if displacement != 0 {
        let sign = if displacement.is_negative() { '-' } else { '+' };
        address.push_str(&format!(" {sign} {:#x}", displacement.unsigned_abs()));
    }
    if bits < mode.bitness() {
        address = cast(unsigned(bits), &address);
    }
    address
}

fn register_view(register: Register, mode: Mode) -> (Register, u32) {
    let full = match mode {
        Mode::X64 => register.full_register(),
        Mode::X86 => register.full_register32(),
    };
    let offset = if matches!(
        register,
        Register::AH | Register::BH | Register::CH | Register::DH
    ) {
        8
    } else {
        0
    };
    (full, offset)
}

pub(super) fn switch_selector(
    register: Register,
    mode: Mode,
    site: Site<'_>,
    signed_value: bool,
) -> String {
    let operand = Operand::Register(register, site.register(register));
    if signed_value {
        return operand
            .signed_name()
            .unwrap_or_else(|| cast(signed(register.size() as u32 * 8), &operand.read(mode)));
    }
    operand.read(mode)
}

fn read_binding(variable: &super::Variable, reg: Register, mode: Mode) -> String {
    let (_, offset) = register_view(reg, mode);
    let bits = reg.size() as u32 * 8;
    if variable.value_type == ValueType::Unsigned(bits) && offset == 0 {
        return variable.name.clone();
    }
    let current = if variable.value_type.is_pointer() {
        cast("uintptr_t", &variable.name)
    } else {
        variable.name.clone()
    };
    if bits == mode.bitness() && variable.value_type.is_pointer() {
        return current;
    }
    let current = if offset == 0 {
        current
    } else {
        format!("{current} >> {offset}")
    };
    cast(unsigned(bits), &current)
}

fn accumulator(mode: Mode) -> &'static str {
    match mode {
        Mode::X64 => "rax",
        Mode::X86 => "eax",
    }
}

fn unsigned(bits: u32) -> &'static str {
    match bits {
        8 => "uint8_t",
        16 => "uint16_t",
        32 => "uint32_t",
        64 => "uint64_t",
        _ => unreachable!(),
    }
}

fn signed(bits: u32) -> &'static str {
    match bits {
        8 => "int8_t",
        16 => "int16_t",
        32 => "int32_t",
        64 => "int64_t",
        _ => unreachable!(),
    }
}

fn cast(ty: &str, expr: &str) -> String {
    let prefix = format!("({ty})");
    if expr.strip_prefix(&prefix).is_some_and(is_cast_operand) {
        return expr.to_owned();
    }
    if is_atom(expr) {
        format!("{prefix}{expr}")
    } else {
        format!("{prefix}({expr})")
    }
}

fn is_atom(expr: &str) -> bool {
    !expr.is_empty()
        && expr
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn is_cast_operand(expr: &str) -> bool {
    if is_atom(expr) || expr.strip_prefix('&').is_some_and(is_atom) {
        return true;
    }
    if !expr.starts_with('(') || !expr.ends_with(')') || expr.contains('"') {
        return false;
    }
    let mut depth = 0;
    for (index, byte) in expr.bytes().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return index + 1 == expr.len();
                }
            }
            _ => {}
        }
    }
    false
}
