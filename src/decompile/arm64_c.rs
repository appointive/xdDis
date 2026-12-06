mod bits;
mod call;
mod conditions;
mod float;
mod frame;
mod loops;
mod machine_reads;
mod memory;
mod vector;

use super::{
    Abi, Arm64Address, Arm64Effect, Arm64Input, Arm64Operand, Arm64Predicate,
    Arm64Register as Register, Block, DecompiledFunction, Exit, IrBlock, IrExit, IrFunction,
    IrOperation, Line, ValueType, Variable, Writer, arm64_calls::scalar, identifier,
    is_c_identifier, lift_ir, switches, word_offsets,
};
use crate::{
    analysis::Analysis,
    debug::{DebugFunction, DebugSymbols, DebugType},
    decode::{Flow, Instruction, arm64_values as cpu},
    image::Mode,
};
use frame::Frame;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn decompile(
    report: &Analysis,
    entry: u64,
    abi: Abi,
    symbols: Option<&DebugSymbols>,
) -> Option<DecompiledFunction> {
    let ir = lift_ir(report, Mode::Arm64, entry, abi, symbols)?;
    let debug = symbols
        .filter(|symbols| symbols.has_default_calling_convention(entry))
        .and_then(|symbols| symbols.function(entry));
    let debug_result = debug
        .and_then(|function| function.return_type.as_ref())
        .filter(|ty| {
            ty.is_void || ty.neon_vector || scalar(ty).is_some() || float::width(ty).is_some()
        });
    let signature = debug
        .and_then(|function| parameter_layout(function, &ir, abi).map(|layout| (function, layout)));
    let float_result = debug_result.map_or_else(|| float::result(&ir, report), float::width);
    let vector_result = debug_result.map_or_else(
        || vector::result(&ir, report).is_some(),
        |ty| ty.neon_vector,
    );
    let void_tail = ir.blocks.len() == 1
        && ir.blocks[0]
            .terminator
            .arm64_call
            .as_ref()
            .is_some_and(|call| call.result.is_none());
    let result_width = float_result
        .is_none()
        .then(|| {
            debug_result
                .and_then(scalar)
                .map(|ty| ty.bits(64).max(32) as u8)
                .or_else(|| {
                    ir.blocks
                        .iter()
                        .filter(|block| !block.recovered)
                        .filter_map(|block| {
                            block
                                .terminator
                                .arm64_call
                                .as_ref()
                                .and_then(|call| call.result.as_ref())
                                .filter(|result| result.integer.is_some())
                                .map(|result| result.width.max(32))
                                .or_else(|| {
                                    block.terminator.arm64_result.map(|result| result.width)
                                })
                        })
                        .max()
                })
        })
        .flatten();
    let has_signature = signature.is_some();
    let mut printer = Printer::new(
        report,
        &ir,
        signature,
        debug_result,
        result_width,
        float_result,
        vector_result,
    );
    let mut blocks = BTreeMap::new();
    let mut recovered = BTreeMap::new();
    let conditions = conditions::Conditions::new(&ir);
    for block in &ir.blocks {
        let destination = if block.recovered {
            &mut recovered
        } else {
            &mut blocks
        };
        destination.insert(block.address, printer.block(block, &ir.blocks, &conditions));
    }
    let mut disposable = machine_reads::disposable_assignments(&ir, printer.frame.hide_sp);
    disposable.append(&mut printer.folded_assignments);
    // A materialized stride may become dead when an indexed access uses its source argument.
    if ir
        .blocks
        .iter()
        .flat_map(|block| &block.operations)
        .any(|op| {
            op.arm64_argument_address.is_some_and(|origin| {
                let dynamic = origin.index.is_some() || op.arm64_argument_index.is_some();
                dynamic
                    && printer
                        .parameter(usize::from(origin.register))
                        .and_then(|parameter| parameter.source_type.as_ref()?.pointed_record(false))
                        .is_some()
            })
        })
    {
        disposable.extend(
            ir.blocks
                .iter()
                .flat_map(|block| &block.operations)
                .filter_map(|op| {
                    matches!(
                        op.arm64_effect,
                        Some(Arm64Effect::Compute {
                            operator: "const",
                            sets_flags: false,
                            ..
                        })
                    )
                    .then_some(op.address)
                }),
        );
    }
    let track_loops = recovered.is_empty() && ir.blocks.iter().any(loops::may_have_loops);
    let has_carry = ir
        .blocks
        .iter()
        .flat_map(|block| &block.operations)
        .any(|op| {
            matches!(
                op.arm64_effect,
                Some(Arm64Effect::Compute {
                    operator: "adc" | "sbc",
                    ..
                })
            )
        });
    let (incoming_reads, live_in) =
        printer.prune_machine_reads(&mut blocks, &disposable, entry, track_loops || has_carry);
    let entry_flags = has_carry
        && live_in
            .get(&entry)
            .is_some_and(|bits| bits & machine_reads::FLAGS != 0);
    printer.prune_machine_reads(&mut recovered, &disposable, entry, false);
    let incoming_reads = if recovered.is_empty() {
        incoming_reads
    } else {
        u128::MAX
    };
    printer.compact_float_storage(&mut blocks, &mut recovered, incoming_reads);
    let straight_line = ir.blocks.len() == 1;
    for block in blocks.values_mut().chain(recovered.values_mut()) {
        if let Exit::Return(value) = &mut block.exit {
            printer.fold_float_return(&mut block.body, value, straight_line);
            printer.fold_vector_return(&mut block.body, value, straight_line);
        }
    }
    let collapsed = printer.render_counted_loops(&ir, &mut blocks, &live_in, &conditions.incoming);
    printer.link_addresses(&ir, &blocks, &recovered, &collapsed);
    let name = identifier(&ir.name, entry);
    let mut arguments: Vec<_> = printer
        .parameters
        .iter()
        .map(Variable::declaration)
        .collect();
    if arguments.is_empty() {
        arguments.push(
            if has_signature {
                "void"
            } else {
                "/* no observed inputs */"
            }
            .into(),
        );
    }
    let declarator = format!("{name}({})", arguments.join(", "));
    let header = debug_result.map_or_else(
        || {
            let ty = if vector_result {
                "__neon_vec128"
            } else {
                float_result.map_or_else(
                    || {
                        result_width.map_or(
                            if void_tail {
                                "void"
                            } else {
                                "__unknown_return"
                            },
                            |width| integer(width, false),
                        )
                    },
                    super::Arm64FloatWidth::name,
                )
            };
            format!("{ty} {declarator}")
        },
        |ty| ty.declaration(&declarator),
    );
    let mut text = Writer {
        lines: Vec::new(),
        resume_points: BTreeSet::new(),
    };
    text.line(None, format!("{header} {{"));
    let locals = printer.declare(
        &mut text,
        blocks.values().chain(recovered.values()),
        incoming_reads,
        entry_flags,
    );
    let (recovered_lines, uses_goto) = text.native_body(entry, &blocks, &recovered);
    text.line(None, "}");
    Some(DecompiledFunction {
        name,
        lines: text.lines,
        source_aliases: printer.aliases,
        recovered_lines,
        opaque_instructions: printer.opaque,
        unresolved_conditions: printer.unresolved,
        uses_goto,
        parameters: printer.parameters,
        locals,
        debug_format: (has_signature || debug_result.is_some())
            .then(|| symbols.map(|symbols| symbols.format))
            .flatten(),
    })
}

fn parameter_layout(
    function: &DebugFunction,
    ir: &IrFunction,
    abi: Abi,
) -> Option<Vec<super::Arm64Argument>> {
    use super::{Arm64CallLocation as Location, Arm64CallType, arm64_calls};

    if !function.parameters_known || function.variadic {
        return None;
    }
    let types = function
        .parameters
        .iter()
        .map(|parameter| Arm64CallType::from_debug(parameter.value_type.as_ref()?))
        .collect::<Option<Vec<_>>>()?;
    let layout = arm64_calls::locations(abi, types)?;
    ir.arm64_inputs
        .iter()
        .all(|input| {
            layout.iter().any(|arg| {
                let (location, stack_width, float_width, raw_bits) = match *input {
                    Arm64Input::Register { register, .. } => {
                        (Location::Register { index: register }, None, None, false)
                    }
                    Arm64Input::FloatRegister {
                        register,
                        width,
                        raw_bits,
                        ..
                    } => (
                        Location::FloatRegister { index: register },
                        None,
                        Some(width),
                        raw_bits,
                    ),
                    Arm64Input::Stack { offset, width, .. } => {
                        (Location::Stack { offset }, Some(width), None, false)
                    }
                    Arm64Input::FloatStack { offset, width, .. } => (
                        Location::Stack { offset },
                        Some(width.bits()),
                        Some(width),
                        false,
                    ),
                    Arm64Input::VectorRegister { register, .. } => (
                        Location::VectorRegister { index: register },
                        None,
                        None,
                        false,
                    ),
                };
                if let (
                    Location::VectorRegister { index },
                    Location::FloatRegister { index: scalar },
                ) = (arg.location, location)
                {
                    return index == scalar;
                }
                arg.location == location
                    && (arg.value_type.float_width == float_width
                        || raw_bits && arg.value_type.float_width.is_some())
                    && stack_width.is_none_or(|width| width == arg.value_type.width)
            })
        })
        .then_some(layout)
}

const X0: Register = Register::General { index: 0 };

#[derive(Clone, Copy)]
struct Selector {
    register: Register,
    width: u8,
    before: u64,
    first: i64,
}

struct Printer<'a> {
    report: &'a Analysis,
    frame: Frame,
    parameters: Vec<Variable>,
    register_parameters: [Option<usize>; 8],
    stack_parameters: BTreeMap<(i64, u8, bool), usize>,
    registers: Registers,
    floats: float::Registers,
    float_result: Option<super::Arm64FloatWidth>,
    vector_result: bool,
    result_type: Option<&'a DebugType>,
    result_width: Option<u8>,
    selectors: BTreeMap<u64, Selector>,
    snapshots: BTreeMap<u64, Vec<(u64, Selector)>>,
    aliases: BTreeMap<u64, u64>,
    opaque: usize,
    unresolved: usize,
    keep_flags: bool,
    folded_assignments: BTreeSet<u64>,
}

impl<'a> Printer<'a> {
    fn new(
        report: &'a Analysis,
        ir: &IrFunction,
        signature: Option<(&DebugFunction, Vec<super::Arm64Argument>)>,
        result_type: Option<&'a DebugType>,
        result_width: Option<u8>,
        float_result: Option<super::Arm64FloatWidth>,
        vector_result: bool,
    ) -> Self {
        let frame = Frame::from_ir(report, ir);
        let mut registers = Registers::default();
        let mut floats = float::Registers::default();
        let mut keep_flags = false;
        let mut selectors = BTreeMap::new();
        let mut snapshots = BTreeMap::<_, Vec<_>>::new();
        let known_instruction = |address| {
            let index = ir.blocks.partition_point(|block| block.address <= address);
            index.checked_sub(1).is_some_and(|index| {
                let block = &ir.blocks[index];
                !block.recovered
                    && block
                        .operations
                        .binary_search_by_key(&address, |operation| operation.address)
                        .is_ok()
            })
        };
        for block in &ir.blocks {
            let mut previous = None;
            for operation in &block.operations {
                let instruction = &report.instructions[&operation.address];
                if !frame.omit_instructions.contains(&operation.address) {
                    if let Some(effect) = operation.arm64_float {
                        floats.note_effect(effect);
                        keep_flags |=
                            float::note_general_registers(&mut registers, effect, previous);
                    } else if let Some(effect) = operation.arm64_vector {
                        let written = effect.writes();
                        floats.written |= written;
                        floats.vectors |= effect.reads() | written;
                        vector::note_general_registers(&mut registers, effect);
                    } else {
                        keep_flags |= registers.operation(operation, instruction, &frame);
                        if matches!(instruction.flow, Flow::Call { .. }) {
                            floats.written |= super::arm64_calls::FLOAT_CALL_CLOBBERS;
                        } else if operation.arm64_effect.is_none() && !special_hint(instruction) {
                            floats.written = u32::MAX;
                        }
                    }
                }
                previous = float::advance_comparison(previous, operation);
                if let Some(call) = &operation.arm64_call {
                    registers.note_call(call);
                    floats.note_call(call);
                }
            }
            let terminal = &block.terminator;
            if let Some(call) = &terminal.arm64_call {
                registers.note_call(call);
                floats.note_call(call);
            }
            match terminal.arm64_condition {
                Some(Arm64Predicate::Zero {
                    register, width, ..
                }) => registers.note(register, width),
                Some(Arm64Predicate::Bit { register, bit, .. }) => {
                    registers.note(register, if bit < 32 { 32 } else { 64 })
                }
                Some(Arm64Predicate::Flags { condition }) => {
                    keep_flags |= !matches!(condition, "al" | "nv")
                        && inline_test(block).is_none()
                        && previous.is_none();
                }
                None => {}
            }
            if matches!(terminal.exit, IrExit::IndirectJump { .. }) {
                if let Some(register) = report
                    .instructions
                    .get(&terminal.address)
                    .and_then(indirect_register)
                {
                    registers.note(register, 64);
                }
            }
            if let IrExit::Switch {
                selector: Some(source),
                ..
            } = &terminal.exit
            {
                if let Some((prefix, index)) = source.register.split_at_checked(1) {
                    if let Ok(index @ 0..=30) = index.parse::<u8>() {
                        if matches!(prefix, "w" | "x") && known_instruction(source.before) {
                            let width = if prefix == "w" { 32 } else { 64 };
                            let register = Register::General { index };
                            let selector = Selector {
                                register,
                                width,
                                before: source.before,
                                first: source.first_case,
                            };
                            registers.note(register, width);
                            selectors.insert(terminal.address, selector);
                            snapshots
                                .entry(selector.before)
                                .or_default()
                                .push((terminal.address, selector));
                        }
                    }
                }
            }
        }
        if let Some(width) = result_width {
            registers.note(X0, width);
        }
        if let Some(width) = float_result {
            floats.note(super::Arm64FloatRegister { index: 0, width });
        }
        if vector_result {
            floats.vectors |= 1;
        }
        let mut printer = Self {
            report,
            frame,
            parameters: Vec::new(),
            register_parameters: [None; 8],
            stack_parameters: BTreeMap::new(),
            registers,
            floats,
            float_result,
            vector_result,
            result_type,
            result_width,
            selectors,
            snapshots,
            aliases: BTreeMap::new(),
            opaque: 0,
            unresolved: 0,
            keep_flags,
            folded_assignments: BTreeSet::new(),
        };
        if let Some((signature, layout)) = signature {
            for (parameter, argument) in signature.parameters.iter().zip(layout) {
                let ty = parameter.value_type.as_ref().unwrap();
                let name = &parameter.name;
                let unique_name = (is_c_identifier(name)
                    && !reserved_name(name)
                    && !printer.parameters.iter().any(|prior| prior.name == *name))
                .then_some(name.as_str());
                match argument.location {
                    super::Arm64CallLocation::Register { index } => {
                        printer.add_register_parameter(
                            index,
                            argument.value_type.integer.unwrap(),
                            unique_name,
                            Some(ty.clone()),
                        );
                    }
                    super::Arm64CallLocation::FloatRegister { index } => {
                        let width = argument.value_type.float_width.unwrap();
                        printer.add_float_parameter(
                            super::Arm64FloatRegister { index, width },
                            unique_name,
                            Some(ty.clone()),
                        );
                    }
                    super::Arm64CallLocation::VectorRegister { index } => {
                        printer.add_vector_parameter(index, unique_name, Some(ty.clone()))
                    }
                    super::Arm64CallLocation::Stack { offset } => {
                        let width = argument.value_type.width;
                        let is_float = argument.value_type.float_width.is_some();
                        let value_type = argument
                            .value_type
                            .integer
                            .unwrap_or(ValueType::Unsigned(u32::from(width)));
                        printer.add_stack_parameter(
                            offset,
                            value_type,
                            is_float,
                            unique_name,
                            Some(ty.clone()),
                        );
                    }
                }
                if unique_name.is_none() {
                    printer.parameters.last_mut().unwrap().source_name = Some(name.clone());
                }
            }
        } else {
            let vector_args = ir
                .arm64_inputs
                .iter()
                .fold(0u32, |mask, input| match *input {
                    Arm64Input::VectorRegister { register, .. } => mask | 1 << register,
                    _ => mask,
                });
            for input in &ir.arm64_inputs {
                match *input {
                    Arm64Input::Register {
                        register, width, ..
                    } => {
                        printer.add_register_parameter(
                            register,
                            ValueType::Unsigned(u32::from(width)),
                            None,
                            None,
                        );
                    }
                    Arm64Input::Stack { offset, width, .. } => {
                        printer.add_stack_parameter(
                            offset,
                            ValueType::Unsigned(u32::from(width)),
                            false,
                            None,
                            None,
                        );
                    }
                    Arm64Input::FloatStack { offset, width, .. } => {
                        printer.add_stack_parameter(
                            offset,
                            ValueType::Unsigned(u32::from(width.bits())),
                            true,
                            None,
                            Some(DebugType::floating(width.bits())),
                        );
                    }
                    Arm64Input::FloatRegister {
                        register, width, ..
                    } => {
                        if vector_args & (1 << register) != 0 {
                            continue;
                        }
                        printer.add_float_parameter(
                            super::Arm64FloatRegister {
                                index: register,
                                width,
                            },
                            None,
                            None,
                        );
                    }
                    Arm64Input::VectorRegister { register, .. } => {
                        printer.add_vector_parameter(register, None, None)
                    }
                }
            }
        }
        printer
    }

    fn add_register_parameter(
        &mut self,
        index: u8,
        value_type: ValueType,
        name: Option<&str>,
        source_type: Option<DebugType>,
    ) {
        self.register_parameters[usize::from(index)] = Some(self.parameters.len());
        let width = (value_type.bits(64) as u8).max(32);
        let register = Register::General { index };
        self.registers.note(register, width);
        self.parameters.push(Variable {
            name: name.map_or_else(|| format!("arg_{index}"), str::to_owned),
            value_type,
            location: register.name(width),
            source_type,
            source_name: None,
        });
    }

    fn parameter(&self, index: usize) -> Option<&Variable> {
        self.register_parameters
            .get(index)?
            .map(|position| &self.parameters[position])
    }

    fn add_stack_parameter(
        &mut self,
        offset: i64,
        value_type: ValueType,
        is_float: bool,
        name: Option<&str>,
        source_type: Option<DebugType>,
    ) {
        let width = value_type.bits(64) as u8;
        let name = name.map_or_else(
            || frame::stack_argument(offset, width, is_float),
            str::to_owned,
        );
        if let Some(slot) = self.frame.slots.get_mut(&(offset, width)) {
            slot.clone_from(&name);
        }
        self.stack_parameters
            .insert((offset, width, is_float), self.parameters.len());
        self.parameters.push(Variable {
            name,
            value_type,
            location: format!("[entry_sp + {offset:#x}]"),
            source_type,
            source_name: None,
        });
    }

    fn stack_parameter(&self, offset: i64, width: u8, is_float: bool) -> Option<&Variable> {
        let position = self.stack_parameters.get(&(offset, width, is_float))?;
        Some(&self.parameters[*position])
    }

    fn register_name(&self, index: usize) -> String {
        if index == 0 && self.result_width.is_some() {
            return "result".into();
        }
        if index == 31 {
            return "sp".into();
        }
        format!(
            "{}{}",
            if self.registers.widths[index] > 32 {
                'x'
            } else {
                'w'
            },
            index
        )
    }

    fn register(&self, register: Register, width: u8) -> String {
        let Some(index) = register_index(register) else {
            return "0".into();
        };
        if self.registers.written & (1 << index) == 0 {
            if let Some(parameter) = self.parameter(index) {
                return parameter_value(parameter, width);
            }
        }
        let name = self.register_name(index);
        if width == 32 && self.registers.widths[index] > 32 {
            cast(32, false, &name)
        } else {
            name
        }
    }

    fn operand(&self, operand: &Arm64Operand, width: u8) -> String {
        match *operand {
            Arm64Operand::Immediate { value } => literal(value),
            Arm64Operand::Condition { condition } => flag_test(condition),
            Arm64Operand::Register {
                register,
                width: access,
                extension,
                shift,
                inverted,
            } => {
                let mut value = self.register(register, access);
                if let Some(extension) = extension {
                    value = cast(extension.from_width, extension.signed, &value);
                    value = if extension.signed {
                        cast(width, false, &cast(width, true, &value))
                    } else {
                        cast(width, false, &value)
                    };
                }
                if let Some(shift) = shift {
                    value = shifted(shift.operation, width, &value, &shift.amount.to_string());
                }
                if inverted {
                    format!("~({value})")
                } else {
                    value
                }
            }
        }
    }

    fn declare<'b>(
        &self,
        text: &mut Writer,
        blocks: impl Iterator<Item = &'b Block> + Clone,
        incoming_reads: u128,
        entry_flags: bool,
    ) -> Vec<Variable> {
        let uses = |name: &str| {
            blocks.clone().any(|block| {
                let uses_word = |text| word_offsets(text, name).next().is_some();
                block.body.iter().any(|line| uses_word(&line.text))
                    || match &block.exit {
                        Exit::Branch { condition, .. }
                        | Exit::Return(condition)
                        | Exit::Stop(condition) => uses_word(condition),
                        Exit::Switch(switch) => uses_word(&switch.selector),
                        _ => false,
                    }
            })
        };
        let mut locals = Vec::new();
        for (index, &width) in self.registers.widths.iter().enumerate() {
            let name = self.register_name(index);
            if width == 0 || !uses(&name) {
                continue;
            }
            let ty = ValueType::Unsigned(u32::from(width));
            let initial = if index == 31 {
                " = __arm64_entry_sp()".to_owned()
            } else if incoming_reads & (1 << index) != 0 {
                self.parameter(index)
                    .map(|argument| format!(" = {}", parameter_value(argument, width)))
                    .unwrap_or_default()
            } else {
                String::new()
            };
            text.indented(1, None, format!("{} {name}{initial};", ty.c_name()));
        }
        for index in 0..self.floats.widths.len() {
            let Some((ty, name)) = self.floats.storage(index) else {
                continue;
            };
            if uses(&name) {
                let initial = if incoming_reads & machine_reads::float_bit(index) != 0 {
                    self.floats
                        .initializer(index, &self.parameters)
                        .map_or_else(String::new, |value| format!(" = {value}"))
                } else {
                    String::new()
                };
                text.indented(1, None, format!("{ty} {name}{initial};"));
            }
        }
        if self.keep_flags && uses("nzcv") {
            let initializer = if entry_flags {
                " = __arm64_read_nzcv()"
            } else {
                ""
            };
            text.indented(1, None, format!("uint32_t nzcv{initializer};"));
        }
        for (offset, width) in &self.frame.local_slots {
            let name = self.frame.slots[&(*offset, *width)].clone();
            let variable = Variable {
                name,
                value_type: ValueType::Unsigned(u32::from(*width)),
                location: format!("[entry_sp - {:#x}]", offset.unsigned_abs()),
                source_type: self
                    .frame
                    .float_slots
                    .get(&(*offset, *width))
                    .map(|width| DebugType::floating(width.bits())),
                source_name: None,
            };
            text.indented(1, None, format!("{};", variable.declaration()));
            locals.push(variable);
        }
        for (&address, selector) in &self.selectors {
            text.indented(
                1,
                None,
                format!(
                    "{} switch_{address:x};",
                    integer(selector.width, selector.first < 0)
                ),
            );
        }
        if text.lines.len() > 1 {
            text.line(None, "");
        }
        locals
    }

    fn block(
        &mut self,
        block: &IrBlock,
        blocks: &[IrBlock],
        conditions: &conditions::Conditions<'_>,
    ) -> Block {
        let mut body = Vec::new();
        let mut previous = None;
        for (index, operation) in block.operations.iter().enumerate() {
            if let Some(snapshots) = self.snapshots.get(&operation.address) {
                for (target, selector) in snapshots {
                    let value = self.register(selector.register, selector.width);
                    let value = if selector.first < 0 {
                        cast(selector.width, true, &value)
                    } else {
                        value
                    };
                    push(
                        &mut body,
                        operation.address,
                        format!("switch_{target:x} = {value};"),
                    );
                }
            }
            if let Some(statements) = self.fold_bitfield_store(blocks, block, index, &mut body) {
                for statement in statements {
                    push(&mut body, operation.address, statement);
                }
                previous = float::advance_comparison(previous, operation);
                continue;
            }
            let folded_value = self
                .conditional_value(conditions, block, index)
                .or_else(|| self.carry_value(conditions, block, index))
                .or_else(|| self.fold_bitfield_read(blocks, block, index, &mut body))
                .or_else(|| {
                    let preceding = &block.operations[index.checked_sub(1)?];
                    self.fold_boolean_mask(preceding, operation, &mut body)
                });
            self.statement(operation, &mut body, previous, folded_value);
            previous = float::advance_comparison(previous, operation);
        }
        let mut exit = if let Some(call) = &block.terminator.arm64_call {
            self.tail_call(block.terminator.address, call, &mut body)
        } else {
            self.exit(block, previous)
        };
        if let Exit::Branch { condition, .. } = &mut exit
            && let Some(Arm64Predicate::Flags { condition: tested }) =
                block.terminator.arm64_condition
            && !matches!(tested, "al" | "nv")
            && inline_test(block).is_none()
            && let Some(predicate) = conditions.recover(self, block, block.operations.len(), tested)
        {
            *condition = predicate.expression;
            self.folded_assignments.extend(predicate.sources);
        }
        if self.frame.hide_sp {
            self.fold_scratch_updates(&mut body);
        }
        if let Exit::Return(value) = &mut exit {
            self.fold_return(block, &mut body, value);
            self.fold_float_return(&mut body, value, blocks.len() == 1);
            if self.frame.hide_sp {
                while body
                    .last()
                    .is_some_and(|last| self.fold_scratch(&last.text, value))
                {
                    body.pop();
                }
            }
        }
        Block {
            body,
            exit,
            exit_address: block.terminator.address,
        }
    }

    fn link_addresses(
        &mut self,
        ir: &IrFunction,
        blocks: &BTreeMap<u64, Block>,
        recovered: &BTreeMap<u64, Block>,
        collapsed: &BTreeMap<u64, u64>,
    ) {
        let loop_origins: BTreeMap<_, BTreeSet<_>> = collapsed
            .iter()
            .filter(|&(&source, &header)| source == header)
            .map(|(_, &header)| {
                (
                    header,
                    blocks[&header]
                        .body
                        .iter()
                        .filter_map(|line| line.address)
                        .collect(),
                )
            })
            .collect();
        for source in &ir.blocks {
            if let Some(&header) = collapsed.get(&source.address) {
                // Structured arms may be displayed in a different order than
                // their instructions. Look up addresses without relying on row order.
                for operation in &source.operations {
                    let address = operation.address;
                    let next = loop_origins[&header]
                        .range(address..=source.terminator.address)
                        .next()
                        .copied()
                        .unwrap_or(header);
                    if address != next {
                        self.aliases.entry(address).or_insert(next);
                    }
                }
                continue;
            }
            let block = if source.recovered {
                &recovered[&source.address]
            } else {
                &blocks[&source.address]
            };
            for operation in &source.operations {
                let address = operation.address;
                let index = block
                    .body
                    .partition_point(|line| line.address < Some(address));
                let next = block
                    .body
                    .get(index)
                    .and_then(|line| line.address)
                    .unwrap_or(block.exit_address);
                if address != next {
                    self.aliases.entry(address).or_insert(next);
                }
            }
        }
    }

    fn statement(
        &mut self,
        operation: &IrOperation,
        body: &mut Vec<Line>,
        previous: Option<super::Arm64FloatEffect>,
        folded_value: Option<String>,
    ) {
        let address = operation.address;
        if self.frame.omit_instructions.contains(&address) {
            return;
        }
        if let Some(effect) = operation.arm64_float {
            self.float_statement(body, operation, effect, previous);
            return;
        }
        if let Some(effect) = operation.arm64_vector {
            self.vector_statement(body, address, effect);
            return;
        }
        match &operation.arm64_effect {
            Some(Arm64Effect::Nop) => {}
            Some(Arm64Effect::ConditionalCompare {
                width,
                subtract,
                left,
                right,
                condition,
                else_nzcv,
            }) => {
                if self.keep_flags {
                    let left = self.operand(left, *width);
                    let right = self.operand(right, *width);
                    let operator = if *subtract { "sub" } else { "add" };
                    let comparison = format!("__{operator}_flags{width}({left}, {right})");
                    let value = if matches!(*condition, "al" | "nv") {
                        comparison
                    } else {
                        format!(
                            "{} ? {comparison} : __arm64_nzcv_bits({else_nzcv:#x})",
                            flag_test(condition)
                        )
                    };
                    push(body, address, format!("nzcv = {value};"));
                }
            }
            Some(Arm64Effect::Compute {
                destination,
                width,
                operator,
                operands,
                sets_flags,
            }) => {
                if *destination == Register::StackPointer && self.frame.hide_sp {
                    return;
                }
                if operation.arm64_argument_index.is_some()
                    || operation.arm64_argument_address.is_some_and(|origin| {
                        self.parameter(usize::from(origin.register))
                            .and_then(|parameter| parameter.source_type.as_ref())
                            .is_some_and(|ty| {
                                ty.scalar_pointee.is_some() || ty.pointed_record(false).is_some()
                            })
                    })
                {
                    self.folded_assignments.insert(address);
                }
                let mut args: Vec<_> = operands
                    .iter()
                    .map(|operand| self.operand(operand, *width))
                    .collect();
                if *sets_flags && self.keep_flags {
                    // Both outputs read the incoming carry, even when NZCV is overwritten.
                    if *destination != Register::Zero
                        && matches!(*operator, "adc" | "sbc")
                        && let [_, _, carry] = args.as_mut_slice()
                    {
                        let name = format!("carry_{address:x}");
                        push(body, address, format!("uint32_t {name} = {carry};"));
                        *carry = name;
                    }
                    push(
                        body,
                        address,
                        format!("nzcv = __{operator}_flags{width}({});", args.join(", ")),
                    );
                }
                if *destination != Register::Zero {
                    let expr = folded_value.unwrap_or_else(|| compute(operator, *width, &args));
                    self.assign(body, address, *destination, *width, expr);
                }
            }
            Some(Arm64Effect::Load {
                destination,
                second,
                address: location,
                access_width,
                width,
                signed,
                unprivileged,
            }) => {
                let extension = |value: &str| {
                    if *signed && access_width < width {
                        cast(*width, false, &cast(*access_width, true, value))
                    } else {
                        value.to_owned()
                    }
                };
                if let Some(access) = self.frame.stack_access(operation) {
                    for (lane, register) in std::iter::once(*destination).chain(*second).enumerate()
                    {
                        if let Some(slot) = self.frame.variable(access, lane) {
                            self.assign(body, address, register, *width, extension(slot));
                        }
                    }
                } else if !*unprivileged
                    && *destination != Register::Zero
                    && *second != Some(Register::Zero)
                    && let Some(access) = self.typed_memory(
                        operation,
                        location,
                        *access_width,
                        memory::Access::IntegerLoad,
                        second.is_some(),
                    )
                {
                    for (register, element) in
                        std::iter::once(*destination).chain(*second).zip(access)
                    {
                        let value = if element.signed && *signed && access_width < width {
                            cast(*width, false, &element.expression)
                        } else if element.signed {
                            cast(*access_width, false, &element.expression)
                        } else {
                            extension(&element.expression)
                        };
                        self.assign(body, address, register, *width, value);
                    }
                } else if let Some(second) = second {
                    push(
                        body,
                        address,
                        format!(
                            "__pair{access_width} pair_{address:x} = __load_pair{access_width}({});",
                            self.memory(location)
                        ),
                    );
                    self.assign(
                        body,
                        address,
                        *destination,
                        *width,
                        extension(&format!("pair_{address:x}.first")),
                    );
                    self.assign(
                        body,
                        address,
                        *second,
                        *width,
                        extension(&format!("pair_{address:x}.second")),
                    );
                } else {
                    let access = if *unprivileged {
                        "read_unprivileged"
                    } else {
                        "read"
                    };
                    let expr = format!("__{access}{access_width}({})", self.memory(location));
                    // Even a load whose destination is the zero register accesses memory.
                    if *destination == Register::Zero {
                        push(body, address, format!("(void){expr};"));
                    }
                    self.assign(body, address, *destination, *width, extension(&expr));
                }
                self.writeback(body, address, location);
            }
            Some(Arm64Effect::Store {
                source,
                second,
                address: location,
                access_width,
                unprivileged,
            }) => {
                let value = self.register(*source, (*access_width).max(32));
                let value = if *access_width < 32 {
                    cast(*access_width, false, &value)
                } else {
                    value
                };
                if let Some(access) = self.frame.stack_access(operation) {
                    if let Some(slot) = self.frame.variable(access, 0) {
                        push(body, address, format!("{slot} = {value};"));
                    }
                    if let Some(second) = second {
                        if let Some(slot) = self.frame.variable(access, 1) {
                            push(
                                body,
                                address,
                                format!("{slot} = {};", self.register(*second, *access_width)),
                            );
                        }
                    }
                } else if !*unprivileged
                    && let Some(access) = self.typed_memory(
                        operation,
                        location,
                        *access_width,
                        memory::Access::IntegerStore,
                        second.is_some(),
                    )
                {
                    let values = std::iter::once(value)
                        .chain(second.map(|source| self.register(source, *access_width)));
                    for (element, value) in access.zip(values) {
                        push(body, address, format!("{} = {value};", element.expression));
                    }
                } else if let Some(second) = second {
                    push(
                        body,
                        address,
                        format!(
                            "__store_pair{access_width}({}, {value}, {});",
                            self.memory(location),
                            self.register(*second, *access_width)
                        ),
                    );
                } else {
                    let access = if *unprivileged {
                        "write_unprivileged"
                    } else {
                        "write"
                    };
                    push(
                        body,
                        address,
                        format!(
                            "__{access}{access_width}({}, {value});",
                            self.memory(location)
                        ),
                    );
                }
                self.writeback(body, address, location);
            }
            None => {
                let instruction = &self.report.instructions[&address];
                if let Some(call) = &operation.arm64_call {
                    self.render_call(body, address, call);
                } else if matches!(instruction.flow, Flow::Call { .. }) {
                    let statement =
                        if let Some((_, import)) = self.report.import_at_transfer(address) {
                            format!("__call_import({:?});", import.display_name())
                        } else if let Flow::Call {
                            target: Some(target),
                        } = instruction.flow
                        {
                            format!("__call({});", self.target(target))
                        } else {
                            format!("__call_indirect({});", self.indirect(instruction))
                        };
                    push(body, address, statement);
                    self.read_machine_registers(
                        body,
                        address,
                        cpu::CALL_CLOBBERS,
                        super::arm64_calls::FLOAT_CALL_CLOBBERS,
                    );
                } else if !special_hint(instruction) {
                    self.opaque += 1;
                    push(body, address, format!("__asm({:?});", instruction.text));
                    self.read_machine_registers(body, address, u32::MAX, u32::MAX);
                }
            }
        }
    }

    fn read_machine_registers(
        &self,
        body: &mut Vec<Line>,
        address: u64,
        clobbers: u32,
        float_clobbers: u32,
    ) {
        let bindings: Vec<_> = self
            .registers
            .widths
            .iter()
            .enumerate()
            .filter(|&(index, width)| *width != 0 && clobbers & (1 << index) != 0)
            .map(|(index, _)| format!("{index}, &{}", self.register_name(index)))
            .collect();
        if !bindings.is_empty() {
            push(
                body,
                address,
                format!("__arm64_read_registers({});", bindings.join(", ")),
            );
        }
        for (index, &widths) in self.floats.widths.iter().enumerate() {
            let bit = 1 << index;
            let vector = self.floats.vectors & bit != 0;
            // Calls preserve just the low 64 bits of v8–v15.
            if (float_clobbers & bit != 0 || vector && (8..16).contains(&index))
                && let Some((_, name)) = self.floats.storage(index)
            {
                let read = if vector {
                    "__arm64_read_q"
                } else {
                    match widths {
                        1 => "__arm64_read_f32",
                        2 => "__arm64_read_f64",
                        4 => "__arm64_read_f16",
                        _ => "__arm64_read_v_bits",
                    }
                };
                push(body, address, format!("{name} = {read}({index});"));
            }
        }
        if self.keep_flags {
            push(body, address, "nzcv = __arm64_read_nzcv();".into());
        }
    }

    fn memory(&self, location: &Arm64Address) -> String {
        match location {
            Arm64Address::Literal { address } => format!("__image_address({address:#x})"),
            Arm64Address::Base {
                base,
                offset,
                index,
                ..
            } => {
                let value = displacement(self.register(*base, 64), *offset);
                index.as_ref().map_or_else(
                    || value.clone(),
                    |index| format!("{value} + {}", self.operand(index, 64)),
                )
            }
        }
    }

    fn writeback(&self, body: &mut Vec<Line>, address: u64, location: &Arm64Address) {
        if let Arm64Address::Base {
            base,
            writeback: Some(offset),
            ..
        } = location
        {
            if *base == Register::StackPointer && self.frame.hide_sp {
                return;
            }
            let value = displacement(self.register(*base, 64), *offset);
            self.assign(body, address, *base, 64, value);
        }
    }

    fn assign(
        &self,
        body: &mut Vec<Line>,
        address: u64,
        target: Register,
        width: u8,
        value: String,
    ) {
        let Some(index) = register_index(target) else {
            return;
        };
        let name = self.register_name(index);
        if value == name && width >= self.registers.widths[index] {
            return;
        }
        let expr = if width == 32 && self.registers.widths[index] > 32 {
            cast(32, false, &value)
        } else {
            value
        };
        push(body, address, format!("{name} = {expr};"));
    }

    fn target(&self, address: u64) -> String {
        self.report.functions.get(&address).map_or_else(
            || format!("{address:#x}"),
            |function| identifier(&function.name, address),
        )
    }

    fn indirect(&self, instruction: &Instruction) -> String {
        if let Some(register) = indirect_register(instruction) {
            self.register(register, 64)
        } else {
            format!("__machine_target({:#x})", instruction.address)
        }
    }

    fn exit(&mut self, block: &IrBlock, comparison: Option<super::Arm64FloatEffect>) -> Exit {
        let terminal = &block.terminator;
        let address = terminal.address;
        match &terminal.exit {
            IrExit::Return { .. } if ordinary_return(self.report, address) => {
                let value = if self.result_type.is_some_and(|ty| ty.is_void) {
                    String::new()
                } else if self.vector_result {
                    if terminal.arm64_vector_result.is_some()
                        || self.result_type.is_some_and(|ty| ty.neon_vector)
                    {
                        self.vector_register(0)
                    } else {
                        "__unknown_return_value()".into()
                    }
                } else if let Some(width) = self.float_result {
                    if terminal.arm64_float_result == Some(width) || self.result_type.is_some() {
                        self.float_register(super::Arm64FloatRegister { index: 0, width })
                    } else {
                        "__unknown_return_value()".into()
                    }
                } else if let Some(width) = self
                    .result_width
                    .filter(|_| terminal.arm64_result.is_some() || self.result_type.is_some())
                {
                    let expr = self.register(X0, width);
                    if let Some(ty) = self.result_type {
                        match ty.representation {
                            Some(ValueType::Pointer | ValueType::TypedPointer { .. }) => {
                                format!("({})(uintptr_t)({expr})", ty.name())
                            }
                            Some(ValueType::Signed(bits)) => cast(bits as u8, true, &expr),
                            Some(ValueType::Unsigned(bits)) if bits < u32::from(width) => {
                                cast(bits as u8, false, &expr)
                            }
                            _ => expr,
                        }
                    } else {
                        expr
                    }
                } else {
                    "__unknown_return_value()".into()
                };
                Exit::Return(value)
            }
            IrExit::Return { .. } => {
                self.opaque += 1;
                Exit::Stop(format!(
                    "__asm({:?});",
                    self.report.instructions[&address].text
                ))
            }
            IrExit::Jump { target } => Exit::Goto(*target),
            IrExit::Branch { taken, other, .. } => Exit::Branch {
                condition: self.condition(block, comparison),
                taken: *taken,
                other: *other,
            },
            IrExit::Switch { .. } => {
                if let Some(selector) = self.selectors.get(&address) {
                    let table = &self.report.jump_tables[&address];
                    Exit::Switch(switches::Switch {
                        selector: format!("switch_{address:x}"),
                        arms: switches::arms(
                            table,
                            selector.first as u64,
                            u32::from(selector.width),
                            selector.first < 0,
                        ),
                        default: table.default_target,
                    })
                } else {
                    self.opaque += 1;
                    Exit::Stop(format!("__jump_table({address:#x});"))
                }
            }
            IrExit::ImportJump { name, .. } => Exit::Stop(format!("__tail_import({name:?});")),
            IrExit::IndirectJump { .. } => {
                self.opaque += 1;
                Exit::Stop(format!(
                    "__jump_indirect({});",
                    self.indirect(&self.report.instructions[&address])
                ))
            }
            IrExit::DecodeGap { resume_at, method } => Exit::DecodeGap {
                resume_at: *resume_at,
                method: *method,
            },
            IrExit::Stop { effect } => {
                self.opaque += 1;
                Exit::Stop(format!("__stop({effect:?});"))
            }
        }
    }

    fn condition(
        &mut self,
        block: &IrBlock,
        comparison: Option<super::Arm64FloatEffect>,
    ) -> String {
        if let Some(Arm64Predicate::Flags { condition }) = block.terminator.arm64_condition
            && let Some(expression) = self.float_condition(comparison, condition)
        {
            return expression;
        }
        match block.terminator.arm64_condition {
            Some(Arm64Predicate::Zero {
                register,
                width,
                nonzero,
            }) => {
                let value = self.register(register, width);
                format!("{value} {} 0", if nonzero { "!=" } else { "==" })
            }
            Some(Arm64Predicate::Bit { register, bit, set }) => {
                let value = self.register(register, if bit < 32 { 32 } else { 64 });
                format!(
                    "({value} & {:#x}) {} 0",
                    1u64 << bit,
                    if set { "!=" } else { "==" }
                )
            }
            Some(Arm64Predicate::Flags { condition }) => match inline_test(block) {
                Some(Comparison::Subtract {
                    width,
                    left,
                    right,
                    relation,
                    signed,
                }) => self.subtract_test(width, left, right, relation, signed),
                Some(Comparison::Test {
                    width,
                    left,
                    right,
                    relation,
                }) => {
                    format!(
                        "({} & {}) {relation} 0",
                        self.operand(left, width),
                        self.operand(right, width)
                    )
                }
                Some(Comparison::Result {
                    register,
                    width,
                    relation,
                }) => {
                    format!("{} {relation} 0", self.register(register, width))
                }
                None => flag_test(condition),
            },
            None => {
                self.unresolved += 1;
                format!("__machine_condition({:#x})", block.terminator.address)
            }
        }
    }

    fn subtract_test(
        &self,
        width: u8,
        left: &Arm64Operand,
        right: &Arm64Operand,
        relation: &str,
        signed: bool,
    ) -> String {
        let operand = |operand| {
            let text = self.operand(operand, width);
            if signed {
                cast(width, true, &text)
            } else {
                text
            }
        };
        format!("{} {relation} {}", operand(left), operand(right))
    }

    fn fold_return(&self, block: &IrBlock, body: &mut Vec<Line>, expression: &mut String) {
        let Some(last) = body.last() else { return };
        let Some(address) = last.address else { return };
        let Ok(index) = block
            .operations
            .binary_search_by_key(&address, |operation| operation.address)
        else {
            return;
        };
        let operation = &block.operations[index];
        let Some(Arm64Effect::Compute {
            destination: X0,
            sets_flags: false,
            ..
        }) = &operation.arm64_effect
        else {
            return;
        };
        let prefix = format!("{} = ", self.register_name(0));
        let Some(value) = last
            .text
            .strip_prefix(&prefix)
            .and_then(|value| value.strip_suffix(';'))
        else {
            return;
        };
        if let Some(folded) = super::replace_word_once(expression, &self.register_name(0), value) {
            *expression = folded;
            body.pop();
        }
    }

    fn fold_scratch_updates(&self, body: &mut Vec<Line>) {
        let mut index = 1;
        while index < body.len() {
            let (previous, next) = body.split_at_mut(index);
            let previous = &previous[index - 1].text;
            if let Some((name, value)) = next[0].text.split_once(" = ") {
                if previous
                    .split_once(" = ")
                    .is_some_and(|(target, _)| target == name)
                {
                    let mut value = value.to_owned();
                    if self.fold_scratch(previous, &mut value) {
                        next[0].text = format!("{name} = {value}");
                        body.remove(index - 1);
                        continue;
                    }
                }
            }
            index += 1;
        }
    }

    fn fold_scratch(&self, assignment: &str, expression: &mut String) -> bool {
        let Some((name, value)) = assignment
            .strip_suffix(';')
            .and_then(|line| line.split_once(" = "))
        else {
            return false;
        };
        let Some((prefix, index)) = name.split_at_checked(1) else {
            return false;
        };
        let Ok(index @ 8..=17) = index.parse::<usize>() else {
            return false;
        };
        if !matches!(prefix, "w" | "x") || self.register_name(index) != name {
            return false;
        }
        let replacement = if is_c_identifier(value) {
            value.to_owned()
        } else {
            cast(self.registers.widths[index], false, value)
        };
        let Some(folded) = super::replace_word_once(expression, name, &replacement) else {
            return false;
        };
        *expression = folded;
        true
    }
}

#[derive(Default)]
struct Registers {
    widths: [u8; 32],
    written: u32,
}

impl Registers {
    fn note(&mut self, register: Register, width: u8) {
        if let Some(index) = register_index(register) {
            self.widths[index] = self.widths[index].max(width);
        }
    }

    fn write(&mut self, register: Register, width: u8) {
        self.note(register, width);
        if let Some(index) = register_index(register) {
            self.written |= 1 << index;
        }
    }

    fn operand(&mut self, operand: &Arm64Operand) -> bool {
        match *operand {
            Arm64Operand::Register {
                register, width, ..
            } => self.note(register, width),
            Arm64Operand::Condition { condition } => return !matches!(condition, "al" | "nv"),
            _ => {}
        }
        false
    }

    fn address(&mut self, address: &Arm64Address) {
        if let Arm64Address::Base {
            base,
            index,
            writeback,
            ..
        } = address
        {
            if writeback.is_some() {
                self.write(*base, 64);
            } else {
                self.note(*base, 64);
            }
            if let Some(index) = index {
                self.operand(index);
            }
        }
    }

    /// Also records whether the body might observe NZCV.
    fn operation(
        &mut self,
        operation: &IrOperation,
        instruction: &Instruction,
        frame: &Frame,
    ) -> bool {
        let stack_access = frame.stack_access(operation);
        let used = |lane| stack_access.is_none_or(|access| frame.variable(access, lane).is_some());
        match &operation.arm64_effect {
            Some(Arm64Effect::ConditionalCompare {
                left,
                right,
                condition,
                ..
            }) => {
                self.operand(left);
                self.operand(right);
                return !matches!(*condition, "al" | "nv");
            }
            Some(Arm64Effect::Compute {
                destination,
                width,
                operands,
                ..
            }) => {
                self.write(*destination, *width);
                let mut flags = false;
                for operand in operands {
                    flags |= self.operand(operand);
                }
                return flags;
            }
            Some(Arm64Effect::Load {
                destination,
                second,
                width,
                address,
                ..
            }) => {
                if stack_access.is_none() {
                    self.address(address);
                }
                for (lane, register) in std::iter::once(*destination).chain(*second).enumerate() {
                    if used(lane) {
                        self.write(register, *width);
                    }
                }
            }
            Some(Arm64Effect::Store {
                source,
                second,
                access_width,
                address,
                ..
            }) => {
                if stack_access.is_none() {
                    self.address(address);
                }
                let width = (*access_width).max(32);
                for (lane, register) in std::iter::once(*source).chain(*second).enumerate() {
                    if used(lane) {
                        self.note(register, width);
                    }
                }
            }
            Some(Arm64Effect::Nop) => {}
            None if matches!(instruction.flow, Flow::Call { .. }) => {
                if let Some(register) = indirect_register(instruction) {
                    self.note(register, 64);
                }
                self.written |= cpu::CALL_CLOBBERS;
            }
            None if !special_hint(instruction) => {
                self.written = u32::MAX;
                return true;
            }
            None => {}
        }
        false
    }
}

enum Comparison<'a> {
    Subtract {
        width: u8,
        left: &'a Arm64Operand,
        right: &'a Arm64Operand,
        relation: &'static str,
        signed: bool,
    },
    Test {
        width: u8,
        left: &'a Arm64Operand,
        right: &'a Arm64Operand,
        relation: &'static str,
    },
    Result {
        register: Register,
        width: u8,
        relation: &'static str,
    },
}

fn inline_test(block: &IrBlock) -> Option<Comparison<'_>> {
    let Arm64Predicate::Flags { condition } = block.terminator.arm64_condition? else {
        return None;
    };
    let Arm64Effect::Compute {
        destination,
        width,
        operator,
        operands,
        sets_flags: true,
    } = block.operations.last()?.arm64_effect.as_ref()?
    else {
        return None;
    };
    let [left, right] = operands.as_slice() else {
        return None;
    };
    if *destination != Register::Zero {
        let relation = match condition {
            "eq" => "==",
            "ne" => "!=",
            _ => return None,
        };
        return Some(Comparison::Result {
            register: *destination,
            width: *width,
            relation,
        });
    }
    if *operator == "and" {
        let relation = match condition {
            "eq" => "==",
            "ne" => "!=",
            _ => return None,
        };
        return Some(Comparison::Test {
            width: *width,
            left,
            right,
            relation,
        });
    }
    if *operator != "sub" {
        return None;
    }
    let (relation, signed) = subtract_relation(condition)?;
    Some(Comparison::Subtract {
        width: *width,
        left,
        right,
        relation,
        signed,
    })
}

fn subtract_relation(condition: &str) -> Option<(&'static str, bool)> {
    Some(match condition {
        "eq" => ("==", false),
        "ne" => ("!=", false),
        "lo" => ("<", false),
        "ls" => ("<=", false),
        "hi" => (">", false),
        "hs" => (">=", false),
        "lt" => ("<", true),
        "le" => ("<=", true),
        "gt" => (">", true),
        "ge" => (">=", true),
        _ => return None,
    })
}

fn flag_test(condition: &str) -> String {
    if matches!(condition, "al" | "nv") {
        return "1".into();
    }
    format!("__nzcv_{condition}(nzcv)")
}

fn compute(operator: &str, width: u8, args: &[String]) -> String {
    if let Some(value) = bits::bitfield(operator, width, args) {
        return value;
    }
    if operator == "extr"
        && let [left, right, shift] = args
        && let Some(value) = bits::extract_pair(width, left, right, shift)
    {
        return value;
    }
    match (operator, args) {
        ("copy" | "const", [value]) => value.clone(),
        ("addr", [value]) => format!("__image_address({value})"),
        ("add" | "sub" | "and" | "or" | "xor", [left, right]) => {
            let op = match operator {
                "add" => "+",
                "sub" => "-",
                "and" => "&",
                "or" => "|",
                _ => "^",
            };
            format!("{left} {op} {right}")
        }
        ("adc", [left, right, carry]) => carry_expression("adc", left, right, carry),
        ("sbc", [left, right, carry]) => carry_expression("sbc", left, right, &format!("!{carry}")),
        ("lsl" | "lsr" | "asr" | "ror", [left, right]) => {
            let shift = if bits::immediate(right).is_some() {
                right.clone()
            } else {
                format!("({right} & {})", width - 1)
            };
            shifted(operator, width, left, &shift)
        }
        ("madd" | "msub", [left, right, addend]) => {
            if addend == "0" && operator == "madd" {
                format!("{left} * {right}")
            } else {
                format!(
                    "{addend} {} {left} * {right}",
                    if operator == "madd" { '+' } else { '-' }
                )
            }
        }
        ("insert_mask", [old, mask, value]) => {
            format!("({old} & ~{}) | {value}", cast(width, false, mask))
        }
        ("csel" | "csinc" | "csinv" | "csneg", [left, right, condition]) => {
            let other = match operator {
                "csinc" => format!("{right} + 1"),
                "csinv" => format!("~({right})"),
                "csneg" => format!("0 - {right}"),
                _ => right.clone(),
            };
            format!("{condition} ? {left} : {other}")
        }
        _ => format!("__{operator}{width}({})", args.join(", ")),
    }
}

fn carry_expression(operator: &str, left: &str, right: &str, bit: &str) -> String {
    let op = if operator == "adc" { '+' } else { '-' };
    if right == "0" {
        format!("({left} {op} {bit})")
    } else {
        format!("({left} {op} {right} {op} {bit})")
    }
}

fn shifted(operation: &str, width: u8, value: &str, amount: &str) -> String {
    if value == "0" {
        return "0".into();
    }
    match operation {
        "lsl" => format!("({value} << {amount})"),
        "lsr" => format!("({value} >> {amount})"),
        "asr" => cast(
            width,
            false,
            &format!("{} >> {amount}", cast(width, true, value)),
        ),
        _ => bits::extract_pair(width, value, value, amount)
            .unwrap_or_else(|| format!("__ror{width}({value}, {amount})")),
    }
}

fn parameter_value(parameter: &Variable, width: u8) -> String {
    let name = &parameter.name;
    if matches!(
        parameter.value_type,
        ValueType::Pointer | ValueType::TypedPointer { .. }
    ) {
        let value = format!("(uintptr_t){name}");
        return if width == 32 {
            cast(32, false, &value)
        } else {
            value
        };
    }
    let bits = parameter.value_type.bits(64);
    if parameter.value_type == ValueType::Unsigned(u32::from(width)) {
        return name.clone();
    }
    if bits < u32::from(width) && matches!(parameter.value_type, ValueType::Signed(_)) {
        cast(width, false, &cast(bits as u8, false, name))
    } else {
        cast(width, false, name)
    }
}

fn reserved_name(name: &str) -> bool {
    matches!(name, "sp" | "result" | "nzcv")
        || name.starts_with("arg_")
        || name.starts_with("fp_arg_")
        || name.starts_with("vec_arg_")
        || name.starts_with("local_")
        || name.starts_with("switch_")
        || name.starts_with("carry_")
        || name.starts_with("pair_")
        || name.starts_with("__")
        || name
            .strip_prefix(['w', 'x', 'h', 's', 'd', 'v'])
            .is_some_and(|tail| tail.parse::<u8>().is_ok())
}

fn ordinary_return(report: &Analysis, address: u64) -> bool {
    report
        .instructions
        .get(&address)
        .and_then(cpu::word)
        .is_some_and(cpu::is_abi_return)
}

fn special_hint(instruction: &Instruction) -> bool {
    matches!(
        cpu::word(instruction),
        Some(0xd503_241f | 0xd503_245f | 0xd503_249f | 0xd503_24df)
    )
}

fn indirect_register(instruction: &Instruction) -> Option<Register> {
    let word = cpu::word(instruction)?;
    let index = ((word >> 5) & 31) as u8;
    (index < 31 && matches!(word & 0xffff_fc1f, 0xd61f_0000 | 0xd63f_0000))
        .then_some(Register::General { index })
}

fn targets(exit: &IrExit) -> impl Iterator<Item = u64> + '_ {
    let (first, second, cases) = match exit {
        IrExit::Jump { target } => (Some(*target), None, &[][..]),
        IrExit::Branch { taken, other, .. } => (Some(*taken), Some(*other), &[][..]),
        IrExit::Switch {
            default_target,
            case_targets,
            ..
        } => (Some(*default_target), None, &case_targets[..]),
        _ => (None, None, &[][..]),
    };
    first.into_iter().chain(second).chain(cases.iter().copied())
}

fn predecessors(blocks: &[IrBlock]) -> BTreeMap<u64, Vec<&IrBlock>> {
    let mut incoming = BTreeMap::<u64, Vec<&IrBlock>>::new();
    for block in blocks {
        for target in targets(&block.terminator.exit).collect::<BTreeSet<_>>() {
            incoming.entry(target).or_default().push(block);
        }
    }
    incoming
}

fn register_index(register: Register) -> Option<usize> {
    match register {
        Register::General { index } => Some(usize::from(index)),
        Register::StackPointer => Some(31),
        Register::Zero => None,
    }
}

fn integer(width: u8, signed: bool) -> &'static str {
    if signed {
        ValueType::Signed(u32::from(width)).c_name()
    } else {
        ValueType::Unsigned(u32::from(width)).c_name()
    }
}

fn cast(width: u8, signed: bool, value: &str) -> String {
    format!("({})({value})", integer(width, signed))
}

fn literal(value: u64) -> String {
    if value < 32 {
        value.to_string()
    } else {
        format!("{value:#x}")
    }
}

fn displacement(base: String, offset: i64) -> String {
    if offset == 0 {
        return base;
    }
    let operator = if offset < 0 { '-' } else { '+' };
    format!("{base} {operator} {}", literal(offset.unsigned_abs()))
}

fn push(body: &mut Vec<Line>, address: u64, text: String) {
    body.push(Line {
        address: Some(address),
        text,
        decode_gap: None,
    });
}
