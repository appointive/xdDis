use super::{
    Abi, Block, DecompiledFunction, Exit, IrExit, IrFunction, IrOperation, Line, RiscVHighWord,
    RiscVInput, RiscVIntegerEffect as Effect, RiscVIntegerOperand as Operand,
    RiscVIntegerOperator as Operator, RiscVStackArgumentSource, RiscVStackWord, ValueType,
    Variable, Writer, identifier, is_c_identifier, lift_ir, replace_word_once,
    riscv_abi::{A0, ArgumentLayout, IntegerAbi, Location, scalar},
    structure, switches, word_offsets,
};
use crate::{
    analysis::Analysis,
    debug::{DebugFunction, DebugSymbols, DebugType},
    decode::{
        Flow,
        riscv::{self, Comparison},
        riscv_gpr,
    },
    image::Mode,
};
use std::collections::{BTreeMap, BTreeSet};

mod frame;

pub(super) fn decompile(
    report: &Analysis,
    mode: Mode,
    entry: u64,
    symbols: Option<&DebugSymbols>,
) -> Option<DecompiledFunction> {
    let ir = lift_ir(report, mode, entry, Abi::Unknown, symbols)?;
    let debug = symbols.and_then(|symbols| symbols.function(entry));
    let standard = debug
        .filter(|_| symbols.is_some_and(|symbols| symbols.has_default_calling_convention(entry)));
    let return_type = standard
        .and_then(|function| function.return_type.as_ref())
        .filter(|ty| ty.is_void || scalar(ty, mode.bitness()).is_some());
    let signature = standard.filter(|debug| {
        return_type.is_some()
            && debug.parameters_known
            && debug.parameters.iter().all(|parameter| {
                parameter
                    .value_type
                    .as_ref()
                    .and_then(|ty| scalar(ty, mode.bitness()))
                    .is_some()
            })
    });
    let tail_result = |block: &super::IrBlock| {
        block
            .terminator
            .riscv_call
            .as_ref()
            .map(|call| call.result.is_some())
    };
    let result = if debug
        .and_then(|function| function.return_type.as_ref())
        .is_some_and(|ty| ty.is_void)
        || debug.is_none() && ir.blocks.len() == 1 && tail_result(&ir.blocks[0]) == Some(false)
    {
        ResultKind::Void
    } else if return_type
        .and_then(|ty| scalar(ty, mode.bitness()))
        .is_some_and(|ty| ty.bits(mode.bitness()) > mode.bitness())
        || mode == Mode::RiscV32 && debug.is_none() && has_wide_returns(&ir)
    {
        ResultKind::Wide
    } else if return_type.is_some()
        || ir.blocks.iter().any(|block| {
            block.terminator.riscv_result.is_some() || tail_result(block) == Some(true)
        })
    {
        ResultKind::Integer
    } else {
        ResultKind::Unknown
    };
    let mut printer = Printer::new(report, mode, &ir, signature, return_type, result);
    let mut blocks = BTreeMap::new();
    let mut recovered = BTreeMap::new();
    for block in &ir.blocks {
        let body = if block.recovered {
            &mut recovered
        } else {
            &mut blocks
        };
        body.insert(block.address, printer.block(block));
    }
    printer.synchronize(blocks.values_mut().chain(recovered.values_mut()));

    let name = identifier(&ir.name, entry);
    let mut parameters: Vec<_> = printer
        .parameters
        .iter()
        .map(Variable::declaration)
        .collect();
    if signature.is_some_and(|debug| debug.variadic) && !parameters.is_empty() {
        parameters.push("...".into());
    }
    if parameters.is_empty() {
        parameters.push(
            if signature.is_some() {
                "void"
            } else {
                "/* no observed inputs */"
            }
            .into(),
        );
    }
    let declarator = format!("{name}({})", parameters.join(", "));
    let header = return_type.map_or_else(
        || {
            let ty = match result {
                ResultKind::Void => "void",
                ResultKind::Integer => printer.word(),
                ResultKind::Wide => "uint64_t",
                ResultKind::Unknown => "__unknown_return",
            };
            format!("{ty} {declarator}")
        },
        |ty| ty.declaration(&declarator),
    );
    let mut text = Writer {
        lines: Vec::new(),
        resume_points: blocks
            .values()
            .chain(recovered.values())
            .filter_map(|block| match block.exit {
                Exit::DecodeGap { resume_at, .. } => Some(resume_at),
                _ => None,
            })
            .collect(),
    };
    text.line(None, format!("{header} {{"));
    let locals = printer.declare(&mut text, blocks.values().chain(recovered.values()));
    let start = text.lines.len();
    if !structure::render_native(&mut text, &blocks, entry) {
        text.lines.truncate(start);
        for address in
            std::iter::once(entry).chain(blocks.keys().copied().filter(|&address| address != entry))
        {
            render_label(&mut text, &blocks, address);
        }
    }
    let recovery_start = text.lines.len();
    if !recovered.is_empty() {
        text.line(None, "");
        text.indented(
            1,
            None,
            "/* Recovered code. Incoming machine state is unknown. */",
        );
        for &address in recovered.keys() {
            render_label(&mut text, &recovered, address);
        }
    }
    let recovery_end = text.lines.len();
    let uses_goto = text
        .lines
        .iter()
        .any(|line| line.text.contains("goto loc_"));
    text.line(None, "}");
    Some(DecompiledFunction {
        name,
        lines: text.lines,
        source_aliases: printer.aliases,
        recovered_lines: (recovery_start + 1).min(recovery_end)..recovery_end,
        opaque_instructions: printer.opaque,
        unresolved_conditions: printer.unresolved_conditions,
        uses_goto,
        parameters: printer.parameters,
        locals,
        debug_format: return_type.and(symbols.map(|symbols| symbols.format)),
    })
}

fn render_label(text: &mut Writer, blocks: &BTreeMap<u64, Block>, address: u64) {
    let block = &blocks[&address];
    text.line(Some(address), format!("loc_{address:x}:"));
    text.body(block, 1);
    text.exit(block, blocks, 1);
}

fn has_wide_returns(ir: &IrFunction) -> bool {
    let local = |address| {
        ir.blocks
            .binary_search_by_key(&address, |block| block.address)
            .is_ok_and(|index| !ir.blocks[index].recovered)
    };
    let mut found = false;
    for block in ir.blocks.iter().filter(|block| !block.recovered) {
        let terminal = &block.terminator;
        let wide = if let Some(call) = &terminal.riscv_call {
            call.result
                .as_ref()
                .is_some_and(|value| value.high_register().is_some())
        } else if matches!(terminal.exit, IrExit::Return { .. }) {
            terminal
                .riscv_result
                .is_some_and(|value| value.high_register.is_some())
        } else {
            match &terminal.exit {
                IrExit::Jump { target } if local(*target) => continue,
                IrExit::Branch { taken, other, .. } if local(*taken) && local(*other) => continue,
                IrExit::Switch {
                    case_targets,
                    default_target,
                    ..
                } if case_targets.iter().copied().all(local) && local(*default_target) => {
                    continue;
                }
                _ => return false,
            }
        };
        if !wide {
            return false;
        }
        found = true;
    }
    found
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ResultKind {
    Void,
    Integer,
    Wide,
    Unknown,
}

#[derive(Clone, Copy)]
struct ParameterWord {
    index: usize,
    shift: Option<u32>,
}

struct SwitchInput {
    name: String,
    signed: bool,
    register: u32,
    width: u32,
}

struct Printer<'a> {
    report: &'a Analysis,
    mode: Mode,
    abi: IntegerAbi,
    result: ResultKind,
    signature: Option<&'a DebugFunction>,
    return_type: Option<&'a DebugType>,
    parameters: Vec<Variable>,
    register_parameters: BTreeMap<u32, ParameterWord>,
    stack_reads: BTreeMap<u64, ParameterWord>,
    stack_parameters: BTreeMap<i64, ParameterWord>,
    outgoing_arguments: BTreeMap<(u64, i64), Variable>,
    call_results: BTreeMap<u64, Variable>,
    register_names: BTreeMap<u32, String>,
    calls: BTreeMap<u64, u32>,
    selectors: BTreeMap<u64, SwitchInput>,
    snapshots: BTreeMap<u64, Vec<u64>>,
    aliases: BTreeMap<u64, u64>,
    opaque: usize,
    unresolved_conditions: usize,
}

impl<'a> Printer<'a> {
    fn new(
        report: &'a Analysis,
        mode: Mode,
        ir: &IrFunction,
        signature: Option<&'a DebugFunction>,
        return_type: Option<&'a DebugType>,
        result: ResultKind,
    ) -> Self {
        let mut printer = Self {
            report,
            mode,
            abi: IntegerAbi::new(mode, ir.riscv_ilp32e),
            result,
            signature,
            return_type,
            parameters: Vec::new(),
            register_parameters: BTreeMap::new(),
            stack_reads: BTreeMap::new(),
            stack_parameters: BTreeMap::new(),
            outgoing_arguments: BTreeMap::new(),
            call_results: BTreeMap::new(),
            register_names: BTreeMap::new(),
            calls: ir
                .blocks
                .iter()
                .flat_map(|block| &block.operations)
                .filter_map(|operation| {
                    let call = operation.riscv_call.as_ref()?;
                    let words = call
                        .result
                        .as_ref()
                        .map_or(0, |value| 1 + u32::from(value.high_register().is_some()));
                    Some((operation.address, words))
                })
                .collect(),
            selectors: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            aliases: BTreeMap::new(),
            opaque: 0,
            unresolved_conditions: 0,
        };
        if let Some(debug) = signature {
            let callees: BTreeSet<_> = ir
                .blocks
                .iter()
                .flat_map(|block| {
                    block
                        .operations
                        .iter()
                        .filter_map(|operation| operation.riscv_call.as_ref())
                        .chain(block.terminator.riscv_call.as_ref())
                })
                .map(|call| call.name.as_str())
                .collect();
            let mut used = BTreeSet::new();
            let mut layout = ArgumentLayout::new(printer.abi);
            for (index, parameter) in debug.parameters.iter().enumerate() {
                // Reserve machine register and generated names for the pseudocode body.
                let source = &parameter.name;
                let name = if is_c_identifier(source)
                    && !source.starts_with("arg_")
                    && !source.starts_with("stack_arg_")
                    && !source.starts_with("__")
                    && source != "result"
                    && !callees.contains(source.as_str())
                    && !(0..32).any(|register| riscv_gpr(register) == source)
                    && used.insert(source.clone())
                {
                    source.clone()
                } else {
                    format!("arg_{index}")
                };
                let ty = parameter
                    .value_type
                    .as_ref()
                    .and_then(|ty| scalar(ty, mode.bitness()))
                    .unwrap();
                let (low, high) = layout.scalar(ty);
                let location = high.map_or_else(|| low.to_string(), |high| format!("{low}/{high}"));
                printer.parameters.push(Variable {
                    name,
                    value_type: ty,
                    location,
                    source_type: parameter.value_type.clone(),
                    source_name: Some(source.clone()),
                });
                printer.bind_parameter(
                    low,
                    ParameterWord {
                        index,
                        shift: high.map(|_| 0),
                    },
                );
                if let Some(high) = high {
                    printer.bind_parameter(
                        high,
                        ParameterWord {
                            index,
                            shift: Some(32),
                        },
                    );
                }
            }
        }
        for input in &ir.riscv_inputs {
            match *input {
                RiscVInput::Register { register, .. } if signature.is_none() => {
                    let index = printer.parameter(
                        format!("arg_{}", register - A0),
                        mode.bitness(),
                        riscv_gpr(register).into(),
                    );
                    printer.bind_parameter(
                        Location::Register(register),
                        ParameterWord { index, shift: None },
                    );
                }
                RiscVInput::Stack {
                    offset,
                    width,
                    first_use,
                } => {
                    let word = if let Some(&word) = printer.stack_parameters.get(&offset) {
                        let parameter = &mut printer.parameters[word.index];
                        if signature.is_none() && width > parameter.value_type.bits(mode.bitness())
                        {
                            parameter.value_type = ValueType::Unsigned(width);
                            parameter.name = format!("arg_stack_{offset:x}_{width}");
                        }
                        word
                    } else if signature.is_none() {
                        let index = printer.parameter(
                            format!("arg_stack_{offset:x}_{width}"),
                            width,
                            format!("stack[{offset:#x}]"),
                        );
                        let word = ParameterWord { index, shift: None };
                        printer.bind_parameter(Location::Stack(offset), word);
                        word
                    } else {
                        continue;
                    };
                    printer.stack_reads.insert(first_use, word);
                }
                _ => {}
            }
        }
        for block in &ir.blocks {
            let jump = block.terminator.address;
            let IrExit::Switch {
                selector: Some(selector),
                ..
            } = &block.terminator.exit
            else {
                continue;
            };
            let Some(register) = (0..32).find(|&register| riscv_gpr(register) == selector.register)
            else {
                continue;
            };
            let Some(before) = report.instructions.get(&selector.before) else {
                continue;
            };
            let width = match riscv::integer_effect(before, mode) {
                Some(Effect::Binary { width, .. }) => width,
                _ => mode.bitness(),
            };
            printer.selectors.insert(
                jump,
                SwitchInput {
                    name: format!("__selector_{jump:x}"),
                    register,
                    width,
                    signed: selector.first_case < 0,
                },
            );
            printer
                .snapshots
                .entry(selector.before)
                .or_default()
                .push(jump);
        }
        printer
    }

    fn parameter(&mut self, name: String, width: u32, location: String) -> usize {
        let index = self.parameters.len();
        self.parameters.push(Variable {
            name,
            value_type: ValueType::Unsigned(width),
            location,
            source_type: None,
            source_name: None,
        });
        index
    }

    fn bind_parameter(&mut self, location: Location, word: ParameterWord) {
        match location {
            Location::Register(register) => self.register_parameters.insert(register, word),
            Location::Stack(offset) => self.stack_parameters.insert(offset, word),
        };
    }

    fn parameter_word(&self, word: ParameterWord) -> String {
        let name = &self.parameters[word.index].name;
        match word.shift {
            Some(0) => format!("(uint32_t){name}"),
            Some(shift) => format!("(uint32_t)((uint64_t){name} >> {shift})"),
            None => name.clone(),
        }
    }

    fn register(&mut self, register: u32) -> String {
        if register == 0 {
            return "0".into();
        }
        self.register_names
            .entry(register)
            .or_insert_with(|| {
                if self.signature.is_none() {
                    if let Some(word) = self.register_parameters.get(&register) {
                        return self.parameters[word.index].name.clone();
                    }
                }
                if register == A0 && self.result == ResultKind::Integer && self.signature.is_none()
                {
                    "result".into()
                } else {
                    riscv_gpr(register).into()
                }
            })
            .clone()
    }

    fn declare<'b>(
        &self,
        out: &mut Writer,
        blocks: impl Iterator<Item = &'b Block> + Clone,
    ) -> Vec<Variable> {
        let mut locals = Vec::new();
        let straight_line = blocks.clone().count() == 1
            && blocks
                .clone()
                .next()
                .is_some_and(|block| matches!(block.exit, Exit::Return(_)));
        for (&register, name) in &self.register_names {
            if !blocks.clone().any(|block| uses_name(block, name)) {
                continue;
            }
            let mut initial = Some(format!("__rv_register({register})"));
            if let Some(&word) = self.register_parameters.get(&register) {
                let parameter = &self.parameters[word.index];
                if parameter.name == *name {
                    continue;
                }
                initial = Some(if word.shift.is_some() {
                    self.parameter_word(word)
                } else {
                    parameter
                        .source_type
                        .as_ref()
                        .and_then(|ty| ty.representation)
                        .map_or_else(
                            || parameter.name.clone(),
                            |ty| self.register_value(ty, &parameter.name),
                        )
                });
            } else if straight_line
                && blocks.clone().next().is_some_and(|block| {
                    block
                        .body
                        .iter()
                        .find(|line| word_offsets(&line.text, name).next().is_some())
                        .and_then(|line| line.text.split_once(" = "))
                        .is_some_and(|(left, right)| {
                            left == name && word_offsets(right, name).next().is_none()
                        })
                })
            {
                initial = None;
            }
            let variable = Variable {
                name: name.clone(),
                value_type: ValueType::Unsigned(self.mode.bitness()),
                location: riscv_gpr(register).into(),
                source_type: None,
                source_name: None,
            };
            let declaration = variable.declaration();
            out.indented(
                1,
                None,
                match initial {
                    Some(value) => format!("{declaration} = {value};"),
                    None => format!("{declaration};"),
                },
            );
            locals.push(variable);
        }
        for selector in self.selectors.values() {
            out.indented(
                1,
                None,
                format!(
                    "{} {};",
                    integer(selector.width, selector.signed),
                    selector.name
                ),
            );
        }
        if !locals.is_empty() || !self.selectors.is_empty() {
            out.line(None, "");
        }
        for variable in self
            .outgoing_arguments
            .values()
            .chain(self.call_results.values())
        {
            out.indented(1, None, format!("{};", variable.declaration()));
            locals.push(Variable {
                name: variable.name.clone(),
                value_type: variable.value_type,
                location: variable.location.clone(),
                source_type: None,
                source_name: None,
            });
        }
        locals
    }

    fn block(&mut self, block: &super::IrBlock) -> Block {
        let terminal = &block.terminator;
        let fold = matches!(self.result, ResultKind::Integer | ResultKind::Wide)
            && terminal.riscv_result.is_some()
            && matches!(terminal.exit, IrExit::Return { .. });
        let mut body = Vec::new();
        let mut result = None;
        let mut operations = block.operations.as_slice();
        let mut outgoing = None;
        if let Some(live) = self
            .report
            .instructions
            .get(&terminal.address)
            .filter(|instruction| {
                terminal.riscv_call.is_some() || riscv::is_abi_return(instruction)
            })
            .and_then(|_| frame::body(block, self.abi))
        {
            let first = operations
                .get(live.start)
                .filter(|_| live.len() > usize::from(fold))
                .map_or(terminal.address, |operation| operation.address);
            for operation in &operations[..live.start] {
                self.aliases.insert(operation.address, first);
            }
            for operation in &operations[live.end..] {
                self.aliases.insert(operation.address, terminal.address);
            }
            operations = &operations[live];
            if terminal.riscv_call.is_none() {
                outgoing = frame::outgoing_stores(operations, i64::from(self.mode.bitness() / 8));
            }
        }
        for (index, operation) in operations.iter().enumerate() {
            self.snapshot(&mut body, operation.address);
            if let Some((transfer, stores)) = &outgoing
                && let Some(argument) = stores.get(&operation.address)
                && let Some(Effect::Store { source, .. }) = operation.riscv_effect
            {
                if self.stack_argument_source(argument).is_some() {
                    self.alias(operation.address, *transfer);
                } else {
                    let name = self.capture_argument(*transfer, argument);
                    body.push(line(
                        operation.address,
                        format!("{name} = {};", self.register(source)),
                    ));
                }
                continue;
            }
            let following_call = operations.get(index + 1).map_or_else(
                || {
                    terminal
                        .riscv_call
                        .as_ref()
                        .map(|call| (terminal.address, call))
                },
                |next| next.riscv_call.as_ref().map(|call| (next.address, call)),
            );
            if let Some((address, call)) = following_call
                && call.setup_address == Some(operation.address)
            {
                self.alias(operation.address, address);
                continue;
            }
            if fold
                && index + 1 == operations.len()
                && let Some(call) = &operation.riscv_call
                && let Some(value) = &call.result
                && (self.result != ResultKind::Wide || value.high_register().is_some())
            {
                let expression = self.call_expression(call, operation.address);
                result = Some(self.register_value(value.ty, &expression));
                self.alias(operation.address, terminal.address);
                continue;
            }
            if let Some(call) = &operation.riscv_call {
                self.render_call(&mut body, call, operation.address);
            } else if let Some((destination, expression)) = self.assignment(operation) {
                if fold
                    && self.result == ResultKind::Integer
                    && destination == A0
                    && index + 1 == operations.len()
                {
                    result = Some(self.fold_previous(&mut body, expression, terminal.address));
                    self.aliases.insert(operation.address, terminal.address);
                } else {
                    let statement = if destination == 0 {
                        if matches!(operation.riscv_effect, Some(Effect::Load { .. })) {
                            format!("{expression};")
                        } else {
                            "/* nop */".into()
                        }
                    } else {
                        format!("{} = {expression};", self.register(destination))
                    };
                    body.push(line(operation.address, statement));
                }
            } else {
                let statement = self.statement(operation);
                body.push(line(operation.address, statement));
            }
        }
        if operations
            .last()
            .is_none_or(|operation| operation.address != terminal.address)
        {
            self.snapshot(&mut body, terminal.address);
        }
        let exit = if let Some(call) = &terminal.riscv_call {
            let expression = self.call_expression(call, terminal.address);
            match (&call.result, self.result) {
                (Some(value), ResultKind::Integer | ResultKind::Wide)
                    if self.result != ResultKind::Wide || value.high_register().is_some() =>
                {
                    let same_type = self.return_type.is_some_and(|ty| ty.name() == value.c_type);
                    if same_type {
                        Exit::Return(expression)
                    } else {
                        Exit::Return(self.return_value(self.register_value(value.ty, &expression)))
                    }
                }
                _ => {
                    body.push(line(terminal.address, format!("{expression};")));
                    Exit::Return(if self.result == ResultKind::Void {
                        String::new()
                    } else {
                        "__rv_unknown_result()".into()
                    })
                }
            }
        } else {
            self.exit(terminal, result)
        };
        if let Some((transfer, stores)) = outgoing
            && !stores.is_empty()
            && let Exit::Return(value) = &exit
        {
            self.remove_dead_argument_setup(&mut body, operations, value, transfer);
        }
        Block {
            body,
            exit,
            exit_address: terminal.address,
        }
    }

    fn remove_dead_argument_setup(
        &mut self,
        body: &mut Vec<Line>,
        operations: &[IrOperation],
        returned: &str,
        transfer: u64,
    ) {
        let transfer = self.aliases.get(&transfer).copied().unwrap_or(transfer);
        let mut live: BTreeSet<_> = self.registers_used_by(returned).collect();
        let mut kept = Vec::with_capacity(body.len());
        for line in std::mem::take(body).into_iter().rev() {
            let mut reads = line.text.as_str();
            if let Some((register, rhs)) = self.register_assignment(reads) {
                let needed = live.remove(&register);
                let pure = line
                    .address
                    .and_then(|address| {
                        let index = operations
                            .binary_search_by_key(&address, |op| op.address)
                            .ok()?;
                        operations[index].riscv_effect
                    })
                    .is_some_and(|effect| match effect {
                        Effect::Binary { .. }
                        | Effect::Constant { .. }
                        | Effect::Address { .. } => true,
                        Effect::Load { .. } => line
                            .address
                            .is_some_and(|address| self.stack_reads.contains_key(&address)),
                        Effect::Store { .. } => false,
                    });
                if !needed
                    && pure
                    && let Some(address) = line.address
                {
                    self.alias(address, transfer);
                    continue;
                }
                reads = rhs;
            }
            live.extend(self.registers_used_by(reads));
            kept.push(line);
        }
        kept.reverse();
        *body = kept;
    }

    fn registers_used_by<'b>(&'b self, text: &'b str) -> impl Iterator<Item = u32> + 'b {
        self.register_names
            .iter()
            .filter_map(|(&register, name)| word_offsets(text, name).next().map(|_| register))
    }

    fn register_assignment<'b>(&self, text: &'b str) -> Option<(u32, &'b str)> {
        let (left, right) = text.split_once(" = ")?;
        self.register_names
            .iter()
            .find_map(|(&register, name)| (name == left).then_some((register, right)))
    }

    fn live_after_calls(&self, before: &[Line], exit: &Exit) -> BTreeMap<u64, BTreeSet<u32>> {
        let Exit::Return(value) = exit else {
            return BTreeMap::new();
        };
        if !before.iter().any(|line| {
            line.address
                .is_some_and(|address| self.calls.contains_key(&address))
        }) {
            return BTreeMap::new();
        }
        let mut live: BTreeSet<_> = self.registers_used_by(value).collect();
        let mut results = BTreeMap::new();
        for line in before.iter().rev() {
            if let Some(address) = line.address
                && self.calls.contains_key(&address)
            {
                results.entry(address).or_insert_with(|| live.clone());
            }
            let reads = if let Some((register, rhs)) = self.register_assignment(&line.text) {
                live.remove(&register);
                rhs
            } else {
                &line.text
            };
            live.extend(self.registers_used_by(reads));
        }
        results
    }

    fn synchronize<'b>(&self, blocks: impl Iterator<Item = &'b mut Block>) {
        let binding = |is_call: bool, result_words: u32, after: Option<&BTreeSet<u32>>| {
            let bindings = self
                .register_names
                .iter()
                .filter(|(register, _)| {
                    (!is_call || self.abi.clobbers(**register))
                        && !(A0..A0 + result_words).contains(register)
                })
                .filter(|(register, _)| after.is_none_or(|live| live.contains(register)))
                .map(|(register, name)| format!("{register}, &{name}"))
                .collect::<Vec<_>>();
            (!bindings.is_empty()).then(|| format!("__rv_read_registers({});", bindings.join(", ")))
        };
        let sync_call = binding(true, 0, None);
        let sync_assembly = binding(false, 0, None);
        for block in blocks {
            let before = std::mem::take(&mut block.body);
            block.body.reserve(before.len());
            let live_after = self.live_after_calls(&before, &block.exit);
            let mut remaining = before.into_iter().peekable();
            while let Some(operation) = remaining.next() {
                let known = operation
                    .address
                    .filter(|address| {
                        remaining
                            .peek()
                            .is_none_or(|line| line.address != Some(*address))
                    })
                    .and_then(|address| Some((address, *self.calls.get(&address)?)));
                let effect = if let Some((address, result)) = known {
                    binding(true, result, live_after.get(&address))
                } else if operation.text.starts_with("__call") {
                    sync_call.clone()
                } else if operation.text.starts_with("__asm(") {
                    sync_assembly.clone()
                } else {
                    None
                };
                let address = operation.address;
                block.body.push(operation);
                // Expose unresolved changes of machine registers to later C expressions.
                if let (Some(effect), Some(address)) = (effect, address) {
                    block.body.push(line(address, effect));
                }
            }
        }
    }

    fn fold_previous(&mut self, body: &mut Vec<Line>, expression: String, terminal: u64) -> String {
        let Some(name) = self.register_names.get(&A0) else {
            return expression;
        };
        let Some(previous) = body.last() else {
            return expression;
        };
        if previous
            .address
            .is_some_and(|address| self.calls.contains_key(&address))
        {
            return expression;
        }
        let Some(value) = previous
            .text
            .strip_prefix(&format!("{name} = "))
            .and_then(|value| value.strip_suffix(';'))
        else {
            return expression;
        };
        let value = if is_c_identifier(value) {
            value.to_owned()
        } else {
            format!("({value})")
        };
        let Some(folded) = replace_word_once(&expression, name, &value) else {
            return expression;
        };
        if let Some(address) = previous.address {
            self.alias(address, terminal);
        }
        body.pop();
        folded
    }

    fn alias(&mut self, from: u64, to: u64) {
        for alias in self.aliases.values_mut().filter(|alias| **alias == from) {
            *alias = to;
        }
        self.aliases.insert(from, to);
    }

    fn snapshot(&mut self, body: &mut Vec<Line>, address: u64) {
        let Some(jumps) = self.snapshots.get(&address).cloned() else {
            return;
        };
        for jump in jumps {
            let selector = &self.selectors[&jump];
            let (name, register, ty) = (
                selector.name.clone(),
                selector.register,
                integer(selector.width, selector.signed),
            );
            body.push(line(
                address,
                format!("{name} = ({ty}){};", self.register(register)),
            ));
        }
    }

    fn assignment(&mut self, operation: &IrOperation) -> Option<(u32, String)> {
        let effect = operation.riscv_effect?;
        match effect {
            Effect::Constant { destination, value } => {
                Some((destination, literal(value, self.mode.bitness())))
            }
            Effect::Address {
                destination,
                address,
            } => Some((destination, format!("__image_address({address:#x})"))),
            Effect::Binary {
                destination,
                operator,
                left,
                right,
                width,
            } => Some((destination, self.binary(operator, left, right, width))),
            Effect::Load {
                destination,
                base,
                offset,
                width,
                signed,
            } => {
                let expression = if let Some(&word) = self.stack_reads.get(&operation.address) {
                    let parameter = &self.parameters[word.index];
                    if word.shift.is_some() {
                        let value = self.parameter_word(word);
                        if width < self.mode.bitness() {
                            format!("({})({value})", integer(width, false))
                        } else {
                            value
                        }
                    } else if let Some(ty) = parameter
                        .source_type
                        .as_ref()
                        .and_then(|ty| ty.representation)
                        && width == self.mode.bitness()
                    {
                        self.register_value(ty, &parameter.name)
                    } else if parameter.source_type.is_some()
                        || parameter.value_type.bits(self.mode.bitness()) != width
                    {
                        format!("({}){}", integer(width, false), parameter.name)
                    } else {
                        parameter.name.clone()
                    }
                } else {
                    format!("__read{width}({})", self.address(operation, base, offset))
                };
                let expression = if signed && width < self.mode.bitness() {
                    format!(
                        "({})({}){expression}",
                        integer(self.mode.bitness(), true),
                        integer(width, true)
                    )
                } else {
                    expression
                };
                Some((destination, expression))
            }
            Effect::Store { .. } => None,
        }
    }

    fn address(&mut self, operation: &IrOperation, base: u32, offset: i64) -> String {
        if let Some(access) = operation.stack_access {
            return format!("__stack_address({})", displacement(access.offset));
        }
        self.offset(base, offset)
    }

    fn offset(&mut self, base: u32, offset: i64) -> String {
        let base = self.register(base);
        if offset < 0 {
            format!("{base} - {:#x}", offset.unsigned_abs())
        } else if offset > 0 {
            format!("{base} + {offset:#x}")
        } else {
            base
        }
    }

    fn render_call(&mut self, body: &mut Vec<Line>, call: &super::RiscVCall, address: u64) {
        let expression = self.call_expression(call, address);
        match &call.result {
            Some(result) if result.high_register().is_some() => {
                let high = result.high_register().unwrap();
                let temp = format!("__rv_call_{address:x}");
                self.call_results.insert(
                    address,
                    Variable {
                        name: temp.clone(),
                        value_type: ValueType::Unsigned(64),
                        location: format!(
                            "call {address:#x} {}/{}",
                            riscv_gpr(result.register),
                            riscv_gpr(high)
                        ),
                        source_type: None,
                        source_name: None,
                    },
                );
                body.push(line(address, format!("{temp} = (uint64_t){expression};")));
                body.push(line(
                    address,
                    format!("{} = (uint32_t){temp};", self.register(result.register)),
                ));
                body.push(line(
                    address,
                    format!("{} = (uint32_t)({temp} >> 32);", self.register(high)),
                ));
            }
            Some(result) => body.push(line(
                address,
                format!(
                    "{} = {};",
                    self.register(result.register),
                    self.register_value(result.ty, &expression)
                ),
            )),
            None => body.push(line(address, format!("{expression};"))),
        }
    }

    fn statement(&mut self, operation: &IrOperation) -> String {
        if let Some(Effect::Store {
            source,
            base,
            offset,
            width,
        }) = operation.riscv_effect
        {
            return format!(
                "__write{width}({}, {});",
                self.address(operation, base, offset),
                self.register(source)
            );
        }
        let instruction = &self.report.instructions[&operation.address];
        self.opaque += 1;
        if let Flow::Call { target } = instruction.flow {
            if let Some((_, import)) = self.report.import_at_transfer(operation.address) {
                return format!("__call_import({:?});", import.display_name());
            }
            if let Some(target) = target {
                return format!("__call({});", self.target(target));
            }
            if let Some((base, offset)) = riscv::indirect_register(instruction) {
                return format!(
                    "__call_indirect(({}) & ~1{});",
                    self.offset(base, offset),
                    suffix(self.mode.bitness())
                );
            }
        }
        format!("__asm({:?});", instruction.text)
    }

    fn call_expression(&mut self, call: &super::RiscVCall, transfer: u64) -> String {
        let mut args = call
            .arguments
            .iter()
            .map(|argument| {
                let low = self.register(argument.register);
                let value = match &argument.high {
                    Some(RiscVHighWord::Register { register }) => {
                        join_words(&low, &self.register(*register))
                    }
                    Some(RiscVHighWord::Stack(word)) => {
                        join_words(&low, &self.stack_word(word, transfer))
                    }
                    None => low,
                };
                self.typed_argument(argument.ty, &argument.c_type, value)
            })
            .collect::<Vec<_>>();
        for argument in &call.stack_arguments {
            let value = match &argument.high {
                Some(high) => self.stack_pair(&argument.low, high, transfer),
                None => self.stack_word(&argument.low, transfer),
            };
            args.push(self.typed_argument(argument.ty, &argument.c_type, value));
        }
        format!("{}({})", call.name, args.join(", "))
    }

    fn stack_pair(&mut self, low: &RiscVStackWord, high: &RiscVStackWord, transfer: u64) -> String {
        use RiscVStackArgumentSource::{Constant, Incoming};
        match (low.source, high.source) {
            (Some(Constant { value: low }), Some(Constant { value: high })) => {
                return literal((high << 32) | low, 64);
            }
            (Some(Incoming { offset: low, .. }), Some(Incoming { offset: high, .. })) => {
                if let (Some(low), Some(high)) = (
                    self.stack_parameters.get(&low),
                    self.stack_parameters.get(&high),
                ) && low.index == high.index
                    && low.shift == Some(0)
                    && high.shift == Some(32)
                {
                    return self.parameters[low.index].name.clone();
                }
            }
            _ => {}
        }
        join_words(
            &self.stack_word(low, transfer),
            &self.stack_word(high, transfer),
        )
    }

    fn stack_word(&mut self, word: &RiscVStackWord, transfer: u64) -> String {
        if let Some(variable) = self.outgoing_arguments.get(&(transfer, word.offset)) {
            return variable.name.clone();
        }
        if let Some(value) = self.stack_argument_source(word) {
            return value;
        }
        let address = word.entry_offset.map_or_else(
            || self.offset(2, word.offset),
            |offset| format!("__stack_address({})", displacement(offset)),
        );
        format!("__read{}({address})", word.width)
    }

    fn capture_argument(&mut self, transfer: u64, argument: &RiscVStackWord) -> String {
        let word = i64::from(self.mode.bitness() / 8);
        let index = i64::from(self.abi.argument_registers()) + argument.offset / word + 1;
        let base = format!("stack_arg_{index}");
        let name = if self
            .outgoing_arguments
            .values()
            .any(|variable| variable.name == base)
        {
            format!("{base}_{transfer:x}")
        } else {
            base
        };
        self.outgoing_arguments.insert(
            (transfer, argument.offset),
            Variable {
                name: name.clone(),
                value_type: ValueType::Unsigned(argument.width),
                location: format!("call {transfer:#x} sp[{:#x}]", argument.offset),
                source_type: None,
                source_name: None,
            },
        );
        name
    }

    fn stack_argument_source(&self, argument: &RiscVStackWord) -> Option<String> {
        match argument.source? {
            RiscVStackArgumentSource::Constant { value } => Some(literal(value, argument.width)),
            RiscVStackArgumentSource::Incoming { offset, .. } => {
                let word = *self.stack_parameters.get(&offset)?;
                let parameter = &self.parameters[word.index];
                Some(
                    if parameter
                        .source_type
                        .as_ref()
                        .and_then(|ty| ty.representation)
                        .is_some_and(ValueType::is_pointer)
                    {
                        format!("(uintptr_t){}", parameter.name)
                    } else {
                        self.parameter_word(word)
                    },
                )
            }
        }
    }

    fn typed_argument(&self, ty: ValueType, c_type: &str, value: String) -> String {
        if ty.is_pointer() {
            format!("({c_type})(uintptr_t){value}")
        } else if ty != ValueType::Unsigned(self.mode.bitness()) {
            format!("({c_type}){value}")
        } else {
            value
        }
    }

    fn register_value(&self, ty: ValueType, expression: &str) -> String {
        if ty.is_pointer() {
            format!("(uintptr_t)({expression})")
        } else if self.mode.bitness() == 64 && ty == ValueType::Unsigned(32) {
            // The integer ABI sign-extends 32-bit results and arguments on RV64.
            format!("(int64_t)(int32_t)({expression})")
        } else {
            expression.into()
        }
    }

    fn return_value(&self, value: String) -> String {
        let Some(ty) = self.return_type else {
            return value;
        };
        let pointer_cast = if ty.representation.is_some_and(ValueType::is_pointer) {
            "(uintptr_t)"
        } else {
            ""
        };
        format!("({}){pointer_cast}({value})", ty.name())
    }

    fn binary(&mut self, operator: Operator, left: u32, right: Operand, width: u32) -> String {
        let narrow = width < self.mode.bitness();
        let left_text = self.register(left);
        let right_text = match right {
            Operand::Register(register) => self.register(register),
            Operand::Immediate(value) => literal(value as u64, width),
        };
        let operand = |value: &str| {
            if narrow {
                format!("({}){value}", integer(width, false))
            } else {
                value.into()
            }
        };
        let lhs = operand(&left_text);
        let rhs = operand(&right_text);
        let expression = match operator {
            Operator::Add if left == 0 => rhs,
            Operator::Add if matches!(right, Operand::Register(0) | Operand::Immediate(0)) => lhs,
            Operator::Add if matches!(right, Operand::Immediate(value) if value < 0) => {
                let Operand::Immediate(value) = right else {
                    unreachable!()
                };
                format!("{lhs} - {}", literal(value.unsigned_abs(), width))
            }
            Operator::Add
            | Operator::Sub
            | Operator::And
            | Operator::Or
            | Operator::Xor
            | Operator::Mul
            | Operator::Ult => {
                let sign = match operator {
                    Operator::Add => "+",
                    Operator::Sub => "-",
                    Operator::And => "&",
                    Operator::Or => "|",
                    Operator::Xor => "^",
                    Operator::Mul => "*",
                    _ => "<",
                };
                format!("{lhs} {sign} {rhs}")
            }
            Operator::Slt => format!(
                "({}){left_text} < ({}){right_text}",
                integer(width, true),
                integer(width, true)
            ),
            Operator::Shl | Operator::Lshr | Operator::Ashr => {
                let amount = match right {
                    Operand::Register(_) => format!("({right_text} & {})", width - 1),
                    Operand::Immediate(amount) => amount.to_string(),
                };
                let lhs = if operator == Operator::Ashr {
                    format!("({}){left_text}", integer(width, true))
                } else {
                    lhs
                };
                format!(
                    "{lhs} {} {amount}",
                    if operator == Operator::Shl {
                        "<<"
                    } else {
                        ">>"
                    }
                )
            }
            _ => {
                let name = match operator {
                    Operator::Mulh => "mulh",
                    Operator::Mulhu => "mulhu",
                    Operator::Mulhsu => "mulhsu",
                    Operator::Sdiv => "div",
                    Operator::Udiv => "divu",
                    Operator::Srem => "rem",
                    Operator::Urem => "remu",
                    _ => unreachable!(),
                };
                format!("__rv_{name}{width}({lhs}, {rhs})")
            }
        };
        if narrow {
            format!("(int64_t)(int32_t)({expression})")
        } else {
            expression
        }
    }

    fn target(&self, address: u64) -> String {
        self.report.functions.get(&address).map_or_else(
            || format!("{address:#x}"),
            |function| identifier(&function.name, address),
        )
    }

    fn exit(&mut self, terminal: &super::IrTerminator, result: Option<String>) -> Exit {
        let address = terminal.address;
        match &terminal.exit {
            IrExit::Return { .. } => {
                if self
                    .report
                    .instructions
                    .get(&address)
                    .is_some_and(|instruction| !riscv::is_abi_return(instruction))
                {
                    self.opaque += 1;
                    return Exit::Stop(format!(
                        "__asm({:?});",
                        self.report.instructions[&address].text
                    ));
                }
                let result = match self.result {
                    ResultKind::Void => String::new(),
                    ResultKind::Unknown => "__rv_unknown_result()".into(),
                    ResultKind::Integer | ResultKind::Wide => {
                        let value = result.unwrap_or_else(|| {
                            let low = self.register(A0);
                            if self.result == ResultKind::Wide {
                                join_words(&low, &self.register(A0 + 1))
                            } else {
                                low
                            }
                        });
                        self.return_value(value)
                    }
                };
                Exit::Return(result)
            }
            IrExit::Jump { target } => Exit::Goto(*target),
            IrExit::Branch { taken, other, .. } => {
                let comparison = self
                    .report
                    .instructions
                    .get(&address)
                    .and_then(riscv::branch_comparison);
                let condition = if let Some((left, right, comparison)) = comparison {
                    let lhs = self.register(left);
                    let rhs = self.register(right);
                    match comparison {
                        Comparison::Equal => format!("{lhs} == {rhs}"),
                        Comparison::NotEqual => format!("{lhs} != {rhs}"),
                        Comparison::LessUnsigned => format!("{lhs} < {rhs}"),
                        Comparison::GreaterEqualUnsigned => format!("{lhs} >= {rhs}"),
                        Comparison::LessSigned | Comparison::GreaterEqualSigned => {
                            let ty = integer(self.mode.bitness(), true);
                            let comparison = if matches!(comparison, Comparison::LessSigned) {
                                "<"
                            } else {
                                ">="
                            };
                            format!("({ty}){lhs} {comparison} ({ty}){rhs}")
                        }
                    }
                } else {
                    self.unresolved_conditions += 1;
                    format!("__machine_condition({address:#x})")
                };
                Exit::Branch {
                    condition,
                    taken: *taken,
                    other: *other,
                }
            }
            IrExit::Switch { .. } => {
                if let (Some(selector), Some(table)) = (
                    self.selectors.get(&address),
                    self.report.jump_tables.get(&address),
                ) {
                    let base = table.selector.as_ref().unwrap().first_case;
                    Exit::Switch(switches::Switch {
                        selector: selector.name.clone(),
                        arms: switches::arms(table, base as u64, selector.width, selector.signed),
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
                let value = self
                    .report
                    .instructions
                    .get(&address)
                    .and_then(riscv::indirect_register)
                    .map_or_else(
                        || format!("__machine_target({address:#x})"),
                        |(base, offset)| {
                            format!(
                                "({}) & ~1{}",
                                self.offset(base, offset),
                                suffix(self.mode.bitness())
                            )
                        },
                    );
                Exit::Stop(format!("__jump_indirect({value});"))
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

    fn word(&self) -> &'static str {
        integer(self.mode.bitness(), false)
    }
}

fn join_words(low: &str, high: &str) -> String {
    format!("((uint64_t)(uint32_t)({low}) | ((uint64_t)({high}) << 32))")
}

fn line(address: u64, text: String) -> Line {
    Line {
        address: Some(address),
        text,
        decode_gap: None,
    }
}

fn uses_name(block: &Block, name: &str) -> bool {
    let contains = |text| word_offsets(text, name).next().is_some();
    block.body.iter().any(|line| contains(line.text.as_str()))
        || match &block.exit {
            Exit::Return(value) | Exit::Stop(value) => contains(value),
            Exit::Branch { condition, .. } => contains(condition),
            Exit::Switch(switch) => contains(&switch.selector),
            _ => false,
        }
}

fn integer(width: u32, signed: bool) -> &'static str {
    if signed {
        ValueType::Signed(width).c_name()
    } else {
        ValueType::Unsigned(width).c_name()
    }
}

fn suffix(width: u32) -> &'static str {
    if width == 64 { "ULL" } else { "U" }
}

fn literal(value: u64, width: u32) -> String {
    let value = if width == 32 {
        u64::from(value as u32)
    } else {
        value
    };
    format!("{value:#x}{}", suffix(width))
}

fn displacement(offset: i64) -> String {
    if offset < 0 {
        format!("-{:#x}", offset.unsigned_abs())
    } else {
        format!("{offset:#x}")
    }
}
