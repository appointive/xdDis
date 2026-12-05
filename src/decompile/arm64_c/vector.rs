use super::{Printer, Registers, displacement, literal, ordinary_return, push};
use crate::{
    analysis::Analysis,
    debug::DebugType,
    decompile::{
        Arm64Address, Arm64FloatWidth, Arm64Register, Arm64VectorEffect as Effect,
        Arm64VectorLayout, Arm64VectorMemory as Memory, Arm64VectorSource as Source, IrExit,
        IrFunction, Line, ValueType, Variable,
    },
};

pub(super) fn result(ir: &IrFunction, report: &Analysis) -> Option<Arm64VectorLayout> {
    let mut result = None;
    for block in ir.blocks.iter().filter(|block| !block.recovered) {
        let terminal = &block.terminator;
        let shape = if let Some(call) = &terminal.arm64_call {
            if !call.result.as_ref().is_some_and(|result| result.vector) {
                return None;
            }
            Arm64VectorLayout::QUAD
        } else if matches!(terminal.exit, IrExit::Return { .. }) {
            if terminal.arm64_result.is_some()
                || terminal.arm64_float_result.is_some()
                || !ordinary_return(report, terminal.address)
            {
                return None;
            }
            terminal.arm64_vector_result?
        } else {
            continue;
        };
        if result.is_some_and(|prior| prior != shape) {
            return None;
        }
        result = Some(shape);
    }
    result
}

pub(super) fn note_general_registers(registers: &mut Registers, effect: Effect) {
    let reg = |index| Arm64Register::scalar_fp_gpr(index, false);
    match effect {
        Effect::Broadcast {
            source: Source::General { index },
            shape,
            ..
        } => {
            registers.note(reg(index), shape.lane_bits.max(32));
        }
        Effect::Insert {
            source: Source::General { index },
            lane_bits,
            ..
        } => {
            registers.note(reg(index), lane_bits.max(32));
        }
        Effect::Extract {
            destination, width, ..
        } => registers.write(reg(destination), width),
        Effect::Memory {
            address,
            post_register,
            ..
        } => {
            let address = address.into();
            registers.address(&address);
            if let (Some(index), Arm64Address::Base { base, .. }) = (post_register, address) {
                registers.note(reg(index), 64);
                registers.write(base, 64);
            }
        }
        _ => {}
    }
}

impl Printer<'_> {
    pub(super) fn add_vector_parameter(
        &mut self,
        index: u8,
        name: Option<&str>,
        source_type: Option<DebugType>,
    ) {
        self.floats.vectors |= 1 << index;
        self.floats.vector_parameters[usize::from(index)] = Some(self.parameters.len());
        self.parameters.push(Variable {
            name: name.map_or_else(|| format!("vec_arg_{index}"), str::to_owned),
            value_type: ValueType::Unsigned(128),
            location: format!("v{index}"),
            source_type: source_type.or_else(|| Some(DebugType::neon_vector())),
            source_name: None,
        });
    }

    pub(super) fn vector_register(&self, index: u8) -> String {
        if self.floats.written & (1 << index) == 0
            && let Some(parameter) = self
                .floats
                .vector_parameters
                .get(usize::from(index))
                .copied()
                .flatten()
        {
            return self.parameters[parameter].name.clone();
        }
        format!("v{index}")
    }

    pub(super) fn fold_vector_return(
        &self,
        body: &mut Vec<Line>,
        value: &mut String,
        straight_line: bool,
    ) {
        if !self.vector_result {
            return;
        }
        if *value == "v0"
            && let Some(last) = body.last()
            && let Some(expression) = last
                .text
                .strip_prefix("v0 = ")
                .and_then(|line| line.strip_suffix(';'))
        {
            *value = expression.to_owned();
            body.pop();
        }
        if straight_line
            && let Some(input) = self.floats.vector_parameters[0]
            && !body.iter().any(|line| line.text.starts_with("v0 = "))
        {
            let offsets: Vec<_> = super::super::word_offsets(value, "v0").collect();
            for offset in offsets.into_iter().rev() {
                value.replace_range(offset..offset + 2, &self.parameters[input].name);
            }
        }
    }

    fn vector_source(&self, source: Source, bits: u8) -> String {
        match source {
            Source::General { index } => {
                self.register(Arm64Register::scalar_fp_gpr(index, false), bits.max(32))
            }
            Source::Lane { index, lane } => format!(
                "__neon_extract_u{bits}({}, {lane})",
                self.vector_register(index)
            ),
        }
    }

    pub(super) fn vector_statement(&self, body: &mut Vec<Line>, address: u64, effect: Effect) {
        let read = |index| self.vector_register(index);
        let (destination, value) = match effect {
            Effect::Binary {
                operator: "orr",
                shape,
                destination,
                left,
                right,
                ..
            } if left == right => {
                let source = read(left);
                let value = if shape.bits() == 128 {
                    source
                } else {
                    format!("__neon_low64({source})")
                };
                (destination, value)
            }
            Effect::Transform {
                operator,
                destination,
                result,
                left,
                right,
                shift,
                destination_read,
            } => {
                let mut arguments = Vec::new();
                if destination_read.is_some() {
                    arguments.push(read(destination));
                }
                arguments.push(read(left.index));
                if let Some(right) = right {
                    arguments.push(read(right.index));
                }
                if let Some(shift) = shift {
                    arguments.push(shift.to_string());
                }
                let input = left.value_type;
                (
                    destination,
                    format!(
                        "__neon_{operator}_{input}_to_{result}({})",
                        arguments.join(", ")
                    ),
                )
            }
            Effect::Binary {
                operator,
                shape,
                element,
                destination,
                left,
                right,
                accumulator,
            } => {
                let (left, right) = (read(left), read(right));
                let accumulator = if accumulator {
                    format!("{}, ", read(destination))
                } else {
                    String::new()
                };
                let value = format!(
                    "__neon_{operator}_{}{}x{}({accumulator}{left}, {right})",
                    element.prefix(),
                    shape.lane_bits,
                    shape.lanes
                );
                (destination, value)
            }
            Effect::Immediate {
                destination,
                shape,
                lane_value,
                ..
            } => (
                destination,
                format!(
                    "__neon_splat_u{}x{}({})",
                    shape.lane_bits,
                    shape.lanes,
                    literal(lane_value)
                ),
            ),
            Effect::FloatImmediate {
                destination,
                shape,
                bits,
            } => {
                let width = Arm64FloatWidth::from_bits(shape.lane_bits).unwrap();
                let value = crate::decode::arm64_float::immediate(width, bits);
                let suffix = if width == Arm64FloatWidth::F64 {
                    ""
                } else {
                    "f"
                };
                (
                    destination,
                    format!(
                        "__neon_splat_f{}x{}({value}{suffix})",
                        shape.lane_bits, shape.lanes
                    ),
                )
            }
            Effect::Broadcast {
                destination,
                shape,
                source,
            } => (
                destination,
                format!(
                    "__neon_splat_u{}x{}({})",
                    shape.lane_bits,
                    shape.lanes,
                    self.vector_source(source, shape.lane_bits)
                ),
            ),
            Effect::Insert {
                destination,
                lane,
                lane_bits,
                source,
            } => (
                destination,
                format!(
                    "__neon_insert_u{lane_bits}({}, {lane}, {})",
                    read(destination),
                    self.vector_source(source, lane_bits)
                ),
            ),
            Effect::ExtractBytes {
                destination,
                left,
                right,
                shape,
                offset,
            } => (
                destination,
                format!(
                    "__neon_ext_b8x{}({}, {}, {offset})",
                    shape.lanes,
                    read(left),
                    read(right)
                ),
            ),
            Effect::Extract {
                destination,
                width,
                source,
                lane_bits,
                lane,
                signed,
            } => {
                let sign = if signed { "i" } else { "u" };
                self.assign(
                    body,
                    address,
                    Arm64Register::scalar_fp_gpr(destination, false),
                    width,
                    format!(
                        "__neon_extract_{sign}{lane_bits}_to{width}({}, {lane})",
                        read(source)
                    ),
                );
                return;
            }
            Effect::Reduce {
                operator,
                destination,
                shape,
                source,
                element,
            } => {
                let value = format!(
                    "__neon_{operator}_{}{}x{}({})",
                    element.prefix(),
                    shape.lane_bits,
                    shape.lanes,
                    read(source)
                );
                (destination, value)
            }
            Effect::Memory {
                load,
                first,
                count,
                second,
                format,
                address: location,
                post_register,
                ..
            } => {
                let location: Arm64Address = location.into();
                let memory = self.memory(&location);
                let width = format.bits();
                if let Memory::Lane { lane, .. } = format {
                    if load {
                        push(
                            body,
                            address,
                            format!(
                                "v{first} = __neon_load_lane{width}({memory}, {}, {lane});",
                                read(first)
                            ),
                        );
                    } else {
                        push(
                            body,
                            address,
                            format!(
                                "__neon_store_lane{width}({memory}, {}, {lane});",
                                read(first)
                            ),
                        );
                    }
                } else if let Memory::Interleaved { layout } = format {
                    let lane_bits = layout.lane_bits;
                    let lanes = layout.lanes;
                    let registers = Effect::registers(first, count, second);
                    if load {
                        for (field, register) in registers.enumerate() {
                            push(
                                body,
                                address,
                                format!(
                                    "v{register} = __neon_ld{count}_u{lane_bits}x{lanes}_field({memory}, {field});"
                                ),
                            );
                        }
                    } else {
                        let sources = registers.map(read).collect::<Vec<_>>().join(", ");
                        push(
                            body,
                            address,
                            format!("__neon_st{count}_u{lane_bits}x{lanes}({memory}, {sources});"),
                        );
                    }
                } else {
                    for (offset, register) in Effect::registers(first, count, second).enumerate() {
                        let step = (offset as i64) * i64::from(width / 8);
                        let address_value = match location {
                            Arm64Address::Base {
                                base,
                                offset,
                                index,
                                writeback,
                            } => self.memory(&Arm64Address::Base {
                                base,
                                offset: offset + step,
                                index,
                                writeback,
                            }),
                            Arm64Address::Literal { .. } => displacement(memory.clone(), step),
                        };
                        if load {
                            push(
                                body,
                                address,
                                format!("v{register} = __neon_load{width}({address_value});"),
                            );
                        } else {
                            push(
                                body,
                                address,
                                format!(
                                    "__neon_store{width}({address_value}, {});",
                                    read(register)
                                ),
                            );
                        }
                    }
                }
                self.writeback(body, address, &location);
                if let (Some(index), Arm64Address::Base { base, .. }) = (post_register, location) {
                    let offset = self.register(Arm64Register::scalar_fp_gpr(index, false), 64);
                    self.assign(
                        body,
                        address,
                        base,
                        64,
                        format!("{} + {offset}", self.register(base, 64)),
                    );
                }
                return;
            }
        };
        let name = format!("v{destination}");
        if value != name {
            push(body, address, format!("{name} = {value};"));
        }
    }
}
