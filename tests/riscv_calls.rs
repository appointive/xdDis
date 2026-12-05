use std::path::Path;
use xddis::{
    analysis::{AnalysisStart, Control, Options, analyze, analyze_with_checkpoints},
    debug::DebugSymbols,
    decompile::{
        Abi, RiscVHighWord, RiscVInput, RiscVStackArgumentSource, decompile_with_debug, lift_ir,
    },
    image::{Image, Mode},
};

// For both widths, cross-compile the source with Clang -O2 -ffreestanding -fPIC.
// Use -g for callers.c and callees.c, and -g0 for libc.c and nodbg.c.
// Build nodbg.c with -fno-optimize-sibling-calls -fomit-frame-pointer.
// Link libc.c with LLD -shared --no-relax --soname=libc.so.6 --version-script=libc.map,
// assemble stack-abi.S, then link the other objects and that test library with
// LLD -shared --no-relax.
const FIXTURES: &[(&str, &[u8])] = &[
    (
        "calls-rv32.elf",
        include_bytes!("fixtures/riscv-calls/calls-rv32.elf"),
    ),
    (
        "calls-rv64.elf",
        include_bytes!("fixtures/riscv-calls/calls-rv64.elf"),
    ),
];

#[test]
fn recovers_register_arguments_and_return_values_on_rv32_and_rv64() {
    for &(path, bytes) in FIXTURES {
        let image = Image::parse(bytes).unwrap();
        let mode = image.mode;
        let debug = DebugSymbols::load_for_mode(Path::new(path), bytes, None, mode)
            .unwrap()
            .unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        let entry = |name| {
            image
                .symbols()
                .iter()
                .find(|symbol| symbol.name == name)
                .unwrap()
                .address
        };
        let ir = lift_ir(
            &report,
            mode,
            entry("forward_mix"),
            Abi::Unknown,
            Some(&debug),
        )
        .unwrap();
        assert!(debug.function(ir.entry).is_none());
        let op = ir
            .blocks
            .iter()
            .flat_map(|block| &block.operations)
            .find(|operation| operation.riscv_call.is_some())
            .unwrap();
        let call = op.riscv_call.as_ref().unwrap();
        assert_eq!(call.name, "mix");
        assert_eq!(
            ir.riscv_inputs,
            [
                RiscVInput::Register {
                    register: 10,
                    first_use: op.address
                },
                RiscVInput::Register {
                    register: 11,
                    first_use: op.address
                },
            ]
        );
        assert_eq!(call.result.as_ref().unwrap().c_type, "unsigned int");
        assert!(
            ir.blocks
                .iter()
                .any(|block| block.terminator.riscv_result.is_some())
        );
        assert!(
            op.display_text()
                .contains("ABI (a0: unsigned int, a1: unsigned int) -> a0: unsigned int")
        );
        let json = serde_json::to_value(op).unwrap();
        assert_eq!(json["riscv_call"]["arguments"][1]["register"], 11);

        let view = |name, symbols| {
            decompile_with_debug(&report, mode, entry(name), Abi::Unknown, symbols).unwrap()
        };
        let forwarded = view("forward_mix", Some(&debug));
        assert_eq!(forwarded.opaque_instructions, 0);
        let c = forwarded.to_string();
        let wide = mode.bitness() == 64;
        let forward = if wide {
            "mix((unsigned int)arg_0, (unsigned int)arg_1)"
        } else {
            "mix(arg_0, arg_1)"
        };
        assert!(c.contains(forward), "{path}\n{c}");
        assert!(
            !c.contains("__rv_read_registers") && !c.contains("__write"),
            "{path}\n{c}"
        );
        assert_eq!(c.contains("(int64_t)(int32_t)"), wide);
        assert!(forwarded.lines.iter().any(|line| line.address
            == Some(forwarded.display_address(op.address))
            && line.text.contains("mix(")));
        let source = call.setup_address.unwrap();
        assert_eq!(
            forwarded.display_address(source),
            forwarded.display_address(op.address)
        );

        let normal = view("call_mix", Some(&debug)).to_string();
        let call = if wide {
            "mix((unsigned int)a0, (unsigned int)a1)"
        } else {
            "mix(a0, a1)"
        };
        assert!(normal.contains(call), "{path}\n{normal}");
        assert!(
            !normal.contains("__rv_read_registers") && !normal.contains("__write"),
            "{path}\n{normal}"
        );
        let tail = view("jump_mix", Some(&debug)).to_string();
        assert!(
            tail.contains("return mix(")
                && !tail.contains("__image_address")
                && !tail.contains("__write"),
            "{path}\n{tail}"
        );
        let tail_void = view("jump_store", Some(&debug)).to_string();
        assert!(
            tail_void.contains("store_byte((char *)(uintptr_t)a0, (unsigned char)a1);")
                && tail_void.contains("return;"),
            "{path}\n{tail_void}"
        );
        let pointer = view("call_advance", Some(&debug)).to_string();
        assert!(
            pointer.contains("(uintptr_t)(advance((char *)(uintptr_t)a0,"),
            "{path}\n{pointer}"
        );

        let imported = view("call_strlen", None).to_string();
        assert!(
            imported.contains("strlen((const char *)(uintptr_t)arg_0)"),
            "{path}\n{imported}"
        );
        assert!(view("call_mix", None).to_string().contains("__call(mix)"));
        assert!(
            view("call_variadic", Some(&debug))
                .to_string()
                .contains("__call(sum_variadic)")
        );
        assert!(
            view("call_float", Some(&debug))
                .to_string()
                .contains("__call(blend)")
        );
        assert!(
            view("call_indirect", Some(&debug))
                .to_string()
                .contains("__call_indirect(")
        );
    }
}

#[test]
fn recovers_outgoing_stack_slots_and_forwarded_inputs() {
    for &(path, bytes) in FIXTURES {
        let image = Image::parse(bytes).unwrap();
        let mode = image.mode;
        let word = i64::from(mode.bitness() / 8);
        let debug = DebugSymbols::load_for_mode(Path::new(path), bytes, None, mode)
            .unwrap()
            .unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        let entry = |name| {
            image
                .symbols()
                .iter()
                .find(|symbol| symbol.name == name)
                .unwrap()
                .address
        };
        let ir = |name| lift_ir(&report, mode, entry(name), Abi::Unknown, Some(&debug)).unwrap();
        let pseudocode = |name| {
            decompile_with_debug(&report, mode, entry(name), Abi::Unknown, Some(&debug)).unwrap()
        };

        let ordinary = ir("call_stack");
        let op = ordinary
            .blocks
            .iter()
            .flat_map(|block| &block.operations)
            .find(|operation| operation.riscv_call.is_some())
            .unwrap();
        let call = op.riscv_call.as_ref().unwrap();
        assert_eq!(call.name, "consume_stack");
        assert_eq!(call.arguments.len(), 8);
        let [extra, payload, narrow] = call.stack_arguments.as_slice() else {
            panic!("{call:?}")
        };
        assert_eq!(
            (extra.low.offset, payload.low.offset, narrow.low.offset),
            (0, word, 2 * word)
        );
        assert_eq!(
            (extra.low.width, payload.low.width, narrow.low.width),
            (32, mode.bitness(), 16)
        );
        assert_eq!(
            extra.low.source,
            Some(RiscVStackArgumentSource::Constant { value: 0x89ab_cdef })
        );
        assert!(
            extra.low.entry_offset.unwrap() < 0
                && payload.low.source.is_none()
                && narrow.low.source.is_none()
        );
        assert!(
            op.display_text()
                .contains("sp[0x0]: unsigned int = 0x89abcdef")
        );
        let json = serde_json::to_value(op).unwrap();
        assert_eq!(json["riscv_call"]["stack_arguments"][1]["offset"], word);
        assert_eq!(payload.c_type, "const unsigned int *");

        let c = pseudocode("call_stack");
        let text = c.to_string();
        assert!(text.contains("0x89abcdefU, (const unsigned int *)(uintptr_t)stack_arg_10, (unsigned short)stack_arg_11"), "{path}\n{text}");
        assert!(
            !text.contains("__read")
                && !text.contains("__write")
                && !text.contains("__stack_address"),
            "{path}\n{text}"
        );
        assert!(
            c.locals
                .iter()
                .any(|local| local.name == "stack_arg_11" && local.type_name() == "uint16_t")
        );
        let constant_store = ordinary
            .blocks
            .iter()
            .flat_map(|block| &block.operations)
            .find(|operation| {
                operation
                    .stack_access
                    .is_some_and(|access| Some(access.offset) == extra.low.entry_offset)
            })
            .unwrap();
        assert_eq!(c.display_address(constant_store.address), op.address);

        let forwarded = ir("forward_stack");
        let call = forwarded
            .blocks
            .iter()
            .flat_map(|block| &block.operations)
            .find_map(|operation| operation.riscv_call.as_ref())
            .unwrap();
        for (index, argument) in call.stack_arguments.iter().enumerate() {
            assert_eq!(
                argument.low.source,
                Some(RiscVStackArgumentSource::Incoming {
                    offset: index as i64 * word,
                    width: argument.low.width
                })
            );
        }
        let c = pseudocode("forward_stack");
        let text = c.to_string();
        assert_eq!(c.parameters.len(), 11, "{path}\n{text}");
        assert!(
            text.contains("return ")
                && text.contains("consume_stack(")
                && text.contains("arg_stack_0_"),
            "{path}\n{text}"
        );
        assert!(
            !text.contains("t0 =") && !text.contains("__stack_address"),
            "{path}\n{text}"
        );

        let tail = ir("jump_stack");
        let terminal = &tail.blocks[0].terminator;
        let call = terminal.riscv_call.as_ref().unwrap();
        for (index, argument) in call.stack_arguments.iter().enumerate() {
            let offset = index as i64 * word;
            assert_eq!(argument.low.entry_offset, Some(offset));
            assert_eq!(
                argument.low.source,
                Some(RiscVStackArgumentSource::Incoming {
                    offset,
                    width: argument.low.width
                })
            );
            assert!(tail.riscv_inputs.contains(&RiscVInput::Stack {
                offset,
                width: argument.low.width,
                first_use: terminal.address
            }));
        }
        let c = pseudocode("jump_stack").to_string();
        assert!(
            c.contains("return ") && c.contains("consume_stack(") && !c.contains("__"),
            "{path}\n{c}"
        );

        let join = ir("join_stack");
        assert!(join.blocks.len() > 1);
        let call = join
            .blocks
            .iter()
            .flat_map(|block| &block.operations)
            .find_map(|operation| operation.riscv_call.as_ref())
            .unwrap();
        assert_eq!(
            call.stack_arguments[0].low.source,
            Some(RiscVStackArgumentSource::Constant { value: 0x55 })
        );
        assert_eq!(call.stack_arguments[2].low.source, None);
        let c = pseudocode("join_stack").to_string();
        assert!(
            c.contains("0x55U") && c.contains("__read16(__stack_address("),
            "{path}\n{c}"
        );
    }
}

#[test]
fn rv32e_recovers_scalar_calls_and_keeps_its_abi_after_resume() {
    // Clang -O2 -ffreestanding for rv32ec/ilp32e with -g on the C sources.
    // Link with LLD -m elf32lriscv --no-relax -e call_embedded.
    let bytes = include_bytes!("fixtures/riscv-calls/calls-rv32e.elf");
    let image = Image::parse(bytes).unwrap();
    let mode = image.mode;
    assert_eq!(mode, Mode::RiscV32);
    assert!(image.riscv_ilp32e);
    let debug = DebugSymbols::load_for_mode(Path::new("calls-rv32e.elf"), bytes, None, mode)
        .unwrap()
        .unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    assert!(report.riscv_ilp32e);
    let entry = |name| {
        image
            .symbols()
            .iter()
            .find(|symbol| symbol.name == name)
            .unwrap()
            .address
    };
    let lift = |name, symbols| lift_ir(&report, mode, entry(name), Abi::Unknown, symbols).unwrap();
    let c = |name| {
        decompile_with_debug(&report, mode, entry(name), Abi::Unknown, Some(&debug)).unwrap()
    };
    let ir = lift("call_embedded", Some(&debug));
    assert!(ir.riscv_ilp32e);
    assert_eq!(serde_json::to_value(&ir).unwrap()["riscv_ilp32e"], true);
    let call = ir
        .blocks
        .iter()
        .flat_map(|block| &block.operations)
        .find_map(|op| op.riscv_call.as_ref())
        .unwrap();
    assert_eq!(call.name, "sum_embedded");
    assert_eq!(
        call.arguments
            .iter()
            .map(|arg| arg.register)
            .collect::<Vec<_>>(),
        [10, 11, 12, 13, 14, 15]
    );
    assert_eq!(
        call.stack_arguments
            .iter()
            .map(|arg| arg.low.offset)
            .collect::<Vec<_>>(),
        [0, 4]
    );
    let text = c("call_embedded").to_string();
    assert!(
        text.contains("sum_embedded(")
            && text.contains("stack_arg_7")
            && text.contains("stack_arg_8"),
        "{text}"
    );
    assert!(!text.contains("__stack_address"), "{text}");

    let bare = lift("sum_embedded", None);
    assert!(bare.input_header().unwrap().contains("ILP32E"));
    assert!(bare.riscv_inputs.iter().any(|entry| matches!(
        entry,
        RiscVInput::Stack {
            offset: 0,
            width: 32,
            ..
        }
    )));
    assert!(bare.riscv_inputs.iter().any(|entry| matches!(
        entry,
        RiscVInput::Stack {
            offset: 4,
            width: 32,
            ..
        }
    )));
    assert!(!bare.riscv_inputs.iter().any(|entry| matches!(
        entry,
        RiscVInput::Register {
            register: 16..=17,
            ..
        }
    )));

    let ir = lift("call_embedded_pair", Some(&debug));
    let call = ir
        .blocks
        .iter()
        .flat_map(|block| &block.operations)
        .find_map(|op| op.riscv_call.as_ref())
        .unwrap();
    let split = call.arguments.last().unwrap();
    assert_eq!(split.register, 15);
    assert!(matches!(&split.high, Some(RiscVHighWord::Stack(word)) if word.offset == 0));
    let [stacked, tag] = call.stack_arguments.as_slice() else {
        panic!("{call:?}")
    };
    let high = stacked.high.as_ref().unwrap();
    assert_eq!(
        (stacked.low.offset, high.offset, tag.low.offset),
        (4, 8, 12)
    );
    assert_eq!(
        stacked.low.source,
        Some(RiscVStackArgumentSource::Constant { value: 0x9abc_def0 })
    );
    assert_eq!(
        high.source,
        Some(RiscVStackArgumentSource::Constant { value: 0x8765_4321 })
    );
    let text = c("call_embedded_pair").to_string();
    assert!(
        text.contains("0x876543219abcdef0ULL") && !text.contains("__stack_address"),
        "{text}"
    );
    let signature = c("merge_embedded");
    assert_eq!(signature.parameters[5].location, "a5/stack[0x0]");
    assert_eq!(signature.parameters[6].location, "stack[0x4]/stack[0x8]");
    assert_eq!(signature.parameters[7].location, "stack[0xc]");
    let text = c("forward_embedded_pair").to_string();
    assert!(
        text.contains(", (unsigned long long)stacked,") && !text.contains("__stack_address"),
        "{text}"
    );

    let tail = lift("jump_embedded_pair", Some(&debug));
    assert!(tail.to_string().contains("a5/sp[0x0]: unsigned long long"));
    let text = c("jump_embedded_pair").to_string();
    assert!(
        text.starts_with("uint64_t jump_embedded_pair(") && text.contains("return merge_embedded("),
        "{text}"
    );

    let (_, checkpoint) = analyze_with_checkpoints(
        &image,
        &[],
        Options {
            max_instructions: 4,
            ..Options::default()
        },
        AnalysisStart::Fresh,
        |_, _| Ok(Control::Continue),
    )
    .unwrap();
    let checkpoint = checkpoint.unwrap();
    let (resumed, _) = analyze_with_checkpoints(
        &image,
        &[],
        Options::default(),
        AnalysisStart::Resume(&checkpoint),
        |_, _| Ok(Control::Continue),
    )
    .unwrap();
    let resumed_ir = lift_ir(&resumed, mode, tail.entry, Abi::Unknown, Some(&debug)).unwrap();
    assert_eq!(resumed_ir.to_string(), tail.to_string());
}

#[test]
fn ilp32e_treats_extended_registers_as_temporaries() {
    for (saved, reduced_constant) in [(9, Some(42)), (18, None)] {
        let code: Vec<_> = [
            0x00080513u32,              // mv a0, a6
            0x02a00013 | (saved << 7),  // li s1 or s2, 42
            0x00c000ef,                 // jal ra, 0x1014
            0x00000513 | (saved << 15), // mv a0, s1 or s2
            0x00008067,                 // ret
            0x00008067,                 // callee: ret
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
        let image = Image::raw(&code, Mode::RiscV32, 0x1000).unwrap();
        let mut report = analyze(&image, &[], Options::default()).unwrap();
        let full = lift_ir(&report, image.mode, 0x1000, Abi::Unknown, None).unwrap();
        assert!(
            full.riscv_inputs
                .iter()
                .any(|input| matches!(input, RiscVInput::Register { register: 16, .. }))
        );
        assert_eq!(
            full.blocks
                .iter()
                .find_map(|block| block.terminator.riscv_result)
                .unwrap()
                .constant,
            Some(42)
        );
        report.riscv_ilp32e = true;
        let reduced = lift_ir(&report, image.mode, 0x1000, Abi::Unknown, None).unwrap();
        assert!(reduced.riscv_inputs.is_empty());
        assert_eq!(
            reduced
                .blocks
                .iter()
                .find_map(|block| block.terminator.riscv_result)
                .unwrap()
                .constant,
            reduced_constant
        );
        let text = decompile_with_debug(&report, image.mode, 0x1000, Abi::Unknown, None)
            .unwrap()
            .to_string();
        assert_eq!(text.contains("18, &s2"), saved == 18, "{text}");
    }
}

#[test]
fn rv32_recovers_wide_fixed_arguments_and_returns() {
    let (path, bytes) = FIXTURES[0];
    let image = Image::parse(bytes).unwrap();
    let mode = image.mode;
    let debug = DebugSymbols::load_for_mode(Path::new(path), bytes, None, mode)
        .unwrap()
        .unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let entry = |name| {
        image
            .symbols()
            .iter()
            .find(|symbol| symbol.name == name)
            .unwrap()
            .address
    };
    let ir = |name| lift_ir(&report, mode, entry(name), Abi::Unknown, Some(&debug)).unwrap();
    let c = |name| {
        decompile_with_debug(&report, mode, entry(name), Abi::Unknown, Some(&debug)).unwrap()
    };

    let pair = ir("call_pair");
    let call = pair
        .blocks
        .iter()
        .flat_map(|block| &block.operations)
        .find_map(|op| op.riscv_call.as_ref())
        .unwrap();
    let [salt, value, carry] = call.arguments.as_slice() else {
        panic!("{call:?}")
    };
    assert_eq!(
        (salt.register, value.register, carry.register),
        (10, 11, 13)
    );
    assert!(matches!(
        value.high,
        Some(RiscVHighWord::Register { register: 12 })
    ));
    let result = call.result.as_ref().unwrap();
    assert_eq!(result.register, 10);
    assert!(matches!(
        result.high,
        Some(RiscVHighWord::Register { register: 11 })
    ));
    assert!(
        call.to_string().contains("a1/a2: unsigned long long")
            && call.to_string().ends_with("-> a0/a1: unsigned long long")
    );
    let text = c("call_pair").to_string();
    assert!(text.contains("unsigned long long call_pair(unsigned int salt, unsigned long long value, unsigned int carry)"), "{text}");
    assert!(text.contains("(uint32_t)((uint64_t)value >> 32)"), "{text}");
    assert!(
        text.contains(" = (uint64_t)mix_pair(") && text.matches("mix_pair(").count() == 1,
        "{text}"
    );
    assert!(
        text.contains("a1 = (uint32_t)(__rv_call_") && !text.contains("__rv_read_registers"),
        "{text}"
    );

    let slots = ir("call_wide_slots");
    let op = slots
        .blocks
        .iter()
        .flat_map(|block| &block.operations)
        .find(|op| op.riscv_call.is_some())
        .unwrap();
    let call = op.riscv_call.as_ref().unwrap();
    let split = call.arguments.last().unwrap();
    assert_eq!(split.register, 17);
    let Some(RiscVHighWord::Stack(high)) = &split.high else {
        panic!("{split:?}")
    };
    assert_eq!((high.offset, high.width), (0, 32));
    let [stacked, tag] = call.stack_arguments.as_slice() else {
        panic!("{call:?}")
    };
    let stacked_high = stacked.high.as_ref().unwrap();
    assert_eq!(
        (stacked.low.offset, stacked_high.offset, tag.low.offset),
        (8, 12, 16)
    );
    assert_eq!(
        stacked.low.source,
        Some(RiscVStackArgumentSource::Constant { value: 0x89ab_cdef })
    );
    assert_eq!(
        stacked_high.source,
        Some(RiscVStackArgumentSource::Constant { value: 0x8123_4567 })
    );
    let json = serde_json::to_value(op).unwrap();
    assert_eq!(json["riscv_call"]["arguments"][7]["high"]["offset"], 0);
    assert_eq!(
        json["riscv_call"]["stack_arguments"][0]["high"]["offset"],
        12
    );
    let text = c("call_wide_slots").to_string();
    assert!(
        text.contains("0x8123456789abcdefULL") && !text.contains("__stack_address"),
        "{text}"
    );
    let callee = c("mix_wide_slots");
    assert_eq!(callee.parameters[7].location, "a7/stack[0x0]");
    assert_eq!(callee.parameters[8].location, "stack[0x8]/stack[0xc]");
    let text = callee.to_string();
    assert!(
        text.contains("(uint32_t)((uint64_t)split >> 32)")
            && text.contains("(uint32_t)((uint64_t)stacked >> 32)"),
        "{text}"
    );
    let forwarded_stack = c("forward_wide_slots").to_string();
    assert!(
        forwarded_stack.contains(", (unsigned long long)stacked,")
            && !forwarded_stack.contains("__stack_address"),
        "{forwarded_stack}"
    );

    let constant = ir("constant_pair");
    let result = constant
        .blocks
        .iter()
        .find_map(|block| block.terminator.riscv_result)
        .unwrap();
    assert_eq!(result.high_register, Some(11));
    assert_eq!(result.constant, Some(0x8123_4567_89ab_cdef));
    let signed = c("call_signed_pair").to_string();
    assert!(
        signed.starts_with("long long call_signed_pair(long long value)")
            && signed.contains("return (long long)("),
        "{signed}"
    );

    let forwarded = c("forward_pair").to_string();
    assert!(
        forwarded.starts_with("uint64_t forward_pair(") && forwarded.contains("return mix_pair("),
        "{forwarded}"
    );
    let tail = c("jump_pair").to_string();
    assert!(
        tail.starts_with("uint64_t jump_pair(") && tail.contains("return mix_pair("),
        "{tail}"
    );
}
